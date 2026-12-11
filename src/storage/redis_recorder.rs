use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock, mpsc};
use std::time::{Duration, Instant};

use memmap2::MmapMut;
use redis::{Connection, ConnectionAddr, ConnectionInfo, RedisConnectionInfo, cmd};

use super::{
    ArchiveLimits, ArchivePause, ArchiveRecord, ArchiveUsage, private_file, validate_archive_entry,
};
use crate::net::packet::Packet;

#[path = "redis_recorder/record.rs"]
mod record;
#[path = "redis_recorder/stage.rs"]
mod stage;
#[path = "redis_recorder/upload.rs"]
mod upload;
use record::{Encoded, Entry};
use stage::{MANIFEST, MAX_BUFFER_MIB, MIB, MIN_BUFFER_MIB, Manifest, Segment, Totals};
use upload::Uploader;

const CHECKPOINT_INTERVAL: Duration = Duration::from_millis(750);
const WRITER_IO_TIMEOUT: Duration = Duration::from_secs(4);
const READER_IO_TIMEOUT: Duration = Duration::from_millis(200);

pub(super) fn has_manifest(directory: &Path) -> Result<bool, String> {
    match directory.join(MANIFEST).symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

fn connect(socket: &Path, timeout: Duration) -> Result<Connection, String> {
    let client = redis::Client::open(ConnectionInfo {
        addr: ConnectionAddr::Unix(socket.to_owned()),
        redis: RedisConnectionInfo::default(),
    })
    .map_err(|error| error.to_string())?;
    let connection = client
        .get_connection_with_timeout(timeout)
        .map_err(|error| {
            format!(
                "Connect to Redis recorder socket {}: {error}",
                socket.display()
            )
        })?;
    connection
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    connection
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    Ok(connection)
}

#[derive(Clone)]
struct Keys(String);

impl Keys {
    fn new(id: &str) -> Self {
        Self(format!("packrat:recorder:{id}"))
    }
    fn packet(&self, id: u64) -> String {
        format!("{}:packet:{id}", self.0)
    }
    fn scoped(&self, scope: &str, frame: u64) -> String {
        format!("{}:frame:{scope}:{frame}", self.0)
    }
    fn uploaded(&self) -> String {
        format!("{}:uploaded", self.0)
    }
}

pub(super) struct Writer {
    directory: PathBuf,
    _lock: File,
    state: Manifest,
    keys: Keys,
    upload_connection: Option<Connection>,
    dedup_connection: Option<Connection>,
    map: Option<MmapMut>,
    synced: usize,
    capacity: usize,
    limits: ArchiveLimits,
    totals: Totals,
    // The set is used only by suspicious recording and covers records waiting in mmap.
    staged_frames: HashSet<(String, u64)>,
}

impl Writer {
    pub(super) fn open(
        directory: &Path,
        socket: &Path,
        buffer_mib: u32,
        alert_only: bool,
        limits: ArchiveLimits,
    ) -> Result<Self, String> {
        if !(MIN_BUFFER_MIB..=MAX_BUFFER_MIB).contains(&buffer_mib) || !socket.is_absolute() {
            return Err(
                "Redis recording needs an absolute Unix socket path and a 2–64 MiB buffer".into(),
            );
        }
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(directory)
            .map_err(|e| e.to_string())?;
        validate_archive_entry(
            directory,
            &directory.symlink_metadata().map_err(|e| e.to_string())?,
            true,
        )?;
        let directory = directory.canonicalize().map_err(|e| e.to_string())?;
        let lock = private_file(&directory.join("writer.lock"))?;
        fs2::FileExt::try_lock_exclusive(&lock)
            .map_err(|e| format!("Archive already has a writer: {e}"))?;
        if directory.join("index.sqlite").symlink_metadata().is_ok()
            || directory.join("packets.bin").symlink_metadata().is_ok()
        {
            return Err("Choose a separate directory for the Redis flight recorder".into());
        }

        let existing = has_manifest(&directory)?;
        let state = if existing {
            Manifest::read(&directory)?
        } else {
            Manifest::new(socket.to_owned(), alert_only)
        };
        if state.socket != socket || state.alert_only != alert_only {
            return Err(
                "Flight recorder socket and retention policy must match its manifest".into(),
            );
        }
        let mut redis = connect(socket, WRITER_IO_TIMEOUT)?;
        let config: HashMap<String, String> = cmd("CONFIG")
            .arg("GET")
            .arg(&["appendonly", "appendfsync", "maxmemory-policy"])
            .query(&mut redis)
            .map_err(|e| format!("Read Redis persistence configuration: {e}"))?;
        if config.get("appendonly").map(String::as_str) != Some("yes")
            || !matches!(
                config.get("appendfsync").map(String::as_str),
                Some("everysec" | "always")
            )
            || config.get("maxmemory-policy").map(String::as_str) != Some("noeviction")
        {
            return Err("Redis recorder requires AOF, appendfsync everysec or always, and maxmemory-policy noeviction".into());
        }
        let _: (u64, u64) = cmd("WAITAOF")
            .arg(&[1, 0, 1])
            .query(&mut redis)
            .map_err(|e| format!("Redis recorder requires WAITAOF (Redis 7.2+): {e}"))?;
        let keys = Keys::new(&state.id);
        let present: Option<u64> = cmd("GET")
            .arg(keys.uploaded())
            .query(&mut redis)
            .map_err(|e| e.to_string())?;
        if present.unwrap_or(0) < state.committed.frames {
            return Err("Redis is missing previously committed flight recorder data".into());
        }
        let totals = state.totals()?;
        let mut staged_frames = HashSet::new();
        for segment in state.segments() {
            let bytes = segment.read(&directory)?;
            if alert_only {
                let mut input = bytes.as_slice();
                while !input.is_empty() {
                    let entry = Entry::take(&mut input)?;
                    let scope = entry
                        .scope
                        .ok_or("Suspicious recorder requires capture scope")?;
                    staged_frames.insert((scope.to_owned(), entry.frame));
                }
            }
        }
        let map = state
            .active
            .map(|active| stage::mapped_segment(&directory, active, false))
            .transpose()?;
        let synced = state.active.map_or(0, |active| active.used);
        if !existing {
            state.save(&directory)?;
        }
        stage::remove_committed_files(&directory, state.committed.frames)?;
        Ok(Self {
            directory,
            _lock: lock,
            state,
            keys,
            upload_connection: Some(redis),
            dedup_connection: None,
            map,
            synced,
            capacity: buffer_mib as usize * MIB,
            limits,
            totals,
            staged_frames,
        })
    }

    pub(super) fn usage(&self) -> ArchiveUsage {
        ArchiveUsage {
            frames: self.totals.frames,
            max_frames: self.limits.max_frames,
            payload_bytes: self.totals.payload_bytes,
            max_payload_bytes: self.limits.max_payload_bytes,
        }
    }

    pub(super) fn run(
        mut self,
        receiver: mpsc::Receiver<ArchiveRecord>,
        pause: &OnceLock<ArchivePause>,
        usage: &RwLock<ArchiveUsage>,
    ) -> Result<(), String> {
        let connection = self
            .upload_connection
            .take()
            .expect("writer opens Redis before running");
        let mut uploader = Uploader::start(self.directory.clone(), self.keys.clone(), connection);
        for segment in self.state.sealed.iter().copied() {
            uploader.queue(segment)?;
        }
        if self
            .state
            .active
            .is_some_and(|active| active.used == active.capacity)
        {
            self.seal(&mut uploader)?;
        }
        let mut next_checkpoint = Instant::now() + CHECKPOINT_INTERVAL;
        loop {
            if Instant::now() >= next_checkpoint {
                self.checkpoint()?;
                self.reclaim(uploader.poll()?)?;
                next_checkpoint = Instant::now() + CHECKPOINT_INTERVAL;
                if let Ok(mut usage) = usage.write() {
                    *usage = self.usage();
                }
            }
            match receiver.recv_timeout(next_checkpoint.saturating_duration_since(Instant::now())) {
                Ok(record) => {
                    if let Some(reason) = self.record(&record, &mut uploader)? {
                        self.finish(&mut uploader)?;
                        if let Ok(mut usage) = usage.write() {
                            *usage = self.usage();
                        }
                        let _ = pause.set(reason);
                        return Ok(());
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.finish(&mut uploader)?;
                    if let Ok(mut usage) = usage.write() {
                        *usage = self.usage();
                    }
                    return Ok(());
                }
            }
        }
    }

    fn record(
        &mut self,
        record: &ArchiveRecord,
        uploader: &mut Uploader,
    ) -> Result<Option<ArchivePause>, String> {
        let packet = &record.packet;
        let scope = record.capture_id.as_deref();
        if self.state.alert_only {
            let scope = scope.ok_or("Suspicious recorder requires capture scope")?;
            let key = (scope.to_owned(), packet.no);
            if self.staged_frames.contains(&key) {
                return Ok(None);
            }
            if self.dedup_connection.is_none() {
                self.dedup_connection = Some(connect(&self.state.socket, WRITER_IO_TIMEOUT)?);
            }
            let present: bool = cmd("EXISTS")
                .arg(self.keys.scoped(scope, packet.no))
                .query(self.dedup_connection.as_mut().unwrap())
                .map_err(|e| e.to_string())?;
            if present {
                return Ok(None);
            }
        }
        if self.totals.frames >= self.limits.max_frames || self.totals.frames >= i64::MAX as u64 {
            return Ok(Some(ArchivePause::FrameLimit));
        }
        let payload_bytes = packet.bytes.len() as u64;
        if self.totals.payload_bytes.saturating_add(payload_bytes) > self.limits.max_payload_bytes {
            return Ok(Some(ArchivePause::ByteLimit));
        }

        let encoded = Encoded::new(scope, packet)?;
        if self
            .state
            .active
            .is_some_and(|active| encoded.len() > active.capacity - active.used)
        {
            self.seal(uploader)?;
        }
        if self.map.is_none() {
            let free = fs2::available_space(&self.directory).map_err(|e| e.to_string())?;
            if free.saturating_sub(self.limits.reserve_free_bytes) < self.capacity as u64 {
                return Ok(Some(ArchivePause::DiskReserve));
            }
            let active = Segment {
                first: self.totals.frames + 1,
                capacity: self.capacity,
                used: 0,
                totals: Totals::default(),
            };
            self.map = Some(stage::mapped_segment(&self.directory, active, true)?);
            self.state.active = Some(active);
            self.synced = 0;
        }
        let active = self
            .state
            .active
            .as_mut()
            .expect("mmap has a staging segment");
        stage::append(self.map.as_mut().unwrap(), active, &encoded, payload_bytes);
        self.totals.frames += 1;
        self.totals.payload_bytes += payload_bytes;
        if self.state.alert_only
            && let Some(scope) = scope
        {
            self.staged_frames.insert((scope.to_owned(), packet.no));
        }
        if active.used == active.capacity {
            self.seal(uploader)?;
        }
        Ok(None)
    }

    fn checkpoint(&mut self) -> Result<(), String> {
        if self.flush_staging()? {
            self.state.save(&self.directory)?;
        }
        Ok(())
    }

    fn flush_staging(&mut self) -> Result<bool, String> {
        if let (Some(map), Some(active)) = (&self.map, self.state.active)
            && active.used > self.synced
        {
            map.flush_range(self.synced, active.used - self.synced)
                .map_err(|e| e.to_string())?;
            self.synced = active.used;
            return Ok(true);
        }
        Ok(false)
    }

    fn seal(&mut self, uploader: &mut Uploader) -> Result<(), String> {
        self.flush_staging()?;
        let segment = self.state.active.take().expect("full mmap exists");
        self.state.sealed.push(segment);
        self.state.save(&self.directory)?;
        self.map.take();
        uploader.queue(segment)
    }

    fn reclaim(&mut self, confirmed: Option<u64>) -> Result<(), String> {
        let Some(confirmed) = confirmed else {
            return Ok(());
        };
        self.flush_staging()?;
        let committed = self.state.commit_sealed_through(confirmed)?;
        self.state.save(&self.directory)?;
        for segment in committed {
            if self.state.alert_only {
                let bytes = segment.read(&self.directory)?;
                let mut input = bytes.as_slice();
                while !input.is_empty() {
                    let entry = Entry::take(&mut input)?;
                    if let Some(scope) = entry.scope {
                        self.staged_frames.remove(&(scope.to_owned(), entry.frame));
                    }
                }
            }
            std::fs::remove_file(segment.path(&self.directory)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn finish(&mut self, uploader: &mut Uploader) -> Result<(), String> {
        self.checkpoint()?;
        uploader.finish()?;
        self.reclaim(uploader.poll()?)
    }
}

pub(super) struct RedisReader {
    directory: PathBuf,
    socket: PathBuf,
    keys: Keys,
    connection: Option<Connection>,
    committed: u64,
    cache: Option<CachedSegment>,
}

struct CachedSegment {
    segment: Segment,
    bytes: Vec<u8>,
    offsets: Vec<usize>,
}

impl CachedSegment {
    fn read(directory: &Path, segment: Segment) -> Result<Self, String> {
        let bytes = segment.read(directory)?;
        let mut input = bytes.as_slice();
        let mut offsets = Vec::with_capacity(segment.totals.frames as usize);
        while !input.is_empty() {
            offsets.push(bytes.len() - input.len());
            Entry::take(&mut input)?;
        }
        Ok(Self {
            segment,
            bytes,
            offsets,
        })
    }

    fn packet(&self, id: u64) -> Result<Packet, String> {
        let offset = self.offsets[(id - self.segment.first) as usize];
        Entry::take(&mut &self.bytes[offset..])?.packet()
    }
}

impl RedisReader {
    pub(super) fn open(directory: &Path) -> Result<Self, String> {
        let manifest = Manifest::read(directory)?;
        Ok(Self {
            directory: directory.to_owned(),
            socket: manifest.socket,
            keys: Keys::new(&manifest.id),
            connection: None,
            committed: manifest.committed.frames,
            cache: None,
        })
    }

    fn open_connection(&mut self) -> Result<&mut Connection, String> {
        if self.connection.is_none() {
            self.connection = Some(connect(&self.socket, READER_IO_TIMEOUT)?);
        }
        Ok(self.connection.as_mut().unwrap())
    }

    fn get<T: redis::FromRedisValue>(&mut self, key: String) -> Result<T, String> {
        let result = cmd("GET").arg(key).query(self.open_connection()?);
        if result.is_err() {
            self.connection.take();
        }
        result.map_err(|e| e.to_string())
    }

    fn committed_packet(&mut self, id: u64) -> Result<Option<Vec<u8>>, String> {
        self.get(self.keys.packet(id))
    }

    pub(super) fn count(&self) -> Result<u64, String> {
        Manifest::read(&self.directory)?
            .totals()
            .map(|totals| totals.frames)
    }

    pub(super) fn packet_ids(&self, after: i64, limit: usize) -> Result<Vec<i64>, String> {
        let last = i64::try_from(self.count()?).map_err(|e| e.to_string())?;
        let Some(first) = after.max(0).checked_add(1) else {
            return Ok(Vec::new());
        };
        Ok((first..=last).take(limit).collect())
    }

    pub(super) fn find_host(
        &self,
        address: &str,
        after: i64,
        limit: usize,
    ) -> Result<Vec<i64>, String> {
        let mut reader = Self::open(&self.directory)?;
        let mut matches = Vec::new();
        let last = i64::try_from(self.count()?).map_err(|e| e.to_string())?;
        let Some(first) = after.max(0).checked_add(1) else {
            return Ok(matches);
        };
        for id in first..=last {
            if matches.len() == limit {
                break;
            }
            let packet = reader.packet(id)?;
            if packet.src == address || packet.dst == address {
                matches.push(id);
            }
        }
        Ok(matches)
    }

    pub(super) fn packet(&mut self, id: i64) -> Result<Packet, String> {
        let id = u64::try_from(id)
            .ok()
            .filter(|id| *id != 0)
            .ok_or("Invalid archive packet ID")?;
        if let Some(cache) = &self.cache
            && cache.segment.contains(id)
        {
            return cache.packet(id);
        }
        if id > self.committed {
            let state = Manifest::read(&self.directory)?;
            self.committed = state.committed.frames;
            if let Some(segment) = state.segments().find(|segment| segment.contains(id)) {
                // An archive commit may retire a staging file during this read.
                match CachedSegment::read(&self.directory, segment) {
                    Ok(cache) => return self.cache.insert(cache).packet(id),
                    Err(error) => {
                        self.committed = Manifest::read(&self.directory)?.committed.frames;
                        if id > self.committed {
                            return Err(error);
                        }
                    }
                }
            }
        }
        let bytes = self
            .committed_packet(id)?
            .ok_or("Archive packet does not exist")?;
        Entry::take(&mut bytes.as_slice())?.packet()
    }

    pub(super) fn packet_for_capture(
        &mut self,
        scope: &str,
        frame: u64,
    ) -> Result<Option<Packet>, String> {
        let indexed: Result<Option<i64>, _> = self.get(self.keys.scoped(scope, frame));
        if let Ok(Some(id)) = indexed {
            let id = u64::try_from(id)
                .ok()
                .filter(|&id| id != 0)
                .ok_or("Invalid archive packet ID")?;
            let bytes = self
                .committed_packet(id)?
                .ok_or("Archive capture index points to a missing packet")?;
            let entry = Entry::take(&mut bytes.as_slice())?;
            if entry.scope != Some(scope) || entry.frame != frame {
                return Err("Archive capture index points to a different capture or frame".into());
            }
            return entry.packet().map(Some);
        }
        let state = Manifest::read(&self.directory)?;
        let mut retired = false;
        for segment in state.segments() {
            let bytes = match segment.read(&self.directory) {
                Ok(bytes) => bytes,
                Err(error) => {
                    let current = Manifest::read(&self.directory)?;
                    if segment.first > current.committed.frames {
                        return Err(error);
                    }
                    retired = true;
                    continue;
                }
            };
            let mut input = bytes.as_slice();
            while !input.is_empty() {
                let entry = Entry::take(&mut input)?;
                if entry.scope == Some(scope) && entry.frame == frame {
                    return entry.packet().map(Some);
                }
            }
        }
        if retired {
            return self.packet_for_capture(scope, frame);
        }
        indexed.map(|_| None)
    }
}
