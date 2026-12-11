use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use memmap2::MmapMut;
use serde::{Deserialize, Serialize};

use super::super::{private_file, validate_archive_entry};
use super::record::{Encoded, Entry};

pub(super) const MANIFEST: &str = "flight-recorder.json";
pub(super) const MIB: usize = 1024 * 1024;
pub(super) const MIN_BUFFER_MIB: u32 = 2;
pub(super) const MAX_BUFFER_MIB: u32 = 64;
const MAX_MANIFEST_SIZE: u64 = 1024 * 1024;

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
pub(super) struct Totals {
    pub frames: u64,
    pub payload_bytes: u64,
}

impl Totals {
    fn add(self, other: Self) -> Result<Self, String> {
        let overflow = || "Flight recorder counters exceed their supported range".to_owned();
        Ok(Self {
            frames: self
                .frames
                .checked_add(other.frames)
                .filter(|&frames| frames <= i64::MAX as u64)
                .ok_or_else(overflow)?,
            payload_bytes: self
                .payload_bytes
                .checked_add(other.payload_bytes)
                .ok_or_else(overflow)?,
        })
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(super) struct Segment {
    pub first: u64,
    pub capacity: usize,
    pub used: usize,
    pub totals: Totals,
}

impl Segment {
    pub(super) fn path(self, directory: &Path) -> PathBuf {
        directory.join(format!("flight-{:020}.stage", self.first))
    }

    pub(super) fn read(self, directory: &Path) -> Result<Vec<u8>, String> {
        if self.used > self.capacity {
            return Err("Invalid flight recorder segment boundary".into());
        }
        let mut file = open_existing(&self.path(directory))?;
        let mut bytes = vec![0; self.used];
        file.read_exact(&mut bytes).map_err(|e| e.to_string())?;
        let mut input = bytes.as_slice();
        for _ in 0..self.totals.frames {
            Entry::take(&mut input)?;
        }
        if !input.is_empty() {
            return Err("Flight recorder segment contains trailing data".into());
        }
        Ok(bytes)
    }

    pub(super) fn contains(self, id: u64) -> bool {
        id.checked_sub(self.first)
            .is_some_and(|offset| offset < self.totals.frames)
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct Manifest {
    version: u32,
    pub id: String,
    pub socket: PathBuf,
    pub alert_only: bool,
    pub committed: Totals,
    pub sealed: Vec<Segment>,
    pub active: Option<Segment>,
}

impl Manifest {
    pub(super) fn new(socket: PathBuf, alert_only: bool) -> Self {
        Self {
            version: 1,
            id: format!("{:032x}", rand::random::<u128>()),
            socket,
            alert_only,
            committed: Totals::default(),
            sealed: Vec::new(),
            active: None,
        }
    }

    pub(super) fn read(directory: &Path) -> Result<Self, String> {
        let file = open_existing(&directory.join(MANIFEST))?;
        if file.metadata().map_err(|e| e.to_string())?.len() > MAX_MANIFEST_SIZE {
            return Err("Flight recorder manifest exceeds its size limit".into());
        }
        let manifest: Self = serde_json::from_reader(file).map_err(|e| e.to_string())?;
        if manifest.version != 1
            || manifest.id.len() != 32
            || !manifest.id.bytes().all(|byte| byte.is_ascii_hexdigit())
            || !manifest.socket.is_absolute()
        {
            return Err("Invalid flight recorder manifest".into());
        }
        let mut totals = manifest.committed;
        for segment in manifest.segments() {
            if segment.first.checked_sub(1) != Some(totals.frames)
                || !(MIN_BUFFER_MIB as usize * MIB..=MAX_BUFFER_MIB as usize * MIB)
                    .contains(&segment.capacity)
                || segment.used > segment.capacity
                || segment.totals.payload_bytes > segment.used as u64
                || segment.totals.frames > segment.used as u64 / 50
                || (segment.used == 0) != (segment.totals.frames == 0)
            {
                return Err("Invalid flight recorder segment in manifest".into());
            }
            totals = totals.add(segment.totals)?;
        }
        Ok(manifest)
    }

    pub(super) fn save(&self, directory: &Path) -> Result<(), String> {
        let mut file = tempfile::NamedTempFile::new_in(directory).map_err(|e| e.to_string())?;
        serde_json::to_writer(&mut file, self).map_err(|e| e.to_string())?;
        file.flush().map_err(|e| e.to_string())?;
        file.as_file().sync_all().map_err(|e| e.to_string())?;
        file.persist(directory.join(MANIFEST))
            .map_err(|e| e.to_string())?;
        File::open(directory)
            .and_then(|file| file.sync_all())
            .map_err(|e| e.to_string())
    }

    pub(super) fn segments(&self) -> impl Iterator<Item = Segment> + '_ {
        self.sealed.iter().copied().chain(self.active)
    }

    pub(super) fn totals(&self) -> Result<Totals, String> {
        self.segments()
            .try_fold(self.committed, |totals, segment| totals.add(segment.totals))
    }

    pub(super) fn commit_sealed_through(&mut self, confirmed: u64) -> Result<Vec<Segment>, String> {
        let count = self
            .sealed
            .iter()
            .take_while(|segment| segment.first + segment.totals.frames - 1 <= confirmed)
            .count();
        self.committed = self.sealed[..count]
            .iter()
            .try_fold(self.committed, |totals, segment| totals.add(segment.totals))?;
        Ok(self.sealed.drain(..count).collect())
    }
}

pub(super) fn mapped_segment(
    directory: &Path,
    segment: Segment,
    create: bool,
) -> Result<MmapMut, String> {
    let path = segment.path(directory);
    let file = if create {
        let file = private_file(&path)?;
        fs2::FileExt::allocate(&file, segment.capacity as u64).map_err(|e| e.to_string())?;
        file.set_len(segment.capacity as u64)
            .map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        file
    } else {
        if !path.exists() {
            return Err("Flight recorder staging file is missing".into());
        }
        private_file(&path)?
    };
    if file.metadata().map_err(|e| e.to_string())?.len() != segment.capacity as u64 {
        return Err("Flight recorder staging file has the wrong size".into());
    }
    // SAFETY: the recorder holds the exclusive writer lock and never truncates
    // any live mapping. Archive readers access immutable checkpointed ranges with read().
    unsafe { MmapMut::map_mut(&file) }.map_err(|e| e.to_string())
}

pub(super) fn append(
    map: &mut [u8],
    segment: &mut Segment,
    record: &Encoded<'_>,
    payload_bytes: u64,
) {
    let mut offset = segment.used;
    for part in record.parts() {
        let end = offset + part.len();
        map[offset..end].copy_from_slice(part);
        offset = end;
    }
    segment.used = offset;
    segment.totals.frames += 1;
    segment.totals.payload_bytes += payload_bytes;
}

pub(super) fn remove_committed_files(directory: &Path, committed: u64) -> Result<(), String> {
    for entry in std::fs::read_dir(directory).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(digits) = name
            .to_str()
            .and_then(|name| name.strip_prefix("flight-"))
            .and_then(|tail| tail.strip_suffix(".stage"))
        else {
            continue;
        };
        if digits.len() == 20
            && digits.bytes().all(|byte| byte.is_ascii_digit())
            && digits
                .parse::<u64>()
                .is_ok_and(|first| (1..=committed).contains(&first))
        {
            let path = entry.path();
            validate_archive_entry(&path, &entry.metadata().map_err(|e| e.to_string())?, false)?;
            std::fs::remove_file(path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn open_existing(path: &Path) -> Result<File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("Read {}: {e}", path.display()))?;
    validate_archive_entry(path, &file.metadata().map_err(|e| e.to_string())?, false)?;
    Ok(file)
}
