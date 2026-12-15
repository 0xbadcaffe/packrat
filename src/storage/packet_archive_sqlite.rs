use super::*;

impl SqliteArchive {
    pub fn open_readonly(directory: &Path) -> Result<Self, String> {
        let (db, bytes) = reader::open_entries(directory)?;
        Ok(Self { db, bytes, _writer_guard: None })
    }

    pub fn open(directory: &Path) -> Result<Self, String> {
        Self::open_for_policy(directory, false)
    }

    pub(super) fn open_for_policy(directory: &Path, alert_only: bool) -> Result<Self, String> {
        #[cfg(unix)]
        if redis_recorder::has_manifest(directory)? {
            return Err("This directory belongs to a Redis flight recorder".into());
        }
        // Strip trailing separators before testing the directory itself, not its target.
        let directory = directory.components().collect::<PathBuf>();
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)] {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&directory).map_err(|error| error.to_string())?;
        let metadata = directory.symlink_metadata().map_err(|error| error.to_string())?;
        validate_archive_entry(&directory, &metadata, true)?;
        // SQLite's no-follow flag also covers parent components such as macOS /var.
        #[cfg(unix)]
        let directory = directory.canonicalize().map_err(|error| error.to_string())?;
        let guard = private_file(&directory.join("writer.lock"))?;
        fs2::FileExt::try_lock_exclusive(&guard).map_err(|error| format!("Archive already has a writer: {error}"))?;
        for sidecar in ["index.sqlite-wal", "index.sqlite-shm", "index.sqlite-journal"] {
            check_existing_archive_file(&directory.join(sidecar))?;
        }
        let index = directory.join("index.sqlite");
        drop(private_file(&index)?);
        let bytes = private_file(&directory.join("packets.bin"))?;
        let mut db = reader::open_index(&index, rusqlite::OpenFlags::default())?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|error| error.to_string())?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY, frame_number TEXT NOT NULL,
                timestamp REAL NOT NULL, source TEXT NOT NULL, destination TEXT NOT NULL,
                protocol TEXT NOT NULL, byte_offset INTEGER NOT NULL,
                byte_length INTEGER NOT NULL, sha256 TEXT NOT NULL, metadata TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS packet_time ON packets(timestamp);
            CREATE INDEX IF NOT EXISTS packet_source ON packets(source, timestamp);
            CREATE INDEX IF NOT EXISTS packet_destination ON packets(destination, timestamp);
            CREATE TABLE IF NOT EXISTS capture_frames (
                capture_id TEXT NOT NULL, frame_number TEXT NOT NULL,
                packet_id INTEGER NOT NULL REFERENCES packets(id),
                PRIMARY KEY (capture_id, frame_number));",
        )
        .map_err(|error| error.to_string())?;
        let end: i64 = db
            .query_row(
                "SELECT COALESCE(MAX(byte_offset + byte_length), 0) FROM packets",
                [],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        let end = u64::try_from(end).map_err(|_| "Invalid archive offset")?;
        let length = bytes.metadata().map_err(|error| error.to_string())?.len();
        if length < end {
            return Err("Packet archive is truncated: committed bytes are missing".into());
        }
        policy::bind(&mut db, alert_only, length != 0)?;
        // A crash before the SQLite commit can leave an unindexed tail.
        bytes.set_len(end).map_err(|error| error.to_string())?;
        Ok(Self { db, bytes, _writer_guard: Some(guard) })
    }

    pub fn append(&mut self, packets: &[Packet]) -> Result<(), String> {
        self.append_entries(packets.iter().map(|packet| (None, packet)))
    }

    pub fn append_scoped(&mut self, capture_id: &str, packets: &[Packet]) -> Result<(), String> {
        if !valid_capture_id(capture_id) {
            return Err("Invalid archive capture ID".into());
        }
        self.append_entries(packets.iter().map(|packet| (Some(capture_id), packet)))
    }

    pub(super) fn append_entries<'a>(
        &mut self,
        entries: impl Iterator<Item = (Option<&'a str>, &'a Packet)> + Clone,
    ) -> Result<(), String> {
        if entries
            .clone()
            .any(|(scope, _)| scope.is_some_and(|id| !valid_capture_id(id)))
        {
            return Err("Invalid archive capture ID".into());
        }
        if entries
            .clone()
            .any(|(_, packet)| !packet.timestamp.is_finite() || packet.bytes.len() > 1_048_576)
        {
            return Err("Invalid packet timestamp or archive record length".into());
        }
        let transaction = self.db.transaction().map_err(|error| error.to_string())?;
        let mut offset = self
            .bytes
            .seek(SeekFrom::End(0))
            .map_err(|error| error.to_string())?;
        {
            let mut packet_index = transaction.prepare_cached(
                "INSERT INTO packets(frame_number,timestamp,source,destination,protocol,byte_offset,byte_length,sha256,metadata)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            ).map_err(|error| error.to_string())?;
            let mut frame_index = transaction.prepare_cached(
                "INSERT INTO capture_frames(capture_id,frame_number,packet_id) VALUES (?1,?2,?3)",
            ).map_err(|error| error.to_string())?;
            for (capture_id, packet) in entries.clone() {
                let metadata = reader::encode_metadata(packet, capture_id)?;
                let digest = format!("{:x}", Sha256::digest(&packet.bytes));
                let frame_number = packet.no.to_string();
                let sql_offset = i64::try_from(offset).map_err(|_| "Archive offset exceeds SQLite range")?;
                packet_index.execute(params![frame_number, packet.timestamp, packet.src, packet.dst,
                    packet.protocol, sql_offset, packet.bytes.len() as i64, digest, metadata])
                    .map_err(|error| error.to_string())?;
                if let Some(capture_id) = capture_id {
                    frame_index.execute(params![capture_id, frame_number, transaction.last_insert_rowid()])
                        .map_err(|error| format!("Index archived capture frame: {error}"))?;
                }
                offset += packet.bytes.len() as u64;
            }
        }
        {
            let mut bytes = std::io::BufWriter::with_capacity(128 * 1024, &mut self.bytes);
            for (_, packet) in entries {
                bytes.write_all(&packet.bytes).map_err(|error| error.to_string())?;
            }
            bytes.flush().map_err(|error| error.to_string())?;
        }
        self.bytes.sync_data().map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())
    }

    pub fn count(&self) -> Result<u64, String> {
        let count: i64 = self.db
            .query_row("SELECT COUNT(*) FROM packets", [], |row| row.get(0))
            .map_err(|error| error.to_string())?;
        u64::try_from(count).map_err(|_| "Invalid archive count".into())
    }

    pub fn find_host(&self, address: &str, after_id: i64, limit: usize) -> Result<Vec<i64>, String> {
        let mut statement = self.db.prepare(
            "SELECT id FROM packets WHERE (source=?1 OR destination=?1) AND id>?2 ORDER BY id LIMIT ?3"
        ).map_err(|error| error.to_string())?;
        let rows = statement.query_map(params![address, after_id, limit.clamp(1, 1000) as i64], |row| row.get(0))
            .map_err(|error| error.to_string())?;
        rows.collect::<rusqlite::Result<Vec<i64>>>().map_err(|error| error.to_string())
    }

    pub fn packet_ids(&self, after_id: i64, limit: usize) -> Result<Vec<i64>, String> {
        let mut statement = self.db.prepare("SELECT id FROM packets WHERE id>?1 ORDER BY id LIMIT ?2")
            .map_err(|error| error.to_string())?;
        let rows = statement.query_map(params![after_id, limit.clamp(1, 1000) as i64], |row| row.get(0))
            .map_err(|error| error.to_string())?;
        rows.collect::<rusqlite::Result<Vec<i64>>>().map_err(|error| error.to_string())
    }

}
