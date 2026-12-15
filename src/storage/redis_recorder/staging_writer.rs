use super::*;

impl Writer {
    pub(super) fn record(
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

    pub(super) fn checkpoint(&mut self) -> Result<(), String> {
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

    pub(super) fn seal(&mut self, uploader: &mut Uploader) -> Result<(), String> {
        self.flush_staging()?;
        let segment = self.state.active.take().expect("full mmap exists");
        self.state.sealed.push(segment);
        self.state.save(&self.directory)?;
        self.map.take();
        uploader.queue(segment)
    }

    pub(super) fn reclaim(&mut self, confirmed: Option<u64>) -> Result<(), String> {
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

    pub(super) fn finish(&mut self, uploader: &mut Uploader) -> Result<(), String> {
        self.checkpoint()?;
        uploader.finish()?;
        self.reclaim(uploader.poll()?)
    }
}
