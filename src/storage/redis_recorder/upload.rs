use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use redis::{Connection, cmd};

use super::{
    Keys,
    record::Entry,
    stage::{MIB, Segment},
};

const BATCH_RECORDS: usize = 256;
const BATCH_BYTES: usize = 4 * MIB;
const SYNC_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Only sealed, locally checkpointed buffers enter this queue.
pub(super) struct Uploader {
    pending: Option<Sender<Segment>>,
    confirmed: Receiver<u64>,
    worker: Option<JoinHandle<Result<(), String>>>,
}

impl Uploader {
    pub(super) fn start(directory: PathBuf, keys: Keys, connection: Connection) -> Self {
        let (pending, segments) = mpsc::channel();
        let (ack, confirmed) = mpsc::channel();
        let worker = std::thread::spawn(move || run(&directory, &keys, connection, segments, ack));
        Self {
            pending: Some(pending),
            confirmed,
            worker: Some(worker),
        }
    }

    pub(super) fn queue(&mut self, segment: Segment) -> Result<(), String> {
        if self
            .pending
            .as_ref()
            .is_some_and(|sender| sender.send(segment).is_ok())
        {
            return Ok(());
        }
        self.finish()?;
        Err("Redis recorder uploader is closed".into())
    }

    pub(super) fn poll(&mut self) -> Result<Option<u64>, String> {
        let mut latest = None;
        loop {
            match self.confirmed.try_recv() {
                Ok(id) => latest = Some(id),
                Err(TryRecvError::Empty) => return Ok(latest),
                Err(TryRecvError::Disconnected) => {
                    self.finish()?;
                    return Ok(latest);
                }
            }
        }
    }

    pub(super) fn finish(&mut self) -> Result<(), String> {
        self.pending.take();
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| "Redis recorder uploader panicked")??;
        }
        Ok(())
    }
}

impl Drop for Uploader {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

fn run(
    directory: &Path,
    keys: &Keys,
    mut connection: Connection,
    segments: Receiver<Segment>,
    acknowledgments: Sender<u64>,
) -> Result<(), String> {
    let mut deadline = Instant::now() + SYNC_POLL_INTERVAL;
    let mut pending_sync = None;
    loop {
        match segments.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(segment) => pending_sync = Some(upload(directory, keys, &mut connection, segment)?),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                wait_for_sync(&mut connection, &acknowledgments, &mut pending_sync, 2500)?;
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            wait_for_sync(&mut connection, &acknowledgments, &mut pending_sync, 1)?;
            deadline = Instant::now() + SYNC_POLL_INTERVAL;
        }
    }
}

fn upload(
    directory: &Path,
    keys: &Keys,
    connection: &mut Connection,
    segment: Segment,
) -> Result<u64, String> {
    let bytes = segment.read(directory)?;
    let mut remaining = bytes.as_slice();
    let mut id = segment.first;
    while !remaining.is_empty() {
        let mut batch = cmd("MSET");
        let start = remaining.len();
        for _ in 0..BATCH_RECORDS {
            if remaining.is_empty() || start - remaining.len() >= BATCH_BYTES {
                break;
            }
            let entry = Entry::take(&mut remaining)?;
            batch.arg(keys.packet(id)).arg(entry.raw);
            if let Some(scope) = entry.scope {
                batch.arg(keys.scoped(scope, entry.frame)).arg(id);
            }
            id += 1;
        }
        batch.arg(keys.uploaded()).arg(id - 1);
        batch
            .query::<()>(connection)
            .map_err(|e| format!("Write full flight recorder buffer: {e}"))?;
    }
    Ok(id - 1)
}

fn wait_for_sync(
    connection: &mut Connection,
    ack: &Sender<u64>,
    pending: &mut Option<u64>,
    wait_ms: u64,
) -> Result<(), String> {
    if let Some(id) = *pending {
        let (synced, _): (u64, u64) = cmd("WAITAOF")
            .arg(&[1, 0, wait_ms])
            .query(connection)
            .map_err(|e| format!("Verify Redis disk sync: {e}"))?;
        if synced != 0 {
            let _ = ack.send(id);
            *pending = None;
        }
    }
    Ok(())
}
