use std::{io, path::Path};

use memmap2::MmapMut;

use crate::net::packet::{CaptureTimestamp, TimestampResolution};

const HEADER_BYTES: usize = 24;

/// Bounded FIFO for raw capture records that cannot enter the analysis queue yet.
/// The file is private, temporary, and has a single owner throughout the capture.
pub(super) struct CaptureSpill {
    map: MmapMut,
    read: usize,
    write: usize,
    used: usize,
    scratch: Vec<u8>,
}

impl CaptureSpill {
    pub(super) fn open(directory: &Path, capacity: usize) -> io::Result<Self> {
        let available = fs2::available_space(directory)?;
        if capacity <= HEADER_BYTES || available.saturating_sub(512 * 1024 * 1024) < capacity as u64
        {
            return Err(io::Error::other(
                "Insufficient space for capture spill and filesystem reserve",
            ));
        }
        let file = tempfile::tempfile_in(directory)?;
        // Reserve the space before mapping so the first writes do not depend
        // on sparse file allocation during capture.
        fs2::FileExt::allocate(&file, capacity as u64)?;
        // SAFETY: the temporary file is unnamed and never shared, truncated, or
        // explicitly written while mapped. Only this worker accesses the mapping.
        let map = unsafe { MmapMut::map_mut(&file)? };
        Ok(Self {
            map,
            read: 0,
            write: 0,
            used: 0,
            scratch: Vec::new(),
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.used == 0
    }

    pub(super) fn push(
        &mut self,
        timestamp: CaptureTimestamp,
        wire_length: u32,
        frame: &[u8],
    ) -> bool {
        let size = HEADER_BYTES + frame.len();
        if size > self.map.len() - self.used {
            return false;
        }
        let mut header = [0; HEADER_BYTES];
        header[..8].copy_from_slice(&timestamp.ticks.to_le_bytes());
        header[8..16].copy_from_slice(&timestamp.offset_seconds.to_le_bytes());
        header[16..20].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        header[20..24].copy_from_slice(&wire_length.to_le_bytes());
        write_wrapped(&mut self.map, &mut self.write, &header);
        write_wrapped(&mut self.map, &mut self.write, frame);
        self.used += size;
        true
    }

    pub(super) fn pop(&mut self) -> Option<(CaptureTimestamp, u32, &[u8])> {
        if self.is_empty() {
            return None;
        }
        let mut header = [0; HEADER_BYTES];
        read_wrapped(&self.map, &mut self.read, &mut header);
        let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        let wire_length = u32::from_le_bytes(header[20..24].try_into().unwrap());
        self.used -= HEADER_BYTES + length;
        let timestamp = CaptureTimestamp {
            ticks: u64::from_le_bytes(header[..8].try_into().unwrap()),
            offset_seconds: i64::from_le_bytes(header[8..16].try_into().unwrap()),
            resolution: TimestampResolution::Decimal(6),
        };
        if length <= self.map.len() - self.read {
            let start = self.read;
            self.read = advance(start, length, self.map.len());
            return Some((timestamp, wire_length, &self.map[start..start + length]));
        }
        self.scratch.resize(length, 0);
        read_wrapped(&self.map, &mut self.read, &mut self.scratch);
        Some((timestamp, wire_length, &self.scratch))
    }
}

fn write_wrapped(map: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let first = bytes.len().min(map.len() - *offset);
    map[*offset..*offset + first].copy_from_slice(&bytes[..first]);
    map[..bytes.len() - first].copy_from_slice(&bytes[first..]);
    *offset = advance(*offset, bytes.len(), map.len());
}

fn read_wrapped(map: &[u8], offset: &mut usize, bytes: &mut [u8]) {
    let first = bytes.len().min(map.len() - *offset);
    let (head, tail) = bytes.split_at_mut(first);
    head.copy_from_slice(&map[*offset..*offset + first]);
    tail.copy_from_slice(&map[..tail.len()]);
    *offset = advance(*offset, bytes.len(), map.len());
}

fn advance(offset: usize, length: usize, capacity: usize) -> usize {
    let end = offset + length;
    if end < capacity { end } else { end - capacity }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spill_wraps_without_overwriting_unread_records() {
        let temp = tempfile::tempdir().unwrap();
        let mut spill = CaptureSpill::open(temp.path(), 96).unwrap();
        let timestamp = CaptureTimestamp {
            ticks: 123,
            offset_seconds: -2,
            resolution: TimestampResolution::Decimal(6),
        };
        assert!(spill.push(timestamp, 32, &[1; 32]));
        assert!(spill.push(timestamp, 8, &[2; 8]));
        assert!(!spill.push(timestamp, 12, &[3; 12]));
        assert_eq!(spill.pop(), Some((timestamp, 32, &[1; 32][..])));
        assert!(spill.push(timestamp, 40, &[3; 16]));
        assert_eq!(spill.pop(), Some((timestamp, 8, &[2; 8][..])));
        assert_eq!(spill.pop(), Some((timestamp, 40, &[3; 16][..])));
        assert!(spill.push(timestamp, 32, &[4; 32]));
        assert_eq!(spill.pop(), Some((timestamp, 32, &[4; 32][..])));
        assert!(spill.pop().is_none());
    }
}
