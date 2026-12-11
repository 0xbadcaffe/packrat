#[cfg(feature = "real-capture")]
use pcap::{Active, Capture};

use std::sync::atomic::Ordering;
use tokio::sync::mpsc::Sender;

use crate::capture::{CaptureStats, CaptureSource, CaptureTask};
use crate::net::packet::{Packet, CaptureMetadata, CaptureTimestamp, TimestampResolution};
use crate::net::parser::parse_captured;
use super::{CaptureBuffers, DEFAULT_PCAP_BUFFER_MIB, spill::CaptureSpill};

pub struct LiveCapture {
    pub iface: String,
    pub filter: Option<String>,
    pub timeout_ms: u64,
}

impl CaptureSource for LiveCapture {
    fn run(self, tx: Sender<Packet>) -> CaptureTask {
        self.run_with_buffers(tx, CaptureBuffers::default(), None)
    }
}

impl LiveCapture {
    pub(crate) fn run_with_buffers(
        self, tx: Sender<Packet>, buffers: CaptureBuffers, spill_directory: Option<std::path::PathBuf>,
    ) -> CaptureTask {
        // pcap is a blocking API — run it on a dedicated blocking thread.
        CaptureTask::blocking_with_stats(move |stop, stats| {
            #[cfg(feature = "real-capture")]
            {
                let mut cap = open_capture(&self, buffers.pcap_mib.unwrap_or(DEFAULT_PCAP_BUFFER_MIB))?;
                let link_type = u32::try_from(cap.get_datalink().0).map_err(|_| "Invalid capture link type")?;
                if let Some(mib) = buffers.spill_mib {
                    let directory = spill_directory.as_deref().ok_or("Capture spill requires an archive directory")?;
                    let capacity = usize::try_from(u64::from(mib) * 1024 * 1024)
                        .ok().filter(|size| *size <= isize::MAX as usize).ok_or("Capture spill exceeds address space")?;
                    let spill = CaptureSpill::open(directory, capacity)
                        .map_err(|error| format!("Open capture spill: {error}"))?;
                    let cap = cap.setnonblock().map_err(|error| format!("Set capture nonblocking: {error}"))?;
                    return self.run_spooled(cap, link_type, &tx, &stop, &stats, spill);
                }
                stats.publish_link_type(link_type);
                let mut counter = 0u64;
                let mut next_stats = std::time::Instant::now();

                while !stop.load(Ordering::Acquire) && !tx.is_closed() {
                    sample_drops(&mut cap, &stats, &mut next_stats);
                    let raw = match cap.next_packet() {
                        Ok(raw) => raw,
                        Err(pcap::Error::TimeoutExpired | pcap::Error::NoMorePackets) => {
                            continue;
                        }
                        Err(error) => return Err(format!("Capture read failed: {error}")),
                    };
                    stats.observe_frame_lengths(raw.header.caplen, raw.header.len)?;
                    let timestamp = pcap_timestamp(raw.header.ts.tv_sec as i64, raw.header.ts.tv_usec as i64)?;
                    let pkt = self.parse(raw.data, counter + 1, timestamp, raw.header.len, link_type)?;
                    counter += 1;
                    if !send_with_backpressure(&tx, pkt, &stop, &stats, || {
                        sample_drops(&mut cap, &stats, &mut next_stats);
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }) {
                        return Ok(());
                    }
                }
            }

            #[cfg(not(feature = "real-capture"))]
            {
                let _ = (self, tx, stop, stats);
            }
            Ok(())
        })
    }

    fn parse(&self, frame: &[u8], number: u64, timestamp: CaptureTimestamp, wire_length: u32, link_type: u32) -> Result<Packet, String> {
        parse_captured(frame, number, CaptureMetadata {
            timestamp: Some(timestamp),
            captured_length: frame.len() as u32,
            wire_length,
            link_type,
            interface_id: 0,
            section_id: 0,
            interface_name: Some(self.iface.clone()),
            comments: Vec::new(),
        })
    }

    fn run_spooled(
        &self, mut cap: Capture<Active>, link_type: u32, tx: &Sender<Packet>,
        stop: &std::sync::atomic::AtomicBool, stats: &CaptureStats, mut spill: CaptureSpill,
    ) -> Result<(), String> {
        stats.publish_link_type(link_type);
        stats.publish_spill(0);
        let mut counter = 0;
        let mut next_stats = std::time::Instant::now();
        let mut pending = Vec::new();
        let drain = |spill: &mut CaptureSpill, counter: &mut u64| -> Result<(), String> {
            for _ in 0..64 {
                if spill.is_empty() { break; }
                let Ok(slot) = tx.try_reserve() else { break; };
                let (timestamp, wire_length, frame) = spill.pop().expect("nonempty capture spill");
                *counter += 1;
                slot.send(self.parse(frame, *counter, timestamp, wire_length, link_type)?);
            }
            Ok(())
        };
        while !stop.load(Ordering::Acquire) && !tx.is_closed() {
            sample_drops(&mut cap, stats, &mut next_stats);
            drain(&mut spill, &mut counter)?;
            let raw = match cap.next_packet() {
                Ok(raw) => raw,
                Err(pcap::Error::TimeoutExpired | pcap::Error::NoMorePackets) => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                }
                Err(error) => return Err(format!("Capture read failed: {error}")),
            };
            stats.observe_frame_lengths(raw.header.caplen, raw.header.len)?;
            let timestamp = pcap_timestamp(raw.header.ts.tv_sec as i64, raw.header.ts.tv_usec as i64)?;
            if spill.is_empty() && let Ok(slot) = tx.try_reserve() {
                counter += 1;
                slot.send(self.parse(raw.data, counter, timestamp, raw.header.len, link_type)?);
                continue;
            }
            stats.observe_queue_full();
            let wire_length = raw.header.len;
            if !spill.push(timestamp, wire_length, raw.data) {
                pending.clear();
                pending.extend_from_slice(raw.data);
                loop {
                    if stop.load(Ordering::Acquire) || tx.is_closed() { return Ok(()); }
                    sample_drops(&mut cap, stats, &mut next_stats);
                    drain(&mut spill, &mut counter)?;
                    if spill.push(timestamp, wire_length, &pending) { break; }
                    if tx.capacity() == 0 { std::thread::sleep(std::time::Duration::from_millis(1)); }
                }
            }
            stats.observe_spilled_packet();
        }
        Ok(())
    }
}

#[cfg(feature = "real-capture")]
fn send_with_backpressure<T>(
    tx: &Sender<T>, mut packet: T, stop: &std::sync::atomic::AtomicBool,
    stats: &CaptureStats, mut wait_for_space: impl FnMut(),
) -> bool {
    use tokio::sync::mpsc::error::TrySendError;

    let mut counted = false;
    loop {
        match tx.try_send(packet) {
            Ok(()) => return true,
            Err(TrySendError::Closed(_)) => return false,
            Err(TrySendError::Full(pending)) => {
                if !counted {
                    stats.observe_queue_full();
                    counted = true;
                }
                if stop.load(Ordering::Acquire) {
                    return false;
                }
                packet = pending;
                wait_for_space();
            }
        }
    }
}

#[cfg(feature = "real-capture")]
fn pcap_timestamp(seconds: i64, micros: i64) -> Result<CaptureTimestamp, String> {
    if !(0..1_000_000).contains(&micros) {
        return Err("Invalid capture timestamp fraction".into());
    }
    // PCAPNG assigns the clock offset to the interface, not each packet.
    let (ticks, offset_seconds) = if let Ok(seconds) = u64::try_from(seconds) {
        let ticks = seconds.checked_mul(1_000_000)
            .and_then(|ticks| ticks.checked_add(micros as u64))
            .ok_or("Capture timestamp exceeds the supported range")?;
        (ticks, 0)
    } else {
        (micros as u64, seconds)
    };
    Ok(CaptureTimestamp {
        ticks,
        resolution: TimestampResolution::Decimal(6),
        offset_seconds,
    })
}

#[cfg(feature = "real-capture")]
fn sample_drops(cap: &mut Capture<Active>, stats: &CaptureStats, next: &mut std::time::Instant) {
    let now = std::time::Instant::now();
    if now >= *next {
        stats.publish_drops(cap.stats().ok().map(|sample| sample.dropped));
        *next = now + std::time::Duration::from_secs(1);
    }
}

#[cfg(feature = "real-capture")]
fn open_capture(source: &LiveCapture, buffer_mib: u32) -> Result<Capture<Active>, String> {
    let mut capture = Capture::from_device(source.iface.as_str())
        .map_err(|error| format!("capture device '{}': {error}", source.iface))?
        .promisc(true)
        .snaplen(65535)
        .buffer_size((buffer_mib * 1024 * 1024) as i32)
        .timeout(source.timeout_ms as i32)
        .open()
        .map_err(|error| format!("open capture device '{}': {error}", source.iface))?;
    if let Some(filter) = source.filter.as_deref() {
        capture
            .filter(filter, true)
            .map_err(|error| format!("invalid BPF filter '{filter}': {error}"))?;
    }
    Ok(capture)
}

#[cfg(all(test, feature = "real-capture"))]
#[path = "../../tests/unit/capture_live_tests.rs"]
mod tests;
