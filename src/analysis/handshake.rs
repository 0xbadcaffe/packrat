//! Passive handshake record provenance. Never infer plaintext from encrypted epochs.
use super::{dns_transactions::udp_payload, stream::ReassembledStream};
use crate::net::{flow::FlowKey, packet::Packet};

pub struct Handshake {
    pub kind: &'static str,
    pub records: Vec<Record>,
    pub limited: bool,
}

pub struct Record {
    pub frames: Vec<u64>,
    pub detail: String,
}

impl Handshake {
    pub fn frames(&self) -> Vec<u64> {
        self.records
            .iter()
            .flat_map(|r| r.frames.iter().copied())
            .collect()
    }
}

pub fn tls(stream: &ReassembledStream, current: u64) -> Option<Handshake> {
    let mut report = Handshake {
        kind: "TLS",
        records: Vec::new(),
        limited: stream.truncated || stream.dropped_segments != 0,
    };
    if stream.epoch_ambiguous {
        return None;
    }
    for (from_a, data, direction) in [
        (true, &stream.client_data, "A->B"),
        (false, &stream.server_data, "B->A"),
    ] {
        let mut start = 0;
        // Stop at a cipher transition, unknown boundary or non-handshake record.
        while data.get(start) == Some(&22) {
            let Some(header) = data.get(start..start + 5) else {
                report.limited = true;
                break;
            };
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let end = start + 5 + len;
            if header[1] != 3
                || header[2] > 3
                || !(1..=16384).contains(&len)
                || end > data.len()
                || report.records.len() >= 128
            {
                report.limited = true;
                break;
            }
            let mut frames = Vec::new();
            let mut covered = 0;
            for segment in &stream.segments {
                if segment.from_client != from_a {
                    continue;
                }
                let left = start.max(segment.offset);
                let right = end.min(segment.offset.saturating_add(segment.length));
                if left < right {
                    frames.push(segment.packet_no);
                    covered += right - left;
                }
            }
            if covered != end - start {
                report.limited = true;
            }
            if !frames.is_empty() {
                report.records.push(Record {
                    frames,
                    detail: format!("{direction} record bytes {start}..{end} ({len} payload)"),
                });
            }
            start = end;
        }
    }
    report
        .records
        .sort_by_key(|r| r.frames.iter().min().copied());
    report
        .records
        .iter()
        .any(|r| r.frames.contains(&current))
        .then_some(report)
}

fn u24(data: &[u8]) -> usize {
    u32::from_be_bytes([0, data[0], data[1], data[2]]) as usize
}

fn dtls_records(packet: &Packet, report: &mut Handshake) {
    let Some((_, _, mut bytes)) = udp_payload(packet) else {
        return;
    };
    while !bytes.is_empty() {
        if bytes.len() < 13 || bytes[1] != 0xfe || !matches!(bytes[2], 0xff | 0xfd) {
            return;
        }
        let size = u16::from_be_bytes([bytes[11], bytes[12]]) as usize;
        let Some(mut data) = bytes.get(13..13 + size) else {
            report.limited = true;
            return;
        };
        let visible = bytes[0] == 22 && bytes[3..5] == [0, 0];
        bytes = &bytes[13 + size..];
        if !visible {
            continue;
        }
        while !data.is_empty() {
            if data.len() < 12 || report.records.len() >= 128 {
                report.limited = true;
                return;
            }
            let total = u24(&data[1..4]);
            let seq = u16::from_be_bytes([data[4], data[5]]);
            let offset = u24(&data[6..9]);
            let len = u24(&data[9..12]);
            if offset + len > total || len > data.len() - 12 {
                report.limited = true;
                return;
            }
            report.records.push(Record {
                frames: vec![packet.no],
                detail: format!(
                    "type {} message {seq} fragment {offset}..{}/{total}",
                    data[0],
                    offset + len
                ),
            });
            data = &data[12 + len..];
        }
    }
}

pub fn dtls<'a>(
    packet: &Packet,
    candidates: impl Iterator<Item = &'a Packet>,
) -> Option<Handshake> {
    let mut report = Handshake {
        kind: "DTLS",
        records: Vec::new(),
        limited: false,
    };
    dtls_records(packet, &mut report);
    if report.records.is_empty() {
        return None;
    }
    let flow = FlowKey::from_packet(packet);
    let mut seen = std::collections::HashSet::from([packet.no]);
    for other in candidates {
        if report.records.len() >= 128 {
            report.limited = true;
            break;
        }
        if (other.timestamp - packet.timestamp).abs() <= 30.0
            && other.no.abs_diff(packet.no) <= 512
            && seen.insert(other.no)
            && FlowKey::from_packet(other) == flow
        {
            dtls_records(other, &mut report);
        }
    }
    report.records.sort_by_key(|r| r.frames[0]);
    Some(report)
}

#[cfg(test)]
#[path = "../../tests/unit/handshake.rs"]
mod tests;
