use super::investigation_dns::DnsFrameOrigin;
use super::*;
use crate::analysis::handshake::{self, Handshake};

impl AppView<'_> {
    pub(crate) fn handshake_report(&self) -> Option<Handshake> {
        let packet = self.active_investigation_packet()?;
        if self.is_dns_selection() || packet.protocol.eq_ignore_ascii_case("QUIC") {
            return None;
        }
        let same_capture = |frame| self.dns_frame_origin(frame) == self.dns_frame_origin(packet.no);
        if let Some(stream) = self.active_investigation_stream() {
            let report = handshake::tls(stream, packet.no)?;
            return report
                .frames()
                .into_iter()
                .all(same_capture)
                .then_some(report);
        }
        handshake::dtls(packet, self.nearby_evidence(packet.no))
    }

    pub(crate) fn nearby_evidence(&self, no: u64) -> impl Iterator<Item = &Packet> {
        let start = self
            .packets
            .partition_point(|p| p.no < no.saturating_sub(512));
        self.packets
            .iter()
            .skip(start)
            .take(1025)
            .filter(|p| self.worklist.retained_packet(p.no).is_none())
            .chain(self.worklist.retained_packets.values())
            .filter(move |p| {
                no.abs_diff(p.no) <= 512 && self.dns_frame_origin(p.no) == self.dns_frame_origin(no)
            })
    }
}

impl App {
    pub(super) fn investigation_stream_has_evidence(&self, stream: &ReassembledStream) -> bool {
        let Some(InvestigationItem::Packet(frame)) = self.active_investigation_item() else { return true; };
        if !self.offline_review || self.saved_packet_capture(*frame).is_none() {
            return true;
        }
        stream.segments.iter().any(|segment| segment.packet_no == *frame)
            || stream.client_fin_packet == Some(*frame) || stream.server_fin_packet == Some(*frame)
    }

    pub(crate) fn evidence_packet(&self, frame: u64) -> Option<&Packet> {
        let anchor = self.active_investigation_packet()?.no;
        if self.dns_frame_origin(frame) != self.dns_frame_origin(anchor) {
            return None;
        }
        self.worklist.retained_packet(frame).or_else(|| {
            let index = self.packets.binary_search_by_key(&frame, |p| p.no).ok()?;
            self.packets.get(index)
        })
    }

    pub(crate) fn visit_tcp_payload(&mut self, collect: bool) {
        let Some(current) = self.active_investigation_packet().map(|p| p.no) else {
            self.set_status("Select a TCP payload packet first");
            return;
        };
        let frames = self.try_view().ok().flatten().and_then(|view| {
            let stream = view.active_investigation_stream()?;
            stream
                .segments
                .iter()
                .any(|s| s.packet_no == current)
                .then(|| stream.segments.iter().map(|s| s.packet_no).collect())
        });
        if let Some(frames) = frames {
            self.visit_evidence(current, frames, "TCP payload", collect);
        } else {
            self.set_status("No reassembled TCP payload for this frame");
        }
    }

    pub(super) fn visit_evidence(
        &mut self,
        current: u64,
        mut frames: Vec<u64>,
        label: &str,
        collect: bool,
    ) {
        let origin = self.dns_frame_origin(current);
        frames.retain(|&frame| self.dns_frame_origin(frame) == origin);
        frames.sort_unstable();
        frames.dedup();
        let Some(index) = frames.iter().position(|&frame| frame == current) else {
            return;
        };
        let mut archive = None;
        let mut attempted_archive = false;
        let mut unavailable = 0;
        let mut pinned = 0;
        if collect && self.worklist.items.is_empty() {
            let Some(packet) = self.packet_by_no(current).cloned() else {
                return;
            };
            match self.worklist.pin_packet(&packet) {
                Ok(added) => {
                    self.project_dirty |= added;
                    pinned += usize::from(added);
                }
                Err(error) => {
                    self.set_status(error);
                    return;
                }
            }
        }
        let active = self.worklist.active;
        // Avoid scanning the entire live ring for every frame of a large exchange.
        let live = (collect && frames.len() > 8).then(|| {
            self.packets
                .iter()
                .enumerate()
                .map(|(i, p)| (p.no, i))
                .collect::<std::collections::HashMap<_, _>>()
        });
        for offset in 1..frames.len() {
            let frame = frames[(index + offset) % frames.len()];
            if collect
                && self.worklist.retained_packet(frame).is_some()
                && self
                    .worklist
                    .items
                    .contains(&InvestigationItem::Packet(frame))
            {
                continue;
            }
            let mut packet = match &live {
                Some(index) => self
                    .worklist
                    .retained_packet(frame)
                    .or_else(|| index.get(&frame).and_then(|&i| self.packets.get(i))),
                None => self.packet_by_no(frame),
            }
            .cloned();
            if packet.is_none()
                && self.dns_frame_origin(frame) == DnsFrameOrigin::Current
                && let Some(scope) = self.capture_id.as_deref()
            {
                if !attempted_archive {
                    attempted_archive = true;
                    archive = self
                        .packet_archive
                        .as_ref()
                        .and_then(|worker| worker.reader().ok());
                }
                packet = archive
                    .as_mut()
                    .and_then(|reader| reader.packet_for_capture(scope, frame).ok().flatten());
            }
            let Some(packet) = packet else {
                unavailable += 1;
                continue;
            };
            match self.worklist.pin_packet(&packet) {
                Ok(added) => {
                    self.project_dirty |= added;
                    if collect {
                        pinned += usize::from(added);
                        self.worklist.active = active;
                        continue;
                    }
                }
                Err(error) => {
                    self.set_status(format!("{label}: added {pinned}; {error}"));
                    return;
                }
            }
            self.investigation_scroll = 0;
            self.reset_header_focus();
            self.set_status(if unavailable == 0 {
                format!("{label} evidence frame #{frame}")
            } else {
                format!("{label} evidence frame #{frame}; skipped {unavailable} unavailable")
            });
            return;
        }
        self.set_status(if collect {
            format!("{label}: added {pinned} packets; {unavailable} unavailable")
        } else {
            format!("No other {label} evidence frames are available")
        });
    }
}
