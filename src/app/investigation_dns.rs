use super::*;
use crate::analysis::dns_transactions::DnsExchangeEvidence;

pub(super) struct DnsSelection {
    id: u16,
    query_packet: u64,
    question: String,
    query_type: u16,
    query_class: u16,
}

impl DnsSelection {
    fn new(exchange: &DnsExchangeEvidence) -> Self {
        Self {
            id: exchange.transaction_id,
            query_packet: exchange.query_packet,
            question: exchange.question.clone(),
            query_type: exchange.query_type,
            query_class: exchange.query_class,
        }
    }

    fn matches(&self, exchange: &DnsExchangeEvidence) -> bool {
        self.id == exchange.transaction_id
            && self.query_packet == exchange.query_packet
            && self.question == exchange.question
            && self.query_type == exchange.query_type
            && self.query_class == exchange.query_class
    }
}

#[derive(PartialEq, Eq)]
enum DnsFrameOrigin<'a> {
    Current,
    Saved(Option<&'a str>),
}

impl App {
    pub(crate) fn saved_dns_overlap_conflict(&self, core: &AnalysisCore, packet: &Packet) -> bool {
        self.offline_review
            && self.saved_packet_capture(packet.no).is_some()
            && (packet.src_port == Some(53) || packet.dst_port == Some(53))
            && StreamKey::from_packet(packet)
                .and_then(|key| core.streams.get(&key.id()))
                .is_some_and(|stream| stream.dns_overlap_conflict.contains(&true))
    }

    pub(crate) fn dns_exchanges(
        &self,
        core: &AnalysisCore,
        packet: &Packet,
    ) -> Vec<DnsExchangeEvidence> {
        if self.saved_dns_overlap_conflict(core, packet) {
            return Vec::new();
        }
        core.security
            .dns_exchanges_for_packet(packet)
            .into_iter()
            .filter_map(|exchange| self.scope_dns_exchange(packet.no, exchange))
            .collect()
    }

    pub(crate) fn dns_exchange_index(&self, exchanges: &[DnsExchangeEvidence]) -> usize {
        self.dns_transaction_selection
            .as_ref()
            .and_then(|selection| {
                exchanges
                    .iter()
                    .position(|exchange| selection.matches(exchange))
            })
            .unwrap_or(0)
    }

    pub(crate) fn cycle_exchange(&mut self, forward: bool) {
        if !self.is_dns_selection() {
            self.visit_http(Some(forward), false);
            return;
        }
        let Some(exchanges) = self
            .active_investigation_packet()
            .and_then(|packet| self.query_core(|core| self.dns_exchanges(core, packet)))
        else {
            return;
        };
        if exchanges.len() < 2 {
            return;
        }
        let current = self.dns_exchange_index(&exchanges);
        let next = (if forward {
            current + 1
        } else {
            current + exchanges.len() - 1
        }) % exchanges.len();
        self.dns_transaction_selection = Some(DnsSelection::new(&exchanges[next]));
        self.investigation_scroll = 0;
    }

    fn dns_frame_origin(&self, frame: u64) -> DnsFrameOrigin<'_> {
        if let Some(scope) = self.worklist.restored_packet_scopes.get(&frame) {
            DnsFrameOrigin::Saved(Some(scope))
        } else if frame <= self.restored_project_max_frame {
            DnsFrameOrigin::Saved(None)
        } else {
            DnsFrameOrigin::Current
        }
    }

    pub(crate) fn scope_dns_exchange(
        &self,
        frame: u64,
        mut exchange: DnsExchangeEvidence,
    ) -> Option<DnsExchangeEvidence> {
        let origin = self.dns_frame_origin(frame);
        if self.dns_frame_origin(exchange.query_packet) != origin {
            return None;
        }
        exchange
            .query_frames
            .retain(|&query| self.dns_frame_origin(query) == origin);
        exchange
            .repeated_query_packets
            .retain(|&query| self.dns_frame_origin(query) == origin);
        exchange.timing_retry = exchange.timing_retry.filter(|retry| {
            self.dns_frame_origin(retry.packet) == origin
                && retry.frames.iter().all(|&frame| self.dns_frame_origin(frame) == origin)
        });
        exchange
            .replies
            .retain(|reply| self.dns_frame_origin(reply.packet) == origin);
        for reply in &mut exchange.replies {
            reply
                .frames
                .retain(|&frame| self.dns_frame_origin(frame) == origin);
        }
        let includes_frame = exchange.frame_numbers().any(|candidate| candidate == frame);
        includes_frame.then_some(exchange)
    }

    pub(crate) fn is_dns_selection(&self) -> bool {
        self.active_investigation_packet().is_some_and(|packet| {
            packet.protocol.eq_ignore_ascii_case("DNS")
                || packet.src_port == Some(53)
                || packet.dst_port == Some(53)
        })
    }

    pub(crate) fn visit_transaction(&mut self, collect: bool) {
        if !self.is_dns_selection() {
            self.visit_http(None, collect);
            return;
        }
        let Some(packet) = self.active_investigation_packet() else {
            return;
        };
        let current = packet.no;
        let exchange = self.query_core(|core| {
            let mut exchanges = self.dns_exchanges(core, packet);
            if exchanges.is_empty() && self.saved_dns_overlap_conflict(core, packet) {
                return Err(());
            }
            let index = self.dns_exchange_index(&exchanges);
            Ok((!exchanges.is_empty()).then(|| exchanges.swap_remove(index)))
        });
        let exchange = match exchange {
            Some(Ok(Some(exchange))) => exchange,
            Some(Err(())) => {
                self.set_status("Conflicting TCP overlap; saved DNS exchange unverified");
                return;
            }
            _ => {
                self.set_status("No retained DNS exchange for this frame");
                return;
            }
        };
        self.dns_transaction_selection = Some(DnsSelection::new(&exchange));
        self.visit_evidence(current, exchange.frame_numbers().collect(), "DNS", collect);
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
            let Some(packet) = self.packet_by_no(current).cloned() else { return };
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
            self.packets.iter().enumerate().map(|(i, p)| (p.no, i))
                .collect::<std::collections::HashMap<_, _>>()
        });
        for offset in 1..frames.len() {
            let frame = frames[(index + offset) % frames.len()];
            if collect && self.worklist.retained_packet(frame).is_some()
                && self.worklist.items.contains(&InvestigationItem::Packet(frame))
            {
                continue;
            }
            let mut packet = match &live {
                Some(index) => self.worklist.retained_packet(frame)
                    .or_else(|| index.get(&frame).and_then(|&i| self.packets.get(i))),
                None => self.packet_by_no(frame),
            }.cloned();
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

#[cfg(test)]
#[path = "../../tests/unit/app_dns_navigation_tests.rs"]
mod tests;
