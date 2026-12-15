use super::*;
use crate::analysis::transactions::{ExchangeEvidence, is_http2};

impl App {
    // A single frame can carry pipelined requests or interleaved HTTP/2 streams.
    pub(crate) fn exchange_index(
        &self,
        transactions: &[impl ExchangeEvidence],
        forward: Option<bool>,
    ) -> Option<usize> {
        let frame = self.active_investigation_packet()?.no;
        let selected = self.http_selection.and_then(|(anchor, index)| {
            (anchor == frame && transactions.get(index)?.includes_frame(frame)).then_some(index)
        });
        let current =
            selected.or_else(|| transactions.iter().position(|tx| tx.includes_frame(frame)))?;
        let Some(forward) = forward else {
            return Some(current);
        };
        let count = transactions.len();
        (1..=count)
            .map(|step| (current + if forward { step } else { count - step }) % count)
            .find(|&index| transactions[index].includes_frame(frame))
    }

    pub(super) fn visit_http(&mut self, forward: Option<bool>, collect: bool) {
        let Some(packet) = self.active_investigation_packet() else {
            self.set_status("Select a packet to follow its exchange");
            return;
        };
        let current = packet.no;
        if let Some(report) = self
            .try_view()
            .ok()
            .flatten()
            .and_then(|view| view.handshake_report())
        {
            if forward.is_none() {
                self.visit_evidence(current, report.frames(), report.kind, collect);
            }
            return;
        }
        let selection = self
            .try_view()
            .ok()
            .flatten()
            .and_then(|view| view.http_evidence(forward));
        let Some((index, frames)) = selection else {
            self.set_status("No retained HTTP exchange for this frame");
            return;
        };
        if forward.is_none() {
            self.visit_evidence(current, frames, "HTTP", collect);
        } else {
            self.investigation_scroll = 0;
        }
        self.http_selection = self.active_investigation_packet().map(|p| (p.no, index));
    }
}

impl AppView<'_> {
    pub(crate) fn http3_report(
        &self,
    ) -> Option<std::sync::Arc<crate::analysis::transactions::http3::Http3Conversation>> {
        let frame = self.active_investigation_packet()?.no;
        let tracker = &self.core.quic_scope.http3;
        let id = tracker.connection_for_packet(frame)?;
        if self.background_analysis_enabled() {
            let snapshot = self.transaction_http3_inspection()?;
            return (snapshot.conversation.connection_id == id
                && tracker.connection_revision(id) == Some(snapshot.revision))
            .then(|| snapshot.conversation.clone());
        }
        tracker.conversation(id).map(std::sync::Arc::new)
    }

    fn http_evidence(&self, forward: Option<bool>) -> Option<(usize, Vec<u64>)> {
        let packet = self.active_investigation_packet()?;
        if packet.protocol.eq_ignore_ascii_case("QUIC") {
            let report = self.http3_report()?;
            let groups = report.evidence_for_frame(packet.no);
            let index = self.exchange_index(&groups, forward)?;
            let mut frames = groups[index].evidence_frames();
            frames.retain(|&frame| {
                self.core.quic_scope.http3.connection_for_packet(frame)
                    == Some(report.connection_id.as_str())
            });
            return Some((index, frames));
        }
        let snapshot = self.transaction_inspection();
        let stream = if self.background_analysis_enabled() {
            snapshot?.stream.as_ref()
        } else {
            self.active_investigation_stream()?
        };
        if is_http2(stream) {
            let report = match snapshot {
                Some(snapshot) => snapshot.http2.clone()?,
                None => self.core.http2_transactions(&stream.key.id())?,
            };
            let index = self.exchange_index(&report.transactions, forward)?;
            Some((index, report.transactions[index].evidence_frames()))
        } else {
            let report = match snapshot {
                Some(snapshot) => snapshot.http1.clone()?,
                None => self.core.http_transactions(&stream.key.id())?,
            };
            let index = self.exchange_index(&report.transactions, forward)?;
            Some((index, report.transactions[index].evidence_frames()))
        }
    }
}
