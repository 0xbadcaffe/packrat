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
        if packet.protocol.eq_ignore_ascii_case("QUIC") {
            self.set_status("Packet navigation is unavailable for HTTP/3");
            return;
        }
        let current = packet.no;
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
    fn http_evidence(&self, forward: Option<bool>) -> Option<(usize, Vec<u64>)> {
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
