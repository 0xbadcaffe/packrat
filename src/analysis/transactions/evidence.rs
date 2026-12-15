use super::{HttpTransaction, MultiplexedTransaction};

/// A frame may carry multiple messages, including messages for other exchanges.
pub trait ExchangeEvidence {
    fn message_frames(&self) -> impl Iterator<Item = &[u64]>;

    fn includes_frame(&self, frame: u64) -> bool {
        self.message_frames().any(|frames| frames.contains(&frame))
    }

    fn evidence_frames(&self) -> Vec<u64> {
        let mut frames: Vec<_> = self.message_frames().flatten().copied().collect();
        frames.sort_unstable();
        frames.dedup();
        frames
    }
}

impl ExchangeEvidence for HttpTransaction {
    fn message_frames(&self) -> impl Iterator<Item = &[u64]> {
        std::iter::once(&self.request)
            .chain(&self.interim_responses)
            .chain(&self.response)
            .map(|message| message.packet_numbers.as_slice())
    }
}

impl ExchangeEvidence for MultiplexedTransaction {
    fn message_frames(&self) -> impl Iterator<Item = &[u64]> {
        self.request
            .iter()
            .chain(&self.interim_responses)
            .chain(&self.response)
            .map(|message| message.packet_numbers.as_slice())
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/exchange_evidence.rs"]
mod tests;
