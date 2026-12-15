use super::http3::{Http3Conversation, Http3Exchange};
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

impl ExchangeEvidence for Http3Exchange {
    fn message_frames(&self) -> impl Iterator<Item = &[u64]> {
        self.request
            .iter()
            .chain(&self.interim_responses)
            .chain(&self.response)
            .map(|message| message.packet_numbers.as_slice())
    }
}

pub struct QuicEvidence {
    pub label: String,
    pub frames: Vec<u64>,
}

impl ExchangeEvidence for QuicEvidence {
    fn message_frames(&self) -> impl Iterator<Item = &[u64]> {
        std::iter::once(self.frames.as_slice())
    }
}

impl Http3Conversation {
    // The decoder cites completion packets, not every datagram carrying fragments.
    pub fn evidence_for_frame(&self, frame: u64) -> Vec<QuicEvidence> {
        let mut groups = Vec::new();
        for tx in &self.transactions {
            if tx.includes_frame(frame) {
                groups.push(QuicEvidence {
                    label: format!("Request stream #{}", tx.stream_id),
                    frames: tx.evidence_frames(),
                });
            }
        }
        for push in &self.pushes {
            let mut frames = push.promise_packets.clone();
            for stream in &push.streams {
                for msg in stream.interim_responses.iter().chain(&stream.response) {
                    frames.extend_from_slice(&msg.packet_numbers);
                }
            }
            if frames.contains(&frame) {
                frames.sort_unstable();
                frames.dedup();
                groups.push(QuicEvidence {
                    label: format!("Push #{}", push.push_id),
                    frames,
                });
            }
        }
        for stream in &self.control_streams {
            if stream.packet_numbers.contains(&frame) {
                groups.push(QuicEvidence {
                    label: format!("Control stream #{}", stream.stream_id),
                    frames: stream.packet_numbers.clone(),
                });
            }
        }
        groups
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/exchange_evidence.rs"]
mod tests;
