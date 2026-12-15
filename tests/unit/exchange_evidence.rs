use super::*;
use crate::analysis::{stream::ReassembledStream, transactions::reconstruct_http};

#[test]
fn evidence_includes_interim_frames_only_once_and_handles_missing_response() {
    let mut stream = ReassembledStream::default();
    stream.client_data = b"GET / HTTP/1.1\r\nHost: example\r\n\r\n".to_vec();
    stream.server_data = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n".to_vec();
    let mut report = reconstruct_http(&stream);
    let tx = &mut report.transactions[0];
    tx.request.packet_numbers = vec![4, 1];
    tx.interim_responses[0].packet_numbers = vec![5, 6];
    tx.response.as_mut().unwrap().packet_numbers = vec![6, 7];
    assert!(tx.includes_frame(5));
    assert_eq!(tx.evidence_frames(), [1, 4, 5, 6, 7]);
    tx.response = None;
    assert!(!tx.includes_frame(7));
    assert_eq!(tx.evidence_frames(), [1, 4, 5, 6]);
}
