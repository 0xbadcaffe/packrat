use super::*;
use crate::analysis::stream::StreamSegment;

#[test]
fn tls_records_cover_split_segments_but_stop_at_cipher_change() {
    let mut stream = ReassembledStream::default();
    stream.client_data = vec![
        22, 3, 3, 0, 4, 14, 0, 0, 0, 20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 1, 0,
    ];
    for (packet_no, offset, length) in [(1, 0, 3), (2, 3, 6), (3, 9, 12)] {
        stream.segments.push(StreamSegment {
            packet_no,
            offset,
            length,
            timestamp: 0.,
            from_client: true,
        });
    }
    assert_eq!(tls(&stream, 1).unwrap().frames(), [1, 2]);
    assert!(tls(&stream, 3).is_none());
    for len in (0..9).rev() {
        stream.client_data.truncate(len);
        assert!(tls(&stream, 1).is_none());
    }
}

fn datagram(no: u64) -> Packet {
    let mut raw = vec![0u8; 42];
    raw[12..14].copy_from_slice(&[8, 0]);
    raw[14] = 0x45;
    raw[17] = 54;
    raw[23] = 17;
    raw[34..42].copy_from_slice(&[0x12, 0x34, 0x11, 0x51, 0, 34, 0, 0]);
    raw.extend([
        22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13, 1, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0, 1, 0,
    ]);
    crate::net::parser::parse_ethernet(&raw, no, no as f64)
}

#[test]
fn dtls_only_retains_nearby_same_flow_bounded_clear_fragments() {
    let anchor = datagram(1);
    let mut encrypted = datagram(3);
    encrypted.bytes[46] = 1;
    let mut bad = datagram(4);
    bad.bytes[66] = 2;
    let mut other = datagram(5);
    other.vlan_id = Some(20);
    let peers = [datagram(2), encrypted, bad, other, datagram(35)];
    let report = dtls(&anchor, peers.iter()).unwrap();
    assert_eq!(report.frames(), [1, 2]);
    assert!(report.limited);
}
