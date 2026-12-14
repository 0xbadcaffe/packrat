use packrat_tui::analysis::packet_fields::{extract_fields, filter_fields};
use packrat_tui::net::packet::Packet;

#[test]
fn header_bits_and_options_retain_their_wire_ranges() {
    let mut bytes = ethernet_ipv4_tcp(42, 0);
    bytes[15] = 0xab;
    bytes[20] = 0x40;
    bytes[46] = 0x60;
    bytes[16..18].copy_from_slice(&44u16.to_be_bytes());
    bytes.extend([2, 4, 5, 180]);
    let pkt = packet(bytes, "TCP");
    let fields = extract_fields(&pkt);
    for (path, value) in [("ip.dscp", "42"), ("ip.ecn", "3"), ("ip.flags.df", "1"),
        ("tcp.flags.ack", "1"), ("tcp.flags.syn", "0"), ("tcp.options", "02 04 05 b4")] {
        assert_eq!(field(&fields, path), value);
    }
    assert!(fields.iter().filter(|f| f.offset.is_some()).all(|f| f.raw_bytes(&pkt).is_some()));
    let mut bytes = ethernet_header(0x86dd);
    bytes.extend([0x6a, 0xb1, 0, 1, 0, 8, 44, 64]);
    bytes.extend([0; 32]);
    bytes.extend([17, 0, 0, 9, 0, 0, 0, 1]);
    let fields = extract_fields(&packet(bytes, "IPv6"));
    assert_eq!(field(&fields, "ipv6.tclass"), "171");
    assert_eq!(field(&fields, "ipv6.flow"), "65537");
    assert_eq!(field(&fields, "ipv6.frag.offset"), "1");
    assert_eq!(field(&fields, "ipv6.frag.more"), "1");
    assert_eq!(field(&extract_fields(&packet(ethernet_vlan_ipv4_udp(), "UDP")), "vlan.tpid"), "0x8100");
}

#[test]
fn production_tree_never_invents_ntp_fields_from_packet_number() {
    let mut pkt = packet(ethernet_ipv4_tcp(123456, 789), "NTP");
    let first = packrat_tui::net::tree::build_tree(&pkt, false);
    assert!(first.iter().any(|section| section.fields.iter().any(|field| field.val == "123456")));
    assert!(!first.iter().any(|section| section.title.contains("Network Time")));
    pkt.no = 987654;
    let second = packrat_tui::net::tree::build_tree(&pkt, false);
    for (left, right) in first.iter().zip(&second).skip(1) {
        assert_eq!(format!("{:?}", left), format!("{:?}", right));
    }
}

#[test]
fn truncated_frames_have_no_fabricated_transport_fields() {
    for len in 0..54 {
        let bytes = ethernet_ipv4_tcp(123, 456)[..len].to_vec();
        let tree = packrat_tui::net::tree::build_tree(&packet(bytes, "HTTPS"), false);
        assert!(!tree.iter().any(|section| section.title == "TCP"));
    }
}

#[test]
fn field_provenance_references_exact_captured_sequence_bytes() {
    let pkt = packet(ethernet_ipv4_tcp(0x12345678, 456), "TCP");
    let fields = extract_fields(&pkt);
    let seq = fields.iter().find(|field| field.path == "tcp.seq").unwrap();
    assert_eq!(seq.raw_bytes(&pkt), Some(&[0x12, 0x34, 0x56, 0x78][..]));
    assert_eq!(seq.provenance(), packrat_tui::analysis::packet_fields::FieldProvenance::Captured);
}

#[test]
fn payload_range_excludes_bytes_beyond_the_declared_ip_length() {
    let mut bytes = ethernet_ipv4_tcp(123, 456);
    bytes[16..18].copy_from_slice(&43u16.to_be_bytes());
    bytes.extend_from_slice(b"abcPAD");
    let pkt = packet(bytes, "TCP");
    let fields = extract_fields(&pkt);
    let payload = fields.iter().find(|field| field.path == "payload.data").unwrap();
    assert_eq!(payload.offset, Some(54));
    assert_eq!(payload.raw_bytes(&pkt), Some(&b"abc"[..]));
}

#[test]
fn fragments_and_padding_do_not_become_transport_or_tls_fields() {
    let mut bytes = ethernet_ipv4_tcp(123, 456);
    bytes[20..22].copy_from_slice(&1u16.to_be_bytes());
    let fields = extract_fields(&packet(bytes, "TCP"));
    assert!(!fields.iter().any(|field| field.path.starts_with("tcp.")));
    let mut bytes = ethernet_ipv4_tcp(123, 456);
    bytes.extend_from_slice(&[22, 3, 3, 0, 0]);
    let fields = extract_fields(&packet(bytes, "TLS"));
    assert!(!fields.iter().any(|field| field.path.starts_with("tls.")));
}

#[test]
fn arp_tree_uses_captured_sender_and_target_addresses() {
    let mut bytes = ethernet_header(0x0806);
    bytes.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    bytes.extend_from_slice(&[0, 1, 2, 3, 4, 5, 192, 0, 2, 12]);
    bytes.extend_from_slice(&[6, 7, 8, 9, 10, 11, 192, 0, 2, 13]);
    let fields = extract_fields(&packet(bytes, "ARP"));
    assert_eq!(field(&fields, "arp.opcode"), "2");
    assert_eq!(field(&fields, "arp.src.proto_ipv4"), "192.0.2.12");
    assert_eq!(field(&fields, "arp.dst.proto_ipv4"), "192.0.2.13");
}

fn field<'a>(fields: &'a [packrat_tui::analysis::packet_fields::PacketField], path: &str) -> &'a str {
    fields.iter().find(|field| field.path == path).map(|field| field.value.as_str()).unwrap_or("")
}

fn packet(bytes: Vec<u8>, proto: &str) -> Packet {
    Packet { capture: None,
        no: 42,
        timestamp: 1.25,
        src: "192.0.2.10".into(),
        dst: "198.51.100.7".into(),
        protocol: proto.into(),
        length: bytes.len() as u16,
        info: String::new(),
        src_port: Some(50_000),
        dst_port: Some(443),
        vlan_id: None,
        vlan_pcp: None,
        vlan_dei: None,
        outer_vlan_id: None,
        bytes,
    }
}

fn ethernet_ipv4_tcp(seq: u32, ack: u32) -> Vec<u8> {
    let mut bytes = ethernet_header(0x0800);
    bytes.extend(ipv4_header(6, 40));
    bytes.extend(50_000u16.to_be_bytes());
    bytes.extend(443u16.to_be_bytes());
    bytes.extend(seq.to_be_bytes());
    bytes.extend(ack.to_be_bytes());
    bytes.extend([0x50, 0x18]);
    bytes.extend(4096u16.to_be_bytes());
    bytes.extend([0, 0, 0, 0]);
    bytes
}

fn ethernet_vlan_ipv4_udp() -> Vec<u8> {
    let mut bytes = vec![
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x81, 0x00,
    ];
    let tci = (5u16 << 13) | (1u16 << 12) | 123u16;
    bytes.extend(tci.to_be_bytes());
    bytes.extend(0x0800u16.to_be_bytes());
    bytes.extend(ipv4_header(17, 28));
    bytes.extend(53u16.to_be_bytes());
    bytes.extend(5353u16.to_be_bytes());
    bytes.extend(8u16.to_be_bytes());
    bytes.extend(0u16.to_be_bytes());
    bytes
}

fn ethernet_ipv4_udp_dtls() -> Vec<u8> {
    let dtls = [
        0x16, 0xfe, 0xfd,
        0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
        0x00, 0x10,
    ];
    let mut bytes = ethernet_header(0x0800);
    bytes.extend(ipv4_header(17, 20 + 8 + dtls.len() as u16));
    bytes.extend(5684u16.to_be_bytes());
    bytes.extend(5684u16.to_be_bytes());
    bytes.extend((8 + dtls.len() as u16).to_be_bytes());
    bytes.extend(0u16.to_be_bytes());
    bytes.extend(dtls);
    bytes
}

fn ethernet_header(ether_type: u16) -> Vec<u8> {
    let mut bytes = vec![
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    ];
    bytes.extend(ether_type.to_be_bytes());
    bytes
}

fn ipv4_header(proto: u8, total_len: u16) -> Vec<u8> {
    let mut bytes = vec![
        0x45, 0x00,
        0x00, 0x00,
        0x12, 0x34,
        0x00, 0x00,
        64, proto,
        0x00, 0x00,
        192, 0, 2, 10,
        198, 51, 100, 7,
    ];
    bytes[2..4].copy_from_slice(&total_len.to_be_bytes());
    bytes
}

#[test]
fn extracts_tcp_sequence_and_ack_numbers() {
    let pkt = packet(ethernet_ipv4_tcp(0x0102_0304, 0x0506_0708), "TCP");
    let fields = extract_fields(&pkt);

    assert_eq!(field(&fields, "tcp.seq"), "16909060");
    assert_eq!(field(&fields, "tcp.ack"), "84281096");
    assert_eq!(field(&fields, "tcp.dstport"), "443");
}

#[test]
fn extracts_vlan_tci_fields() {
    let pkt = packet(ethernet_vlan_ipv4_udp(), "UDP");
    let fields = extract_fields(&pkt);

    assert_eq!(field(&fields, "vlan.id"), "123");
    assert_eq!(field(&fields, "vlan.pcp"), "5");
    assert_eq!(field(&fields, "vlan.dei"), "1");
}

#[test]
fn extracts_dtls_record_fields() {
    let pkt = packet(ethernet_ipv4_udp_dtls(), "DTLS");
    let fields = extract_fields(&pkt);

    assert_eq!(field(&fields, "dtls.record.content_type"), "handshake");
    assert_eq!(field(&fields, "dtls.record.epoch"), "1");
    assert_eq!(field(&fields, "dtls.record.sequence_number"), "7");
    assert_eq!(field(&fields, "dtls.record.length"), "16");
}

#[test]
fn filters_fields_by_keyboard_search_text() {
    let pkt = packet(ethernet_ipv4_tcp(7, 8), "TCP");
    let fields = extract_fields(&pkt);
    let visible = filter_fields(&fields, "sequence");

    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].path, "tcp.seq");
}
