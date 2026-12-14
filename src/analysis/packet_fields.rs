//! Structured packet fields for keyboard-driven investigation.

use std::net::SocketAddr;

use crate::net::packet::Packet;
mod headers;
pub(crate) use headers::tcp_number;
pub use headers::payload_range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldProvenance {
    Captured,
    Metadata,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketField {
    pub layer: String,
    pub path: String,
    pub label: String,
    pub value: String,
    pub offset: Option<usize>,
    pub length: Option<usize>,
}

impl PacketField {
    pub fn provenance(&self) -> FieldProvenance {
        if self.offset.is_some() && self.length.is_some() { FieldProvenance::Captured } else { FieldProvenance::Metadata }
    }

    pub fn raw_bytes<'a>(&self, packet: &'a Packet) -> Option<&'a [u8]> {
        let offset = self.offset?;
        packet.bytes.get(offset..offset.checked_add(self.length?)?)
    }
    fn new(
        layer: &str,
        path: &str,
        label: &str,
        value: impl Into<String>,
        offset: Option<usize>,
        length: Option<usize>,
    ) -> Self {
        Self {
            layer: layer.into(),
            path: path.into(),
            label: label.into(),
            value: value.into(),
            offset,
            length,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EtherLayout {
    ether_type_offset: usize,
    payload_offset: usize,
    ether_type: u16,
    vlan_tags: usize,
}

#[derive(Debug, Clone, Copy)]
struct TransportLayout {
    protocol: u8,
    offset: usize,
    payload_offset: usize,
    end: usize,
    declared_end: usize,
    fragmented: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub(crate) struct CapturedVlanTag {
    pub tpid: u16,
    pub vid: u16,
}

pub(crate) struct CapturedTransportHeader {
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub tcp_flags: Option<u8>,
    pub tcp_sequence_pair: Option<(u32, u32)>,
    pub declared_payload_length: usize,
    pub captured_payload_length: usize,
    pub payload_range: std::ops::Range<usize>,
    pub vlan_stack: Vec<CapturedVlanTag>,
}

pub(crate) const MAX_EVIDENCE_VLAN_TAGS: usize = 16;

pub(crate) mod udp;

pub(crate) fn captured_transport_header(packet: &Packet) -> Option<CapturedTransportHeader> {
    if packet.capture.as_ref()?.link_type != 1 {
        return None;
    }
    let bytes = packet.bytes.as_slice();
    let ethernet = ethernet_layout(bytes)?;
    if ethernet.vlan_tags > MAX_EVIDENCE_VLAN_TAGS {
        return None;
    }
    let transport = transport_layout(bytes, ethernet, truncated_wire_end(packet))?;
    if transport.fragmented {
        return None;
    }
    let source = read_u16(bytes, transport.offset)?;
    let destination = read_u16(bytes, transport.offset + 2)?;
    let tcp_flags = (transport.protocol == 6).then(|| bytes[transport.offset + 13]);
    let tcp_sequence_pair = if tcp_flags.is_some() {
        Some((read_u32(bytes, transport.offset + 4)?, read_u32(bytes, transport.offset + 8)?))
    } else {
        None
    };
    let (src, dst) = crate::net::parser::ip_header_endpoints(bytes, ethernet.payload_offset, ethernet.ether_type)?;
    let vlan_stack = bytes[12..ethernet.ether_type_offset]
        .chunks_exact(4)
        .map(|tag| CapturedVlanTag {
            tpid: u16::from_be_bytes([tag[0], tag[1]]),
            vid: u16::from_be_bytes([tag[2], tag[3]]) & 0x0fff,
        })
        .collect();
    Some(CapturedTransportHeader {
        protocol: transport.protocol,
        source: SocketAddr::new(src, source),
        destination: SocketAddr::new(dst, destination),
        tcp_flags,
        tcp_sequence_pair,
        declared_payload_length: transport.declared_end - transport.payload_offset,
        captured_payload_length: transport.end - transport.payload_offset,
        payload_range: transport.payload_offset..transport.end,
        vlan_stack,
    })
}

pub fn extract_fields(packet: &Packet) -> Vec<PacketField> {
    let mut fields = vec![
        PacketField::new("Frame", "frame.number", "Frame Number", packet.no.to_string(), None, None),
        PacketField::new("Frame", "frame.time", "Capture Time", match &packet.capture {
            Some(capture) => capture.timestamp.map_or_else(|| "Unavailable".into(), |time| format!("{} ns since Unix epoch", time.nanoseconds())),
            None => format!("{:.6}s (legacy clock)", packet.timestamp),
        }, None, None),
        PacketField::new("Frame", "frame.len", "Wire Length", packet.capture.as_ref().map_or(u32::from(packet.length), |capture| capture.wire_length).to_string(), None, None),
        PacketField::new("Frame", "proto", "Protocol", packet.protocol.clone(), None, None),
    ];

    let bytes = packet.bytes.as_slice();
    if let Some(capture) = &packet.capture {
        for (path, label, value) in [
            ("frame.cap_len", "Captured Length", capture.captured_length.to_string()),
            ("frame.wire_len", "Wire Length", capture.wire_length.to_string()),
            ("frame.interface_id", "Capture Interface", capture.interface_id.to_string()),
            ("frame.link_type", "Capture Link Type", capture.link_type.to_string()),
            ("frame.truncated", "Capture Truncated", capture.truncated().to_string()),
        ] {
            fields.push(PacketField::new("Frame", path, label, value, None, None));
        }
        if let Some(timestamp) = capture.timestamp {
            fields.push(PacketField::new("Frame", "frame.time_epoch_ns", "Capture Time (ns)", timestamp.nanoseconds().to_string(), None, None));
            fields.push(PacketField::new("Frame", "frame.time_ticks", "Original Clock Ticks", timestamp.ticks.to_string(), None, None));
        }
        if capture.link_type != 1 {
            fields.push(PacketField::new("Bytes", "payload.len", "Undecoded Captured Bytes", bytes.len().to_string(), Some(0), Some(bytes.len())));
            return fields;
        }
    }
    if let Some(eth) = ethernet_layout(bytes) {
        fields.push(PacketField::new("Ethernet", "eth.dst", "Destination MAC", mac(bytes, 0), Some(0), Some(6)));
        fields.push(PacketField::new("Ethernet", "eth.src", "Source MAC", mac(bytes, 6), Some(6), Some(6)));
        fields.push(PacketField::new("Ethernet", "eth.type", "EtherType", format!("0x{:04x}", eth.ether_type), Some(eth.ether_type_offset), Some(2)));
        add_vlan_fields(packet, bytes, eth.vlan_tags, &mut fields);

        match eth.ether_type {
            0x0800 => add_ipv4_fields(bytes, eth.payload_offset, &mut fields),
            0x86dd => add_ipv6_fields(bytes, eth.payload_offset, &mut fields),
            0x0806 => add_arp_fields(bytes, eth.payload_offset, &mut fields),
            _ => {}
        }

        if let Some(transport) = transport_layout(bytes, eth, truncated_wire_end(packet)) {
            match transport.protocol {
                6 => add_tcp_fields(bytes, transport.offset, &mut fields),
                17 => add_udp_fields(bytes, transport.offset, &mut fields),
                _ => {}
            }
            match transport.protocol {
                6 => add_tls_fields(&bytes[..transport.end], transport.payload_offset, &mut fields),
                17 => add_dtls_fields(&bytes[..transport.end], transport.payload_offset, &mut fields),
                _ => {}
            }
            if let Some(len) = transport.end.checked_sub(transport.payload_offset).filter(|len| *len > 0) {
                fields.push(PacketField::new("Payload", "payload.data", "Captured Payload", format!("{len} bytes"), Some(transport.payload_offset), Some(len)));
            }
        }
    } else {
        fields.push(PacketField::new("Bytes", "payload.len", "Captured Bytes", bytes.len().to_string(), None, None));
    }

    fields
}

fn add_arp_fields(bytes: &[u8], offset: usize, fields: &mut Vec<PacketField>) {
    let Some(header) = bytes.get(offset..offset + 8) else { return; };
    fields.push(PacketField::new("ARP", "arp.hw.type", "Hardware Type", read_u16(bytes, offset).unwrap_or(0).to_string(), Some(offset), Some(2)));
    fields.push(PacketField::new("ARP", "arp.proto.type", "Protocol Type", format!("0x{:04x}", read_u16(bytes, offset + 2).unwrap_or(0)), Some(offset + 2), Some(2)));
    fields.push(PacketField::new("ARP", "arp.opcode", "Operation", read_u16(bytes, offset + 6).unwrap_or(0).to_string(), Some(offset + 6), Some(2)));
    if header[4] == 6 && header[5] == 4 && read_u16(bytes, offset + 2) == Some(0x0800) && bytes.len() >= offset + 28 {
        for (path, label, position, length, value) in [
            ("arp.src.hw_mac", "Sender MAC", offset + 8, 6, mac(bytes, offset + 8)),
            ("arp.src.proto_ipv4", "Sender IP", offset + 14, 4, ipv4(bytes, offset + 14)),
            ("arp.dst.hw_mac", "Target MAC", offset + 18, 6, mac(bytes, offset + 18)),
            ("arp.dst.proto_ipv4", "Target IP", offset + 24, 4, ipv4(bytes, offset + 24)),
        ] {
            fields.push(PacketField::new("ARP", path, label, value, Some(position), Some(length)));
        }
    }
}

pub fn filter_fields(fields: &[PacketField], query: &str) -> Vec<PacketField> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return fields.to_vec();
    }
    fields.iter()
        .filter(|field| {
            field.path.to_lowercase().contains(&q)
                || field.label.to_lowercase().contains(&q)
                || field.value.to_lowercase().contains(&q)
                || field.layer.to_lowercase().contains(&q)
        })
        .cloned()
        .collect()
}

pub fn filter_expression(field: &PacketField) -> Option<String> {
    match field.path.as_str() {
        "ip.src" | "ip.dst" | "ipv6.src" | "ipv6.dst" => Some(format!("{} == \"{}\"", field.path, field.value)),
        "proto" => Some(field.value.to_lowercase()),
        "frame.len" | "frame.number" | "ip.ttl" | "vlan.id" | "vlan.pcp" | "vlan.dei"
        | "tcp.seq" | "tcp.ack" | "tcp.srcport" | "tcp.dstport" | "udp.srcport" | "udp.dstport" => {
            Some(format!("{} == {}", field.path, field.value))
        }
        _ if field.offset.is_some() && !field.value.contains(['"', '\\']) => Some(format!("wire.{} == \"{}\"", field.path, field.value)),
        _ => None,
    }
}

fn ethernet_layout(bytes: &[u8]) -> Option<EtherLayout> {
    if bytes.len() < 14 {
        return None;
    }
    let mut ether_type_offset = 12;
    let mut ether_type = read_u16(bytes, ether_type_offset)?;
    let mut vlan_tags = 0;
    while matches!(ether_type, 0x8100 | 0x88a8 | 0x9100) {
        if bytes.len() < ether_type_offset + 6 {
            return None;
        }
        vlan_tags += 1;
        ether_type_offset += 4;
        ether_type = read_u16(bytes, ether_type_offset)?;
    }
    Some(EtherLayout { ether_type_offset, payload_offset: ether_type_offset + 2, ether_type, vlan_tags })
}

fn add_vlan_fields(packet: &Packet, bytes: &[u8], vlan_tags: usize, fields: &mut Vec<PacketField>) {
    for tag_index in 0..vlan_tags {
        let tci_offset = 14 + tag_index * 4;
        let Some(tci) = read_u16(bytes, tci_offset) else { continue; };
        let layer = if tag_index == 0 && vlan_tags > 1 { "Outer VLAN" } else { "VLAN" };
        let prefix = if tag_index == 0 && vlan_tags > 1 { "vlan.outer" } else { "vlan" };
        fields.push(PacketField::new(layer, &format!("{prefix}.tpid"), "Tag Protocol ID", format!("0x{:04x}", read_u16(bytes, tci_offset - 2).unwrap_or_default()), Some(tci_offset - 2), Some(2)));
        fields.push(PacketField::new(layer, &format!("{prefix}.id"), "VLAN ID", (tci & 0x0fff).to_string(), Some(tci_offset), Some(2)));
        fields.push(PacketField::new(layer, &format!("{prefix}.pcp"), "Priority Code Point", ((tci >> 13) & 0x7).to_string(), Some(tci_offset), Some(1)));
        fields.push(PacketField::new(layer, &format!("{prefix}.dei"), "Drop Eligible", ((tci >> 12) & 0x1).to_string(), Some(tci_offset), Some(1)));
    }

    if vlan_tags == 0 {
        if let Some(id) = packet.vlan_id {
            fields.push(PacketField::new("VLAN", "vlan.id", "VLAN ID", id.to_string(), None, None));
        }
        if let Some(id) = packet.outer_vlan_id {
            fields.push(PacketField::new("Outer VLAN", "vlan.outer.id", "Outer VLAN ID", id.to_string(), None, None));
        }
    }
}

fn add_ipv4_fields(bytes: &[u8], ip: usize, fields: &mut Vec<PacketField>) {
    if bytes.len() < ip + 20 {
        return;
    }
    let version = bytes[ip] >> 4;
    let ihl = (bytes[ip] & 0x0f) * 4;
    headers::ipv4(bytes, ip, fields);
    fields.push(PacketField::new("IPv4", "ip.version", "Version", version.to_string(), Some(ip), Some(1)));
    fields.push(PacketField::new("IPv4", "ip.hdr_len", "Header Length", ihl.to_string(), Some(ip), Some(1)));
    if let Some(total_len) = read_u16(bytes, ip + 2) {
        fields.push(PacketField::new("IPv4", "ip.len", "Total Length", total_len.to_string(), Some(ip + 2), Some(2)));
    }
    if let Some(id) = read_u16(bytes, ip + 4) {
        fields.push(PacketField::new("IPv4", "ip.id", "Identification", format!("0x{id:04x}"), Some(ip + 4), Some(2)));
    }
    fields.push(PacketField::new("IPv4", "ip.ttl", "Time To Live", bytes[ip + 8].to_string(), Some(ip + 8), Some(1)));
    fields.push(PacketField::new("IPv4", "ip.proto", "Protocol Number", bytes[ip + 9].to_string(), Some(ip + 9), Some(1)));
    fields.push(PacketField::new("IPv4", "ip.src", "Source Address", ipv4(bytes, ip + 12), Some(ip + 12), Some(4)));
    fields.push(PacketField::new("IPv4", "ip.dst", "Destination Address", ipv4(bytes, ip + 16), Some(ip + 16), Some(4)));
}

fn add_ipv6_fields(bytes: &[u8], ip: usize, fields: &mut Vec<PacketField>) {
    if bytes.len() < ip + 40 {
        return;
    }
    fields.push(PacketField::new("IPv6", "ip.version", "Version", (bytes[ip] >> 4).to_string(), Some(ip), Some(1)));
    headers::ipv6(bytes, ip, fields);
    fields.push(PacketField::new("IPv6", "ipv6.payload_len", "Payload Length", read_u16(bytes, ip + 4).unwrap_or(0).to_string(), Some(ip + 4), Some(2)));
    fields.push(PacketField::new("IPv6", "ipv6.next_header", "Next Header", bytes[ip + 6].to_string(), Some(ip + 6), Some(1)));
    fields.push(PacketField::new("IPv6", "ipv6.hop_limit", "Hop Limit", bytes[ip + 7].to_string(), Some(ip + 7), Some(1)));
    fields.push(PacketField::new("IPv6", "ipv6.src", "Source Address", ipv6(bytes, ip + 8), Some(ip + 8), Some(16)));
    fields.push(PacketField::new("IPv6", "ipv6.dst", "Destination Address", ipv6(bytes, ip + 24), Some(ip + 24), Some(16)));
}

fn truncated_wire_end(packet: &Packet) -> Option<usize> {
    let capture = packet.capture.as_ref()?;
    (capture.truncated() && capture.captured_length as usize == packet.bytes.len())
        .then_some(capture.wire_length as usize)
}

fn transport_layout(bytes: &[u8], eth: EtherLayout, wire_end: Option<usize>) -> Option<TransportLayout> {
    let limit = wire_end.unwrap_or(bytes.len());
    let ip = eth.payload_offset;
    let mut fragmented = false;
    let (protocol, offset, ip_end) = match eth.ether_type {
        0x0800 => {
            if bytes.len() < ip + 20 || bytes[ip] >> 4 != 4 {
                return None;
            }
            let ihl = ((bytes[ip] & 0x0f) as usize) * 4;
            let offset = ip + ihl;
            let end = ip.checked_add(read_u16(bytes, ip + 2)? as usize)?;
            let fragment = read_u16(bytes, ip + 6)?;
            if ihl < 20 || end < offset || end > limit || fragment & 0x1fff != 0 { return None; }
            fragmented = fragment & 0x2000 != 0;
            (bytes[ip + 9], offset, end)
        }
        0x86dd => {
            if bytes.len() < ip + 40 || bytes[ip] >> 4 != 6 {
                return None;
            }
            let ip_end = ip.checked_add(40 + read_u16(bytes, ip + 4)? as usize)?;
            if ip_end > limit { return None; }
            let end = ip_end.min(bytes.len());
            let mut offset = ip + 40;
            let mut protocol = bytes[ip + 6];
            for _ in 0..16 {
                let header = bytes.get(offset..end)?;
                let length = match protocol {
                    0 | 43 | 60 if header.len() >= 2 => (usize::from(header[1]) + 1) * 8,
                    44 if header.len() >= 8 => {
                        let fragment = u16::from_be_bytes([header[2], header[3]]);
                        if fragment & 0xfff8 != 0 { return None; }
                        fragmented |= fragment & 1 != 0;
                        8
                    }
                    _ => break,
                };
                protocol = header[0];
                offset = offset.checked_add(length)?;
                if offset > end { return None; }
            }
            (protocol, offset, ip_end)
        }
        _ => return None,
    };
    let end = ip_end.min(bytes.len());
    let payload_offset = match protocol {
        6 if offset + 20 <= end => {
            let length = usize::from(bytes[offset + 12] >> 4) * 4;
            if length < 20 || offset + length > end { return None; }
            offset + length
        }
        17 if offset + 8 <= end => {
            let length = read_u16(bytes, offset + 4)? as usize;
            if length < 8 || offset + length > ip_end { return None; }
            let declared_end = offset + length;
            return Some(TransportLayout {
                protocol, offset, payload_offset: offset + 8, end: end.min(declared_end), declared_end, fragmented,
            });
        }
        _ => return None,
    };
    Some(TransportLayout { protocol, offset, payload_offset, end, declared_end: ip_end, fragmented })
}

fn add_tcp_fields(bytes: &[u8], tcp: usize, fields: &mut Vec<PacketField>) {
    if bytes.len() < tcp + 20 {
        return;
    }
    fields.push(PacketField::new("TCP", "tcp.srcport", "Source Port", read_u16(bytes, tcp).unwrap_or(0).to_string(), Some(tcp), Some(2)));
    fields.push(PacketField::new("TCP", "tcp.dstport", "Destination Port", read_u16(bytes, tcp + 2).unwrap_or(0).to_string(), Some(tcp + 2), Some(2)));
    fields.push(PacketField::new("TCP", "tcp.seq", "Sequence Number", read_u32(bytes, tcp + 4).unwrap_or(0).to_string(), Some(tcp + 4), Some(4)));
    fields.push(PacketField::new("TCP", "tcp.ack", "Acknowledgment Number", read_u32(bytes, tcp + 8).unwrap_or(0).to_string(), Some(tcp + 8), Some(4)));
    fields.push(PacketField::new("TCP", "tcp.hdr_len", "Header Length", (((bytes[tcp + 12] >> 4) as usize) * 4).to_string(), Some(tcp + 12), Some(1)));
    fields.push(PacketField::new("TCP", "tcp.flags", "Flags", format!("0x{:02x}", bytes[tcp + 13]), Some(tcp + 13), Some(1)));
    fields.push(PacketField::new("TCP", "tcp.window_size", "Window Size", read_u16(bytes, tcp + 14).unwrap_or(0).to_string(), Some(tcp + 14), Some(2)));
    headers::tcp(bytes, tcp, fields);
}

fn add_udp_fields(bytes: &[u8], udp: usize, fields: &mut Vec<PacketField>) {
    if bytes.len() < udp + 8 {
        return;
    }
    fields.push(PacketField::new("UDP", "udp.srcport", "Source Port", read_u16(bytes, udp).unwrap_or(0).to_string(), Some(udp), Some(2)));
    fields.push(PacketField::new("UDP", "udp.dstport", "Destination Port", read_u16(bytes, udp + 2).unwrap_or(0).to_string(), Some(udp + 2), Some(2)));
    fields.push(PacketField::new("UDP", "udp.length", "Length", read_u16(bytes, udp + 4).unwrap_or(0).to_string(), Some(udp + 4), Some(2)));
    fields.push(PacketField::new("UDP", "udp.checksum", "Checksum", format!("0x{:04x}", read_u16(bytes, udp + 6).unwrap_or(0)), Some(udp + 6), Some(2)));
}

fn add_tls_fields(bytes: &[u8], offset: usize, fields: &mut Vec<PacketField>) {
    if bytes.len() < offset + 5 || !matches!(bytes[offset], 20 | 21 | 22 | 23) || bytes[offset + 1] != 0x03 {
        return;
    }
    fields.push(PacketField::new("TLS", "tls.record.content_type", "Record Content Type", tls_content_type(bytes[offset]).to_string(), Some(offset), Some(1)));
    fields.push(PacketField::new("TLS", "tls.record.version", "Record Version", format!("0x{:02x}{:02x}", bytes[offset + 1], bytes[offset + 2]), Some(offset + 1), Some(2)));
    fields.push(PacketField::new("TLS", "tls.record.length", "Record Length", read_u16(bytes, offset + 3).unwrap_or(0).to_string(), Some(offset + 3), Some(2)));
}

fn add_dtls_fields(bytes: &[u8], offset: usize, fields: &mut Vec<PacketField>) {
    if bytes.len() < offset + 13 || !matches!(bytes[offset], 20 | 21 | 22 | 23) || bytes[offset + 1] != 0xfe {
        return;
    }
    fields.push(PacketField::new("DTLS", "dtls.record.content_type", "Record Content Type", tls_content_type(bytes[offset]).to_string(), Some(offset), Some(1)));
    fields.push(PacketField::new("DTLS", "dtls.record.version", "Record Version", format!("0x{:02x}{:02x}", bytes[offset + 1], bytes[offset + 2]), Some(offset + 1), Some(2)));
    fields.push(PacketField::new("DTLS", "dtls.record.epoch", "Epoch", read_u16(bytes, offset + 3).unwrap_or(0).to_string(), Some(offset + 3), Some(2)));
    fields.push(PacketField::new("DTLS", "dtls.record.sequence_number", "Sequence Number", read_u48(bytes, offset + 5).unwrap_or(0).to_string(), Some(offset + 5), Some(6)));
    fields.push(PacketField::new("DTLS", "dtls.record.length", "Record Length", read_u16(bytes, offset + 11).unwrap_or(0).to_string(), Some(offset + 11), Some(2)));
}

fn tls_content_type(value: u8) -> &'static str {
    match value {
        20 => "change_cipher_spec",
        21 => "alert",
        22 => "handshake",
        23 => "application_data",
        _ => "unknown",
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(offset)?, *bytes.get(offset + 1)?]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
        *bytes.get(offset + 2)?,
        *bytes.get(offset + 3)?,
    ]))
}

fn read_u48(bytes: &[u8], offset: usize) -> Option<u64> {
    let mut value = 0u64;
    for index in 0..6 {
        value = (value << 8) | (*bytes.get(offset + index)? as u64);
    }
    Some(value)
}

fn mac(bytes: &[u8], offset: usize) -> String {
    if bytes.len() < offset + 6 {
        return String::new();
    }
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
    )
}

fn ipv4(bytes: &[u8], offset: usize) -> String {
    if bytes.len() < offset + 4 {
        return String::new();
    }
    format!("{}.{}.{}.{}", bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3])
}

fn ipv6(bytes: &[u8], offset: usize) -> String {
    if bytes.len() < offset + 16 {
        return String::new();
    }
    bytes[offset..offset + 16]
        .chunks(2)
        .map(|chunk| format!("{:02x}{:02x}", chunk[0], chunk[1]))
        .collect::<Vec<_>>()
        .join(":")
}
