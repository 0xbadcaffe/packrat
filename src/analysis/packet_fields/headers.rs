use super::PacketField;

pub fn payload_range(packet: &super::Packet) -> Option<std::ops::Range<usize>> {
    if packet
        .capture
        .as_ref()
        .is_some_and(|meta| meta.link_type != 1)
    {
        return None;
    }
    let b = &packet.bytes;
    let t = super::transport_layout(
        b,
        super::ethernet_layout(b)?,
        super::truncated_wire_end(packet),
    )?;
    Some(t.payload_offset..t.end)
}

pub(crate) fn tcp_number(packet: &super::Packet, ack: bool) -> Option<u32> {
    if packet
        .capture
        .as_ref()
        .is_some_and(|meta| meta.link_type != 1)
    {
        return None;
    }
    let bytes = &packet.bytes;
    let transport = super::transport_layout(
        bytes,
        super::ethernet_layout(bytes)?,
        super::truncated_wire_end(packet),
    )?;
    if transport.protocol != 6 {
        return None;
    }
    super::read_u32(bytes, transport.offset + if ack { 8 } else { 4 })
}

// Offsets here are relative to a validated fixed header. Options may be truncated.
struct Header<'a> {
    layer: &'static str,
    start: usize,
    fields: &'a mut Vec<PacketField>,
}

impl Header<'_> {
    fn add(&mut self, path: &str, name: &str, value: impl ToString, at: usize, len: usize) {
        self.fields.push(PacketField::new(
            self.layer,
            path,
            name,
            value.to_string(),
            Some(self.start + at),
            Some(len),
        ));
    }

    fn options(&mut self, data: &[u8], end: usize, path: &str) {
        let Some(options) = data.get(20..end).filter(|s| !s.is_empty()) else {
            return;
        };
        let hex = options
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        self.add(path, "Options", hex, 20, options.len());
    }
}

pub(super) fn ipv4(bytes: &[u8], start: usize, fields: &mut Vec<PacketField>) {
    let b = &bytes[start..];
    let mut h = Header {
        layer: "IPv4",
        start,
        fields,
    };
    h.add("ip.dscp", "DSCP", b[1] >> 2, 1, 1);
    h.add("ip.ecn", "ECN", b[1] & 3, 1, 1);
    h.add("ip.flags", "Flags", b[6] >> 5, 6, 1);
    h.add("ip.flags.df", "Don't fragment", (b[6] >> 6) & 1, 6, 1);
    h.add("ip.flags.mf", "More fragments", (b[6] >> 5) & 1, 6, 1);
    h.add(
        "ip.frag_offset",
        "Fragment offset (8-byte units)",
        u16::from_be_bytes([b[6] & 31, b[7]]),
        6,
        2,
    );
    h.add(
        "ip.checksum",
        "Header checksum",
        format!("0x{:02x}{:02x}", b[10], b[11]),
        10,
        2,
    );
    let size = usize::from(b[0] & 15) * 4;
    if size <= usize::from(u16::from_be_bytes([b[2], b[3]])) {
        h.options(b, size, "ip.options");
    }
}

pub(super) fn ipv6(bytes: &[u8], start: usize, fields: &mut Vec<PacketField>) {
    let b = &bytes[start..];
    let mut h = Header {
        layer: "IPv6",
        start,
        fields,
    };
    h.add(
        "ipv6.tclass",
        "Traffic class",
        (b[0] << 4) | (b[1] >> 4),
        0,
        2,
    );
    h.add(
        "ipv6.flow",
        "Flow label",
        u32::from_be_bytes([0, b[1] & 15, b[2], b[3]]),
        1,
        3,
    );
    let end = (40 + usize::from(u16::from_be_bytes([b[4], b[5]]))).min(b.len());
    let (mut next, mut pos) = (b[6], 40);
    for _ in 0..16 {
        if pos + 2 > end {
            break;
        }
        let len = match next {
            0 | 43 | 60 => (usize::from(b[pos + 1]) + 1) * 8,
            44 => 8,
            _ => break,
        };
        if pos + len > end {
            break;
        }
        h.add(
            "ipv6.extension",
            "Extension header",
            format!("type {next}, {len} bytes"),
            pos,
            len,
        );
        if next == 44 {
            let fragment = u16::from_be_bytes([b[pos + 2], b[pos + 3]]);
            h.add(
                "ipv6.frag.offset",
                "Fragment offset",
                fragment >> 3,
                pos + 2,
                2,
            );
            h.add("ipv6.frag.more", "More fragments", fragment & 1, pos + 3, 1);
            if fragment >> 3 != 0 {
                break;
            }
        }
        next = b[pos];
        pos += len;
    }
}

pub(super) fn tcp(bytes: &[u8], start: usize, fields: &mut Vec<PacketField>) {
    let b = &bytes[start..];
    let mut h = Header {
        layer: "TCP",
        start,
        fields,
    };
    h.add("tcp.reserved", "Reserved", (b[12] >> 1) & 7, 12, 1);
    h.add("tcp.flags.ae", "AE", b[12] & 1, 12, 1);
    for (bit, name) in ["fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr"]
        .iter()
        .enumerate()
    {
        h.add(
            &format!("tcp.flags.{name}"),
            &name.to_ascii_uppercase(),
            (b[13] >> bit) & 1,
            13,
            1,
        );
    }
    h.add(
        "tcp.checksum",
        "Checksum",
        format!("0x{:02x}{:02x}", b[16], b[17]),
        16,
        2,
    );
    h.add(
        "tcp.urgent_pointer",
        "Urgent pointer",
        u16::from_be_bytes([b[18], b[19]]),
        18,
        2,
    );
    h.options(b, usize::from(b[12] >> 4) * 4, "tcp.options");
}
