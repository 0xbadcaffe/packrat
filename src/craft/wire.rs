use std::net::Ipv4Addr;

use super::Transport;

const ETHERNET_LEN: usize = 14;
const IPV4_LEN: usize = 20;
const SRC_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const DST_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

pub(super) struct Ipv4Frame<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub ttl: u8,
    pub ports: Option<(u16, u16)>,
    pub transport: Transport,
    pub ip_flags: &'a str,
    pub option: &'a str,
    pub payload: &'a [u8],
}

impl Ipv4Frame<'_> {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let (protocol, header_len) = match self.transport {
            Transport::Tcp => (6, 20),
            Transport::Udp => (17, 8),
            Transport::Icmp => (1, 8),
            Transport::Arp => return Err("ARP uses its own Ethernet header".into()),
        };
        let segment_len = header_len + self.payload.len();
        let frame_len = ETHERNET_LEN + IPV4_LEN + segment_len;
        if frame_len > usize::from(u16::MAX) {
            return Err(format!(
                "Payload can hold up to {} bytes",
                u16::MAX as usize - ETHERNET_LEN - IPV4_LEN - header_len
            ));
        }

        let mut bytes = ethernet(frame_len, DST_MAC, 0x0800);
        let ip = &mut bytes[ETHERNET_LEN..ETHERNET_LEN + IPV4_LEN];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((IPV4_LEN + segment_len) as u16).to_be_bytes());
        ip[6] = flags(self.ip_flags, 0, &[("DF", 0x40), ("MF", 0x20)])
            .ok_or("Use DF, MF, DF+MF or an IPv4 flags byte")?;
        ip[8] = self.ttl;
        ip[9] = protocol;
        ip[12..16].copy_from_slice(&self.src.octets());
        ip[16..20].copy_from_slice(&self.dst.octets());
        let ip_checksum = checksum(&[], ip);
        ip[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        let mut pseudo = [0; 12];
        pseudo[..8].copy_from_slice(&ip[12..20]);
        pseudo[9] = protocol;
        pseudo[10..12].copy_from_slice(&(segment_len as u16).to_be_bytes());

        let segment = &mut bytes[ETHERNET_LEN + IPV4_LEN..];
        if let Some((source, destination)) = self.ports {
            segment[..2].copy_from_slice(&source.to_be_bytes());
            segment[2..4].copy_from_slice(&destination.to_be_bytes());
        }
        segment[header_len..].copy_from_slice(self.payload);
        match self.transport {
            Transport::Tcp => {
                segment[12] = 0x50;
                segment[13] = flags(
                    self.option,
                    0x02,
                    &[
                        ("FIN", 0x01),
                        ("SYN", 0x02),
                        ("RST", 0x04),
                        ("PSH", 0x08),
                        ("ACK", 0x10),
                        ("URG", 0x20),
                        ("ECE", 0x40),
                        ("CWR", 0x80),
                    ],
                )
                .ok_or("Enter TCP flags such as SYN or PSH+ACK")?;
                segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
                let value = checksum(&pseudo, segment);
                segment[16..18].copy_from_slice(&value.to_be_bytes());
            }
            Transport::Udp => {
                segment[4..6].copy_from_slice(&(segment_len as u16).to_be_bytes());
                let value = if self.option.is_empty() {
                    match checksum(&pseudo, segment) {
                        0 => u16::MAX,
                        value => value,
                    }
                } else {
                    number(self.option).ok_or("UDP checksum must be a 16-bit number")?
                };
                segment[6..8].copy_from_slice(&value.to_be_bytes());
            }
            Transport::Icmp => {
                let (kind, code) =
                    icmp(self.option).ok_or("Enter an ICMP type and code such as 8:0")?;
                segment[0] = kind;
                segment[1] = code;
                if matches!(kind, 0 | 8) {
                    segment[5] = 1;
                    segment[7] = 1;
                }
                let value = checksum(&[], segment);
                segment[2..4].copy_from_slice(&value.to_be_bytes());
            }
            Transport::Arp => unreachable!(),
        }
        Ok(bytes)
    }
}

pub(super) fn arp(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut bytes = ethernet(ETHERNET_LEN + 28, [0xff; 6], 0x0806);
    let arp = &mut bytes[ETHERNET_LEN..];
    arp[..8].copy_from_slice(&[0, 1, 0x08, 0, 6, 4, 0, 1]);
    arp[8..14].copy_from_slice(&SRC_MAC);
    arp[14..18].copy_from_slice(&src.octets());
    arp[24..28].copy_from_slice(&dst.octets());
    bytes
}

fn ethernet(length: usize, destination: [u8; 6], ether_type: u16) -> Vec<u8> {
    let mut bytes = vec![0; length];
    bytes[..6].copy_from_slice(&destination);
    bytes[6..12].copy_from_slice(&SRC_MAC);
    bytes[12..14].copy_from_slice(&ether_type.to_be_bytes());
    bytes
}

fn checksum(prefix: &[u8], bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for word in prefix.chunks(2).chain(bytes.chunks(2)) {
        sum += u32::from(u16::from_be_bytes([
            word[0],
            word.get(1).copied().unwrap_or(0),
        ]));
    }
    while sum > u32::from(u16::MAX) {
        sum = (sum >> 16) + (sum & u32::from(u16::MAX));
    }
    !(sum as u16)
}

pub(super) fn port(value: &str, default: u16, label: &str) -> Result<u16, String> {
    if value.is_empty() {
        Ok(default)
    } else {
        value
            .parse()
            .map_err(|_| format!("{label} must be between 0 and 65535"))
    }
}

fn number(value: &str) -> Option<u16> {
    if let Some(hex) = hex_prefix(value) {
        u16::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn flags(value: &str, default: u8, names: &[(&str, u8)]) -> Option<u8> {
    if value.is_empty() {
        return Some(default);
    }
    if let Some(value) = number(value) {
        return u8::try_from(value).ok();
    }
    value.split('+').try_fold(0, |flags, name| {
        names
            .iter()
            .find(|(label, _)| label.eq_ignore_ascii_case(name.trim()))
            .map(|(_, bit)| flags | bit)
    })
}

fn icmp(value: &str) -> Option<(u8, u8)> {
    match value.to_ascii_lowercase().as_str() {
        "" | "echo-request" | "echo" | "ping" => Some((8, 0)),
        "echo-reply" => Some((0, 0)),
        "dest-unreachable" | "unreach" => Some((3, 0)),
        "time-exceeded" | "ttl" => Some((11, 0)),
        "redirect" => Some((5, 0)),
        "timestamp" => Some((13, 0)),
        "timestamp-reply" => Some((14, 0)),
        _ if hex_prefix(value).is_some() => {
            let [kind, code] = number(value)?.to_be_bytes();
            Some((kind, code))
        }
        _ => {
            let (kind, code) = value.split_once(':').unwrap_or((value, "0"));
            Some((kind.trim().parse().ok()?, code.trim().parse().ok()?))
        }
    }
}

fn hex_prefix(value: &str) -> Option<&str> {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
}

pub(super) fn hex_decode(value: &str) -> Result<Vec<u8>, &'static str> {
    let stripped = hex_prefix(value).unwrap_or(value);
    let mut digits = stripped.bytes().filter(|byte| !byte.is_ascii_whitespace());
    if stripped.is_empty() && !value.is_empty() {
        return Err("Enter hex bytes after the 0x prefix");
    }
    let mut bytes = Vec::with_capacity(stripped.len() / 2);
    while let Some(high) = digits.next() {
        let low = digits.next().ok_or("Use two hex digits per byte")?;
        let high = char::from(high)
            .to_digit(16)
            .ok_or("Use hex digits 0–9 or A–F")?;
        let low = char::from(low)
            .to_digit(16)
            .ok_or("Use hex digits 0–9 or A–F")?;
        bytes.push((high * 16 + low) as u8);
    }
    Ok(bytes)
}
