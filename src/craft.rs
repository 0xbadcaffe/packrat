//! State for the offline Ethernet packet crafter.
use std::net::Ipv4Addr;

use crate::dissector::DissectorDef;
use crate::net::packet::Packet;

mod layout;
mod wire;

#[derive(Debug, Clone)]
pub struct CraftField {
    pub label: String,
    pub value: String,
    pub hint: String,
}

impl CraftField {
    fn new(label: &str, value: &str, hint: &str) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            hint: hint.into(),
        }
    }
}

pub const F_PROTO: usize = 0;
pub const F_SRC: usize = 1;
pub const F_DST: usize = 2;
pub const F_SPORT: usize = 3;
pub const F_DPORT: usize = 4;
pub const F_TTL: usize = 5;
pub const F_IP_FL: usize = 6;
pub const F_L4_FL: usize = 7;
pub const F_INFO: usize = 8;
pub const F_PAYLOAD: usize = 9;
pub const F_PAYLOAD_MODE: usize = 10;
pub const F_CUSTOM_NAME: usize = 11;
const FIRST_LAYOUT_FIELD: usize = 12;
const MAX_INPUT_BYTES: usize = 3 * u16::MAX as usize;
pub const PREVIEW_BYTES_PER_ROW: usize = 8;

pub const PROTOCOLS: &[(&str, &str)] = &[
    ("TCP", "IPv4 stream segment"),
    ("UDP", "IPv4 datagram"),
    ("ICMP", "IPv4 control message"),
    ("ARP", "IPv4 address request"),
    ("Custom UDP", "Named UDP payload"),
    ("Custom TCP", "Named TCP payload"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
    Icmp,
    Arp,
}

impl Transport {
    pub fn has_ports(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }
}

pub struct CraftState {
    pub fields: Vec<CraftField>,
    pub focused: usize,
    pub editing: bool,
    original: String,
    pub cursor: usize,
    pub picker: Option<usize>,
    selected_layout: Option<DissectorDef>,
    text_payload: bool,
    pub preview_row: usize,
    pub result: Option<Result<String, String>>,
    /// Repeat injection into local analysis.
    pub flooding: bool,
    pub flood_rate: u32,
    pub flood_accum: f64,
    pub flood_sent: u64,
}

impl Default for CraftState {
    fn default() -> Self {
        Self {
            fields: vec![
                CraftField::new("Protocol", "ICMP", "Enter opens the protocol list"),
                CraftField::new("Source IP", "192.168.1.1", "IPv4 address"),
                CraftField::new("Destination IP", "8.8.8.8", "IPv4 address"),
                CraftField::new("Source port", "", "0–65535 · default 49152"),
                CraftField::new("Dest. port", "", "0–65535 · default 9000"),
                CraftField::new("TTL", "64", "1–255"),
                CraftField::new("IPv4 flags", "", "DF, MF, DF+MF or a byte such as 0x40"),
                CraftField::new("Header option", "", ""),
                CraftField::new("Note", "", "Optional label for local analysis"),
                CraftField::new(
                    "Payload",
                    "",
                    "Hex bytes, such as ba dc af fe or 0xbadcaffe",
                ),
                CraftField::new(
                    "Payload format",
                    "Hex",
                    "Enter changes how the payload input is interpreted",
                ),
                CraftField::new("Custom name", "", "Name shown in the packet list"),
            ],
            focused: F_PROTO,
            editing: false,
            original: String::new(),
            cursor: 0,
            picker: None,
            selected_layout: None,
            text_payload: false,
            preview_row: 0,
            result: None,
            flooding: false,
            flood_rate: 10,
            flood_accum: 0.0,
            flood_sent: 0,
        }
    }
}

impl CraftState {
    pub fn transport(&self) -> Option<Transport> {
        Self::transport_for(&self.fields[F_PROTO].value)
    }

    fn transport_for(protocol: &str) -> Option<Transport> {
        match protocol.trim().to_ascii_uppercase().as_str() {
            "TCP" | "HTTP" | "HTTPS" | "TLS" | "FTP" | "SSH" | "SMTP" | "CUSTOM TCP" => {
                Some(Transport::Tcp)
            }
            "UDP" | "DNS" | "NTP" | "DHCP" | "QUIC" | "CUSTOM UDP" => Some(Transport::Udp),
            "ICMP" => Some(Transport::Icmp),
            "ARP" => Some(Transport::Arp),
            _ => None,
        }
    }

    fn has_custom_name(&self) -> bool {
        let proto = self.fields[F_PROTO].value.trim();
        proto.eq_ignore_ascii_case("Custom TCP") || proto.eq_ignore_ascii_case("Custom UDP")
    }

    pub fn protocol_label(&self) -> &str {
        self.selected_layout
            .as_ref()
            .map_or(&self.fields[F_PROTO].value, |layout| &layout.name)
    }

    pub fn visible_fields(&self) -> Vec<usize> {
        let mut fields = vec![F_PROTO];
        if self.has_custom_name() {
            fields.push(F_CUSTOM_NAME);
        }
        fields.extend([F_SRC, F_DST]);
        if self.transport().is_some_and(Transport::has_ports) {
            fields.extend([F_SPORT, F_DPORT]);
        }
        if self.transport() != Some(Transport::Arp) {
            if self.selected_layout.is_some() {
                fields.extend(FIRST_LAYOUT_FIELD..self.fields.len());
            } else {
                fields.extend([F_PAYLOAD_MODE, F_PAYLOAD]);
            }
            fields.extend([F_TTL, F_IP_FL, F_L4_FL]);
        }
        fields.push(F_INFO);
        fields
    }

    pub fn field_label(&self, index: usize) -> &str {
        if index == F_L4_FL {
            return match self.transport() {
                Some(Transport::Tcp) => "TCP flags",
                Some(Transport::Udp) => "UDP checksum",
                Some(Transport::Icmp) => "ICMP type:code",
                _ => self.fields[index].label.as_str(),
            };
        }
        &self.fields[index].label
    }

    pub fn field_hint(&self, index: usize) -> &str {
        match index {
            F_PAYLOAD if self.text_payload => "UTF-8 text · terminal paste supported",
            F_L4_FL => match self.transport() {
                Some(Transport::Tcp) => {
                    "SYN, ACK, PSH+ACK, FIN, RST, URG, ECE or CWR · default SYN"
                }
                Some(Transport::Udp) => "Blank computes it automatically · optional 16-bit value",
                Some(Transport::Icmp) => "8:0 echo request · 0:0 echo reply",
                _ => "",
            },
            _ => &self.fields[index].hint,
        }
    }

    pub fn focus_next(&mut self) {
        self.move_focus(1);
    }

    pub fn focus_prev(&mut self) {
        self.move_focus(-1);
    }

    fn move_focus(&mut self, step: isize) {
        let fields = self.visible_fields();
        let index = fields
            .iter()
            .position(|&index| index == self.focused)
            .unwrap_or(0);
        self.focused = fields[(index as isize + step).rem_euclid(fields.len() as isize) as usize];
    }

    pub fn open_picker(&mut self, layouts: &[DissectorDef]) {
        let current = match &self.selected_layout {
            Some(selected) => layouts
                .iter()
                .position(|layout| layout == selected)
                .map(|index| PROTOCOLS.len() + index),
            None => PROTOCOLS
                .iter()
                .position(|(name, _)| *name == self.protocol_label()),
        };
        self.picker = Some(current.unwrap_or(0));
    }

    pub fn select_protocol(&mut self, layouts: &[DissectorDef]) {
        let Some(index) = self.picker.take() else {
            return;
        };
        let previous = self.transport();
        if let Some((name, _)) = PROTOCOLS.get(index) {
            self.fields[F_PROTO].value = (*name).into();
            self.clear_layout();
        } else if let Some(layout) = layouts.get(index - PROTOCOLS.len()) {
            if self.selected_layout.as_ref() == Some(layout) {
                return;
            }
            match layout::form(layout) {
                Ok(fields) => {
                    self.fields[F_PROTO].value = layout.transport.to_ascii_uppercase();
                    self.fields[F_DPORT].value = layout.port.to_string();
                    self.fields.truncate(FIRST_LAYOUT_FIELD);
                    self.fields.extend(fields);
                    self.selected_layout = Some(layout.clone());
                }
                Err(error) => {
                    self.result = Some(Err(error));
                    return;
                }
            }
        }
        if previous != self.transport() {
            self.fields[F_L4_FL].value.clear();
        }
        self.preview_row = 0;
        self.result = None;
    }

    fn clear_layout(&mut self) {
        self.selected_layout = None;
        self.fields.truncate(FIRST_LAYOUT_FIELD);
    }

    pub fn activate_field(&mut self, layouts: &[DissectorDef]) {
        match self.focused {
            F_PROTO => self.open_picker(layouts),
            F_PAYLOAD_MODE => self.toggle_payload_mode(),
            _ => self.start_edit(),
        }
    }

    fn toggle_payload_mode(&mut self) {
        self.text_payload = !self.text_payload;
        self.fields[F_PAYLOAD_MODE].value = if self.text_payload { "Text" } else { "Hex" }.into();
        self.preview_row = 0;
        self.result = None;
    }

    pub fn start_edit(&mut self) {
        if self.focused == F_PAYLOAD_MODE {
            self.toggle_payload_mode();
            return;
        }
        let value = &self.fields[self.focused].value;
        self.original.clone_from(value);
        self.cursor = value.len();
        self.editing = true;
    }

    pub fn stop_edit(&mut self, save: bool) {
        self.editing = false;
        let value = &mut self.fields[self.focused].value;
        if !save {
            std::mem::swap(value, &mut self.original);
        } else if *value != self.original {
            if self.focused == F_PROTO {
                if Self::transport_for(&self.original) != self.transport() {
                    self.fields[F_L4_FL].value.clear();
                }
                self.clear_layout();
            }
            self.preview_row = 0;
            self.result = None;
        }
        self.original.clear();
    }

    pub fn insert_text(&mut self, text: &str) {
        if self.focused != F_PAYLOAD && text.chars().any(char::is_control) {
            return;
        }
        let value = &mut self.fields[self.focused].value;
        if text.len() <= MAX_INPUT_BYTES.saturating_sub(value.len()) {
            value.insert_str(self.cursor, text);
            self.cursor += text.len();
        }
    }

    pub fn move_cursor(&mut self, right: bool) {
        let value = &self.fields[self.focused].value;
        if right {
            if let Some(character) = value[self.cursor..].chars().next() {
                self.cursor += character.len_utf8();
            }
        } else if let Some(character) = value[..self.cursor].chars().next_back() {
            self.cursor -= character.len_utf8();
        }
    }

    pub fn delete(&mut self, backwards: bool) {
        let start = self.cursor;
        self.move_cursor(!backwards);
        let end = self.cursor;
        self.fields[self.focused]
            .value
            .replace_range(start.min(end)..start.max(end), "");
        self.cursor = start.min(end);
    }

    pub fn flood_rate_up(&mut self) {
        let step = match self.flood_rate {
            0..10 => 1,
            10..100 => 10,
            100..1000 => 100,
            _ => 1000,
        };
        self.flood_rate = (self.flood_rate + step).min(10_000);
    }

    pub fn flood_rate_down(&mut self) {
        let step = match self.flood_rate {
            0..=10 => 1,
            11..=100 => 10,
            101..=1000 => 100,
            _ => 1000,
        };
        self.flood_rate = self.flood_rate.saturating_sub(step).max(1);
    }

    pub fn flood_tick(&mut self) -> u32 {
        self.flood_tick_budget(u32::MAX)
    }

    pub fn flood_tick_budget(&mut self, budget: u32) -> u32 {
        if !self.flooding || self.editing || self.picker.is_some() {
            return 0;
        }
        self.flood_accum += f64::from(self.flood_rate) / 10.0;
        let count = (self.flood_accum.floor() as u32).min(budget);
        self.flood_accum -= f64::from(count);
        count
    }

    pub fn build_packet(&self, counter: u64) -> Result<Packet, String> {
        let value = |index: usize| self.fields[index].value.trim();
        let transport = self.transport().ok_or("Choose a protocol from the list")?;
        let src = value(F_SRC)
            .parse::<Ipv4Addr>()
            .map_err(|_| "Enter a valid source IPv4 address")?;
        let dst = value(F_DST)
            .parse::<Ipv4Addr>()
            .map_err(|_| "Enter a valid destination IPv4 address")?;
        let protocol = if self.has_custom_name() {
            if value(F_CUSTOM_NAME).is_empty() {
                return Err("Enter a name for the custom protocol".into());
            }
            value(F_CUSTOM_NAME).into()
        } else if let Some(layout) = &self.selected_layout {
            layout.name.clone()
        } else {
            value(F_PROTO).to_ascii_uppercase()
        };
        let (bytes, ports) = if transport == Transport::Arp {
            (wire::arp(src, dst), None)
        } else {
            let ttl = value(F_TTL)
                .parse::<u8>()
                .ok()
                .filter(|&ttl| ttl != 0)
                .ok_or("TTL must be between 1 and 255")?;
            let ports = transport
                .has_ports()
                .then(|| -> Result<_, String> {
                    Ok((
                        wire::port(value(F_SPORT), 49152, "Source port")?,
                        wire::port(value(F_DPORT), 9000, "Destination port")?,
                    ))
                })
                .transpose()?;
            let payload = match &self.selected_layout {
                Some(layout) => layout::encode(layout, &self.fields[FIRST_LAYOUT_FIELD..])?,
                None if self.text_payload => self.fields[F_PAYLOAD].value.as_bytes().to_vec(),
                None => wire::hex_decode(value(F_PAYLOAD))
                    .map_err(|error| format!("Payload: {error}"))?,
            };
            let bytes = wire::Ipv4Frame {
                src,
                dst,
                ttl,
                ports,
                transport,
                ip_flags: value(F_IP_FL),
                option: value(F_L4_FL),
                payload: &payload,
            }
            .encode()?;
            (bytes, ports)
        };

        let info = if value(F_INFO).is_empty() {
            format!("Crafted {protocol} {src} → {dst}")
        } else {
            value(F_INFO).into()
        };
        Ok(Packet {
            capture: None,
            no: counter,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64(),
            src: src.to_string(),
            dst: dst.to_string(),
            protocol,
            length: bytes.len() as u16,
            info,
            bytes,
            src_port: ports.map(|(source, _)| source),
            dst_port: ports.map(|(_, destination)| destination),
            vlan_id: None,
            vlan_pcp: None,
            vlan_dei: None,
            outer_vlan_id: None,
        })
    }
}
