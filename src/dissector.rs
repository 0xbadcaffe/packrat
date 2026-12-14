/// Custom protocol dissectors loaded from TOML files.
///
/// Drop a .toml file in ~/.config/packrat/dissectors/ to teach packrat
/// how to decode a custom or proprietary protocol by port and field layout.
///
/// Example file (my_proto.toml):
/// ```toml
/// name       = "MyProto"
/// transport  = "tcp"   # "tcp" or "udp"
/// port       = 9999
///
/// [[fields]]
/// offset  = 0
/// length  = 2
/// name    = "Magic"
/// display = "hex"   # "hex", "dec", or "ascii"
///
/// [[fields]]
/// offset  = 2
/// length  = 1
/// name    = "Command"
/// display = "dec"
/// ```
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::net::packet::{FieldColor, Packet, TreeSection, make_field};

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct DissectorDef {
    pub name:      String,
    pub transport: String,
    pub port:      u16,
    #[serde(default)]
    pub fields:    Vec<FieldDef>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct FieldDef {
    pub offset:  usize,
    pub length:  usize,
    pub name:    String,
    #[serde(default = "default_display")]
    pub display: String,
}

fn default_display() -> String { "hex".to_string() }

/// Load all *.toml dissectors from `~/.config/packrat/dissectors/`.
/// Returns an empty Vec (not an error) if the directory does not exist.
pub fn load() -> Vec<DissectorDef> {
    let dir = match dissector_dir() {
        Some(d) => d,
        None => return Vec::new(),
    };
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut layouts: Vec<DissectorDef> = entries
        .flatten()
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("toml"))
        .filter_map(|e| fs::read_to_string(e.path()).ok())
        .filter_map(|text| toml::from_str::<DissectorDef>(&text).ok())
        .collect();
    layouts.sort_by(|left, right| {
        (&left.name, &left.transport, left.port).cmp(&(&right.name, &right.transport, right.port))
    });
    layouts
}

pub(crate) fn dissector_dir() -> Option<PathBuf> {
    dirs_next::config_dir().map(|d| d.join("packrat").join("dissectors"))
}

/// Match loaded dissectors against `pkt` and append custom tree sections.
pub fn apply(dissectors: &[DissectorDef], pkt: &Packet, sections: &mut Vec<TreeSection>) {
    for def in dissectors {
        if pkt.src_port != Some(def.port) && pkt.dst_port != Some(def.port) {
            continue;
        }
        let payload = if def.transport.eq_ignore_ascii_case("udp") {
            crate::analysis::dns_transactions::udp_payload(pkt).map(|(_, _, payload)| payload)
        } else if def.transport.eq_ignore_ascii_case("tcp") {
            crate::analysis::stream::tcp_segment_payload(pkt).map(|(_, payload)| payload)
        } else {
            None
        };
        let Some(payload) = payload else { continue };
        let fields = def.fields.iter().map(|fd| {
            let end = fd.offset.saturating_add(fd.length);
            let value = if let Some(bytes) = payload.get(fd.offset..end) {
                format_bytes(bytes, &fd.display)
            } else {
                format!("(out of range: payload {} bytes)", payload.len())
            };
            make_field(&format!("{}:", fd.name), &value, FieldColor::Cyan)
        }).collect();

        sections.push(TreeSection {
            title: format!("{} (dissector · port {})", def.name, def.port),
            expanded: true,
            fields,
        });
    }
}

fn format_bytes(bytes: &[u8], display: &str) -> String {
    match display {
        "dec" => match bytes.len() {
            1 => bytes[0].to_string(),
            2 => u16::from_be_bytes([bytes[0], bytes[1]]).to_string(),
            4 => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).to_string(),
            _ => bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(" "),
        },
        "ascii" => String::from_utf8_lossy(bytes)
            .chars()
            .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '.' })
            .collect(),
        _ => bytes.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" "),
    }
}
