use super::*;
use crate::dissector::{DissectorDef, FieldDef};
use std::io::Write;

impl App {
    pub(super) fn edit_layout(&mut self, lab: &Lab, text: &str) -> Result<Vec<String>, String> {
        if text == "reset" {
            self.draft_layout = None;
            return Ok(vec!["Draft cleared".into()]);
        }
        if let Some(name) = text.strip_prefix("- ") {
            let draft = self.draft_layout.as_mut().ok_or("No draft")?;
            draft.fields.retain(|field| field.name != name);
        } else {
            let mut parts = text.split_whitespace();
            let port = parts
                .next()
                .and_then(|v| v.parse::<u16>().ok())
                .ok_or("Enter port, format, name")?;
            let display = parts
                .next()
                .filter(|v| matches!(*v, "hex" | "ascii" | "dec"))
                .ok_or("Use hex, ascii or dec")?;
            let name = parts.collect::<Vec<_>>().join(" ");
            if name.is_empty() || name.len() > 64 || lab.range.len() > 256 {
                return Err("Use a 1-64 byte name and select at most 256 bytes".into());
            }
            let packet = &lab.packet;
            let transport = if crate::analysis::stream::tcp_segment_payload(packet).is_some() {
                "tcp"
            } else if crate::analysis::dns_transactions::udp_payload(packet).is_some() {
                "udp"
            } else {
                return Err("Select a decoded TCP or UDP payload".into());
            };
            let payload =
                packet_fields::payload_range(packet).ok_or("Missing transport payload")?;
            if lab.range.start < payload.start || lab.range.end > payload.end {
                return Err("Select only transport payload bytes".into());
            }
            if packet.src_port != Some(port) && packet.dst_port != Some(port) {
                return Err("Use a port from this packet".into());
            }
            let draft = self.draft_layout.get_or_insert_with(|| DissectorDef {
                name: format!("Custom {transport}/{port}"),
                transport: transport.into(),
                port,
                fields: Vec::new(),
            });
            if draft.port != port || draft.transport != transport {
                return Err("Save or reset the current draft first".into());
            }
            let field = FieldDef {
                offset: lab.range.start - payload.start,
                length: lab.range.len(),
                name,
                display: display.into(),
            };
            if let Some(existing) = draft.fields.iter_mut().find(|f| f.name == field.name) {
                *existing = field;
            } else if draft.fields.len() < 64 {
                draft.fields.push(field);
            } else {
                return Err("Draft limit: 64 fields".into());
            }
            draft.fields.sort_by_key(|f| f.offset);
        }
        let draft = self.draft_layout.as_ref().ok_or("No draft")?;
        let mut result = vec![format!(
            "{} | s saves TOML; same name replaces a field",
            draft.name
        )];
        for field in &draft.fields {
            result.push(format!(
                "+{} / {} B  {}  {}",
                field.offset, field.length, field.display, field.name
            ));
        }
        Ok(result)
    }

    pub(super) fn save_layout(&mut self) -> Result<String, String> {
        let draft = self
            .draft_layout
            .as_ref()
            .filter(|d| !d.fields.is_empty())
            .ok_or("No fields to save")?;
        let dir = crate::dissector::dissector_dir().ok_or("No config directory")?;
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let text = toml::to_string_pretty(draft).map_err(|e| e.to_string())?;
        let mut file = tempfile::Builder::new()
            .prefix("layout-")
            .suffix(".toml")
            .tempfile_in(dir)
            .map_err(|e| e.to_string())?;
        file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        file.as_file().sync_all().map_err(|e| e.to_string())?;
        let (_, path) = file.keep().map_err(|e| e.to_string())?;
        self.dissectors.push(draft.clone());
        self.draft_layout = None;
        Ok(format!("Loaded {}", path.display()))
    }
}
