use super::*;
use std::io::Write;
use std::process::{Command, Stdio};

impl App {
    pub fn inspection_copy_text(&self, raw: bool) -> Option<String> {
        let packet = self.inspected_packet()?;
        let byte_mode = if self.is_packet_preview() {
            self.packet_pane == PacketPane::Bytes
        } else {
            self.investigation_view == InvestigationView::Bytes
        };
        let at = self.byte_position();
        if byte_mode && !raw {
            return packet.bytes.get(at).map(|b| format!("{b:02x}"));
        }
        let selection = self.selected_bytes().filter(|r| r.len() > 1);
        let rows = self.visible_packet_header_fields();
        let field = rows
            .get(self.field_position())
            .filter(|f| !f.path.starts_with("layer."));
        if !raw {
            let field = field?;
            let mut value = String::new();
            for c in field.value.chars() {
                if c.is_control() {
                    value.extend(c.escape_default());
                } else {
                    value.push(c);
                }
            }
            return Some(value);
        }
        let bytes = if let Some(range) = selection {
            packet.bytes.get(range)?
        } else {
            let field = field?;
            let bytes = field.raw_bytes(packet)?;
            if bytes.is_empty() || (byte_mode && at.checked_sub(field.offset?)? >= bytes.len()) {
                return None;
            }
            bytes
        };
        let mut text = String::with_capacity(bytes.len() * 3);
        use std::fmt::Write as _;
        for byte in bytes {
            if !text.is_empty() {
                text.push(' ');
            }
            write!(text, "{byte:02x}").ok()?;
        }
        Some(text)
    }

    pub(crate) fn copy_inspection(&mut self, raw: bool) {
        let Some(text) = self.inspection_copy_text(raw) else {
            self.set_status("Select a value or a captured field first");
            return;
        };
        if write_clipboard(&text).is_ok() {
            self.set_status("Copied selection to clipboard");
        } else {
            self.set_status("Clipboard unavailable: check the desktop clipboard helper");
        }
    }
}

// Pass data on stdin only, never as shell syntax or process arguments.
fn write_clipboard(text: &str) -> std::io::Result<()> {
    let mut cmd = if cfg!(target_os = "macos") {
        Command::new("/usr/bin/pbcopy")
    } else if cfg!(windows) {
        Command::new("clip.exe")
    } else if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && std::path::Path::new("/usr/bin/wl-copy").exists()
    {
        Command::new("/usr/bin/wl-copy")
    } else {
        let mut cmd = Command::new("/usr/bin/xclip");
        cmd.args(["-selection", "clipboard", "-in"]);
        cmd
    };
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let result = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("clipboard stdin unavailable"))
        .and_then(|mut stdin| stdin.write_all(text.as_bytes()));
    if !child.wait()?.success() {
        return Err(std::io::Error::other("clipboard helper failed"));
    }
    result
}
