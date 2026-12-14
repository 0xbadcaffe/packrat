use super::*;
use crate::analysis::byte_lab::{bit_lines, interpret};
use crossterm::event::KeyCode;
mod export;
mod layout;
mod notes;

pub(crate) struct Lab {
    pub packet: Packet,
    pub input: Option<String>,
    pub editing: char,
    pub frame: u64,
    pub scope: Option<String>,
    pub range: std::ops::Range<usize>,
    pub data: Vec<u8>,
    pub bit: Option<usize>,
    pub lines: Vec<String>,
    pub scroll: usize,
    pub title: String,
}

impl Lab {
    pub fn show(&mut self, title: &str, lines: Vec<String>) {
        self.title = title.into();
        self.lines = lines;
        self.scroll = 0;
        self.bit = None;
    }

    fn move_by(&mut self, delta: isize) {
        if let Some(at) = self.bit {
            let at = at.saturating_add_signed(delta).min(self.data.len() * 8 - 1);
            self.bit = Some(at);
            self.lines = bit_lines(&self.data, at);
        } else {
            self.scroll = self
                .scroll
                .saturating_add_signed(delta)
                .min(self.lines.len().saturating_sub(1));
        }
    }
}

impl App {
    pub(crate) fn open_byte_lab(&mut self) {
        let Some(range) = self.selected_bytes() else {
            self.set_status("No captured bytes");
            return;
        };
        let Some(packet) = self.inspected_packet() else {
            return;
        };
        let data = packet.bytes[range.clone()].to_vec();
        self.byte_lab = Some(Lab {
            packet: packet.clone(),
            input: None,
            editing: ' ',
            frame: packet.no,
            scope: self
                .saved_packet_capture(packet.no)
                .or_else(|| {
                    (packet.no > self.restored_project_max_frame)
                        .then_some(self.capture_id.as_deref())
                        .flatten()
                })
                .map(str::to_owned),
            range,
            lines: interpret(&data),
            data,
            bit: None,
            scroll: 0,
            title: "Interpret".into(),
        });
    }

    pub(crate) fn lab_key(&mut self, code: KeyCode) {
        let Some(mut lab) = self.byte_lab.take() else {
            return;
        };
        if let Some(input) = &mut lab.input {
            match code {
                KeyCode::Esc => lab.input = None,
                KeyCode::Enter => {
                    let text = lab.input.take().unwrap_or_default();
                    if lab.editing == 'l' {
                        let result = self
                            .edit_layout(&lab, text.trim())
                            .unwrap_or_else(|err| vec![err]);
                        lab.show("Layout draft", result);
                    } else {
                        self.save_lab_note(&mut lab, text.trim());
                    }
                }
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) if !c.is_control() && input.len() < 240 => input.push(c),
                _ => {}
            }
            self.byte_lab = Some(lab);
            return;
        }
        match code {
            KeyCode::Char('x') => {
                let message = self
                    .write_range(&lab, std::path::Path::new("."))
                    .map(|path| format!("Saved {}", path.display()))
                    .unwrap_or_else(|e| e.to_string());
                lab.show("Evidence export", vec![message]);
            }
            KeyCode::Char('l') => {
                lab.editing = 'l';
                lab.input = Some(String::new());
                lab.show(
                    "Layout | payload-relative",
                    vec!["port hex|ascii|dec name  /  - name  /  reset".into()],
                );
            }
            KeyCode::Char('s') => {
                let result = self.save_layout().unwrap_or_else(|err| err);
                lab.show("Save layout", vec![result]);
            }
            KeyCode::Char('a') => {
                lab.editing = 'a';
                lab.input = Some(String::new());
                lab.show("Annotate", vec!["Name: note".into()]);
            }
            KeyCode::Char('n') => self.lab_notes(&mut lab),
            KeyCode::Char('k') => self.bookmark(&mut lab),
            KeyCode::Char('w') => self.show_watches(&mut lab),
            KeyCode::Esc | KeyCode::Char('q') => return,
            KeyCode::Char('i') => lab.show("Interpret", interpret(&lab.data)),
            KeyCode::Char('h') => {
                let mut frames = self.worklist.packet_nos();
                frames.sort_unstable();
                let samples: Vec<_> = frames
                    .into_iter()
                    .filter_map(|no| {
                        let packet = self.worklist.retained_packet(no)?;
                        let range = packet_fields::payload_range(packet)?;
                        (!range.is_empty()).then(|| &packet.bytes[range])
                    })
                    .take(64)
                    .collect();
                lab.show(
                    "Hypotheses | first 128 common bytes",
                    crate::analysis::byte_lab::hypotheses(&samples),
                );
            }
            KeyCode::Char('e') => {
                lab.show("Entropy", crate::analysis::byte_lab::entropy(&lab.data))
            }
            KeyCode::Char('r') => {
                let peers: Vec<_> = self
                    .worklist
                    .packet_nos()
                    .into_iter()
                    .filter(|no| *no != lab.frame)
                    .filter_map(|no| {
                        Some((no, self.worklist.retained_packet(no)?.bytes.as_slice()))
                    })
                    .collect();
                lab.show(
                    "Patterns",
                    crate::analysis::byte_lab::patterns(&lab.data, &peers),
                );
            }
            KeyCode::Char('b') => {
                lab.show("Bits", bit_lines(&lab.data, 0));
                lab.bit = Some(0);
            }
            KeyCode::Left => lab.move_by(-1),
            KeyCode::Right => lab.move_by(1),
            KeyCode::Up => lab.move_by(if lab.bit.is_some() { -8 } else { -1 }),
            KeyCode::Down => lab.move_by(if lab.bit.is_some() { 8 } else { 1 }),
            KeyCode::PageUp => lab.move_by(-8),
            KeyCode::PageDown => lab.move_by(8),
            KeyCode::Home => lab.move_by(isize::MIN),
            KeyCode::End => lab.move_by(isize::MAX),
            _ => {}
        }
        self.byte_lab = Some(lab);
    }
}
