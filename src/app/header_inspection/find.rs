use super::*;

#[derive(Default)]
pub(crate) struct PacketFind {
    pub open: bool,
    pub jump: bool,
    pub input: String,
    needle: Vec<u8>,
}

fn parse(input: &str) -> Option<Vec<u8>> {
    if let Some(hex) = input.strip_prefix("hex:") {
        let digits: Vec<_> = hex
            .bytes()
            .filter(|c| !c.is_ascii_whitespace() && *c != b':')
            .collect();
        if digits.is_empty() || digits.len() % 2 != 0 {
            return None;
        }
        digits
            .chunks_exact(2)
            .map(|pair| {
                let hi = char::from(pair[0]).to_digit(16)?;
                let lo = char::from(pair[1]).to_digit(16)?;
                Some((hi * 16 + lo) as u8)
            })
            .collect()
    } else {
        let text = input.strip_prefix("text:").unwrap_or(input);
        (!text.is_empty()).then(|| text.as_bytes().to_vec())
    }
}

impl App {
    fn search_frame(&self, index: usize) -> Option<&Packet> {
        if self.is_packet_preview() {
            self.retained_packet_at(*self.filtered.get(index)?)
        } else if let InvestigationItem::Packet(no) = self.worklist.items.get(index)? {
            self.packet_by_no(*no)
        } else {
            None
        }
    }

    pub(crate) fn find_frame(&mut self, repeat: bool, backwards: bool) {
        let mut number = None;
        if !repeat {
            if self.packet_find.jump {
                number = self.packet_find.input.trim().parse::<u64>().ok();
                if number.is_none() {
                    self.set_status("Enter a frame number");
                    return;
                }
            } else {
                let Some(needle) = parse(&self.packet_find.input) else {
                    self.set_status("Enter text or complete hex byte pairs");
                    return;
                };
                self.packet_find.needle = needle;
            }
        }
        let needle = &self.packet_find.needle;
        if number.is_none() && needle.is_empty() {
            self.set_status("Use Ctrl+F to find text or hex first");
            return;
        }
        let (len, current) = if self.is_packet_preview() {
            (self.filtered.len(), self.selected)
        } else {
            (self.worklist.items.len(), self.worklist.active)
        };
        let start = current.unwrap_or(0).min(len.saturating_sub(1));
        let cursor = self.byte_position();
        // The last iteration wraps to the starting frame, including earlier matches.
        for step in 0..=len {
            if len == 0 {
                break;
            }
            let index = if backwards {
                (start + len - step) % len
            } else {
                (start + step) % len
            };
            let Some(packet) = self.search_frame(index) else {
                continue;
            };
            let offset = if let Some(no) = number {
                if packet.no != no {
                    continue;
                }
                None
            } else {
                let mut windows = packet.bytes.windows(needle.len());
                let position = if backwards {
                    let count = if repeat && step == 0 {
                        cursor.min(windows.len())
                    } else {
                        windows.len()
                    };
                    windows.by_ref().take(count).rposition(|w| w == needle)
                } else {
                    let skip = if repeat && step == 0 {
                        cursor.saturating_add(1).min(windows.len())
                    } else {
                        0
                    };
                    windows
                        .skip(skip)
                        .position(|w| w == needle)
                        .map(|i| i + skip)
                };
                let Some(position) = position else { continue };
                Some(position)
            };
            let no = packet.no;
            if self.is_packet_preview() {
                self.selected = Some(index);
                self.packet_pane = if offset.is_some() {
                    PacketPane::Bytes
                } else {
                    PacketPane::Fields
                };
            } else {
                self.worklist.active = Some(index);
                self.investigation_view = if offset.is_some() {
                    InvestigationView::Bytes
                } else {
                    InvestigationView::Decode
                };
                self.investigation_scroll = 0;
            }
            self.packet_find.open = false;
            self.clear_header_search();
            self.set_byte_position(offset.unwrap_or(0));
            if offset.is_some() {
                self.sync_byte_field();
            }
            self.set_status(format!("Frame #{no}"));
            return;
        }
        self.set_status("No match in the current packet list");
    }
}
