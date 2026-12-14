use super::*;

#[derive(Default)]
pub(crate) struct PacketFind {
    pub open: bool,
    pub jump: bool,
    pub input: String,
    needle: Option<regex::bytes::Regex>,
    payload: bool,
}

fn parse(input: &str) -> Option<regex::bytes::Regex> {
    let pattern = if let Some(pattern) = input.strip_prefix("re:") {
        pattern.to_owned()
    } else if let Some(hex) = input.strip_prefix("hex:") {
        let digits: Vec<_> = hex
            .bytes()
            .filter(|c| !c.is_ascii_whitespace() && *c != b':')
            .collect();
        if digits.is_empty() || digits.len() % 2 != 0 {
            return None;
        }
        let mut pattern = String::new();
        for pair in digits.chunks_exact(2) {
            if pair == b"??" {
                pattern.push('.');
            } else if pair.iter().all(u8::is_ascii_hexdigit) {
                pattern.push_str("\\x");
                pattern.push_str(std::str::from_utf8(pair).ok()?);
            } else {
                return None;
            }
        }
        pattern
    } else {
        let text = input.strip_prefix("text:").unwrap_or(input);
        text.as_bytes()
            .iter()
            .map(|b| format!("\\x{b:02x}"))
            .collect()
    };
    let re = regex::bytes::RegexBuilder::new(&pattern)
        .unicode(false)
        .dot_matches_new_line(true)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .ok()?;
    (!re.is_match(b"")).then_some(re)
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
                let input = self.packet_find.input.as_str();
                let payload = input.strip_prefix("payload:");
                let Some(needle) = parse(payload.unwrap_or(input)) else {
                    self.set_status(
                        "Enter text, complete hex pairs (?? wildcard), or a nonempty re: pattern",
                    );
                    return;
                };
                self.packet_find.payload = payload.is_some();
                self.packet_find.needle = Some(needle);
            }
        }
        let needle = &self.packet_find.needle;
        if number.is_none() && needle.is_none() {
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
                let Some(re) = needle.as_ref() else { return };
                let range = if self.packet_find.payload {
                    let Some(range) = packet_fields::payload_range(packet) else {
                        continue;
                    };
                    range
                } else {
                    0..packet.bytes.len()
                };
                let data = &packet.bytes[range.clone()];
                let limited = repeat && step == 0;
                let mut from = if limited && !backwards {
                    cursor.saturating_add(1).saturating_sub(range.start)
                } else {
                    0
                };
                let mut hit = None;
                while from < data.len() {
                    let Some(m) = re.find_at(data, from) else {
                        break;
                    };
                    let start = range.start + m.start();
                    if backwards && limited && start >= cursor {
                        break;
                    }
                    from = m.start() + 1;
                    if m.is_empty() {
                        continue;
                    }
                    hit = Some(start..range.start + m.end());
                    if !backwards {
                        break;
                    }
                }
                let Some(hit) = hit else { continue };
                Some(hit)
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
            self.set_byte_position(offset.as_ref().map_or(0, |hit| hit.start));
            if offset.is_some() {
                self.sync_byte_field();
            }
            self.byte_anchor = offset.map(|hit| (self.active_tab, no, hit.end - 1));
            self.set_status(format!("Frame #{no}"));
            return;
        }
        self.set_status("No match in the current packet list");
    }
}
