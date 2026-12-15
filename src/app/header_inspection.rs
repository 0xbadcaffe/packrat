use super::*;
mod copy;
mod find;
mod tree;
pub(crate) use find::PacketFind;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum PacketPane {
    #[default]
    List,
    Fields,
    Bytes,
}

#[derive(Default)]
pub(super) struct PacketPreview {
    frame: Option<u64>,
    field: usize,
    byte: usize,
    search: String,
    searching: bool,
}

impl App {
    fn is_packet_preview(&self) -> bool {
        self.active_tab == Tab::Packets
    }

    pub(crate) fn inspected_packet(&self) -> Option<&Packet> {
        if self.is_packet_preview() {
            self.selected_packet()
        } else {
            self.active_investigation_packet()
        }
    }

    fn current_preview(&self) -> Option<&PacketPreview> {
        (self.selected_packet().map(|packet| packet.no) == self.packet_preview.frame)
            .then_some(&self.packet_preview)
    }

    fn prepare_preview(&mut self) {
        let frame = self.selected_packet().map(|packet| packet.no);
        if self.packet_preview.frame != frame {
            self.packet_preview = PacketPreview {
                frame,
                ..PacketPreview::default()
            };
        }
    }

    pub fn field_position(&self) -> usize {
        if self.is_packet_preview() {
            self.current_preview().map_or(0, |preview| preview.field)
        } else {
            self.header_cursor
        }
    }

    pub fn byte_position(&self) -> usize {
        if self.is_packet_preview() {
            self.current_preview().map_or(0, |preview| preview.byte)
        } else {
            self.byte_cursor
        }
    }

    pub fn field_query(&self) -> &str {
        if self.is_packet_preview() {
            self.current_preview().map_or("", |preview| &preview.search)
        } else {
            &self.header_search
        }
    }

    pub fn field_search_active(&self) -> bool {
        if self.is_packet_preview() {
            self.current_preview()
                .is_some_and(|preview| preview.searching)
        } else {
            self.header_searching
        }
    }

    pub fn reset_packet_preview(&mut self) {
        self.byte_anchor = None;
        self.packet_find = Default::default();
        self.packet_preview = PacketPreview::default();
        self.packet_pane = PacketPane::List;
    }

    fn set_field_position(&mut self, position: usize) {
        if self.is_packet_preview() {
            self.prepare_preview();
            self.packet_preview.field = position;
        } else {
            self.header_cursor = position;
        }
    }

    fn set_byte_position(&mut self, position: usize) {
        self.byte_anchor = None;
        let last = self
            .inspected_packet()
            .map_or(0, |packet| packet.bytes.len().saturating_sub(1));
        if self.is_packet_preview() {
            self.prepare_preview();
            self.packet_preview.byte = position.min(last);
        } else {
            self.byte_cursor = position.min(last);
        }
    }

    fn edit_field_query(&mut self, edit: impl FnOnce(&mut String)) {
        if self.is_packet_preview() {
            self.prepare_preview();
            edit(&mut self.packet_preview.search);
        } else {
            edit(&mut self.header_search);
        }
        self.set_field_position(0);
    }

    pub fn packet_header_fields(&self) -> Vec<PacketField> {
        let Some(packet) = self.inspected_packet() else {
            return Vec::new();
        };
        let mut fields = packet_fields::extract_fields(packet);
        if packet
            .capture
            .as_ref()
            .is_none_or(|capture| capture.link_type == 1)
        {
            let sections = if self.selected_iface == "simulated" {
                self.dissect_packet(packet)
            } else {
                let mut sections = Vec::new();
                self.append_custom_dissections(packet, &mut sections);
                sections
            };
            fields.extend(sections.into_iter().flat_map(|section| {
                section.fields.into_iter().map(move |field| PacketField {
                    layer: section.title.clone(),
                    path: format!(
                        "decoded.{}",
                        field.key.to_ascii_lowercase().replace(' ', "_")
                    ),
                    label: field.key,
                    value: field.val,
                    offset: None,
                    length: None,
                })
            }));
        }
        fields
    }

    pub fn visible_packet_header_fields(&self) -> Vec<PacketField> {
        let fields = self.packet_header_fields();
        let query = self.field_query().trim();
        if query.is_empty() {
            self.protocol_tree(fields)
        } else {
            packet_fields::filter_fields(&fields, query)
        }
    }

    pub fn header_cursor_down(&mut self) {
        self.move_header_cursor(true, 1);
    }

    pub fn header_cursor_up(&mut self) {
        self.move_header_cursor(false, 1);
    }

    pub fn move_header_cursor(&mut self, forward: bool, count: usize) {
        let position = self.field_position();
        let next = if forward {
            position.saturating_add(count)
        } else {
            position.saturating_sub(count)
        };
        self.set_field_position(
            next.min(self.visible_packet_header_fields().len().saturating_sub(1)),
        );
    }

    pub fn header_cursor_home(&mut self) {
        self.set_field_position(0);
    }

    pub fn header_cursor_end(&mut self) {
        self.set_field_position(self.visible_packet_header_fields().len().saturating_sub(1));
    }

    pub fn start_header_search(&mut self) {
        if self.is_packet_preview() {
            self.prepare_preview();
            self.packet_preview.searching = true;
        } else {
            self.header_searching = true;
        }
        self.header_cursor_home();
    }

    pub fn close_header_search(&mut self) {
        if self.is_packet_preview() {
            self.packet_preview.searching = false;
        } else {
            self.header_searching = false;
        }
    }

    pub fn update_header_search(&mut self, c: char) {
        self.edit_field_query(|query| {
            if query.len() < 256 {
                query.push(c);
            }
        });
    }

    pub fn pop_header_search(&mut self) {
        self.edit_field_query(|query| {
            query.pop();
        });
    }

    pub fn clear_header_search(&mut self) {
        self.edit_field_query(String::clear);
    }

    pub fn apply_selected_header_filter(&mut self) {
        let fields = self.visible_packet_header_fields();
        let Some(field) = fields.get(self.field_position()).or_else(|| fields.first()) else {
            self.set_status("No packet header field selected");
            return;
        };
        let Some(expr) = packet_fields::filter_expression(field) else {
            self.set_status(format!("No display filter mapping for {}", field.path));
            return;
        };
        let frame = self.inspected_packet().map(|p| p.no);
        self.filter.input = expr.clone();
        self.filter.flow = None;
        self.filter.active = false;
        self.rebuild_filtered();
        self.selected = self
            .filtered
            .iter()
            .position(|index| {
                self.retained_packet_at(*index)
                    .is_some_and(|packet| Some(packet.no) == frame)
            })
            .or_else(|| (!self.filtered.is_empty()).then_some(0));
        self.packet_pane = PacketPane::List;
        self.navigate_to(Tab::Packets);
        self.set_status(format!("Filter applied: {expr}"));
    }

    pub fn jump_selected_header_to_bytes(&mut self) {
        let fields = self.visible_packet_header_fields();
        let Some(field) = fields.get(self.field_position()).or_else(|| fields.first()) else {
            self.set_status("No packet header field selected");
            return;
        };
        let Some(offset) = field.offset else {
            self.set_status(format!(
                "{} is derived metadata and has no byte offset",
                field.path
            ));
            return;
        };
        if self
            .inspected_packet()
            .is_none_or(|packet| offset >= packet.bytes.len())
        {
            self.set_status("Field has no retained bytes");
            return;
        }
        self.set_byte_position(offset);
        if self.is_packet_preview() {
            self.packet_pane = PacketPane::Bytes;
        } else {
            self.investigation_view = InvestigationView::Bytes;
        }
    }

    pub fn byte_cursor_left(&mut self) {
        self.set_byte_position(self.byte_position().saturating_sub(1));
    }

    pub fn byte_cursor_right(&mut self) {
        self.set_byte_position(self.byte_position().saturating_add(1));
    }

    pub fn byte_cursor_up(&mut self) {
        self.move_byte_rows(false, 1);
    }

    pub fn byte_cursor_down(&mut self) {
        self.move_byte_rows(true, 1);
    }

    pub fn move_byte_rows(&mut self, forward: bool, count: usize) {
        let position = self.byte_position();
        let delta = self.byte_row_width.get().saturating_mul(count);
        self.set_byte_position(if forward {
            position.saturating_add(delta)
        } else {
            position.saturating_sub(delta)
        });
    }

    pub fn byte_cursor_home(&mut self) {
        self.set_byte_position(0);
    }

    pub fn byte_cursor_end(&mut self) {
        self.set_byte_position(usize::MAX);
    }

    pub(super) fn reset_header_focus(&mut self) {
        self.correlation = None;
        self.byte_anchor = None;
        self.header_cursor = 0;
        self.byte_cursor = 0;
        self.header_searching = false;
    }
}

impl App {
    pub(crate) fn inspecting_bytes(&self) -> bool {
        (self.active_tab == Tab::Packets && self.packet_pane == PacketPane::Bytes)
            || (self.active_tab == Tab::Investigate
                && self.investigation_view == InvestigationView::Bytes)
    }

    pub fn selected_bytes(&self) -> Option<std::ops::Range<usize>> {
        let pkt = self.inspected_packet()?;
        let cursor = self.byte_position();
        if !self.inspecting_bytes() || cursor >= pkt.bytes.len() {
            return None;
        }
        let anchor = self
            .byte_anchor
            .filter(|&(tab, no, start)| {
                tab == self.active_tab && no == pkt.no && start < pkt.bytes.len()
            })
            .map_or(cursor, |(_, _, start)| start);
        Some(anchor.min(cursor)..anchor.max(cursor) + 1)
    }
}
