use super::*;

impl App {
    pub fn sync_byte_field(&mut self) {
        let at = self.byte_position();
        let covers = |field: &PacketField| {
            field
                .offset
                .zip(field.length)
                .is_some_and(|(start, len)| at >= start && at - start < len)
        };
        let fields = self.packet_header_fields();
        let Some(field) = fields.iter().filter(|f| covers(f)).min_by_key(|f| f.length) else {
            return;
        };
        self.collapsed_layers.remove(&field.layer);
        let matches = |f: &PacketField| f.path == field.path && f.offset == field.offset;
        let mut index = self.visible_packet_header_fields().iter().position(matches);
        if index.is_none() && !self.field_query().is_empty() {
            self.clear_header_search();
            index = self.visible_packet_header_fields().iter().position(matches);
        }
        if let Some(index) = index {
            self.set_field_position(index);
        }
    }

    pub fn focus_field_bytes(&mut self) {
        if let Some(offset) = self
            .visible_packet_header_fields()
            .get(self.field_position())
            .and_then(|f| f.offset)
        {
            self.set_byte_position(offset);
        }
    }

    pub fn layer_collapsed(&self, name: &str) -> bool {
        self.collapsed_layers.contains(name)
    }

    pub(super) fn protocol_tree(&self, fields: Vec<PacketField>) -> Vec<PacketField> {
        let mut rows = Vec::with_capacity(fields.len() + 8);
        let mut previous = String::new();
        for field in fields {
            if field.layer != previous {
                previous.clone_from(&field.layer);
                rows.push(PacketField {
                    path: format!("layer.{}", field.layer),
                    label: field.layer.clone(),
                    layer: field.layer.clone(),
                    value: String::new(),
                    offset: None,
                    length: None,
                });
            }
            if !self.layer_collapsed(&field.layer) {
                rows.push(field);
            }
        }
        rows
    }

    pub fn branch_key(&mut self, right: bool) {
        let rows = self.visible_packet_header_fields();
        let at = self.field_position();
        let Some(row) = rows.get(at) else { return };
        if !self.field_query().is_empty() {
            if right {
                self.jump_selected_header_to_bytes();
            } else {
                self.clear_header_search();
            }
        } else if row.path.starts_with("layer.") {
            if right {
                self.collapsed_layers.remove(&row.layer);
                self.set_field_position(at + 1);
            } else {
                self.collapsed_layers.insert(row.layer.clone());
            }
        } else if right {
            self.jump_selected_header_to_bytes();
        } else if let Some(parent) = rows[..at]
            .iter()
            .rposition(|f| f.path.starts_with("layer."))
        {
            self.set_field_position(parent);
        }
    }

    pub fn step_inspected_packet(&mut self, next: bool) {
        let query = self.field_query().to_owned();
        let old = self.visible_packet_header_fields();
        let previous = old.get(self.field_position());
        let old_byte = self.byte_position();
        if self.is_packet_preview() {
            if next {
                self.move_down();
            } else {
                self.move_up();
            }
            self.edit_field_query(|text| *text = query);
        } else if next {
            self.worklist_next_packet();
        } else {
            self.worklist_prev_packet();
        }
        let rows = self.visible_packet_header_fields();
        let index = rows
            .iter()
            .position(|field| previous.is_some_and(|f| f.path == field.path));
        self.set_field_position(index.unwrap_or(0));
        let offset = index.and_then(|i| {
            let old_field = previous?;
            let delta = old_byte.checked_sub(old_field.offset?)?;
            (delta < old_field.length? && delta < rows[i].length?)
                .then_some(rows[i].offset? + delta)
        });
        self.set_byte_position(offset.unwrap_or(old_byte));
    }
}
