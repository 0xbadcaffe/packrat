use super::*;

pub(crate) struct Correlation {
    pub path: String,
    pub rows: Vec<FieldRow>,
    pub cursor: usize,
    pub anchor: u64,
    layer: String,
    occurrence: usize,
}

pub(crate) struct FieldRow {
    pub no: u64,
    pub state: &'static str,
    pub value: Option<String>,
}

impl Correlation {
    fn new(fields: &[PacketField], index: usize, anchor: u64) -> Option<Self> {
        let field = fields.get(index)?;
        if field.path.starts_with("layer.") || field.path.starts_with("decoded.") {
            return None;
        }
        let occurrence = fields[..index]
            .iter()
            .filter(|other| other.path == field.path && other.layer == field.layer)
            .count();
        Some(Self {
            path: field.path.clone(),
            layer: field.layer.clone(),
            occurrence,
            rows: Vec::new(),
            cursor: 0,
            anchor,
        })
    }

    fn position(&self, fields: &[PacketField]) -> Option<usize> {
        fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.path == self.path && f.layer == self.layer)
            .nth(self.occurrence)
            .map(|(index, _)| index)
    }

    fn compare(&mut self, no: u64, baseline: &str, fields: Option<Vec<PacketField>>) {
        let value = fields
            .as_ref()
            .and_then(|list| self.position(list).map(|i| list[i].value.clone()));
        let state = match value.as_deref() {
            None if fields.is_none() => "unavailable",
            None => "absent",
            Some(_) if no == self.anchor => "reference",
            Some(v) if v == baseline => "same",
            Some(_) => "changed",
        };
        if no == self.anchor {
            self.cursor = self.rows.len();
        }
        self.rows.push(FieldRow { no, state, value });
    }
}

impl App {
    pub(crate) fn correlate_field(&mut self) {
        let Some(anchor) = self.active_investigation_packet().map(|p| p.no) else {
            return;
        };
        let fields = self.visible_packet_header_fields();
        let index = self.field_position();
        let Some(mut view) = Correlation::new(&fields, index, anchor) else {
            self.set_status("Select a built-in packet field to correlate");
            return;
        };
        let mut numbers = self.worklist.packet_nos();
        numbers.retain(|&no| self.dns_frame_origin(no) == self.dns_frame_origin(anchor));
        if numbers.len() < 2 || !numbers.contains(&anchor) {
            self.set_status("Pin at least two packets from the same capture");
            return;
        }
        numbers.sort_unstable();
        for no in numbers {
            view.compare(
                no,
                &fields[index].value,
                self.evidence_packet(no).map(packet_fields::extract_fields),
            );
        }
        self.correlation = Some(view);
    }

    pub(crate) fn follow_correlation(&mut self) {
        let Some(view) = &self.correlation else {
            return;
        };
        let row = &view.rows[view.cursor];
        if row.value.is_none() || self.evidence_packet(row.no).is_none() {
            self.set_status("No retained field in this frame");
            return;
        }
        let Some(index) = self
            .worklist
            .items
            .iter()
            .position(|item| *item == InvestigationItem::Packet(row.no))
        else {
            return;
        };
        let view = self.correlation.take().unwrap();
        self.worklist.active = Some(index);
        self.reset_header_focus();
        self.clear_header_search();
        self.collapsed_layers.remove(&view.layer);
        if let Some(position) = view.position(&self.visible_packet_header_fields()) {
            self.header_cursor = position;
            self.focus_field_bytes();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/correlation.rs"]
mod tests;
