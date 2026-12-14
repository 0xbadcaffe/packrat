use super::*;
use crate::model::evidence::{EvidenceRef, PacketRef};
use crate::model::project::packet_bytes_sha256;

impl Lab {
    pub(super) fn field_at_cursor(&self) -> Option<PacketField> {
        packet_fields::extract_fields(&self.packet)
            .into_iter()
            .filter(|field| {
                field.offset.zip(field.length).is_some_and(|(at, len)| {
                    at <= self.range.start && self.range.end <= at.saturating_add(len)
                })
            })
            .min_by_key(|field| field.length)
    }

    pub(super) fn range_notes<'a>(
        &self,
        notebook: &'a Notebook,
    ) -> Vec<&'a crate::analysis::notebook::Note> {
        let hash = format!("sha256:{}", packet_bytes_sha256(&self.packet));
        notebook
            .for_evidence(&EvidenceRef::Packet(PacketRef(self.frame)))
            .into_iter()
            .filter(|note| note.tags.contains(&hash))
            .collect()
    }
}

impl App {
    pub(super) fn save_lab_note(&mut self, lab: &mut Lab, text: &str) {
        if text.is_empty() {
            lab.show("Annotation", vec!["Empty note discarded".into()]);
            return;
        }
        let range = format!("bytes:{}..{}", lab.range.start, lab.range.end);
        let id = self.notebook.add(
            format!("#{} {range} {text}", lab.frame),
            Some(EvidenceRef::Packet(PacketRef(lab.frame))),
        );
        self.notebook.add_tag(id, range);
        self.notebook
            .add_tag(id, format!("sha256:{}", packet_bytes_sha256(&lab.packet)));
        self.project_dirty = true;
        self.lab_notes(lab);
    }

    pub(super) fn lab_notes(&self, lab: &mut Lab) {
        let mut lines: Vec<_> = lab
            .range_notes(&self.notebook)
            .into_iter()
            .map(|note| note.text.clone())
            .collect();
        if lines.is_empty() {
            lines.push("No range notes on this frame".into());
        }
        lab.show("Frame annotations | end exclusive", lines);
    }

    pub(super) fn bookmark(&mut self, lab: &mut Lab) {
        let Some(field) = lab.field_at_cursor() else {
            lab.show(
                "Field watch",
                vec!["Select bytes inside one decoded field".into()],
            );
            return;
        };
        let tag = format!("watch:{}", field.path);
        let existing = self
            .notebook
            .all()
            .iter()
            .find(|n| n.tags.contains(&tag))
            .map(|n| n.id);
        if let Some(id) = existing {
            self.notebook.delete(id);
        } else {
            let id = self
                .notebook
                .add(format!("Field watch: {}", field.path), None);
            self.notebook.add_tag(id, tag);
        }
        self.project_dirty = true;
        self.show_watches(lab);
    }

    pub(super) fn show_watches(&self, lab: &mut Lab) {
        let paths: Vec<_> = self
            .notebook
            .all()
            .iter()
            .flat_map(|n| &n.tags)
            .filter_map(|tag| tag.strip_prefix("watch:"))
            .take(32)
            .collect();
        let mut lines = Vec::new();
        if paths.is_empty() {
            lines.push("No fields bookmarked".into());
        } else {
            let peers = self.worklist.packet_nos();
            for packet in std::iter::once(&lab.packet)
                .chain(
                    peers
                        .iter()
                        .filter(|&&no| no != lab.frame)
                        .filter_map(|&no| self.worklist.retained_packet(no)),
                )
                .take(128)
            {
                let fields = packet_fields::extract_fields(packet);
                for &path in &paths {
                    let value = fields
                        .iter()
                        .find(|f| f.path == path)
                        .map_or("-", |f| f.value.as_str());
                    lines.push(format!("#{} {path} = {value}", packet.no));
                }
            }
        }
        lab.show("Watches | current + pinned (128 frames, 32 fields)", lines);
    }
}
