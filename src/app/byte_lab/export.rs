use super::*;
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
};

impl App {
    pub fn export_byte_selection(&self, directory: &Path) -> io::Result<PathBuf> {
        let lab = self
            .byte_lab
            .as_ref()
            .ok_or_else(|| io::Error::other("Open byte analysis first"))?;
        self.write_range(lab, directory)
    }

    pub(super) fn write_range(&self, lab: &Lab, directory: &Path) -> io::Result<PathBuf> {
        let selected = &lab.range;
        let notes: Vec<_> = lab.range_notes(&self.notebook).into_iter().filter(|note| {
            note.tags.iter().any(|tag| {
                let Some((left, right)) = tag.strip_prefix("bytes:").and_then(|s| s.split_once("..")) else {return false};
                matches!((left.parse::<usize>(), right.parse::<usize>()), (Ok(start), Ok(end)) if start < selected.end && selected.start < end)
            })
        }).collect();
        let fields: Vec<_> = packet_fields::extract_fields(&lab.packet)
            .into_iter()
            .filter_map(|f| {
                let start = f.offset?;
                let end = start.checked_add(f.length?)?;
                (start < selected.end && selected.start < end).then(|| {
                    serde_json::json!({
                        "path": f.path, "offset": start, "end_exclusive": end
                    })
                })
            })
            .collect();
        let evidence = serde_json::json!({
            "format": "packrat-range-v1", "frame": lab.frame,
            "capture_id": self.saved_packet_capture(lab.frame).or(self.capture_id.as_deref()),
            "frame_sha256": crate::model::project::packet_bytes_sha256(&lab.packet),
            "start": selected.start, "end_exclusive": selected.end,
            "selection_sha256": format!("{:x}", Sha256::digest(&lab.data)),
            "bytes": lab.data, "fields": fields, "annotations": notes
        });
        let mut output = tempfile::Builder::new()
            .prefix("packrat-range-")
            .suffix(".json")
            .tempfile_in(directory)?;
        serde_json::to_writer_pretty(&mut output, &evidence)?;
        output.as_file().sync_all()?;
        Ok(output.keep()?.1)
    }
}
