use super::*;

impl App {
    pub fn toggle_capture(&mut self) {
        if self.offline_review {
            self.set_status("Capture is unavailable in offline review");
            return;
        }
        self.capturing = !self.capturing;
    }

    pub fn clear_packets(&mut self) {
        if let Err(error) = self.try_clear_packets() {
            self.set_status(format!("Clear not accepted: {error}"));
        }
    }

    pub fn try_clear_packets(&mut self) -> Result<(), String> {
        let capture_id = self.capture_id.as_ref().map(|_| Self::new_capture_id());
        self.clear_packets_for_scope(capture_id)
    }

    pub(super) fn clear_packets_for_scope(&mut self, capture_id: Option<std::sync::Arc<str>>) -> Result<(), String> {
        let core_capture_id = capture_id.as_deref().map(str::to_owned);
        if let Some(worker) = &mut self.analysis_worker {
            worker.try_clear_for_capture(core_capture_id)?;
        } else {
            let mut core = self.core.edit();
            core.clear();
            core.alert_center.capture_id = core_capture_id;
        }
        self.capture_id = capture_id;
        self.capture_frame_high_water = 0;
        self.restored_project_max_frame = 0;
        self.pending_analysis.clear();
        self.pending_analysis_bytes = 0;
        self.pending_analysis_events.clear();
        self.packet_effects.clear();
        self.analysis_updates.clear();
        self.reset_inspection();
        self.capturing = false;
        self.packets.clear();
        self.packet_index_base = 0;
        self.filter.flow = None;
        self.filtered.clear();
        self.selected = None;
        self.worklist = InvestigationTray::default();
        self.saved_alert_archive_report = None;
        self.investigation_scroll = 0;
        self.reset_header_focus();
        self.reset_packet_preview();
        self.byte_lab = None;
        self.total_bytes = 0;
        self.packet_counter = 0;
        self.flows_selected = None;
        self.stream_overlay = None;
        self.packet_comparison = None;
        self.live_response_eligible = !self.offline_review;
        self.processing_live_packet = false;
        self.live_response_incidents.clear();
        self.evidence_vault.clear_session();
        self.socket_scope.traffic.clear();
        self.route_ledger.clear_session();
        self.traffic_latch.clear_session();
        self.response_preview.clear();
        self.wire_pulse.clear();
        self.net_registry.clear_session();
        self.alert_overlay_open = false;
        self.graph_ui = GraphUiState::default();
        Ok(())
    }

    pub fn toggle_recording(&mut self) {
        if self.recording {
            if let Some(error) = self
                .pcap_writer
                .as_mut()
                .and_then(|writer| writer.flush().err())
            {
                self.set_status(format!("Recording flush failed: {error}"));
            }
            self.pcap_writer = None;
            self.recording = false;
        } else {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let filename = format!("packrat_{}.pcapng", ts);
            // Try CWD first, then home directory as fallback.
            let candidates = [
                filename.clone(),
                dirs_next::home_dir()
                    .map(|h| h.join(&filename).to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("/tmp/{}", filename)),
            ];
            for path in &candidates {
                if let Ok(writer) = PcapNgWriter::create(std::path::Path::new(path)) {
                    self.pcap_path = path.clone();
                    self.pcap_writer = Some(writer);
                    self.recording = true;
                    break;
                }
            }
            if !self.recording {
                self.set_status("Cannot create recording: no writable output path");
            }
        }
    }

    pub fn rebuild_filtered(&mut self) {
        // Sync the AST-based display filter from the input text
        self.display_filter.set(self.filter.input.clone());

        self.filtered = self
            .packets
            .iter()
            .enumerate()
            .filter(|(_, p)| self.packet_matches_filter(p))
            .map(|(i, _)| self.packet_index_base.saturating_add(i))
            .collect();
        if let Some(sel) = self.selected {
            if sel >= self.filtered.len() {
                self.selected = if self.filtered.is_empty() {
                    None
                } else {
                    Some(self.filtered.len() - 1)
                };
            }
        }
    }

    pub(crate) fn clear_flow_packet_filter(&mut self) -> bool {
        if self.filter.flow.take().is_none() {
            return false;
        }
        self.rebuild_filtered();
        true
    }

    pub(super) fn packet_matches_filter(&self, p: &Packet) -> bool {
        if let Some(flow) = &self.filter.flow {
            return flow.matches_packet(p);
        }
        if self.display_filter.is_active() {
            // Use the advanced packet inspection AST evaluator.
            self.display_filter.matches(p, false, &[])
        } else if self.display_filter.has_error() {
            // Parse error: fall back to simple text match.
            DisplayFilter::matches_simple(&self.filter.input, p)
        } else {
            true
        }
    }

    pub fn selected_packet(&self) -> Option<&Packet> {
        self.selected
            .and_then(|i| self.filtered.get(i))
            .and_then(|&index| self.retained_packet_at(index))
    }

    pub fn retained_packet_at(&self, index: usize) -> Option<&Packet> {
        self.packets.get(index.checked_sub(self.packet_index_base)?)
    }
}
