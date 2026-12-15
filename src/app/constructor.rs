use super::*;

impl App {
    pub fn new(packet_tx: Sender<Packet>) -> Self {
        Self::new_with_mode(packet_tx, StartupMode::Capture)
    }

    pub fn new_with_mode(packet_tx: Sender<Packet>, startup_mode: StartupMode) -> Self {
        let preferences = theme_store::load();
        let alert_session_id: std::sync::Arc<str> = crate::storage::alert_jsonl::new_session_id().into();
        let offline_review = startup_mode == StartupMode::OfflineReview;
        let save_alerts = !offline_review && preferences.save_alerts;
        let iface_list = if offline_review { Vec::new() } else {
            list_interfaces(startup_mode == StartupMode::Simulation)
        };
        let selected_iface = iface_list.first().cloned().unwrap_or_default();
        let mut core = AnalysisCore::default();
        let ioc_load_error = core.ioc_engine.load_from_dir().err();
        let rule_load_error = core.rule_engine.load_from_dir().err();
        core.yara_engine = crate::analysis::yara::YaraEngine::new();
        core.alert_center.automation_mode = match preferences.alert_automation {
            1 => AutomationMode::Watch,
            2 => AutomationMode::Triage,
            _ => AutomationMode::Off,
        };
        let alert_save_error = if save_alerts {
            match crate::storage::alert_jsonl::AlertJsonlWriter::open_default_for_fresh_session(
                &alert_session_id,
            ) {
                Ok(writer) => {
                    core.alert_jsonl_writer = Some(std::sync::Arc::new(std::sync::Mutex::new(writer)));
                    None
                }
                Err(error) => {
                    core.record_alert_save_failure(error.clone());
                    Some(error)
                }
            }
        } else {
            None
        };
        let alert_save_error_reported = alert_save_error.clone();
        let status_msg = alert_save_error
            .as_ref()
            .map(|error| format!("Alert saving unavailable; will retry: {error}"))
            .or_else(|| rule_load_error.map(|error| format!("Local rules not loaded: {error}")))
            .or_else(|| ioc_load_error.map(|error| format!("IOC feeds not loaded: {error}")));
        let status_msg_ticks = if status_msg.is_some() { 100 } else { 0 };
        let mut app = Self {
            core: ReadCore::new(core),
            analysis_worker: None,
            preferences_dirty: std::cell::Cell::new(false),
            inspection: Default::default(),
            inspection_http3: Default::default(),
            analysis_updates: Default::default(),
            analysis_update_id: 0,
            pending_analysis: VecDeque::new(),
            pending_analysis_bytes: 0,
            pending_analysis_events: VecDeque::new(),
            packet_effects: Default::default(),
            active_tab: Workspace::from_index(preferences.startup_workspace).home(),
            navigation_history: Vec::new(),
            packets: VecDeque::new(),
            packet_index_base: 0,
            filtered: VecDeque::new(),
            selected: None,
            total_bytes: 0,
            packet_counter: 0,
            capturing: false,
            capture_handle: None,
            packet_tx,
            next_capture_receiver: None,
            capture_dispatch_waiting: false,
            picking_iface: startup_mode == StartupMode::Capture,
            offline_review,
            iface_list,
            iface_sel: 0,
            selected_iface,
            filter: PacketFilter::default(),
            rate_history: vec![0u32; 60],
            rate_this_sec: 0,
            rate_tick: 0,
            dyn_log: Vec::new(),
            dyn_scroll: 0,
            analysis_section: 0,
            strings_filter: String::new(),
            packet_pane: PacketPane::List,
            packet_preview: PacketPreview::default(),
            collapsed_layers: Default::default(),
            packet_find: Default::default(),
            byte_anchor: None,
            byte_lab: None,
            byte_row_width: std::cell::Cell::new(16),
            recording: false,
            restoring_project: false,
            pcap_path: String::new(),
            pcap_writer: None,
            show_help: false,
            help_scroll: 0,
            dissectors: crate::dissector::load(),
            draft_layout: None,
            strings_search_active: false,
            strings_selected: None,
            strings_scroll: 0,
            flows_selected: None,
            flows_sort: FlowSort::Bytes,
            stream_overlay: None,
            packet_comparison: None,
            comparison_offset: 0,
            comparison_field: 0,
            lua_plugins: {
                let mut pm = PluginManager::new();
                pm.reload();
                pm
            },
            lua_reload_msg: None,
            craft: CraftState::default(),
            traceroute: TracerouteState::default(),
            scan: ScanState::new(),
            replay: ReplayState::default(),
            security_tab: SecuritySubTab::Alerts,
            security_scroll: 0,
            alert_detail_scroll: std::cell::Cell::new(0),
            alert_detail_page: std::cell::Cell::new(1),
            scanner_scroll: 0,
            replay_editing: false,
            pcap_import_editing: false,
            pcap_import_path: String::new(),
            scan_editing: false,
            tag_store: TagStore::default(),
            notebook: Notebook::default(),
            packet_archive: None,
            last_alert_archive_check: None,
            saved_alert_archive_report: None,
            alert_case_export: None,
            capture_id: None,
            capture_frame_high_water: 0,
            restored_project_max_frame: 0,
            evidence_vault: EvidenceVault::default(),
            telemetry: TelemetryHub::default(),
            socket_scope: SocketScope::default(),
            route_ledger: RouteLedger::default(),
            traffic_latch: TrafficLatch::default(),
            live_response_eligible: !offline_review,
            processing_live_packet: false,
            live_response_incidents: std::collections::HashSet::new(),
            response_preview: Vec::new(),
            latch_helper_path: None,
            wire_pulse: WirePulse::default(),
            net_registry: NetRegistry::default(),
            reputation_helper_path: None,
            capture_helper_path: None,
            alert_overlay_open: false,
            workbench: ProtocolWorkbench::default(),
            diff_engine: DiffEngine::default(),
            diff_scroll: 0,
            diff_baseline: Vec::new(),
            job_queue: JobQueue::default(),
            display_filter: DisplayFilter::default(),
            notebook_scroll: 0,
            notebook_input: String::new(),
            notebook_editing: false,
            notebook_searching: false,
            notebook_search: String::new(),
            hosts_scroll: 0,
            hosts_search: String::new(),
            hosts_searching: false,
            hosts_tagging: false,
            hosts_tag_input: String::new(),
            tls_scroll: 0,
            tls_selected: 0,
            encrypted_view: EncryptedView::Tls,
            objects_scroll: 0,
            objects_subtab: ObjectsSubTab::Objects,
            yara_rules_scroll: 0,
            yara_matches_scroll: 0,
            rules_scroll: 0,
            graph_ui: GraphUiState::default(),
            search_open: false,
            search_query: String::new(),
            search_results: Vec::new(),
            search_selected: 0,
            autopsy_state: None,
            selected_theme_name: preferences.theme,
            theme_picker_open: false,
            theme_picker_cursor: 0,
            view_menu_open: false,
            actions: None,
            view_menu_workspace: Workspace::from_index(preferences.startup_workspace),
            view_menu_cursor: 0,
            about_open: false,
            worklist: InvestigationTray::default(),
            investigation_view: InvestigationView::Summary,
            investigation_scroll: 0,
            investigation_scroll_feedback: Default::default(),
            dns_transaction_selection: None,
            http_selection: None,
            header_cursor: 0,
            correlation: None,
            byte_cursor: 0,
            header_searching: false,
            header_search: String::new(),
            settings_open: false,
            settings_cursor: 0,
            auto_scroll: preferences.auto_scroll,
            preferred_workspace: Workspace::from_index(preferences.startup_workspace),
            ui_refresh_ms: preferences.ui_refresh_ms,
            capture_timeout_ms: preferences.capture_timeout_ms,
            capture_buffers: Default::default(),
            save_alerts,
            alert_session_id,
            alert_save_error_reported,
            alert_save_next_retry: alert_save_error.map(|_| Instant::now() + ALERT_SAVE_RETRY_INTERVAL),
            persist_preferences: !offline_review,
            current_project_name: None,
            current_project_path: None,
            project_dirty: false,
            project_manager_open: false,
            project_manager: ProjectManagerState::default(),
            status_msg,
            status_msg_ticks,
        };

        if startup_mode == StartupMode::Simulation {
            app.confirm_iface();
        }

        app
    }
}
