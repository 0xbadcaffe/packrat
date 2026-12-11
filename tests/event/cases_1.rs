use super::*;

#[tokio::test]
async fn app_new_for_test_ok() {
    let app = App::new_for_test();
    // Starts on Packets tab, not capturing
    assert_eq!(app.active_tab, Tab::Packets);
    assert!(!app.capturing);
    assert!(!app.picking_iface);
}

#[test]
fn archive_budget_flags_require_an_archive_and_positive_limits() {
    let parsed = app::parse_startup_args([
        "--archive-max-frames", "50", "--archive", "/tmp/archive", "--archive-max-mib", "3",
    ]).unwrap();
    let CliAction::Run(options) = parsed else { panic!("Expected run options") };
    assert_eq!(options.archive_limits.max_frames, 50);
    assert_eq!(options.archive_limits.max_payload_bytes, 3 * 1024 * 1024);
    assert!(app::parse_startup_args(["--archive-max-mib", "256"]).is_err());
    assert!(app::parse_startup_args(["--archive", "capture", "--archive-max-frames", "0"]).is_err());
    assert!(app::parse_startup_args(["--archive", "capture", "--archive-max-mib", "18446744073709551615"]).is_err());
}

#[test]
fn alert_archive_is_an_explicit_alternative_to_full_capture_retention() {
    let parsed = app::parse_startup_args(["--archive-alert-evidence", "evidence", "--archive-max-frames", "4"]).unwrap();
    let CliAction::Run(options) = parsed else { panic!("Expected run options") };
    assert!(options.archive_alert_evidence_only);
    assert_eq!(options.archive_path.unwrap(), std::path::Path::new("evidence"));
    assert_eq!(options.archive_limits.max_frames, 4);
    assert!(app::parse_startup_args(["--archive-alert-evidence", "--simulation"]).is_err());
    assert!(app::parse_startup_args(["--archive", "all", "--archive-alert-evidence", "evidence"]).is_err());
}

#[test]
fn archive_evidence_rule_requires_a_registered_exact_id_and_selective_mode() {
    let rule = "tcp.payload_after_observed_reset";
    let args = ["--archive-evidence-rule", rule, "--archive-alert-evidence", "evidence"];
    let CliAction::Run(options) = app::parse_startup_args(args).unwrap() else {
        panic!("Expected run options");
    };
    assert_eq!(options.archive_evidence_rules, [rule]);
    assert!(app::parse_startup_args(&args[..2]).is_err());
    assert!(app::parse_startup_args(["--archive", "all", "--archive-evidence-rule", rule]).is_err());
    assert!(app::parse_startup_args(["--archive-alert-evidence", "evidence", "--archive-evidence-rule", "tcp.*"]).is_err());
    assert!(app::parse_startup_args(args.into_iter().chain(["--archive-evidence-rule", rule])).is_err());
}

#[test]
fn single_tag_interface_policy_requires_distinct_printable_names() {
    let parsed = app::parse_startup_args(["--single-tag-interface", "wlan1", "--single-tag-interface", "Access Link"]).unwrap();
    let CliAction::Run(options) = parsed else { panic!("Expected run options") };
    let mut policy = packrat_tui::analysis::vlan::VlanPolicy::default();
    policy.add_single_tag_interface("Access Link").unwrap();
    policy.add_single_tag_interface("wlan1").unwrap();
    assert_eq!(options.vlan_policy, policy);
    assert!(app::parse_startup_args(["--single-tag-interface", "--simulation"]).is_err());
    assert!(app::parse_startup_args(["--single-tag-interface", "port\n1"]).is_err());
    assert!(app::parse_startup_args(["--single-tag-interface", "wlan1", "--single-tag-interface", "wlan1"]).is_err());
}

#[test]
fn startup_project_selects_offline_review_and_rejects_combined_options() {
    let parsed = app::parse_startup_args(["--project", "archive case.json"]).unwrap();
    let CliAction::Run(options) = parsed else { panic!("Expected run options") };
    assert_eq!(options.mode, StartupMode::OfflineReview);
    assert_eq!(options.project_path.as_deref(), Some(std::path::Path::new("archive case.json")));
    assert!(app::parse_startup_args(["--project"]).is_err());
    assert!(app::parse_startup_args(["--project", "--simulation"]).is_err());
    assert!(app::parse_startup_args(["--simulation", "--project", "case.json"]).is_err());
    assert!(app::parse_startup_args(["--project", "case.json", "--archive", "capture"]).is_err());
}

#[test]
fn parse_startup_args_defaults_to_capture() {
    assert_eq!(
        app::parse_startup_args(std::iter::empty::<&str>()).unwrap(),
        CliAction::Run(StartupOptions {
            mode: StartupMode::Capture,
            project_path: None,
            telemetry_listen: None,
            key_log_path: None,
            tls_decrypt_helper_path: None,
            quic_decode_helper_path: None,
            latch_mode: LatchMode::Monitor,
            latch_expiry_seconds: 900,
            protected_addresses: vec![],
            sandbox: false,
            socket_events_path: None,
            latch_helper_path: None,
            reputation_helper_path: None,
            capture_helper_path: None,
            endpoint_evidence_path: None,
            archive_path: None,
            archive_alert_evidence_only: false,
            archive_all_alerts: false,
            archive_evidence_rules: Vec::new(),
            archive_limits: Default::default(),
            vlan_policy: Default::default(),
            capture_queue_packets: packrat_tui::capture::DEFAULT_CAPTURE_QUEUE_PACKETS,
            capture_buffers: Default::default(),
            record_redis_socket: None,
            record_buffer_mib: None,
        })
    );
}

#[test]
fn parse_recorder_modes_and_capture_buffers() {
    let CliAction::Run(options) = app::parse_startup_args([
        "--record", "suspicious", "--record-path", "evidence",
        "--capture-queue-packets", "65536", "--pcap-buffer-mib", "64",
    ]).unwrap() else { panic!("Expected run options") };
    assert_eq!(options.archive_path, Some("evidence".into()));
    assert!(options.archive_alert_evidence_only && options.archive_all_alerts);
    assert_eq!(options.capture_queue_packets, 65_536);
    assert_eq!(options.capture_buffers.pcap_mib, Some(64));
    assert!(app::parse_startup_args(["--record", "none"]).is_ok());
    assert!(app::parse_startup_args(["--record", "all"]).is_err());
    assert!(app::parse_startup_args(["--record", "none", "--capture-spill-mib", "16"]).is_err());
    assert!(app::parse_startup_args(["--pcap-buffer-mib", "513"]).is_err());
    assert!(app::parse_startup_args(["--record-buffer-mib", "8"]).is_err());
    assert!(app::parse_startup_args(["--record", "none", "--record-redis-socket", "/run/redis.sock"]).is_err());
    #[cfg(unix)]
    {
        let CliAction::Run(options) = app::parse_startup_args([
            "--record", "all", "--record-path", "frames", "--record-redis-socket", "/run/redis.sock",
            "--record-buffer-mib", "16",
        ]).unwrap() else { panic!("Expected run options") };
        assert_eq!(options.record_redis_socket, Some("/run/redis.sock".into()));
        assert_eq!(options.record_buffer_mib, Some(16));
    }
    if cfg!(feature = "real-capture") {
        let CliAction::Run(options) = app::parse_startup_args([
            "--record", "all", "--record-path", "frames", "--capture-spill-mib", "64",
        ]).unwrap() else { panic!("Expected run options") };
        assert!(!options.archive_alert_evidence_only && !options.archive_all_alerts);
        assert_eq!(options.capture_buffers.spill_mib, Some(64));
    }
}

#[test]
fn parse_startup_args_enables_simulation() {
    assert_eq!(
        app::parse_startup_args(["--simulation"]).unwrap(),
        CliAction::Run(StartupOptions {
            mode: StartupMode::Simulation,
            project_path: None,
            telemetry_listen: None,
            key_log_path: None,
            tls_decrypt_helper_path: None,
            quic_decode_helper_path: None,
            latch_mode: LatchMode::Monitor,
            latch_expiry_seconds: 900,
            protected_addresses: vec![],
            sandbox: false,
            socket_events_path: None,
            latch_helper_path: None,
            reputation_helper_path: None,
            capture_helper_path: None,
            endpoint_evidence_path: None,
            archive_path: None,
            archive_alert_evidence_only: false,
            archive_all_alerts: false,
            archive_evidence_rules: Vec::new(),
            archive_limits: Default::default(),
            vlan_policy: Default::default(),
            capture_queue_packets: packrat_tui::capture::DEFAULT_CAPTURE_QUEUE_PACKETS,
            capture_buffers: Default::default(),
            record_redis_socket: None,
            record_buffer_mib: None,
        })
    );
    assert_eq!(
        app::parse_startup_args(["-s"]).unwrap(),
        CliAction::Run(StartupOptions {
            mode: StartupMode::Simulation,
            project_path: None,
            telemetry_listen: None,
            key_log_path: None,
            tls_decrypt_helper_path: None,
            quic_decode_helper_path: None,
            latch_mode: LatchMode::Monitor,
            latch_expiry_seconds: 900,
            protected_addresses: vec![],
            sandbox: false,
            socket_events_path: None,
            latch_helper_path: None,
            reputation_helper_path: None,
            capture_helper_path: None,
            endpoint_evidence_path: None,
            archive_path: None,
            archive_alert_evidence_only: false,
            archive_all_alerts: false,
            archive_evidence_rules: Vec::new(),
            archive_limits: Default::default(),
            vlan_policy: Default::default(),
            capture_queue_packets: packrat_tui::capture::DEFAULT_CAPTURE_QUEUE_PACKETS,
            capture_buffers: Default::default(),
            record_redis_socket: None,
            record_buffer_mib: None,
        })
    );
}

#[test]
fn parse_startup_args_rejects_unknown_flags() {
    assert!(app::parse_startup_args(["--real-capture"]).is_err());
}

#[test]
fn endpoint_evidence_cli_requires_a_path_and_is_discoverable() {
    assert!(app::parse_startup_args(["--endpoint-evidence"]).is_err());
    let CliAction::Run(options) =
        app::parse_startup_args(["--endpoint-evidence", "audit.ndjson"]).unwrap()
    else {
        panic!("expected startup options")
    };
    assert_eq!(options.endpoint_evidence_path, Some("audit.ndjson".into()));
    assert!(app::usage().contains("--endpoint-evidence"));
}

#[test]
fn parse_startup_args_accepts_local_telemetry_listener() {
    let result = app::parse_startup_args(["--telemetry-listen", "127.0.0.1:9477"]).unwrap();
    assert_eq!(
        result,
        CliAction::Run(StartupOptions {
            mode: StartupMode::Capture,
            project_path: None,
            telemetry_listen: Some("127.0.0.1:9477".parse().unwrap()),
            key_log_path: None,
            tls_decrypt_helper_path: None,
            quic_decode_helper_path: None,
            latch_mode: LatchMode::Monitor,
            latch_expiry_seconds: 900,
            protected_addresses: vec![],
            sandbox: false,
            socket_events_path: None,
            latch_helper_path: None,
            reputation_helper_path: None,
            capture_helper_path: None,
            endpoint_evidence_path: None,
            archive_path: None,
            archive_alert_evidence_only: false,
            archive_all_alerts: false,
            archive_evidence_rules: Vec::new(),
            archive_limits: Default::default(),
            vlan_policy: Default::default(),
            capture_queue_packets: packrat_tui::capture::DEFAULT_CAPTURE_QUEUE_PACKETS,
            capture_buffers: Default::default(),
            record_redis_socket: None,
            record_buffer_mib: None,
        })
    );
}

#[test]
fn parse_startup_args_accepts_key_log_path() {
    let result = app::parse_startup_args(["--key-log", "/tmp/keys.log"]).unwrap();
    assert_eq!(
        result,
        CliAction::Run(StartupOptions {
            mode: StartupMode::Capture,
            project_path: None,
            telemetry_listen: None,
            key_log_path: Some("/tmp/keys.log".into()),
            tls_decrypt_helper_path: None,
            quic_decode_helper_path: None,
            latch_mode: LatchMode::Monitor,
            latch_expiry_seconds: 900,
            protected_addresses: vec![],
            sandbox: false,
            socket_events_path: None,
            latch_helper_path: None,
            reputation_helper_path: None,
            capture_helper_path: None,
            endpoint_evidence_path: None,
            archive_path: None,
            archive_alert_evidence_only: false,
            archive_all_alerts: false,
            archive_evidence_rules: Vec::new(),
            archive_limits: Default::default(),
            vlan_policy: Default::default(),
            capture_queue_packets: packrat_tui::capture::DEFAULT_CAPTURE_QUEUE_PACKETS,
            capture_buffers: Default::default(),
            record_redis_socket: None,
            record_buffer_mib: None,
        })
    );
}

#[test]
fn parse_startup_args_accepts_tls_decrypt_helper_path() {
    let CliAction::Run(options) =
        app::parse_startup_args(["--tls-decrypt-helper", "/usr/libexec/packrat-tls-decrypt"])
            .unwrap()
    else {
        panic!("expected run options");
    };
    assert_eq!(
        options.tls_decrypt_helper_path,
        Some("/usr/libexec/packrat-tls-decrypt".into())
    );
}

#[test]
fn parse_startup_args_accepts_quic_decode_helper_path() {
    let CliAction::Run(options) =
        app::parse_startup_args(["--quic-decode-helper", "/usr/libexec/packrat-quic-decode"])
            .unwrap()
    else {
        panic!("expected run options");
    };
    assert_eq!(
        options.quic_decode_helper_path,
        Some("/usr/libexec/packrat-quic-decode".into())
    );
}

#[test]
fn parse_startup_args_accepts_socket_events_path() {
    let CliAction::Run(options) =
        app::parse_startup_args(["--socket-events", "/tmp/sockets.csv"]).unwrap()
    else {
        panic!("expected run options");
    };
    assert_eq!(options.socket_events_path, Some("/tmp/sockets.csv".into()));
}

#[test]
fn parse_startup_args_accepts_latch_helper_path() {
    let CliAction::Run(options) =
        app::parse_startup_args(["--latch-helper", "/usr/libexec/packrat-latch"]).unwrap()
    else {
        panic!("expected run options");
    };
    assert_eq!(
        options.latch_helper_path,
        Some("/usr/libexec/packrat-latch".into())
    );
}

#[test]
fn parse_startup_args_accepts_reputation_helper_path() {
    let CliAction::Run(options) =
        app::parse_startup_args(["--reputation-helper", "/usr/libexec/packrat-reputation"])
            .unwrap()
    else {
        panic!("expected run options");
    };
    assert_eq!(
        options.reputation_helper_path,
        Some("/usr/libexec/packrat-reputation".into())
    );
}

#[test]
fn parse_startup_args_accepts_capture_helper_path() {
    let CliAction::Run(options) =
        app::parse_startup_args(["--capture-helper", "/usr/libexec/packrat-capture-helper"])
            .unwrap()
    else {
        panic!("expected run options");
    };
    assert_eq!(
        options.capture_helper_path,
        Some("/usr/libexec/packrat-capture-helper".into())
    );
}

#[test]
fn parse_startup_args_configures_traffic_latch_safely() {
    let result = app::parse_startup_args([
        "--traffic-latch",
        "auto",
        "--latch-seconds",
        "60",
        "--protect-address",
        "192.0.2.1",
    ])
    .unwrap();
    let CliAction::Run(options) = result else {
        panic!("expected run options");
    };
    assert_eq!(options.latch_mode, LatchMode::Automatic);
    assert_eq!(options.latch_expiry_seconds, 60);
    assert_eq!(
        options.protected_addresses,
        vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
    );
}

#[test]
fn parse_startup_args_enables_landlock_sandbox() {
    let CliAction::Run(options) = app::parse_startup_args(["--sandbox"]).unwrap() else {
        panic!("expected run options");
    };
    assert!(options.sandbox);
}

#[tokio::test]
async fn app_new_defaults_to_real_interface_selection() {
    let (tx, _rx) = tokio::sync::mpsc::channel(1024);
    let app = App::new(tx);
    assert!(app.picking_iface);
    assert!(!app.capturing);
    assert!(!app.iface_list.iter().any(|iface| iface == "simulated"));
}

#[tokio::test]
async fn app_simulation_mode_starts_scenario_capture() {
    let (tx, _rx) = tokio::sync::mpsc::channel(1024);
    let app = App::new_with_mode(tx, StartupMode::Simulation);
    assert!(!app.picking_iface);
    assert!(app.capturing);
    assert_eq!(app.selected_iface, "simulated");
    assert!(!app.packets.is_empty());
}

// ─── Quit keys ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn quit_key_q() {
    let mut app = App::new_for_test();
    let quit = event::handle(&mut app, key(KeyCode::Char('q')));
    assert!(quit, "q should quit");
}

#[tokio::test]
async fn quit_key_ctrl_c() {
    let mut app = App::new_for_test();
    let quit = event::handle(&mut app, ctrl('c'));
    assert!(quit, "Ctrl+C should quit");
}

#[tokio::test]
async fn q_does_not_quit_in_text_mode() {
    let mut app = App::new_for_test();
    app.active_tab = Tab::Notebook;
    // Enter notebook editing mode
    event::handle(&mut app, key(KeyCode::Char('n')));
    assert!(app.notebook_editing);
    // Now 'q' should be a character, not a quit
    let quit = event::handle(&mut app, key(KeyCode::Char('q')));
    assert!(!quit, "q should not quit while in text mode");
    assert_eq!(app.notebook_input, "q");
}

#[test]
fn editing_protocol_keeps_shortcuts_in_the_field_until_enter() {
    let mut app = App::new_for_test();
    app.active_tab = Tab::Craft;
    event::handle(&mut app, key(KeyCode::Enter));
    assert!(app.craft.editing);
    for _ in 0..app.craft.fields[0].value.len() {
        event::handle(&mut app, key(KeyCode::Backspace));
    }

    for character in "UDP".chars() {
        assert!(!event::handle(&mut app, shift(character)));
    }
    assert!(!event::handle(&mut app, ctrl('p')));
    assert!(!event::handle(&mut app, ctrl('s')));
    assert!(!event::handle(&mut app, alt(KeyCode::Char('x'))));
    assert!(!event::handle(&mut app, key(KeyCode::Tab)));
    assert_eq!(app.craft.fields[0].value, "UDP");
    assert!(app.craft.editing);
    assert!(!app.project_manager_open);
    assert!(!app.search_open);
    assert!(!app.view_menu_open);

    event::handle(&mut app, key(KeyCode::Enter));
    assert!(!app.craft.editing);
    event::handle(&mut app, shift('P'));
    assert!(app.project_manager_open);
}

#[tokio::test]
async fn critical_detection_requires_review_and_retains_evidence_after_acknowledgement() {
    let mut app = App::new_for_test();
    app.inject_packet(critical_packet());
    assert!(app.alert_overlay_open);
    assert_eq!(app.core.read().unwrap().incidents.incidents.len(), 1);

    event::handle(&mut app, key(KeyCode::Enter));
    assert_eq!(app.active_tab, Tab::Analysis);
    assert_eq!(app.analysis_section, app::INCIDENT_ANALYSIS_SECTION);
    assert!(!app.alert_overlay_open);

    event::handle(&mut app, key(KeyCode::Char('C')));
    assert!(app.core.read().unwrap().incidents.active().is_none());
    assert_eq!(
        app.core.read().unwrap().incidents.incidents[0]
            .packet_history
            .len(),
        1
    );
}

#[tokio::test]
async fn automatic_latch_requires_policy_gate_for_default_critical_signal() {
    let mut app = App::new_for_test();
    app.traffic_latch.mode = LatchMode::Automatic;
    app.selected_iface = "test-live".into();
    app.capturing = true;
    app.ingest_packet(live_critical_packet());

    assert_eq!(app.traffic_latch.actions.len(), 1);
    assert_eq!(
        app.traffic_latch.actions[0].status,
        LatchStatus::PendingApproval
    );
    assert!(
        app.traffic_latch.actions[0]
            .detail
            .contains("automatic gate not satisfied")
    );
}

#[test]
fn injected_and_simulated_packets_cannot_request_or_approve_live_containment() {
    for simulated_capture in [false, true] {
        let mut app = App::new_for_test();
        app.traffic_latch.mode = LatchMode::Automatic;
        app.latch_helper_path = Some("/must-not-run-a-firewall-helper".into());
        if simulated_capture {
            app.capturing = true;
            app.ingest_packet(critical_packet());
        } else {
            app.inject_packet(critical_packet());
        }
        assert_eq!(app.traffic_latch.actions[0].status, LatchStatus::Observed);
        app.approve_active_latch();
        assert_eq!(app.traffic_latch.actions[0].status, LatchStatus::Observed);
        assert!(
            app.status_msg
                .as_ref()
                .unwrap()
                .contains("Containment disabled")
        );
    }
}
