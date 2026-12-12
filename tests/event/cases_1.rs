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
    event::handle(&mut app, key(KeyCode::Char('e')));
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

#[test]
fn craft_picker_ports_and_text_editing_add_a_local_udp_packet() {
    use packrat_tui::craft::{F_DPORT, F_PAYLOAD, F_PAYLOAD_MODE, F_PROTO};

    let mut app = App::new_for_test();
    app.active_tab = Tab::Craft;
    assert_eq!(app.craft.focused, F_PROTO);
    event::handle(&mut app, key(KeyCode::Enter));
    assert!(app.craft.picker.is_some());
    event::handle(&mut app, key(KeyCode::Up));
    event::handle(&mut app, key(KeyCode::Enter));
    assert_eq!(app.craft.protocol_label(), "UDP");
    assert!(app.craft.visible_fields().contains(&F_DPORT));

    for _ in 0..4 {
        event::handle(&mut app, key(KeyCode::Tab));
        assert!(!app.view_menu_open);
    }
    assert_eq!(app.craft.focused, F_DPORT);
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, Event::Paste("49000".into()));
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, ctrl('u'));
    event::handle(&mut app, Event::Paste("70000".into()));
    assert!(
        app.craft
            .build_packet(0)
            .unwrap_err()
            .contains("Destination port")
    );
    event::handle(&mut app, key(KeyCode::Esc));

    event::handle(&mut app, key(KeyCode::Down));
    assert_eq!(app.craft.focused, F_PAYLOAD_MODE);
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, key(KeyCode::Down));
    assert_eq!(app.craft.focused, F_PAYLOAD);
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, Event::Paste("é\r\nOK".into()));
    event::handle(&mut app, key(KeyCode::Home));
    event::handle(&mut app, key(KeyCode::Delete));
    event::handle(&mut app, key(KeyCode::Char('A')));
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, key(KeyCode::Char('x')));
    let packet = app.packets.back().unwrap();
    assert_eq!(packet.dst_port, Some(49000));
    assert_eq!(&packet.bytes[42..], b"A\nOK");
    assert!(packet.capture.is_none());
}

#[rstest]
#[case("tcp", 54)]
#[case("udp", 42)]
fn craft_toml_payload_round_trips_through_the_dissector(
    #[case] transport: &str,
    #[case] payload_start: usize,
) {
    use packrat_tui::dissector::{DissectorDef, FieldDef};
    use ratatui::{Terminal, backend::TestBackend};

    let mut app = App::new_for_test();
    app.active_tab = Tab::Craft;
    app.dissectors = vec![DissectorDef {
        name: "Lab Telemetry".into(),
        transport: transport.into(),
        port: 9001,
        fields: vec![
            FieldDef {
                name: "Message ID".into(),
                offset: 0,
                length: 2,
                display: "dec".into(),
            },
            FieldDef {
                name: "Tag".into(),
                offset: 3,
                length: 4,
                display: "ascii".into(),
            },
        ],
    }];
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, key(KeyCode::End));
    let mut terminal = Terminal::new(TestBackend::new(76, 26)).unwrap();
    let render = |terminal: &mut Terminal<TestBackend>, app: &App| {
        terminal
            .draw(|frame| packrat_tui::ui::draw(frame, app))
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>()
    };
    let picker = render(&mut terminal, &app);
    assert!(picker.contains("Choose a protocol"));
    assert!(picker.contains("Custom UDP"));
    assert!(picker.contains("Lab Telemetry"));
    event::handle(&mut app, key(KeyCode::Enter));
    assert_eq!(app.craft.protocol_label(), "Lab Telemetry");
    for _ in 0..5 {
        event::handle(&mut app, key(KeyCode::Down));
    }
    assert_eq!(app.craft.field_label(app.craft.focused), "Message ID");
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, Event::Paste("258".into()));
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, key(KeyCode::Down));
    event::handle(&mut app, key(KeyCode::Enter));
    event::handle(&mut app, Event::Paste("TAG!".into()));
    event::handle(&mut app, key(KeyCode::Enter));
    assert!(render(&mut terminal, &app).contains("TAG!"));

    let packet = app.craft.build_packet(1).unwrap();
    assert_eq!(packet.dst_port, Some(9001));
    assert_eq!(&packet.bytes[payload_start..], b"\x01\x02\0TAG!");
    let mut sections = Vec::new();
    packrat_tui::dissector::apply(&app.dissectors, &packet, &mut sections);
    assert_eq!(sections[0].fields[0].val, "258");
    assert_eq!(sections[0].fields[1].val, "TAG!");
}

#[rstest]
#[case("TCP", 54, 6, Some(50))]
#[case("UDP", 42, 17, Some(40))]
#[case("ICMP", 42, 1, Some(36))]
#[case("ARP", 42, 0, None)]
fn craft_serializes_ethernet_packets_with_correct_lengths_and_checksums(
    #[case] protocol: &str,
    #[case] payload_start: usize,
    #[case] ip_protocol: u8,
    #[case] checksum_address: Option<usize>,
) {
    use packrat_tui::craft::{CraftState, F_PAYLOAD, F_PROTO};

    let mut craft = CraftState::default();
    craft.fields[F_PROTO].value = protocol.into();
    craft.fields[F_PAYLOAD].value = "0x 01 02 03".into();
    let packet = craft.build_packet(1).unwrap();
    if let Some(checksum_address) = checksum_address {
        let bytes = &packet.bytes;
        let header = &bytes[14..34];
        assert_eq!(header[9], ip_protocol);
        assert_eq!(
            u16::from_be_bytes([header[2], header[3]]) as usize,
            bytes.len() - 14
        );
        assert_eq!(&bytes[payload_start..], &[1, 2, 3]);
        assert_ne!(&bytes[checksum_address..checksum_address + 2], &[0, 0]);
        let sum_words = |input: &[u8]| {
            input
                .chunks(2)
                .map(|word| u32::from(word[0]) * 256 + u32::from(*word.get(1).unwrap_or(&0)))
                .sum::<u32>()
        };
        let mut checksum = sum_words(&bytes[34..]);
        if matches!(protocol, "TCP" | "UDP") {
            checksum +=
                sum_words(&header[12..20]) + u32::from(ip_protocol) + (bytes.len() - 34) as u32;
        }
        assert_eq!(sum_words(header) % 65535, 0);
        assert_eq!(checksum % 65535, 0);
    } else {
        assert_eq!(packet.bytes.len(), payload_start);
        assert_eq!(packet.bytes[..6], [255; 6]);
        assert_eq!(&packet.bytes[12..22], &[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    }
    let parsed = packrat_tui::net::parser::parse_ethernet(&packet.bytes, 1, 0.0);
    assert_eq!((parsed.src, parsed.dst), (packet.src, packet.dst));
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
