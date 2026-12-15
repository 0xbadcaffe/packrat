use super::*;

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
