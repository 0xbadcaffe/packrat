#![cfg(feature = "terminal-ui")]
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use packrat_tui::{app::App, event, net::packet::Packet, ui};
use ratatui::{Terminal, backend::TestBackend};

fn pkt(no: u64) -> Packet {
    let mut bytes = vec![0; 54];
    bytes[12..14].copy_from_slice(&[8, 0]);
    bytes[14] = 0x45;
    bytes[17] = 40;
    bytes[23] = 6;
    bytes[41] = no as u8;
    bytes[46] = 0x50;
    Packet {
        no,
        capture: None,
        timestamp: 0.,
        src: "192.0.2.1".into(),
        dst: "192.0.2.2".into(),
        protocol: "TCP".into(),
        info: String::new(),
        length: bytes.len() as u16,
        src_port: Some(12345),
        dst_port: Some(443),
        vlan_id: None,
        outer_vlan_id: None,
        vlan_dei: None,
        vlan_pcp: None,
        bytes,
    }
}

fn press(app: &mut App, code: KeyCode) {
    assert!(!event::handle(
        app,
        Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
    ));
}

fn type_text(app: &mut App, text: &str) {
    for c in text.chars() {
        press(app, KeyCode::Char(c));
    }
}

fn screen(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(100, 26)).unwrap();
    terminal.draw(|frame| ui::draw(frame, app)).unwrap();
    terminal
        .backend()
        .buffer()
        .content
        .iter()
        .map(|cell| cell.symbol())
        .collect()
}

fn setup() -> App {
    let mut app = App::new_for_test();
    app.inject_packet(pkt(1));
    app.inject_packet(pkt(2));
    app.selected = Some(0);
    type_text(&mut app, "m");
    press(&mut app, KeyCode::Down);
    type_text(&mut app, "m");
    press(&mut app, KeyCode::Tab);
    type_text(&mut app, "/tcp.seq");
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    type_text(&mut app, "b");
    app
}

#[test]
fn comparison_shows_wire_bytes_and_field_changes_and_restores_focus() {
    let mut app = setup();
    press(&mut app, KeyCode::Esc);
    type_text(&mut app, "v=");
    let view = screen(&app);
    assert!(
        view.contains("Compare #2") && view.contains("tcp.seq: 2 -> 1"),
        "{view}"
    );
    assert!(view.contains("First difference 0x0029"));
    assert!(view.contains("00 02") && view.contains("00 01"));
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.worklist.active_packet_no(), Some(2));
}

#[test]
fn export_only_contains_selected_bytes_and_matching_notes() {
    let mut app = setup();
    type_text(&mut app, "aSequence");
    press(&mut app, KeyCode::Enter);
    let dir = tempfile::tempdir().unwrap();
    let output = app.export_byte_selection(dir.path()).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    assert_eq!(json["bytes"], serde_json::json!([0]));
    assert_eq!(json["start"], 38);
    assert!(json["capture_id"].is_null());
    assert_eq!(json["end_exclusive"], 39);
    assert_eq!(json["fields"][0]["path"], "tcp.seq");
    assert_eq!(json["annotations"].as_array().unwrap().len(), 1);
    assert_eq!(json["selection_sha256"].as_str().unwrap().len(), 64);
    assert_ne!(output, app.export_byte_selection(dir.path()).unwrap());
}

#[test]
fn raw_selection_does_not_require_a_decoded_field() {
    let mut app = App::new_for_test();
    let mut packet = pkt(1);
    packet.bytes = vec![0xab, 0x12];
    packet.length = 2;
    app.inject_packet(packet);
    press(&mut app, KeyCode::BackTab);
    event::handle(
        &mut app,
        Event::Key(KeyEvent::new(KeyCode::Right, KeyModifiers::SHIFT)),
    );
    assert_eq!(app.inspection_copy_text(true).as_deref(), Some("ab 12"));
}

#[test]
fn layout_draft_uses_payload_relative_offsets_and_supports_removal() {
    let mut app = App::new_for_test();
    let mut packet = pkt(1);
    packet.bytes.extend(b"abc");
    packet.bytes[17] = 43;
    packet.length = 57;
    packet.bytes[34..36].copy_from_slice(&12345u16.to_be_bytes());
    packet.bytes[36..38].copy_from_slice(&443u16.to_be_bytes());
    app.inject_packet(packet);
    press(&mut app, KeyCode::BackTab);
    press(&mut app, KeyCode::End);
    type_text(&mut app, "bl443 ascii tail");
    press(&mut app, KeyCode::Enter);
    let s = screen(&app);
    assert!(s.contains("+2 / 1 B  ascii  tail"), "{s}");
    type_text(&mut app, "l- tail");
    press(&mut app, KeyCode::Enter);
    assert!(!screen(&app).contains("ascii  tail"));
}

#[test]
fn range_note_is_tied_to_frame_bytes_and_project_notebook() {
    let mut app = setup();
    type_text(&mut app, "aSequence: request");
    press(&mut app, KeyCode::Enter);
    assert!(screen(&app).contains("bytes:38..39 Sequence: request"));
    assert!(
        app.notebook.all()[0]
            .tags
            .iter()
            .any(|t| t.starts_with("sha256:"))
    );
    assert!(app.project_dirty);
}

#[test]
fn watches_show_the_same_field_across_pinned_packets() {
    let mut app = setup();
    type_text(&mut app, "k");
    let s = screen(&app);
    assert!(
        s.contains("#1 tcp.seq = 1") && s.contains("#2 tcp.seq = 2"),
        "{s}"
    );
    type_text(&mut app, "k");
    assert!(screen(&app).contains("No fields bookmarked"));
}
