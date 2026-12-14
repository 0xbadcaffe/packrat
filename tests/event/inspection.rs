use super::*;
use app::PacketPane;

fn press(app: &mut App, code: KeyCode) {
    assert!(!event::handle(app, key(code)));
}

fn find(app: &mut App, shortcut: char, query: &str) {
    event::handle(app, ctrl(shortcut));
    for c in query.chars() {
        press(app, KeyCode::Char(c));
    }
    press(app, KeyCode::Enter);
}

#[test]
fn find_text_and_hex_wraps_within_current_evidence() {
    let mut app = App::new_for_test();
    for n in [11, 22, 33] {
        app.inject_packet(tcp_payload_packet(n, b"qZqZ"));
    }
    find(&mut app, 'g', "11");
    assert_eq!(app.selected_packet().unwrap().no, 11);
    find(&mut app, 'f', "qZ");
    assert_eq!(app.byte_position(), 54);
    press(&mut app, KeyCode::F(5));
    assert_eq!(app.byte_position(), 56);
    press(&mut app, KeyCode::F(5));
    assert_eq!(app.selected_packet().unwrap().no, 22);
    press(&mut app, KeyCode::F(4));
    assert_eq!(app.selected_packet().unwrap().no, 11);
    assert_eq!(app.byte_position(), 56);
    press(&mut app, KeyCode::Char('m'));
    find(&mut app, 'g', "33");
    press(&mut app, KeyCode::Char('m'));
    press(&mut app, KeyCode::Char('v'));
    find(&mut app, 'f', "hex:71:5A");
    assert_eq!(app.byte_position(), 54);
    press(&mut app, KeyCode::F(4));
    assert_eq!(app.worklist.active_packet_no(), Some(11));
    assert_eq!(app.byte_position(), 56);
    find(&mut app, 'g', "22");
    assert_eq!(app.worklist.active_packet_no(), Some(11));
    press(&mut app, KeyCode::Esc);
    find(&mut app, 'f', "hex:a");
    assert!(app.status_msg.as_deref().unwrap().contains("complete hex"));
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.active_tab, Tab::Investigate);
}

fn selected(app: &App) -> String {
    app.visible_packet_header_fields()[app.field_position()]
        .path
        .clone()
}

#[test]
fn binary_patterns_can_be_restricted_to_payload() {
    let mut app = App::new_for_test();
    app.inject_packet(tcp_payload_packet(1, b"\x01\n\x03test42"));
    find(&mut app, 'f', "payload:hex:01 ?? 03");
    assert_eq!(app.byte_position(), 54);
    find(&mut app, 'f', "payload:re:test[0-9]{2}");
    assert_eq!(app.byte_position(), 57);
    find(&mut app, 'f', "payload:hex:01 02 03 04");
    assert!(app.status_msg.as_deref().unwrap().contains("No match"));
    press(&mut app, KeyCode::Esc);
    find(&mut app, 'f', "re:(");
    assert!(app.status_msg.as_deref().unwrap().contains("nonempty"));
}

#[test]
fn copy_uses_visible_value_and_exact_captured_bytes_without_touching_desktop() {
    let mut app = App::new_for_test();
    app.inject_packet(tcp_packet(1));
    press(&mut app, KeyCode::Tab);
    assert!(app.inspection_copy_text(true).is_none());
    press(&mut app, KeyCode::Char('/'));
    for c in "tcp.seq".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.inspection_copy_text(false).as_deref(), Some("16909060"));
    assert_eq!(
        app.inspection_copy_text(true).as_deref(),
        Some("01 02 03 04")
    );
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Right);
    assert_eq!(app.inspection_copy_text(false).as_deref(), Some("02"));
    assert_eq!(
        app.inspection_copy_text(true).as_deref(),
        Some("01 02 03 04")
    );
}

#[test]
fn filter_from_selected_sequence_or_flag_keeps_source_packet() {
    for query in ["tcp.seq", "tcp.flags.syn"] {
        let mut app = App::new_for_test();
        app.inject_packet(tcp_packet(1));
        let mut other = tcp_packet(2);
        other.bytes[38..42].copy_from_slice(&17u32.to_be_bytes());
        other.bytes[47] |= 2;
        app.inject_packet(other);
        app.selected = Some(1);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('/'));
        for c in query.chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.active_tab, Tab::Packets);
        assert_eq!(app.filtered.len(), 1, "{}", app.filter.input);
        assert_eq!(app.selected_packet().unwrap().no, 2);
    }
}

#[test]
fn walking_bytes_reveals_the_next_header_in_both_views() {
    for investigate in [false, true] {
        let mut app = App::new_for_test();
        app.inject_packet(tcp_packet(1));
        press(
            &mut app,
            if investigate {
                KeyCode::Enter
            } else {
                KeyCode::Tab
            },
        );
        press(&mut app, KeyCode::Char('/'));
        for c in "tcp.seq".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.byte_position(), 38);
        for _ in 0..4 {
            press(&mut app, KeyCode::Right);
        }
        assert_eq!(app.byte_position(), 42);
        assert_eq!(selected(&app), "tcp.ack");
        press(&mut app, KeyCode::BackTab);
        assert_eq!(selected(&app), "tcp.ack");
    }
}

#[test]
fn tree_arrows_and_adjacent_frames_preserve_tcp_context() {
    let mut app = App::new_for_test();
    app.inject_packet(tcp_packet(1));
    app.inject_packet(tcp_packet(2));
    app.selected = Some(0);
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.packet_pane, PacketPane::Fields);
    for layer in ["Frame", "Ethernet", "IPv4"] {
        press(&mut app, KeyCode::Left);
        assert!(app.layer_collapsed(layer));
        press(&mut app, KeyCode::Down);
    }
    assert_eq!(selected(&app), "layer.TCP");
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    assert_eq!(selected(&app), "tcp.seq");
    press(&mut app, KeyCode::F(8));
    assert_eq!(app.selected_packet().unwrap().no, 2);
    assert_eq!(selected(&app), "tcp.seq");
    assert!(app.layer_collapsed("IPv4"));
    press(&mut app, KeyCode::Left);
    assert_eq!(selected(&app), "layer.TCP");
    press(&mut app, KeyCode::BackTab);
    assert_eq!(app.packet_pane, PacketPane::List);
}
