use super::*;

pub(super) fn inspector_screen(app: &App, width: u16, height: u16) -> String {
    use ratatui::{Terminal, backend::TestBackend};

    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| packrat_tui::ui::draw(frame, app)).unwrap();
    let buffer = terminal.backend().buffer();
    let mut result = String::new();
    for y in 0..height {
        for x in 0..width {
            result.push_str(buffer[(x, y)].symbol());
        }
        result.push('\n');
    }
    result
}

#[test]
fn byte_inspector_handles_empty_and_single_byte_captures() {
    for bytes in [vec![], vec![b'Z']] {
        let mut app = App::new_for_test();
        let mut pkt = packet(1);
        pkt.length = bytes.len() as u16;
        pkt.bytes = bytes;
        app.inject_packet(pkt);
        event::handle(&mut app, key(KeyCode::F(3)));
        event::handle(&mut app, key(KeyCode::F(3)));
        for code in [KeyCode::End, KeyCode::Down, KeyCode::Right, KeyCode::PageUp] {
            event::handle(&mut app, key(code));
            assert_eq!(app.byte_position(), 0);
        }
        let screen = inspector_screen(&app, 30, 14);
        if app.selected_packet().unwrap().bytes.is_empty() {
            assert!(screen.contains("No captured bytes"), "{screen}");
        } else {
            assert!(screen.contains("5a") && screen.contains("| Z"), "{screen}");
        }
    }
}

#[test]
fn traffic_inspector_keeps_its_frame_and_reaches_the_end_in_hex_and_ascii() {
    use packrat_tui::app::PacketPane;

    for width in [42, 120] {
        let mut app = App::new_for_test();
        app.auto_scroll = true;
        let mut payload = vec![0; 512];
        payload.push(b'Z');
        let packet = tcp_payload_packet(1, &payload);
        let last = packet.bytes.len() - 1;
        app.inject_packet(packet);

        event::handle(&mut app, key(KeyCode::Right));
        assert_eq!(app.packet_pane, PacketPane::Fields);
        event::handle(&mut app, key(KeyCode::Down));
        assert_eq!(app.field_position(), 1);
        app.inject_packet(tcp_packet(2));
        assert_eq!(app.selected_packet().unwrap().no, 1);

        event::handle(&mut app, key(KeyCode::Char('/')));
        for c in "tcp.seq".chars() {
            event::handle(&mut app, key(KeyCode::Char(c)));
        }
        event::handle(&mut app, key(KeyCode::Enter));
        let field_screen = inspector_screen(&app, width, 24);
        assert!(field_screen.contains("16909060"), "{field_screen}");
        event::handle(&mut app, key(KeyCode::Enter));
        assert_eq!(app.packet_pane, PacketPane::Bytes);
        assert_eq!(app.byte_position(), 38);
        let bytes_screen = inspector_screen(&app, width, 24);
        assert!(bytes_screen.contains("0x0026 (38)"), "{bytes_screen}");

        event::handle(&mut app, key(KeyCode::Down));
        let row_width = app.byte_position() - 38;
        assert!((1..=16).contains(&row_width));
        let moved = inspector_screen(&app, width, 24);
        assert!(moved.contains(&format!("0x{:04x} ({})", 38 + row_width, 38 + row_width)), "{moved}");
        event::handle(&mut app, key(KeyCode::Up));
        assert_eq!(app.byte_position(), 38);
        event::handle(&mut app, key(KeyCode::Right));
        assert_eq!(app.byte_position(), 39);
        event::handle(&mut app, key(KeyCode::Left));
        assert_eq!(app.byte_position(), 38);
        event::handle(&mut app, key(KeyCode::PageDown));
        assert_eq!(app.byte_position(), 38 + 8 * row_width);
        event::handle(&mut app, key(KeyCode::End));
        event::handle(&mut app, key(KeyCode::Right));
        assert_eq!(app.byte_position(), last);
        let end_screen = inspector_screen(&app, width, 24);
        assert!(end_screen.lines().any(|line| {
            line.split_once('|').is_some_and(|(hex, ascii)| hex.contains("5a") && ascii.contains('Z'))
        }), "{end_screen}");

        event::handle(&mut app, key(KeyCode::Esc));
        event::handle(&mut app, key(KeyCode::Down));
        assert_eq!(app.selected_packet().unwrap().no, 2);
        assert_eq!(app.byte_position(), 0);
        assert!(app.field_query().is_empty());
    }
}

#[test]
fn investigation_adds_packets_without_losing_its_view_and_scrolls_the_tray() {
    let mut app = App::new_for_test();
    for frame in 1..=30 {
        app.inject_packet(tcp_payload_packet(frame, b"ABCDEFG"));
    }
    app.selected = Some(0);
    event::handle(&mut app, key(KeyCode::Enter));
    assert_eq!(app.investigation_view, InvestigationView::Decode);
    event::handle(&mut app, key(KeyCode::F(3)));
    event::handle(&mut app, key(KeyCode::End));
    let last_byte = app.byte_position();

    event::handle(&mut app, key(KeyCode::Char('a')));
    assert_eq!(app.active_tab, Tab::Packets);
    event::handle(&mut app, key(KeyCode::Right));
    event::handle(&mut app, key(KeyCode::Esc));
    event::handle(&mut app, key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Investigate);
    assert_eq!(app.byte_position(), last_byte);

    event::handle(&mut app, key(KeyCode::Char('a')));
    for _ in 0..29 {
        event::handle(&mut app, key(KeyCode::Down));
        event::handle(&mut app, key(KeyCode::Char('m')));
    }
    event::handle(&mut app, key(KeyCode::Char('m')));
    assert_eq!(app.worklist.packet_nos(), (1..=30).collect::<Vec<_>>());
    event::handle(&mut app, key(KeyCode::Esc));
    assert_eq!(app.active_tab, Tab::Investigate);
    assert_eq!(app.investigation_view, InvestigationView::Bytes);
    assert_eq!(app.active_investigation_packet().unwrap().no, 30);
    assert_eq!(app.byte_position(), 0);
    let screen = inspector_screen(&app, 114, 18);
    assert!(screen.contains("> #30"), "{screen}");
    event::handle(&mut app, key(KeyCode::Right));
    assert_eq!(app.byte_position(), 1);
    event::handle(&mut app, key(KeyCode::Char('p')));
    assert_eq!(app.active_investigation_packet().unwrap().no, 29);
    assert_eq!(app.byte_position(), 0);
    event::handle(&mut app, key(KeyCode::F(3)));
    event::handle(&mut app, key(KeyCode::End));
    let end = app.field_position();
    assert!(end > 10);
    event::handle(&mut app, key(KeyCode::Up));
    assert_eq!(app.field_position(), end - 1);
}

#[tokio::test]
async fn investigate_headers_searches_tcp_fields_without_global_palette() {
    let mut app = App::new_for_test();
    app.inject_packet(tcp_packet(1));
    app.selected = Some(0);
    event::handle(&mut app, key(KeyCode::Enter));
    app.investigation_view = InvestigationView::Decode;

    event::handle(&mut app, key(KeyCode::Char('/')));
    event::handle(&mut app, key(KeyCode::Char('t')));
    event::handle(&mut app, key(KeyCode::Char('c')));
    event::handle(&mut app, key(KeyCode::Char('p')));
    event::handle(&mut app, key(KeyCode::Char('.')));
    event::handle(&mut app, key(KeyCode::Char('s')));
    event::handle(&mut app, key(KeyCode::Char('e')));
    event::handle(&mut app, key(KeyCode::Char('q')));
    event::handle(&mut app, key(KeyCode::Enter));

    assert!(!app.search_open);
    assert!(!app.header_searching);
    assert_eq!(app.visible_packet_header_fields()[0].path, "tcp.seq");
    assert_eq!(app.visible_packet_header_fields()[0].value, "16909060");
}

#[tokio::test]
async fn investigate_header_jumps_to_keyboard_byte_interpreter() {
    let mut app = App::new_for_test();
    app.inject_packet(tcp_packet(1));
    app.selected = Some(0);
    event::handle(&mut app, key(KeyCode::Enter));
    app.investigation_view = InvestigationView::Decode;

    event::handle(&mut app, key(KeyCode::Char('/')));
    for character in "tcp.seq".chars() {
        event::handle(&mut app, key(KeyCode::Char(character)));
    }
    event::handle(&mut app, key(KeyCode::Enter));
    let expected_offset = app.visible_packet_header_fields()[0].offset.unwrap();
    event::handle(&mut app, key(KeyCode::Enter));

    assert_eq!(app.investigation_view, InvestigationView::Bytes);
    assert_eq!(app.byte_cursor, expected_offset);

    event::handle(&mut app, key(KeyCode::Char('l')));
    assert_eq!(app.byte_cursor, expected_offset + 1);
    event::handle(&mut app, key(KeyCode::Char('g')));
    assert_eq!(app.byte_cursor, 0);
    event::handle(&mut app, key(KeyCode::Char('G')));
    assert_eq!(
        app.byte_cursor,
        app.active_investigation_packet().unwrap().bytes.len() - 1
    );
}

#[tokio::test]
async fn investigate_derived_header_without_offset_stays_in_headers() {
    let mut app = App::new_for_test();
    app.inject_packet(tcp_packet(1));
    app.selected = Some(0);
    event::handle(&mut app, key(KeyCode::Enter));
    app.investigation_view = InvestigationView::Decode;

    event::handle(&mut app, key(KeyCode::Down));
    assert_eq!(app.visible_packet_header_fields()[1].path, "frame.number");
    assert_eq!(app.visible_packet_header_fields()[1].offset, None);
    event::handle(&mut app, key(KeyCode::Enter));

    assert_eq!(app.investigation_view, InvestigationView::Decode);
    assert!(
        app.status_msg
            .as_deref()
            .unwrap_or_default()
            .contains("no byte offset")
    );
}

#[tokio::test]
async fn investigate_s_opens_follow_stream_for_active_packet() {
    let mut app = App::new_for_test();
    app.inject_packet(tcp_payload_packet(1, b"GET /admin HTTP/1.1\r\n\r\n"));
    app.selected = Some(0);
    event::handle(&mut app, key(KeyCode::Enter));
    app.investigation_view = InvestigationView::Flow;

    event::handle(&mut app, key(KeyCode::Char('s')));

    let Some(overlay) = &app.stream_overlay else {
        panic!("stream overlay did not open");
    };
    assert_eq!(overlay.segments.len(), 1);
    assert!(overlay.segments[0].1.starts_with(b"GET /admin"));
}

#[tokio::test]
async fn investigate_equals_compares_active_packet_with_next_worklist_packet() {
    let mut app = App::new_for_test();
    app.inject_packet(tcp_packet(1));
    let mut second = tcp_packet(2);
    second.bytes[38..42].copy_from_slice(&99_u32.to_be_bytes());
    app.inject_packet(second);
    app.selected = Some(0);
    event::handle(&mut app, key(KeyCode::Enter));
    app.active_tab = Tab::Packets;
    app.selected = Some(1);
    event::handle(&mut app, key(KeyCode::Char('m')));
    app.worklist.prev();
    app.active_tab = Tab::Investigate;

    event::handle(&mut app, key(KeyCode::Char('=')));
    let comparison = app.packet_comparison.as_ref().expect("comparison overlay");
    assert_eq!((comparison.left_no, comparison.right_no), (1, 2));
    assert!(
        comparison
            .field_differences
            .iter()
            .any(|difference| difference.path == "tcp.seq")
    );

    event::handle(&mut app, key(KeyCode::Esc));
    assert!(app.packet_comparison.is_none());
    assert_eq!(app.worklist.active_packet_no(), Some(1));
}

#[tokio::test]
async fn theme_picker_esc_closes() {
    let mut app = App::new_for_test();
    app.theme_picker_open = true;
    event::handle(&mut app, key(KeyCode::Esc));
    assert!(!app.theme_picker_open);
}

#[tokio::test]
async fn theme_picker_j_moves_cursor_down() {
    let mut app = App::new_for_test();
    app.theme_picker_open = true;
    app.theme_picker_cursor = 0;
    event::handle(&mut app, key(KeyCode::Char('j')));
    assert_eq!(app.theme_picker_cursor, 1);
}

#[tokio::test]
async fn theme_picker_k_moves_cursor_up() {
    let mut app = App::new_for_test();
    app.theme_picker_open = true;
    app.theme_picker_cursor = 2;
    event::handle(&mut app, key(KeyCode::Char('k')));
    assert_eq!(app.theme_picker_cursor, 1);
}

#[tokio::test]
async fn theme_picker_k_clamps_at_zero() {
    let mut app = App::new_for_test();
    app.theme_picker_open = true;
    app.theme_picker_cursor = 0;
    event::handle(&mut app, key(KeyCode::Char('k')));
    assert_eq!(app.theme_picker_cursor, 0);
}

#[tokio::test]
async fn shift_p_opens_project_manager() {
    let mut app = App::new_for_test();
    event::handle(&mut app, shift('P'));
    assert!(app.project_manager_open);
}

#[tokio::test]
async fn project_manager_esc_closes() {
    let mut app = App::new_for_test();
    app.project_manager_open = true;
    event::handle(&mut app, key(KeyCode::Esc));
    assert!(!app.project_manager_open);
}

#[test]
fn new_project_previews_the_full_name_and_keeps_an_existing_case() {
    use packrat_tui::ui::project_manager::{PmField, PmTab};
    use ratatui::{Terminal, backend::TestBackend};

    let mut app = App::new_for_test();
    let send = |app: &mut App, code| event::handle(app, key(code));
    send(&mut app, KeyCode::Char('P'));
    send(&mut app, KeyCode::Tab);
    send(&mut app, KeyCode::Enter);
    for ch in "periodic alert".chars() {
        send(&mut app, KeyCode::Char(ch));
    }
    send(&mut app, KeyCode::Enter);
    assert!(app.project_manager.new_path.is_empty());
    let mut terminal = Terminal::new(TestBackend::new(180, 40)).unwrap();
    terminal.draw(|frame| packrat_tui::ui::draw(frame, &app)).unwrap();
    assert!(terminal.backend().to_string().contains("periodic_alert.packrat.json"));

    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("previous.json");
    std::fs::write(&path, b"previous evidence").unwrap();
    send(&mut app, KeyCode::Tab);
    send(&mut app, KeyCode::Tab);
    send(&mut app, KeyCode::Enter);
    for ch in path.to_string_lossy().chars() {
        send(&mut app, KeyCode::Char(ch));
    }
    send(&mut app, KeyCode::Enter);
    send(&mut app, KeyCode::Tab);
    send(&mut app, KeyCode::Enter);
    assert!(app.project_manager_open);
    assert_eq!(app.project_manager.tab, PmTab::New);
    assert!(app.project_manager.status.as_deref().unwrap().contains("already exists"));
    assert_eq!(std::fs::read(path).unwrap(), b"previous evidence");
    send(&mut app, KeyCode::BackTab);
    assert_eq!(app.project_manager.active_field, PmField::Path);
}

#[test]
fn project_open_path_accepts_q_as_its_first_character() {
    use packrat_tui::ui::project_manager::PmTab;

    let mut app = App::new_for_test();
    event::handle(&mut app, shift('P'));
    event::handle(&mut app, key(KeyCode::Tab));
    for _ in 0..4 {
        event::handle(&mut app, key(KeyCode::Tab));
    }
    assert_eq!(app.project_manager.tab, PmTab::Open);

    assert!(!event::handle(&mut app, key(KeyCode::Char('q'))));
    assert!(app.project_manager_open);
    assert_eq!(app.project_manager.open_path, "q");
}

#[tokio::test]
async fn help_key_opens_help() {
    let mut app = App::new_for_test();
    // 'h' opens help from most tabs — use Craft where it's explicitly handled
    app.active_tab = Tab::Craft;
    event::handle(&mut app, key(KeyCode::Char('h')));
    assert!(app.show_help);
}

#[tokio::test]
async fn help_esc_closes_help() {
    let mut app = App::new_for_test();
    app.show_help = true;
    event::handle(&mut app, key(KeyCode::Esc));
    assert!(!app.show_help);
}

#[tokio::test]
async fn help_h_closes_help() {
    let mut app = App::new_for_test();
    app.show_help = true;
    event::handle(&mut app, key(KeyCode::Char('h')));
    assert!(!app.show_help);
}

#[tokio::test]
async fn notebook_n_enters_edit_mode() {
    let mut app = nb_app();
    event::handle(&mut app, key(KeyCode::Char('n')));
    assert!(app.notebook_editing);
}

#[tokio::test]
async fn notebook_edit_chars_go_to_input() {
    let mut app = nb_app();
    app.notebook_editing = true;
    event::handle(&mut app, key(KeyCode::Char('H')));
    event::handle(&mut app, key(KeyCode::Char('i')));
    assert_eq!(app.notebook_input, "Hi");
}

#[tokio::test]
async fn notebook_edit_backspace_deletes_char() {
    let mut app = nb_app();
    app.notebook_editing = true;
    app.notebook_input = "Hello".to_string();
    event::handle(&mut app, key(KeyCode::Backspace));
    assert_eq!(app.notebook_input, "Hell");
}

#[tokio::test]
async fn notebook_edit_enter_saves_note() {
    let mut app = nb_app();
    app.notebook_editing = true;
    app.notebook_input = "My note".to_string();
    event::handle(&mut app, key(KeyCode::Enter));
    assert!(!app.notebook_editing);
    assert!(app.notebook_input.is_empty());
    assert_eq!(app.notebook.len(), 1);
    assert_eq!(app.notebook.all()[0].text, "My note");
}

#[tokio::test]
async fn notebook_edit_enter_empty_does_not_save() {
    let mut app = nb_app();
    app.notebook_editing = true;
    // input is empty
    event::handle(&mut app, key(KeyCode::Enter));
    assert!(!app.notebook_editing);
    assert_eq!(app.notebook.len(), 0);
}

#[tokio::test]
async fn notebook_edit_esc_cancels() {
    let mut app = nb_app();
    app.notebook_editing = true;
    app.notebook_input = "Typed but cancelled".to_string();
    event::handle(&mut app, key(KeyCode::Esc));
    assert!(!app.notebook_editing);
    assert!(app.notebook_input.is_empty());
    assert_eq!(app.notebook.len(), 0);
}

#[tokio::test]
async fn notebook_slash_enters_search() {
    let mut app = nb_app();
    event::handle(&mut app, key(KeyCode::Char('/')));
    assert!(app.notebook_searching);
    assert!(app.notebook_search.is_empty());
}

#[tokio::test]
async fn notebook_search_chars_accumulate() {
    let mut app = nb_app();
    app.notebook_searching = true;
    for character in "jack".chars() {
        event::handle(&mut app, key(KeyCode::Char(character)));
    }
    assert_eq!(app.notebook_search, "jack");
}

#[tokio::test]
async fn notebook_search_backspace() {
    let mut app = nb_app();
    app.notebook_searching = true;
    app.notebook_search = "dnss".to_string();
    event::handle(&mut app, key(KeyCode::Backspace));
    assert_eq!(app.notebook_search, "dns");
}
