use super::*;
use app::PacketPane;

fn press(app: &mut App, code: KeyCode) {
    assert!(!event::handle(app, key(code)));
}

fn selected(app: &App) -> String {
    app.visible_packet_header_fields()[app.field_position()]
        .path
        .clone()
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
