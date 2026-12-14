use super::*;

fn bytes() -> App {
    let mut app = App::new_for_test();
    app.inject_packet(tcp_payload_packet(1, b"hello"));
    press(&mut app, KeyCode::BackTab);
    app
}

fn press(app: &mut App, code: KeyCode) {
    assert!(!event::handle(app, key(code)));
}

fn extend(app: &mut App, code: KeyCode) {
    assert!(!event::handle(
        app,
        Event::Key(KeyEvent::new(code, KeyModifiers::SHIFT))
    ));
}

#[test]
fn reverse_range_is_in_wire_order_and_clamps() {
    let mut app = bytes();
    press(&mut app, KeyCode::End);
    for _ in 0..4 {
        extend(&mut app, KeyCode::Left);
    }
    assert_eq!(app.selected_bytes(), Some(54..59));
    assert_eq!(app.inspection_copy_text(true).unwrap(), "68 65 6c 6c 6f");
    extend(&mut app, KeyCode::Home);
    assert_eq!(app.selected_bytes(), Some(0..59));
    press(&mut app, KeyCode::Right);
    assert_eq!(app.selected_bytes(), Some(1..2));
}
