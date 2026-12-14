use super::*;

#[test]
fn interpretations_are_endian_aware_and_bounded() {
    use packrat_tui::analysis::byte_lab::interpret;
    let s = interpret(&[255, 254]).join(" ");
    assert!(s.contains("i16 BE -2 / LE -257"));
    assert!(!s.contains("u32"));
    let s = interpret(&1f32.to_be_bytes()).join(" ");
    assert!(s.contains("f32 BE 1e0"));
    assert!(interpret(&[0; 8]).join(" ").contains("1970-01-01"));
}

#[test]
fn bit_cursor_can_cross_a_byte_boundary_and_stop() {
    let mut app = bytes();
    extend(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Char('b'));
    press(&mut app, KeyCode::Char('b'));
    press(&mut app, KeyCode::End);
    let screen = super::cases_3::inspector_screen(&app, 100, 24);
    assert!(
        screen.contains("byte +1 bit 0") && screen.contains("value 1"),
        "{screen}"
    );
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.selected_bytes(), Some(0..2));
}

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
