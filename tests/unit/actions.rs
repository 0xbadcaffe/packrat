use super::*;
use crossterm::event::Event;

fn press(app: &mut App, code: KeyCode) {
    assert!(!crate::event::handle(
        app,
        Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
    ));
}

#[test]
fn menu_filters_without_leaking_global_keys_and_cancel_restores_view() {
    let mut app = App::new_for_test();
    app.active_tab = Tab::Investigate;
    app.investigation_view = InvestigationView::Summary;
    press(&mut app, KeyCode::F(1));
    press(&mut app, KeyCode::Char('q'));
    press(&mut app, KeyCode::Enter);
    assert!(app.actions.is_some());
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.investigation_view, InvestigationView::Summary);
    press(&mut app, KeyCode::Char(':'));
    for c in "timeline".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    press(&mut app, KeyCode::Enter);
    assert!(app.actions.is_none());
    assert_eq!(app.investigation_view, InvestigationView::Flow);
}

#[test]
fn arrow_selection_and_text_input_are_isolated() {
    let mut app = App::new_for_test();
    app.active_tab = Tab::Packets;
    app.filter.active = true;
    press(&mut app, KeyCode::Char(':'));
    assert_eq!(app.filter.input, ":");
    assert!(app.actions.is_none());
    app.filter.active = false;
    press(&mut app, KeyCode::F(1));
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::End);
    press(&mut app, KeyCode::Enter);
    assert!(app.show_help);
    assert!(app.actions.is_none());
}
