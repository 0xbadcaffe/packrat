use super::*;

// ─── Main handler ─────────────────────────────────────────────────────────────

pub(super) fn handle_investigate(app: &mut App, key: KeyEvent) {
    if let Some(view) = &mut app.correlation {
        match key.code {
            KeyCode::Esc | KeyCode::Char('r') => app.correlation = None,
            KeyCode::Enter => app.follow_correlation(),
            KeyCode::Up | KeyCode::Char('k') => view.cursor = view.cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => view.cursor = (view.cursor+1).min(view.rows.len()-1),
            KeyCode::Home => view.cursor = 0,
            KeyCode::End => view.cursor = view.rows.len()-1,
            _ => {}
        }
        return;
    }
    if handle_field_search(app, key.code) {
        return;
    }

    let pane = match app.investigation_view {
        InvestigationView::Decode => PacketPane::Fields,
        InvestigationView::Bytes => PacketPane::Bytes,
        _ => PacketPane::List,
    };
    if key.code == KeyCode::F(3) {
        app.investigation_view = if pane == PacketPane::Fields {
            app.focus_field_bytes();
            InvestigationView::Bytes
        } else {
            InvestigationView::Decode
        };
        return;
    }
    if handle_inspector_keys(app, pane, key.code) {
        return;
    }

    if global_tab_switch(app, &key) {
        return;
    }

    match key.code {
        KeyCode::Enter | KeyCode::Char('u') if app.investigation_view == InvestigationView::Flow => {
            app.visit_tcp_payload(key.code == KeyCode::Char('u'));
        }
        KeyCode::Enter if app.investigation_view == InvestigationView::Transactions => {
            app.visit_transaction(false);
        }
        KeyCode::Char('u') if app.investigation_view == InvestigationView::Transactions => {
            app.visit_transaction(true);
        }
        KeyCode::Left if app.investigation_view == InvestigationView::Transactions => {
            app.cycle_exchange(false);
        }
        KeyCode::Right if app.investigation_view == InvestigationView::Transactions => {
            app.cycle_exchange(true);
        }
        KeyCode::Char('r') if pane == PacketPane::Fields => app.correlate_field(),
        KeyCode::Char('o') => {
            app.investigation_view = InvestigationView::Flow;
            app.investigation_scroll = 0;
        }
        KeyCode::Char('t') => {
            app.investigation_view = InvestigationView::Transactions;
            app.investigation_scroll = 0;
        }
        KeyCode::Char('[') => app.investigation_prev_view(),
        KeyCode::Char(']') => app.investigation_next_view(),
        KeyCode::Char('n') => app.worklist_next_packet(),
        KeyCode::Char('p') => app.worklist_prev_packet(),
        KeyCode::Down if pane == PacketPane::List => app.worklist_next_packet(),
        KeyCode::Up if pane == PacketPane::List => app.worklist_prev_packet(),
        KeyCode::Char('j') => app.investigation_scroll_down(),
        KeyCode::Char('k') => app.investigation_scroll_up(),
        KeyCode::Char('w') => app.toggle_worklist(),
        KeyCode::Char('d') | KeyCode::Delete => app.remove_active_worklist_packet(),
        KeyCode::Char('a' | 'l' | 'v') => {
            app.packet_pane = PacketPane::List;
            app.navigate_to(Tab::Packets);
        }
        KeyCode::Char('s') => app.open_active_investigation_stream_overlay(),
        KeyCode::Char('=') => app.open_packet_comparison(),
        KeyCode::Esc => app.close_worklist(),
        KeyCode::Char('g') => app.investigation_scroll = 0,
        KeyCode::Tab | KeyCode::F(2) => app.open_view_menu(),
        _ => {}
    }
}

pub(super) fn handle_packet_preview(app: &mut App, key: KeyEvent) -> bool {
    if handle_field_search(app, key.code) {
        return true;
    }
    match key.code {
        KeyCode::F(3) => {
            app.packet_pane = match app.packet_pane {
                PacketPane::List => PacketPane::Fields,
                PacketPane::Fields => {
                    app.focus_field_bytes();
                    PacketPane::Bytes
                }
                PacketPane::Bytes => PacketPane::List,
            };
        }
        KeyCode::Right if app.packet_pane == PacketPane::List => app.packet_pane = PacketPane::Fields,
        KeyCode::Char('v') => {
            app.packet_pane = PacketPane::List;
            if app.navigation_history.last() == Some(&Tab::Investigate) {
                app.navigate_back();
            } else {
                app.navigate_to(Tab::Investigate);
            }
        }
        _ => return handle_inspector_keys(app, app.packet_pane, key.code),
    }
    true
}

fn handle_field_search(app: &mut App, code: KeyCode) -> bool {
    if !app.field_search_active() {
        return false;
    }
    match code {
        KeyCode::Esc | KeyCode::Enter => app.close_header_search(),
        KeyCode::Backspace => app.pop_header_search(),
        KeyCode::Char(c) => app.update_header_search(c),
        _ => {}
    }
    true
}

pub(super) fn handle_inspector_keys(app: &mut App, pane: PacketPane, code: KeyCode) -> bool {
    match (pane, code) {
        (PacketPane::Bytes, KeyCode::Char('b')) => {
            app.open_byte_lab();
            return true;
        }
        (PacketPane::Fields | PacketPane::Bytes, KeyCode::Char('y' | 'Y')) => {
            app.copy_inspection(code == KeyCode::Char('Y'));
            return true;
        }
        (PacketPane::Fields, KeyCode::Down | KeyCode::Char('j')) => app.header_cursor_down(),
        (PacketPane::Fields, KeyCode::Up | KeyCode::Char('k')) => app.header_cursor_up(),
        (PacketPane::Fields, KeyCode::Home | KeyCode::Char('g')) => app.header_cursor_home(),
        (PacketPane::Fields, KeyCode::End | KeyCode::Char('G')) => app.header_cursor_end(),
        (PacketPane::Fields, KeyCode::PageUp) => app.move_header_cursor(false, 8),
        (PacketPane::Fields, KeyCode::PageDown) => app.move_header_cursor(true, 8),
        (PacketPane::Fields, KeyCode::Enter | KeyCode::Right) => app.branch_key(true),
        (PacketPane::Fields, KeyCode::Left) => app.branch_key(false),
        (PacketPane::Fields, KeyCode::Char('/')) => app.start_header_search(),
        (PacketPane::Fields, KeyCode::Char('c')) => app.clear_header_search(),
        (PacketPane::Fields, KeyCode::Char('f')) => app.apply_selected_header_filter(),
        (PacketPane::Bytes, KeyCode::Left | KeyCode::Char('h')) => app.byte_cursor_left(),
        (PacketPane::Bytes, KeyCode::Right | KeyCode::Char('l')) => app.byte_cursor_right(),
        (PacketPane::Bytes, KeyCode::Up | KeyCode::Char('k')) => app.byte_cursor_up(),
        (PacketPane::Bytes, KeyCode::Down | KeyCode::Char('j')) => app.byte_cursor_down(),
        (PacketPane::Bytes, KeyCode::Home | KeyCode::Char('g')) => app.byte_cursor_home(),
        (PacketPane::Bytes, KeyCode::End | KeyCode::Char('G')) => app.byte_cursor_end(),
        (PacketPane::Bytes, KeyCode::PageUp) => app.move_byte_rows(false, 8),
        (PacketPane::Bytes, KeyCode::PageDown) => app.move_byte_rows(true, 8),
        (PacketPane::Bytes, KeyCode::Char('c')) => {}
        _ => return false,
    }
    if pane == PacketPane::Bytes {
        app.sync_byte_field();
    }
    true
}

pub(super) fn handle_display_filter(app: &mut App, key: KeyEvent) {
    match key.code {
        KeyCode::Esc | KeyCode::Enter => {
            app.filter.active = false;
            app.rebuild_filtered();
        }
        KeyCode::Backspace => {
            app.filter.input.pop();
            app.rebuild_filtered();
        }
        KeyCode::Char(c) => {
            let limit = crate::analysis::display_filter::MAX_DISPLAY_FILTER_BYTES;
            if app.filter.input.len() + c.len_utf8() <= limit {
                app.filter.input.push(c);
                app.rebuild_filtered();
            } else {
                app.set_status(format!("Display filter limit: {limit} bytes"));
            }
        }
        _ => {}
    }
}

pub(super) fn handle_main(app: &mut App, key: KeyEvent) {
    if global_tab_switch(app, &key) {
        return;
    }

    match key.code {
        KeyCode::Tab => app.next_tab(),
        KeyCode::Char('i') => app.switch_interface(),

        KeyCode::Down | KeyCode::Char('j') => {
            if matches!(app.active_tab, Tab::Strings) && !app.capturing {
                let list_len = app.strings_list_len();
                app.strings_move_down(list_len);
            } else {
                app.move_down();
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if matches!(app.active_tab, Tab::Strings) && !app.capturing {
                app.strings_move_up();
            } else {
                app.move_up();
            }
        }
        KeyCode::Enter => {
            if matches!(app.active_tab, Tab::Strings) && !app.capturing {
                app.strings_select();
            } else if matches!(app.active_tab, Tab::Flows) {
                app.flows_jump_to_packets();
            } else if matches!(app.active_tab, Tab::Packets) {
                app.open_selected_packet_investigation();
            }
        }
        KeyCode::Esc => {
            if matches!(app.active_tab, Tab::Strings) {
                app.strings_deselect();
            }
        }
        KeyCode::Char('g') => app.move_top(),
        KeyCode::Home if app.active_tab == Tab::Packets => app.move_top(),
        KeyCode::End if app.active_tab == Tab::Packets => app.move_bottom(),
        KeyCode::Char('G') => app.move_bottom(),
        KeyCode::PageDown => app.page_down(),
        KeyCode::PageUp => app.page_up(),

        KeyCode::Char(' ') => app.toggle_capture(),
        KeyCode::Char('C') | KeyCode::Char('c')
            if matches!(
                app.active_tab,
                Tab::Packets
                    | Tab::Analysis
                    | Tab::Strings
                    | Tab::Dynamic
                    | Tab::Visualize
                    | Tab::Flows
            ) =>
        {
            app.clear_packets()
        }
        KeyCode::Char('m') if matches!(app.active_tab, Tab::Packets) => {
            app.mark_selected_packet_for_investigation()
        }
        KeyCode::Char('v') if app.active_tab == Tab::Analysis => app.navigate_to(Tab::Investigate),
        KeyCode::Char('w') if matches!(app.active_tab, Tab::Packets) => app.toggle_worklist(),

        KeyCode::Char('/') => {
            if matches!(app.active_tab, Tab::Strings) {
                app.strings_search_active = true;
            } else {
                app.clear_flow_packet_filter();
                app.filter.active = true;
            }
        }

        KeyCode::Char('h') => app.show_help = true,
        KeyCode::Char('r') => app.reload_lua_plugins(),
        KeyCode::Char('a') if matches!(app.active_tab, Tab::Packets) => app.open_autopsy(),

        KeyCode::Char('b') if matches!(app.active_tab, Tab::Flows) => app.flows_sort_bytes(),
        KeyCode::Char('p') if matches!(app.active_tab, Tab::Flows) => app.flows_sort_packets(),
        KeyCode::Char('t') if matches!(app.active_tab, Tab::Flows) => app.flows_sort_time(),
        KeyCode::Char('s') if matches!(app.active_tab, Tab::Flows) => app.flows_sort_beacon(),
        KeyCode::Char('f') if matches!(app.active_tab, Tab::Flows) => app.flows_open_stream(),

        _ => {}
    }
}
