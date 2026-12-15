use crate::app::GraphUiModeState;
use crate::app::{App, InvestigationView, ObjectsSubTab, PacketPane, SecuritySubTab};
use crate::model::project::ProjectSaveMode;
use crate::scan::{ScanField, ScanMode};
use crate::tabs::{Tab, Workspace};
use crate::ui::autopsy_overlay::AutopsyPane;
use crate::ui::project_manager::{PmField, PmTab};
use crate::ui::theme::THEME_NAMES;
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};

/// Handle a crossterm event. Returns `true` if the app should quit.
pub fn handle(app: &mut App, event: Event) -> bool {
    if let Event::Paste(text) = &event
        && app.active_tab == Tab::Craft
        && app.craft.editing
        && !app.alert_overlay_open
    {
        if text.contains('\r') {
            app.craft.insert_text(&text.replace("\r\n", "\n").replace('\r', "\n"));
        } else {
            app.craft.insert_text(text);
        }
        return false;
    }
    let Event::Key(key) = event else {
        return false;
    };
    if key.modifiers.contains(KeyModifiers::ALT) && matches!(key.code, KeyCode::Char('0'..='9')) {
        return false;
    }

    if app.alert_overlay_open {
        handle_critical_alert(app, key);
        return false;
    }

    if app.actions.is_some() {
        app.action_key(key);
        return false;
    }

    if app.byte_lab.is_some() {
        app.lab_key(key.code);
        return false;
    }
    if app.about_open {
        if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
            app.about_open = false;
            app.view_menu_open = true;
        }
        return false;
    }

    if app.view_menu_open {
        handle_view_menu(app, key);
        return false;
    }

    let editing_tab = match app.active_tab {
        Tab::Strings => app.strings_search_active,
        Tab::Craft => app.craft.editing || app.craft.picker.is_some(),
        Tab::Security => app.security_tab == SecuritySubTab::Replay && app.replay_editing,
        Tab::Scanner => app.scan_editing,
        Tab::Traceroute => app.traceroute.editing,
        Tab::Notebook => app.notebook_editing || app.notebook_searching,
        Tab::Hosts => app.hosts_searching || app.hosts_tagging,
        Tab::OperatorGraph => app.graph_ui.searching,
        Tab::Investigate | Tab::Packets => app.field_search_active(),
        _ => false,
    };
    let in_text_mode = editing_tab
        || app.packet_find.open
        || app.filter.active
        || app.pcap_import_editing
        || app.search_open
        || app.stream_overlay.as_ref().is_some_and(|overlay| overlay.searching)
        || (app.project_manager_open
            && (app.project_manager.tab == PmTab::Open || app.project_manager.is_text_editing()));

    // Keep shortcut chords out of text fields while allowing Shift for typing.
    if in_text_mode
        && matches!(key.code, KeyCode::Char(_))
        && !(key.modifiers - KeyModifiers::SHIFT).is_empty()
        && !(app.active_tab == Tab::Craft
            && app.craft.editing
            && key.code == KeyCode::Char('u')
            && key.modifiers == KeyModifiers::CONTROL)
    {
        return false;
    }

    let prevent_quit = in_text_mode
        || app.settings_open
        || app.show_help
        || app.stream_overlay.is_some()
        || app.packet_comparison.is_some()
        || app.autopsy_state.is_some();

    if !prevent_quit && is_quit(&key) {
        return true;
    }

    // ── Global command palette ────────────────────────────────────────────────
    if app.search_open {
        handle_search_palette(app, key);
        return false;
    }

    if app.show_help {
        match key.code {
            KeyCode::Esc | KeyCode::Char('h') | KeyCode::Char('q') => {
                app.show_help = false;
                app.help_scroll = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.help_scroll = app.help_scroll.saturating_add(1)
            }
            KeyCode::Up | KeyCode::Char('k') => app.help_scroll = app.help_scroll.saturating_sub(1),
            KeyCode::PageDown => app.help_scroll = app.help_scroll.saturating_add(10),
            KeyCode::PageUp => app.help_scroll = app.help_scroll.saturating_sub(10),
            KeyCode::Home | KeyCode::Char('g') => app.help_scroll = 0,
            KeyCode::End | KeyCode::Char('G') => app.help_scroll = u16::MAX,
            _ => {}
        }
        return false;
    }

    if app.stream_overlay.is_some() {
        handle_stream_overlay(app, key);
        return false;
    }

    if let Some(diff) = &app.packet_comparison {
        let last = diff.left_length.max(diff.right_length).saturating_sub(1);
        match key.code {
            KeyCode::Esc | KeyCode::Char('q' | '=') => app.packet_comparison = None,
            KeyCode::Up => app.comparison_offset = app.comparison_offset.saturating_sub(8),
            KeyCode::Down => app.comparison_offset = (app.comparison_offset + 8).min(last),
            KeyCode::PageUp => app.comparison_offset = app.comparison_offset.saturating_sub(64),
            KeyCode::PageDown => app.comparison_offset = (app.comparison_offset + 64).min(last),
            KeyCode::Home => app.comparison_offset = 0,
            KeyCode::End => app.comparison_offset = last,
            KeyCode::Left => app.comparison_field = app.comparison_field.saturating_sub(1),
            KeyCode::Right => app.comparison_field = (app.comparison_field + 1).min(diff.field_differences.len().saturating_sub(1)),
            _ => {}
        }
        return false;
    }

    if app.autopsy_state.is_some() {
        handle_autopsy(app, key);
        return false;
    }

    if app.pcap_import_editing {
        handle_pcap_import(app, key);
        return false;
    }

    if app.project_manager_open {
        handle_project_manager(app, key);
        return false;
    }

    if app.settings_open {
        handle_settings(app, key);
        return false;
    }

    if app.theme_picker_open {
        handle_theme_picker(app, key);
        return false;
    }

    if app.filter.active {
        handle_display_filter(app, key);
        return false;
    }

    if app.packet_find.open {
        match key.code {
            KeyCode::Esc => app.packet_find.open = false,
            KeyCode::Backspace => { app.packet_find.input.pop(); }
            KeyCode::Enter => app.find_frame(false, false),
            KeyCode::Char(c) if app.packet_find.input.len() < 256 => app.packet_find.input.push(c),
            _ => {}
        }
        return false;
    }
    if app.active_tab == Tab::Investigate && app.correlation.is_some() {
        handle_investigate(app, key);
        return false;
    }
    if !in_text_mode && !app.picking_iface && matches!(key.code, KeyCode::F(1) | KeyCode::Char(':')) {
        app.open_actions();
        return false;
    }
    if !in_text_mode && !app.picking_iface && matches!(app.active_tab, Tab::Packets | Tab::Investigate) {
        if app.inspecting_bytes() && key.modifiers.contains(KeyModifiers::SHIFT)
            && matches!(key.code, KeyCode::Left | KeyCode::Right | KeyCode::Up | KeyCode::Down
                | KeyCode::Home | KeyCode::End | KeyCode::PageDown | KeyCode::PageUp)
        {
            let anchor = app.inspected_packet().map(|pkt| {
                app.byte_anchor.filter(|&(tab,no,_)| tab == app.active_tab && no == pkt.no)
                    .unwrap_or((app.active_tab, pkt.no, app.byte_position()))
            });
            handle_inspector_keys(app, PacketPane::Bytes, key.code);
            app.byte_anchor = anchor;
            return false;
        }
        match key.code {
            KeyCode::Char('g' | 'f') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                app.open_packet_find(key.code == KeyCode::Char('g'));
                return false;
            }
            KeyCode::F(4) | KeyCode::F(5) => {
                app.find_frame(true, key.code == KeyCode::F(4));
                return false;
            }
            KeyCode::F(7) | KeyCode::F(8) => {
                app.step_inspected_packet(key.code == KeyCode::F(8));
                return false;
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let reverse = key.code == KeyCode::BackTab || key.modifiers.contains(KeyModifiers::SHIFT);
                if app.active_tab == Tab::Packets {
                    let from = app.packet_pane;
                    app.packet_pane = match (app.packet_pane, reverse) {
                        (PacketPane::List, false) | (PacketPane::Bytes, true) => PacketPane::Fields,
                        (PacketPane::Fields, false) | (PacketPane::List, true) => PacketPane::Bytes,
                        _ => PacketPane::List,
                    };
                    if from == PacketPane::Fields && app.packet_pane == PacketPane::Bytes {
                        app.focus_field_bytes();
                    }
                } else {
                    handle_investigate(app, KeyEvent::new(KeyCode::F(3), KeyModifiers::NONE));
                }
                return false;
            }
            _ => {}
        }
    }
    if !in_text_mode
        && (key.code == KeyCode::F(2) || (key.code == KeyCode::Tab && app.active_tab != Tab::Craft))
    {
        app.open_view_menu();
        return false;
    }

    if !in_text_mode && key.code == KeyCode::Left && key.modifiers.contains(KeyModifiers::ALT) {
        app.navigate_back();
        return false;
    }

    if !in_text_mode && key.code == KeyCode::Esc
        && app.active_tab == Tab::Packets && app.packet_pane != PacketPane::List
    {
        app.packet_pane = PacketPane::List;
        return false;
    }

    if !in_text_mode && key.code == KeyCode::Esc
        && ((app.active_tab == Tab::Packets
            && app.navigation_history.last() != Some(&Tab::Investigate)
            && app.clear_flow_packet_filter())
            || app.return_to_workspace_home())
    {
        return false;
    }

    if !in_text_mode && app.active_tab == Tab::Analysis
        && app.analysis_section == crate::app::INCIDENT_ANALYSIS_SECTION
        && key.code == KeyCode::Char('x')
    {
        app.approve_active_latch();
        return false;
    }

    if !in_text_mode && app.active_tab == Tab::Analysis
        && app.analysis_section == crate::app::INCIDENT_ANALYSIS_SECTION
        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
    {
        if let Err(message) = app.acknowledge_active_incident() {
            app.set_status(message);
        }
        return false;
    }

    if app.picking_iface {
        handle_iface_picker(app, key);
    } else if app.active_tab == Tab::Strings && app.strings_search_active {
        handle_strings_search(app, key);
    } else {
        if !in_text_mode && handle_global_shortcuts(app, key) {
            return false;
        }

        match app.active_tab {
            Tab::Craft => handle_craft(app, key),
            Tab::Traceroute => handle_traceroute(app, key),
            Tab::Security => handle_security(app, key),
            Tab::Scanner => handle_scanner(app, key),
            Tab::Hosts => handle_hosts(app, key),
            Tab::Notebook => handle_notebook(app, key),
            Tab::Workbench => handle_workbench(app, key),
            Tab::Objects => handle_objects(app, key),
            Tab::Rules => handle_rules(app, key),
            Tab::Diff => handle_diff(app, key),
            Tab::TlsAnalysis => handle_tls(app, key),
            Tab::OperatorGraph => handle_graph(app, key),
            Tab::Investigate => handle_investigate(app, key),
            Tab::Packets => {
                if !handle_packet_preview(app, key) {
                    handle_main(app, key);
                }
            }
            _ => handle_main(app, key),
        }
    }
    false
}

fn handle_global_shortcuts(app: &mut App, key: KeyEvent) -> bool {
    // Open global search palette with '?'
    if key.code == KeyCode::Char('?') {
        app.open_search();
        return true;
    }

    if key.code == KeyCode::Char('p') && key.modifiers.contains(KeyModifiers::CONTROL) {
        app.open_search();
        return true;
    }

    if key.code == KeyCode::Char(',') {
        app.open_settings();
        return true;
    }

    // Project manager with 'P'
    if key.code == KeyCode::Char('P') {
        app.open_project_manager();
        return true;
    }

    // Quick-save project with Ctrl+S
    if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
        app.quick_save_project();
        return true;
    }

    // Theme picker with backslash
    if key.code == KeyCode::Char('\\') {
        app.theme_picker_open = true;
        // Position cursor on the currently selected theme
        let cur = app.selected_theme_name.clone();
        app.theme_picker_cursor = THEME_NAMES.iter().position(|&n| n == cur).unwrap_or(0);
        return true;
    }

    // Export case bundle with 'X' from any tab
    if key.code == KeyCode::Char('X') {
        app.export_case_bundle();
        return true;
    }

    if key.code == KeyCode::Char('!') {
        app.engage_guard_kill_switch();
        return true;
    }

    // Pin the active screen context to the cross-workspace investigation tray.
    if key.code == KeyCode::Char('M') {
        app.pin_current_context();
        return true;
    }

    // Reload IOC feeds with 'I' from any tab
    if key.code == KeyCode::Char('I') {
        app.reload_ioc_feeds();
        return true;
    }

    // Diff baseline snapshot with 'B' from any tab
    if key.code == KeyCode::Char('B') {
        app.diff_snapshot_baseline();
        return true;
    }

    // PCAP instant import with 'L' from any tab
    if key.code == KeyCode::Char('L') {
        if app.offline_review() {
            app.set_status("Open captures separately to preserve offline review evidence scope");
        } else {
            app.pcap_import_editing = true;
        }
        return true;
    }
    false
}

fn is_quit(key: &KeyEvent) -> bool {
    key.code == KeyCode::Char('q')
        || (key.code == KeyCode::Char('c') && key.modifiers == KeyModifiers::CONTROL)
}

fn global_tab_switch(app: &mut App, key: &KeyEvent) -> bool {
    match key.code {
        KeyCode::Char('1') => {
            app.select_workspace(Workspace::Traffic);
            true
        }
        KeyCode::Char('2') => {
            app.select_workspace(Workspace::Inspect);
            true
        }
        KeyCode::Char('3') => {
            app.select_workspace(Workspace::Case);
            true
        }
        KeyCode::Char('4') => {
            app.navigate_to(Tab::Scanner);
            true
        }
        KeyCode::Char('5') => {
            app.select_workspace(Workspace::Case);
            true
        }
        KeyCode::Char('H') => {
            app.navigate_to(Tab::Hosts);
            true
        }
        KeyCode::Char('S') => {
            app.navigate_to(Tab::Security);
            true
        }
        KeyCode::Char('N') => {
            app.navigate_to(Tab::Notebook);
            true
        }
        KeyCode::Char('T') => {
            app.navigate_to(Tab::TlsAnalysis);
            true
        }
        KeyCode::Char('O') => {
            app.navigate_to(Tab::Objects);
            true
        }
        KeyCode::Char('R') => {
            app.navigate_to(Tab::Rules);
            true
        }
        KeyCode::Char('W') => {
            app.navigate_to(Tab::Workbench);
            true
        }
        KeyCode::Char('G') => {
            app.navigate_to(Tab::OperatorGraph);
            true
        }
        KeyCode::Char('D') => {
            app.navigate_to(Tab::Diff);
            true
        }
        KeyCode::Char(',') => {
            app.open_settings();
            true
        }
        _ => false,
    }
}

mod overlays;
use overlays::*;
mod tools;
use tools::*;
mod security;
use security::*;
mod casework;
use casework::*;
mod inspectors;
use inspectors::*;
mod graph;
use graph::*;
mod packets;
use packets::*;
mod analysis;
use analysis::*;
mod preferences;
use preferences::*;
