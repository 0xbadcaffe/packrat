use ratatui::{
    Frame,
    layout::{Alignment, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph},
};

use crate::app::AppView as App;
use crate::ui::theme::*;

pub fn draw(f: &mut Frame, app: &App) {
    let terminal = f.area();
    let width = terminal.width.saturating_sub(2).min(104);
    let height = terminal.height.saturating_sub(2);
    if width < 20 || height < 6 { return; }
    let area = centered_rect(width, height, terminal);

    f.render_widget(Clear, area);

    let sections: &[(&str, &[(&str, &str)])] = &[
        ("Navigation", &[
            ("j / ↓",        "Move down / select next"),
            ("k / ↑",        "Move up / select prev"),
            ("g",            "Jump to top"),
            ("G",            "Jump to bottom"),
            ("PgDn / PgUp",  "Page down / up"),
            ("F1 or :",      "Open actions for this view; type to filter"),
            ("F2",           "Open Navigate"),
            ("← / →",        "In Navigate: switch workspace"),
            ("Esc",          "Close Navigate or return to the previous view"),
            (",",            "Open settings window"),
            ("H S N T O R W G D",  "Direct specialist views"),
        ]),
        ("Capture & Recording", &[
            ("Space",  "Toggle capture on/off"),
            ("C",      "Clear all packets"),
            ("i",      "Switch capture interface"),
            ("B",      "Snapshot baseline for diff"),
        ]),
        ("Analysis & Export", &[
            ("?",   "Open global command palette"),
            ("X",   "Export case bundle (JSON)"),
            ("I",   "Reload IOC feeds from disk"),
            ("a",   "Protocol autopsy (Packets tab)"),
            ("f",   "Open TCP stream (Flows tab)"),
        ]),
        ("Packets Tab", &[
            ("/",     "Filter packet list, or search fields when the Fields pane is focused"),
            ("Tab / Shift+Tab", "Cycle packet list, fields and bytes forward / backward"),
            ("F7 / F8", "Previous / next packet without leaving the current pane"),
            ("Ctrl+G / Ctrl+F", "Frame number / find text or hex:01 02 in current list or tray"),
            ("F4 / F5", "Previous / next byte match, wrapping at the end"),
            ("Find", "hex:01 ?? ff or re:pattern; prefix payload: for transport payloads only"),
            ("f", "Filter traffic by the selected field"),
            ("y / Y", "Copy value or current byte / captured field bytes as hex"),
            ("Shift+arrows", "Extend byte selection; b opens byte analysis"),
            ("← / →", "Collapse or expand a protocol; return to parent or jump to bytes"),
            ("m",     "Pin selected packet and continue browsing; pinned rows show *"),
            ("v",     "Open or return to the investigation tray"),
            ("Esc",   "Return to the list, then to the previous view"),
            ("Enter", "Open selected packet in Investigate"),
            ("a",     "Protocol autopsy overlay"),
        ]),
        ("Investigate View", &[
            ("a",     "Browse packet list; m pins additional packets, Esc/v returns"),
            ("F3",    "Switch between decoded fields and hex/ASCII"),
            ("Arrows", "Move through fields or bytes in the focused pane"),
            ("Enter", "In Fields, jump to the selected field's captured bytes"),
            ("Home / End", "First or last field or byte"),
            ("[/]",   "Previous / next packet screen"),
            ("n / p", "Next / previous investigation item"),
            ("j / k", "Scroll current screen"),
            ("d",     "Remove active item from tray"),
            ("w",     "Show or hide the investigation tray"),
        ]),
        ("Hosts Tab", &[
            ("s / /",  "Search hosts"),
            ("t",      "Tag selected host"),
            ("T",      "Remove tag from selected host"),
            ("c",      "Clear hosts"),
        ]),
        ("Security Tab", &[
            ("[/]",  "Previous / next detector view"),
            ("PgDn / PgUp", "Scroll selected finding details"),
            ("F / f", "Cycle review state / severity filters in the Alert Center"),
            ("a c o w d u t b v i p", "Jump to common detector views"),
            ("V",    "Open selected alert with matching packets in Investigate"),
            ("E",    "Export selected alert evidence to a separate case"),
            ("m",    "Pin selected alert to the investigation tray"),
            ("l / y", "RouteLedger mode / promote observed routes"),
            ("r", "Refresh selected NetRegistry address with WHOIS"),
            ("C",    "Clear alerts and credentials"),
        ]),
        ("Encrypted View", &[
            ("[/]", "Switch TLS / QUIC scope"),
            ("j / k", "Select TLS session"),
            ("c", "Clear current encrypted-traffic view"),
        ]),
        ("Objects Tab", &[
            ("o y m",   "Objects / YARA Rules / YARA Matches panels"),
            ("r",       "Reload YARA rules from disk"),
            ("s",       "Force YARA rescan of all objects"),
        ]),
        ("Rules Tab", &[
            ("t",      "Toggle selected rule on/off"),
            ("r",      "Reload rules from disk"),
            ("C",      "Clear rule hits"),
        ]),
        ("Diff Tab", &[
            ("B",   "Set baseline (global, any tab)"),
            ("d",   "Compute diff vs current packets"),
            ("X",   "Clear diff results"),
        ]),
        ("General", &[
            ("h",   "Show this help"),
            ("Esc", "Close help / cancel"),
            ("q / Ctrl-C", "Quit"),
        ]),
    ];

    let mut lines: Vec<Line> = vec![Line::raw("")];
    for (title, entries) in sections {
        lines.push(Line::from(vec![
            Span::styled(format!("  {}", title), Style::default().fg(C_YELLOW()).add_modifier(Modifier::BOLD)),
        ]));
        lines.push(Line::raw(format!("  {}", "─".repeat(46))));
        for (key, desc) in *entries {
            lines.push(Line::from(vec![
                Span::styled(format!("    {:<26}", key), Style::default().fg(C_CYAN())),
                Span::styled(*desc, Style::default().fg(C_FG2())),
            ]));
        }
        lines.push(Line::raw(""));
    }

    let visible_lines = area.height.saturating_sub(2) as usize;
    let max_scroll = lines.len().saturating_sub(visible_lines) as u16;
    let popup = Paragraph::new(lines)
        .block(Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(C_CYAN()).bg(C_BG2()))
            .style(Style::default().bg(C_BG2()))
            .title(Span::styled(
                " Keyboard Reference  [j/k/PgUp/PgDn scroll]  [h/Esc close] ",
                Style::default().fg(C_CYAN()).bg(C_BG2()).add_modifier(Modifier::BOLD),
            ))
            .title_alignment(Alignment::Center))
        .style(Style::default().bg(C_BG2()))
        .scroll((app.help_scroll.min(max_scroll), 0));

    f.render_widget(popup, area);
}

#[cfg(test)]
#[path = "../../tests/unit/ui_help_tests.rs"]
mod tests;

/// Return a centered Rect with the given percentage width and fixed height (in lines).
fn centered_rect(width: u16, height: u16, r: Rect) -> Rect {
    Rect::new(
        r.x + r.width.saturating_sub(width) / 2,
        r.y + r.height.saturating_sub(height) / 2,
        width,
        height,
    )
}
