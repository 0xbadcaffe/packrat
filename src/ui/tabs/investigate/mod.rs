use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Cell, List, ListItem, Paragraph, Row, Table, Wrap},
};

use crate::analysis::stream::ReassembledStream;
use crate::app::{AppView as App, InvestigationItem, InvestigationView, PacketPane};
use crate::model::evidence::{EvidenceRef, PacketRef};
use crate::net::packet::Packet;
use crate::storage::alert_evidence::{FrameStatus, frame_status};
use crate::ui::helpers::truncate;
use crate::ui::theme::*;

pub fn draw(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(0)])
        .split(area);

    draw_context_header(f, app, chunks[0]);

    if app.worklist.open && area.width >= 100 {
        let [tray, content] = Layout::horizontal([Constraint::Length(23), Constraint::Min(0)])
            .areas(chunks[1]);
        draw_worklist(f, app, tray);
        draw_active_view(f, app, content);
    } else if app.worklist.open && chunks[1].height >= 17 {
        let [tray, content] = Layout::vertical([Constraint::Length(5), Constraint::Min(0)])
            .areas(chunks[1]);
        draw_worklist(f, app, tray);
        draw_active_view(f, app, content);
    } else {
        draw_active_view(f, app, chunks[1]);
    }
}

fn draw_context_header(f: &mut Frame, app: &App, area: Rect) {
    let packet = app.active_investigation_packet();
    let title = packet
        .map(|pkt| {
            format!(
                " Packet #{}  [{}/{}]  {}  {} -> {}  len={} ",
                pkt.no,
                app.worklist.active.map(|index| index + 1).unwrap_or(0),
                app.worklist.items.len(),
                pkt.protocol,
                pkt.src,
                pkt.dst,
                pkt.length,
            )
        })
        .unwrap_or_else(|| {
            app.worklist
                .active
                .and_then(|index| app.worklist.items.get(index))
                .map(|item| format!(" {} ", item.label()))
                .unwrap_or_else(|| " No item selected  Pin from a source view with m ".into())
        });

    let title = format!("{} |{}", app.investigation_view.label(), title);
    let lines = vec![
        Line::styled(title, Style::default().fg(C_CYAN()).add_modifier(Modifier::BOLD)),
        Line::styled("F3 fields/bytes  r correlate field  t transactions  o timeline  [/] views  w tray  a add  n/p packet", Style::default().fg(C_FG3())),
    ];
    f.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(C_BORDER())),
            )
            .style(Style::default().bg(C_BG())),
        area,
    );
}

fn draw_worklist(f: &mut Frame, app: &App, area: Rect) {
    let visible = usize::from(area.height.saturating_sub(2));
    let start = app.worklist.active.unwrap_or(0).saturating_sub(visible / 2)
        .min(app.worklist.items.len().saturating_sub(visible));
    let items: Vec<ListItem> = app
        .worklist
        .items
        .iter()
        .enumerate()
        .skip(start)
        .take(visible)
        .map(|(index, item)| {
            let selected = app.worklist.active == Some(index);
            let label = match item {
                InvestigationItem::Packet(packet_no) => app
                    .packet_by_no(*packet_no)
                    .map(packet_label)
                    .unwrap_or_else(|| format!("#{packet_no} missing")),
                _ => item.label(),
            };
            let style = if selected {
                Style::default()
                    .fg(C_BG())
                    .bg(C_CYAN())
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(C_FG())
            };
            ListItem::new(Line::from(vec![
                Span::styled(if selected { "> " } else { "  " }, style),
                Span::styled(label, style),
            ]))
            .style(if selected {
                Style::default().bg(C_CYAN())
            } else {
                Style::default().bg(C_BG())
            })
        })
        .collect();

    let content = if items.is_empty() {
        vec![ListItem::new(Line::from(vec![Span::styled(
            "No investigation items pinned.",
            Style::default().fg(C_FG3()),
        )]))]
    } else {
        items
    };
    let list = List::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Plain)
                .border_style(Style::default().fg(if app.worklist.open {
                    C_CYAN()
                } else {
                    C_BORDER()
                }))
                .title(Span::styled(
                    " Investigation Tray ",
                    Style::default().fg(C_YELLOW()).add_modifier(Modifier::BOLD),
                )),
        )
        .style(Style::default().bg(C_BG()));
    f.render_widget(list, area);
}

fn draw_active_view(f: &mut Frame, app: &App, area: Rect) {
    if let Some(view) = &app.correlation {
        let height = usize::from(area.height.saturating_sub(2));
        let start = view.cursor.saturating_sub(height / 2)
            .min(view.rows.len().saturating_sub(height));
        let rows = view.rows.iter().enumerate().skip(start).take(height).map(|(index, row)| {
            let value = printable_bytes(row.value.as_deref().unwrap_or("").as_bytes(), 256);
            let text = format!(" #{:<8} {:<12} {}", row.no, row.state, value);
            let style = if index == view.cursor { heading().add_modifier(Modifier::REVERSED) }
                else if row.state == "changed" { Style::default().fg(C_YELLOW()) }
                else { Style::default() };
            ListItem::new(text).style(style)
        });
        let title = format!("{} vs #{} | Up/Down  Enter inspect  Esc back", view.path, view.anchor);
        f.render_widget(List::new(rows).block(panel_owned(title)), area);
        return;
    }
    if app.investigation_view == InvestigationView::Transactions {
        transactions::draw(f, app, area);
        return;
    }
    let Some(packet) = app.active_investigation_packet() else {
        draw_artifact_context(f, app, area);
        return;
    };

    match app.investigation_view {
        InvestigationView::Summary => draw_summary(f, app, packet, area),
        InvestigationView::Decode => super::packet_inspector::draw(f, app, packet, PacketPane::Fields, area),
        InvestigationView::Bytes => super::packet_inspector::draw(f, app, packet, PacketPane::Bytes, area),
        InvestigationView::Flow => draw_flow(f, app, packet, area),
        InvestigationView::Strings => draw_strings(f, app, packet, area),
        InvestigationView::Encrypted => draw_encrypted(f, app, packet, area),
        InvestigationView::Security => draw_security(f, app, packet, area),
        InvestigationView::Notes => draw_notes(f, app, packet, area),
        InvestigationView::Transactions => transactions::draw(f, app, area),
    }
}

fn draw_artifact_context(f: &mut Frame, app: &App, area: Rect) {
    let Some(context) = app.active_investigation_context() else {
        f.render_widget(
            Paragraph::new("No active investigation item.\n\nSelect context in a source view and press M to pin it.")
                .wrap(Wrap { trim: false })
                .block(panel("Investigation Context")),
            area,
        );
        return;
    };
    let mut lines = vec![
        Line::from(Span::styled(
            format!("{}: {}", context.kind, context.title),
            Style::default()
                .fg(if context.available { C_CYAN() } else { C_RED() })
                .add_modifier(Modifier::BOLD),
        )),
        Line::raw(""),
    ];
    for (label, value) in context.details {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{label:<14}"),
                Style::default().fg(C_YELLOW()).add_modifier(Modifier::BOLD),
            ),
            Span::styled(value, Style::default().fg(C_FG())),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "n/p next or previous item  d remove  M pin current source context  Alt+Left back",
        Style::default().fg(C_FG3()),
    )));
    render_wrapped_panel(f, app, lines, "Context Inspector", area);
}

fn draw_summary(f: &mut Frame, app: &App, packet: &Packet, area: Rect) {
    let status = frame_status(packet);
    let length = match (status, packet.capture.as_ref()) {
        (FrameStatus::Complete, Some(meta)) => format!("Length: {} bytes", meta.wire_length),
        (FrameStatus::Truncated, Some(meta)) => format!(
            "Truncated: {} of {} bytes captured", meta.captured_length, meta.wire_length,
        ),
        (FrameStatus::Unreadable, _) => "Invalid capture lengths".into(),
        _ => format!("Length: {} bytes retained; wire length unknown", packet.bytes.len()),
    };
    let length_style = if status == FrameStatus::Complete {
        Style::default()
    } else {
        Style::default().fg(C_YELLOW())
    };
    let mut lines = vec![
        Line::from(vec![Span::styled(
            format!("Frame #{}", packet.no),
            Style::default().fg(C_CYAN()).add_modifier(Modifier::BOLD),
        )]),
        Line::from(format!("Time: {:.6}s", packet.timestamp)),
        Line::from(format!("Protocol: {}", packet.protocol)),
        Line::from(format!(
            "Source: {}{}",
            packet.src,
            packet.src_port.map(|p| format!(":{p}")).unwrap_or_default()
        )),
        Line::from(format!(
            "Destination: {}{}",
            packet.dst,
            packet.dst_port.map(|p| format!(":{p}")).unwrap_or_default()
        )),
        Line::from(Span::styled(length, length_style)),
        Line::from(format!(
            "VLAN: {}",
            packet
                .vlan_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "none".into())
        )),
        Line::raw(""),
        Line::from(vec![Span::styled(
            "Info",
            Style::default().fg(C_YELLOW()).add_modifier(Modifier::BOLD),
        )]),
        Line::from(packet.info.clone()),
        Line::raw(""),
        Line::from(vec![Span::styled(
            "Context",
            Style::default().fg(C_YELLOW()).add_modifier(Modifier::BOLD),
        )]),
        Line::from(format!(
            "Visible packets: {} / total {}",
            app.filtered.len(),
            app.packets.len()
        )),
        Line::from(format!("Investigation items: {}", app.worklist.items.len())),
    ];
    if let Some(scope) = app.saved_packet_capture(packet.no) {
        lines.insert(1, Line::from(format!("Retained evidence subset | Capture: {scope}")));
    }
    render_wrapped_panel(f, app, lines, "Summary", area);
}

fn packet_label(packet: &Packet) -> String {
    format!(
        "#{} {} {} -> {}",
        packet.no,
        packet.protocol,
        truncate(&packet.src, 8),
        truncate(&packet.dst, 8)
    )
}

fn panel(title: &'static str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .border_style(Style::default().fg(C_BORDER()))
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(C_GREEN()).add_modifier(Modifier::BOLD),
        ))
        .style(Style::default().bg(C_BG()))
}

fn panel_owned(title: String) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .border_style(Style::default().fg(C_BORDER()))
        .title(Span::styled(
            title,
            Style::default().fg(C_GREEN()).add_modifier(Modifier::BOLD),
        ))
        .style(Style::default().bg(C_BG()))
}


fn printable_bytes(bytes: &[u8], max: usize) -> String {
    bytes
        .iter()
        .take(max)
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            }
        })
        .collect()
}

fn heading() -> Style {
    Style::default().fg(C_CYAN()).add_modifier(Modifier::BOLD)
}

fn render_wrapped_panel(
    f: &mut Frame,
    app: &crate::app::App,
    lines: Vec<Line<'static>>,
    title: &'static str,
    area: Rect,
) {
    let block = panel(title);
    let inner = block.inner(area);
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let scroll = app.investigation_scroll;
    let offset = if scroll > 0 && inner.height > 0 {
        let max = paragraph.line_count(inner.width).saturating_sub(usize::from(inner.height));
        scroll.min(max).min(usize::from(u16::MAX)) as u16
    } else {
        0
    };
    app.record_investigation_scroll(usize::from(offset));
    f.render_widget(paragraph.scroll((offset, 0)).block(block), area);
}

#[cfg(test)]
#[path = "../../../../tests/unit/investigation_wrapping_tests.rs"]
mod tests;

mod stream;
use stream::*;
mod findings;
use findings::*;
mod transactions;
mod timing;
mod ladder;
mod transactions_dns;
mod transactions_http3;
