use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
};

use crate::app::AppView as App;
use crate::craft::{
    CraftState, F_DPORT, F_L4_FL, F_PAYLOAD, F_PAYLOAD_MODE, F_PROTO, F_SPORT,
    PREVIEW_BYTES_PER_ROW, PROTOCOLS, Transport,
};
use crate::ui::theme::*;

pub fn draw(f: &mut Frame, app: &App, area: Rect) {
    let [body, footer] = Layout::vertical([Constraint::Min(1), Constraint::Length(2)]).areas(area);
    let [form, preview] = if area.width >= 86 {
        Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)]).areas(body)
    } else {
        Layout::vertical([Constraint::Percentage(63), Constraint::Percentage(37)]).areas(body)
    };

    draw_form(f, &app.craft, form);
    draw_preview(f, &app.craft, preview);
    draw_footer(f, &app.craft, footer);
    if let Some(selected) = app.craft.picker {
        draw_picker(f, app, area, selected);
    }
}

fn panel(title: &str) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(C_BORDER()))
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(C_CYAN()).add_modifier(Modifier::BOLD),
        ))
        .style(Style::default().bg(C_BG()))
}

fn draw_form(f: &mut Frame, craft: &CraftState, area: Rect) {
    let block = panel("Generate packets · local analysis");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let hint_height = if inner.height >= 7 { 2 } else { 1 };
    let [form, hint] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(hint_height)]).areas(inner);
    let fields = craft.visible_fields();
    let focused_row = fields
        .iter()
        .position(|&index| index == craft.focused)
        .unwrap_or(0);
    let offset = focused_row.saturating_sub(usize::from(form.height.saturating_sub(1)));
    let label_width = usize::from((form.width / 2).min(17));
    let value_width = usize::from(form.width).saturating_sub(label_width + 2);

    let rows: Vec<_> = fields
        .iter()
        .copied()
        .skip(offset)
        .take(usize::from(form.height))
        .map(|index| {
            let focused = craft.focused == index;
            let style = if focused {
                Style::default().fg(C_CYAN()).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(C_FG2())
            };
            let value_style = if focused && craft.editing {
                Style::default().fg(C_YELLOW())
            } else {
                Style::default().fg(C_FG())
            };
            let label = truncate(craft.field_label(index), label_width);
            let spaces = label_width.saturating_sub(Span::raw(&label).width());
            Line::from(vec![
                Span::styled(if focused { "› " } else { "  " }, style),
                Span::styled(format!("{label}{}", " ".repeat(spaces)), style),
                Span::styled(field_value(craft, index, value_width), value_style),
            ])
        })
        .collect();
    f.render_widget(Paragraph::new(rows), form);

    f.render_widget(
        Paragraph::new(craft.field_hint(craft.focused))
            .wrap(Wrap { trim: true })
            .style(Style::default().fg(C_FG3())),
        hint,
    );
}

fn field_value(craft: &CraftState, index: usize, width: usize) -> String {
    let value = &craft.fields[index].value;
    if craft.editing && craft.focused == index {
        let cursor = "▏";
        let mut display = String::new();
        let mut used = Span::raw(cursor).width();
        for character in value[..craft.cursor].chars().rev() {
            let character = printable(character);
            let character_width = Span::raw(&character).width();
            if used + character_width > width {
                break;
            }
            display.insert_str(0, &character);
            used += character_width;
        }
        display.push_str(cursor);
        display.push_str(&truncate(
            &value[craft.cursor..],
            width.saturating_sub(used),
        ));
        return display;
    }

    let display = if index == F_PROTO {
        format!("{}  ▾", craft.protocol_label())
    } else if index == F_PAYLOAD_MODE {
        format!("{value}  ↻")
    } else if value.is_empty() {
        match index {
            F_SPORT => "49152 (default)".into(),
            F_DPORT => "9000 (default)".into(),
            F_PAYLOAD => "(empty)".into(),
            F_L4_FL if craft.transport() == Some(Transport::Tcp) => "SYN (default)".into(),
            F_L4_FL if craft.transport() == Some(Transport::Udp) => "Automatic".into(),
            F_L4_FL if craft.transport() == Some(Transport::Icmp) => "8:0 (echo request)".into(),
            _ => "—".into(),
        }
    } else {
        return truncate(value, width);
    };
    truncate(&display, width)
}

fn printable(character: char) -> String {
    if character.is_control() {
        character.escape_debug().to_string()
    } else {
        character.to_string()
    }
}

fn truncate(text: &str, width: usize) -> String {
    let mut result = String::new();
    let mut used = 0;
    for character in text.chars() {
        let character = printable(character);
        used += Span::raw(&character).width();
        if used > width {
            break;
        }
        result.push_str(&character);
    }
    result
}

fn draw_preview(f: &mut Frame, craft: &CraftState, area: Rect) {
    let block = panel("Frame preview · hex / ASCII");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let packet = match craft.build_packet(0) {
        Ok(packet) => packet,
        Err(error) => {
            f.render_widget(
                Paragraph::new(error)
                    .wrap(Wrap { trim: true })
                    .style(Style::default().fg(C_RED())),
                inner,
            );
            return;
        }
    };

    let transport = match craft.transport() {
        Some(Transport::Tcp) => "TCP",
        Some(Transport::Udp) => "UDP",
        Some(Transport::Icmp) => "ICMP",
        Some(Transport::Arp) => "ARP",
        None => "",
    };
    let endpoint = |ip: &str, port: Option<u16>| {
        port.map_or_else(|| ip.to_string(), |port| format!("{ip}:{port}"))
    };
    let mut lines = Vec::new();
    if inner.height >= 3 {
        lines.push(Line::styled(
            format!("{transport} · {} frame bytes", packet.bytes.len()),
            Style::default().fg(C_FG2()),
        ));
    }
    if inner.height >= 6 {
        lines.push(Line::raw(format!(
            "{} → {}",
            endpoint(&packet.src, packet.src_port),
            endpoint(&packet.dst, packet.dst_port)
        )));
    }
    let cols = PREVIEW_BYTES_PER_ROW;
    let spare_for_help = usize::from(inner.height >= 5);
    let rows = usize::from(inner.height).saturating_sub(lines.len() + spare_for_help);
    let max_start_row = packet.bytes.len().saturating_sub(1) / cols;
    let start = craft.preview_row.min(max_start_row) * cols;
    for (row, bytes) in packet.bytes[start..].chunks(cols).take(rows).enumerate() {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x} ")).collect();
        let ascii: String = bytes
            .iter()
            .map(|&byte| {
                if byte.is_ascii_graphic() || byte == b' ' {
                    char::from(byte)
                } else {
                    '.'
                }
            })
            .collect();
        lines.push(Line::from(vec![
            Span::styled(
                format!("{:04x}  ", start + row * cols),
                Style::default().fg(C_FG3()),
            ),
            Span::styled(
                format!("{hex:<width$}", width = cols * 3),
                Style::default().fg(C_CYAN()),
            ),
            Span::styled(format!("│ {ascii}"), Style::default().fg(C_FG2())),
        ]));
    }
    if spare_for_help > 0 && (start > 0 || start + rows * cols < packet.bytes.len()) {
        lines.push(Line::styled(
            "PgUp/PgDn  Scroll bytes",
            Style::default().fg(C_FG3()),
        ));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_footer(f: &mut Frame, craft: &CraftState, area: Rect) {
    let action = if craft.editing {
        "←/→ Move · Ctrl+U Clear · Enter Apply · Esc Cancel"
    } else if area.width < 85 {
        "Tab Move · Enter Edit · x Add · F2 Views"
    } else {
        "↑/↓ or Tab Move  ·  Enter Choose/edit  ·  x Add locally  ·  f Repeat  ·  F2 Views"
    };
    let status = if let Some(Err(error)) = &craft.result {
        Line::styled(error.as_str(), Style::default().fg(C_RED()))
    } else if craft.flooding {
        Line::styled(
            format!(
                "Local repeat · {} packets/s · {} added · f Stop · </> Rate",
                craft.flood_rate, craft.flood_sent
            ),
            Style::default().fg(C_YELLOW()),
        )
    } else if let Some(Ok(message)) = &craft.result {
        Line::styled(message.as_str(), Style::default().fg(C_GREEN()))
    } else {
        Line::default()
    };
    f.render_widget(
        Paragraph::new(vec![
            Line::styled(action, Style::default().fg(C_FG2())),
            status,
        ]),
        area,
    );
}

fn draw_picker(f: &mut Frame, app: &App, area: Rect, selected: usize) {
    let width = area.width.min(64);
    let count = (PROTOCOLS.len() + app.dissectors.len()).min(12) as u16;
    let height = area.height.min(count + 5);
    let popup = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    f.render_widget(Clear, popup);
    let block = panel("Choose a protocol");
    let inner = block.inner(popup);
    f.render_widget(block, popup);
    let [list, help] = Layout::vertical([Constraint::Min(1), Constraint::Length(3)]).areas(inner);
    let descriptions = PROTOCOLS
        .iter()
        .map(|(name, description)| ListItem::new(format!("{name:<12} {description}")));
    let layouts = app.dissectors.iter().map(|layout| {
        ListItem::new(format!(
            "{} · {} port {} · TOML",
            layout.name,
            layout.transport.to_ascii_uppercase(),
            layout.port
        ))
    });
    let items = descriptions.chain(layouts).collect::<Vec<_>>();
    f.render_stateful_widget(
        List::new(items)
            .highlight_symbol("› ")
            .highlight_style(Style::default().fg(C_CYAN()).add_modifier(Modifier::BOLD)),
        list,
        &mut ListState::default().with_selected(Some(selected)),
    );
    let layout_help = if app.dissectors.is_empty() {
        "Add TOML files under ~/.config/packrat/dissectors/"
    } else {
        "TOML layouts expose editable payload fields"
    };
    f.render_widget(
        Paragraph::new(vec![
            Line::raw(layout_help),
            Line::raw("↑/↓ Move · Enter Select · Esc Cancel · r Reload layouts"),
        ])
        .style(Style::default().fg(C_FG3()))
        .wrap(Wrap { trim: true }),
        help,
    );
}
