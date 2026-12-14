use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Paragraph, Wrap},
};

use crate::{
    analysis::packet_fields::PacketField,
    app::{AppView, PacketPane},
    net::packet::Packet,
    ui::theme::*,
};

pub(super) fn draw(
    f: &mut Frame,
    app: &AppView<'_>,
    packet: &Packet,
    focus: PacketPane,
    area: Rect,
) {
    let fields = app.visible_packet_header_fields();
    let field_position = app.field_position().min(fields.len().saturating_sub(1));
    let selected = fields.get(field_position).filter(|field| {
        focus != PacketPane::Bytes
            || field.offset.zip(field.length).is_some_and(|(start, len)| {
                (start..start.saturating_add(len)).contains(&app.byte_position())
            })
    });
    let field_position = if selected.is_none() {
        usize::MAX
    } else {
        field_position
    };
    if area.width >= 78 {
        let [left, right] =
            Layout::horizontal([Constraint::Percentage(45), Constraint::Min(0)]).areas(area);
        draw_fields(
            f,
            app,
            &fields,
            field_position,
            focus == PacketPane::Fields,
            left,
        );
        draw_bytes(f, app, packet, selected, focus == PacketPane::Bytes, right);
    } else if focus == PacketPane::Bytes {
        draw_bytes(f, app, packet, selected, true, area);
    } else {
        draw_fields(
            f,
            app,
            &fields,
            field_position,
            focus == PacketPane::Fields,
            area,
        );
    }
}

fn pane(title: String, focused: bool) -> Block<'static> {
    Block::bordered()
        .title(title)
        .border_style(Style::default().fg(if focused { C_CYAN() } else { C_BORDER() }))
        .style(Style::default().bg(C_BG()).fg(C_FG()))
}

fn selected_style() -> Style {
    Style::default()
        .fg(C_BG())
        .bg(C_CYAN())
        .add_modifier(Modifier::BOLD)
}

fn display_text(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return text.into();
    }
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            escaped.extend(ch.escape_default());
        } else {
            escaped.push(ch);
        }
    }
    escaped.into()
}

fn draw_fields(
    f: &mut Frame,
    app: &AppView<'_>,
    fields: &[PacketField],
    selected: usize,
    focused: bool,
    area: Rect,
) {
    let title = if app.field_search_active() || !app.field_query().is_empty() {
        format!(
            " Fields /{}{} ",
            app.field_query(),
            if app.field_search_active() { "_" } else { "" }
        )
    } else if selected == usize::MAX {
        " Fields ".into()
    } else if fields.is_empty() {
        " Fields ".into()
    } else {
        format!(" Fields {}/{}  / find ", selected + 1, fields.len())
    };
    let block = pane(title, focused);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let Some(field) = fields.get(selected) else {
        let message = if fields.is_empty() {
            "No matching fields"
        } else {
            "Undecoded byte"
        };
        f.render_widget(Paragraph::new(message), inner);
        return;
    };

    let detail_height = inner.height.saturating_sub(1).min(4);
    let [rows, detail] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(detail_height)]).areas(inner);
    let visible = usize::from(rows.height);
    let start = selected
        .saturating_sub(visible / 2)
        .min(fields.len().saturating_sub(visible));
    let lines: Vec<_> = fields
        .iter()
        .enumerate()
        .skip(start)
        .take(visible)
        .map(|(index, field)| {
            let prefix = if index == selected { "> " } else { "  " };
            let label = if field.path.starts_with("layer.") {
                let marker = if app.layer_collapsed(&field.layer) {
                    "▸"
                } else {
                    "▾"
                };
                format!("{prefix}{marker} {}", display_text(&field.layer))
            } else {
                format!(
                    "{prefix}  {} = {}",
                    display_text(&field.label),
                    display_text(&field.value)
                )
            };
            Line::styled(
                label,
                if index == selected {
                    selected_style()
                } else {
                    Style::default().fg(C_FG())
                },
            )
        })
        .collect();
    f.render_widget(Paragraph::new(lines), rows);
    if detail.height == 0 {
        return;
    }
    if field.path.starts_with("layer.") {
        f.render_widget(Paragraph::new("← collapse  → expand"), detail);
        return;
    }
    let location = match (field.offset, field.length) {
        (Some(offset), Some(length)) => format!("0x{offset:04x} +{length} B"),
        (Some(offset), None) => format!("0x{offset:04x}"),
        _ => "metadata".into(),
    };
    let detail_lines = vec![
        Line::styled(
            format!("{}  {location}", display_text(&field.path)),
            Style::default().fg(C_CYAN()),
        ),
        Line::raw(display_text(&field.value)),
    ];
    f.render_widget(
        Paragraph::new(detail_lines).wrap(Wrap { trim: false }),
        detail,
    );
}

fn draw_bytes(
    f: &mut Frame,
    app: &AppView<'_>,
    packet: &Packet,
    field: Option<&PacketField>,
    focused: bool,
    area: Rect,
) {
    let selection = app.selected_bytes().filter(|range| range.len() > 1);
    let title = if let Some(range) = &selection {
        format!(
            " Bytes 0x{:04x}..0x{:04x} ({} B) ",
            range.start,
            range.end - 1,
            range.len()
        )
    } else if focused {
        format!(
            " Hex / ASCII  {} ",
            field.map_or("undecoded", |f| f.path.as_str())
        )
    } else {
        " Hex / ASCII ".into()
    };
    let block = if focused {
        pane(title, true).title_bottom(" Shift+arrows select  b analyze ")
    } else {
        pane(title, false)
    };
    let inner = block.inner(area);
    f.render_widget(block, area);
    let bytes = &packet.bytes;
    if bytes.is_empty() {
        f.render_widget(Paragraph::new("No captured bytes"), inner);
        return;
    }

    // Keep the hex and ASCII columns visible together, even in a narrow split.
    let offset_width = format!("{:04x}", bytes.len() - 1).len();
    let stride = (usize::from(inner.width).saturating_sub(offset_width + 3) / 4).clamp(1, 16);
    if focused {
        app.byte_row_width.set(stride);
    }
    let selected_range = selection.or_else(|| {
        field.and_then(|field| {
            let offset = field.offset?;
            let end = offset.checked_add(field.length?)?.min(bytes.len());
            (offset < end).then_some(offset..end)
        })
    });
    let cursor = if !focused {
        selected_range
            .as_ref()
            .map_or(app.byte_position(), |range| range.start)
    } else {
        app.byte_position()
    }
    .min(bytes.len() - 1);

    let details_height = inner.height.saturating_sub(1).min(3);
    let [rows, details] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(details_height)]).areas(inner);
    let visible = usize::from(rows.height);
    let start = (cursor / stride)
        .saturating_sub(visible / 2)
        .min(bytes.len().div_ceil(stride).saturating_sub(visible));
    let lines: Vec<_> = bytes
        .chunks(stride)
        .enumerate()
        .skip(start)
        .take(visible)
        .map(|(row, chunk)| {
            let offset = row * stride;
            let style_at = |index| {
                let at = offset + index;
                if at == cursor {
                    selected_style()
                } else if selected_range
                    .as_ref()
                    .is_some_and(|range| range.contains(&at))
                {
                    Style::default()
                        .fg(C_CYAN())
                        .add_modifier(Modifier::UNDERLINED)
                } else {
                    Style::default().fg(C_FG())
                }
            };
            let mut spans = vec![Span::styled(
                format!("{offset:0offset_width$x} "),
                Style::default().fg(C_FG3()),
            )];
            for index in 0..stride {
                if let Some(byte) = chunk.get(index) {
                    spans.push(Span::styled(format!("{byte:02x}"), style_at(index)));
                    spans.push(Span::raw(" "));
                } else {
                    spans.push(Span::raw("   "));
                }
            }
            spans.push(Span::raw("| "));
            for (index, &byte) in chunk.iter().enumerate() {
                let character = if byte.is_ascii_graphic() || byte == b' ' {
                    byte as char
                } else {
                    '.'
                };
                spans.push(Span::styled(character.to_string(), style_at(index)));
            }
            Line::from(spans)
        })
        .collect();
    f.render_widget(Paragraph::new(lines), rows);

    let byte = bytes[cursor];
    let u16_values = bytes.get(cursor..cursor + 2).map(|b| {
        (
            u16::from_be_bytes([b[0], b[1]]),
            u16::from_le_bytes([b[0], b[1]]),
        )
    });
    let u32_values = bytes
        .get(cursor..cursor + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(|b| (u32::from_be_bytes(b), u32::from_le_bytes(b)));
    let byte_detail = vec![
        Line::styled(
            format!("0x{cursor:04x} ({cursor}) / {} B", bytes.len()),
            Style::default().fg(C_CYAN()),
        ),
        Line::raw(format!("u8 {byte}  i8 {}  bits {byte:08b}", byte as i8)),
        Line::raw(match (u16_values, u32_values) {
            (Some((be, le)), Some((be32, le32))) => {
                format!("BE/LE  u16 {be}/{le}  u32 {be32}/{le32}")
            }
            (Some((be, le)), None) => format!("BE/LE  u16 {be}/{le}"),
            _ => String::new(),
        }),
    ];
    f.render_widget(Paragraph::new(byte_detail), details);
}
