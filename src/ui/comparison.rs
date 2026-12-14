use super::*;
use crate::analysis::packet_compare::PacketComparison;

pub(super) fn draw(f: &mut Frame, app: &App, diff: &PacketComparison) {
    let Some(left) = app.packet_by_no(diff.left_no) else {
        return;
    };
    let Some(right) = app.packet_by_no(diff.right_no) else {
        return;
    };
    let popup = f.area();
    let title = format!(
        " Compare #{} ({} B) | #{} ({} B) ",
        left.no,
        left.bytes.len(),
        right.no,
        right.bytes.len()
    );
    let block = Block::bordered()
        .title(title)
        .title_bottom(" ↑↓ bytes  ←→ fields  Esc close ")
        .style(Style::default().fg(C_CYAN()).bg(C_BG2()));
    f.render_widget(Clear, popup);
    let inner = block.inner(popup);
    f.render_widget(block, popup);
    let [bytes, fields] =
        Layout::vertical([Constraint::Percentage(60), Constraint::Min(0)]).areas(inner);
    let columns = Layout::horizontal([Constraint::Percentage(50), Constraint::Min(0)]).split(bytes);
    let stride = (columns[0].width.saturating_sub(7) as usize / 3).clamp(1, 8);
    let total = left.bytes.len().max(right.bytes.len()).div_ceil(stride);
    let height = usize::from(bytes.height);
    let start = (app.comparison_offset / stride)
        .saturating_sub(height / 2)
        .min(total.saturating_sub(height));
    for (column, (current, other)) in [(left, right), (right, left)].into_iter().enumerate() {
        let mut lines = Vec::new();
        for row in start..total.min(start + height) {
            let offset = row * stride;
            let mut line = vec![Span::styled(
                format!("{offset:04x}  "),
                Style::default().fg(C_FG3()),
            )];
            for pos in offset..offset + stride {
                let value = current.bytes.get(pos);
                let peer = other.bytes.get(pos);
                if value.is_none() && peer.is_none() {
                    break;
                }
                let style = if value != peer {
                    Style::default()
                        .fg(C_BG())
                        .bg(if column == 0 { C_YELLOW() } else { C_CYAN() })
                } else {
                    Style::default().fg(C_FG())
                };
                line.push(Span::styled(
                    value.map_or_else(|| "--".into(), |b| format!("{b:02x}")),
                    style,
                ));
                line.push(Span::raw(" "));
            }
            lines.push(Line::from(line));
        }
        f.render_widget(Paragraph::new(lines), columns[column]);
    }
    let mut lines = vec![Line::styled(
        diff.first_byte_difference.map_or_else(
            || "Captured bytes are identical".into(),
            |at| {
                format!(
                    "First difference 0x{at:04x} | {} decoded changes",
                    diff.field_differences.len()
                )
            },
        ),
        Style::default().fg(C_YELLOW()),
    )];
    for field in diff
        .field_differences
        .iter()
        .skip(app.comparison_field)
        .take(fields.height as usize)
    {
        let line = format!(
            "{}: {} -> {}",
            field.path,
            field.left.as_deref().unwrap_or("--"),
            field.right.as_deref().unwrap_or("--")
        );
        lines.push(Line::raw(line.replace(char::is_control, " ")));
    }
    f.render_widget(
        Paragraph::new(lines)
            .style(Style::default().fg(C_FG()))
            .wrap(Wrap { trim: false }),
        fields,
    );
}
