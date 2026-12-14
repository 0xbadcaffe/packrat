use super::*;
use crate::app::byte_lab::Lab;

pub(super) fn draw(f: &mut Frame, lab: &Lab) {
    let area = f.area();
    let width = area.width.min(100);
    let height = area.height.min(28);
    let popup = Rect::new(
        (area.width - width) / 2,
        (area.height - height) / 2,
        width,
        height,
    );
    let block = Block::bordered()
        .title(format!(
            " {} | #{}  0x{:04x}  {} B ",
            lab.title,
            lab.frame,
            lab.range.start,
            lab.data.len()
        ))
        .title_bottom(" Esc close ")
        .border_style(Style::default().fg(C_CYAN()))
        .style(Style::default().bg(C_BG2()).fg(C_FG()));
    let inner = block.inner(popup);
    f.render_widget(Clear, popup);
    f.render_widget(block, popup);
    let [menu, body] = Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(inner);
    let actions = "i interpret  b bits  e entropy  r repeats  h hypotheses\na annotate  n notes  k watch  w watches  l layout  s save  x export";
    f.render_widget(
        Paragraph::new(actions)
            .wrap(Wrap { trim: true })
            .style(Style::default().fg(C_YELLOW())),
        menu,
    );
    if let Some(input) = &lab.input {
        let prompt = format!("{}\n{input}_", lab.lines.first().map_or("", String::as_str));
        f.render_widget(Paragraph::new(prompt).wrap(Wrap { trim: false }), body);
        return;
    }
    let lines = lab
        .lines
        .iter()
        .skip(lab.scroll)
        .take(body.height as usize)
        .map(|s| Line::raw(s.replace(char::is_control, " ")))
        .collect::<Vec<_>>();
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .style(Style::default().fg(C_FG())),
        body,
    );
}
