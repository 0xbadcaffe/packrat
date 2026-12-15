use super::*;
use crate::net::flow::FlowKey;

#[derive(Clone, Copy)]
struct Event {
    no: u64,
    time: f64,
    from_a: bool,
    bytes: usize,
}

fn rows(mut events: Vec<Event>, current: u64, height: usize) -> Vec<Line<'static>> {
    events.sort_unstable_by_key(|e| e.no);
    let Some(center) = events.iter().position(|e| e.no == current) else {
        return Vec::new();
    };
    let start = center
        .saturating_sub(height / 2)
        .min(events.len().saturating_sub(height));
    events
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(index, e)| {
            let gap = match index
                .checked_sub(1)
                .map(|i| (e.time - events[i].time) * 1000.)
            {
                Some(ms) if ms.is_finite() && ms >= 0. => format!("+{ms:.3} ms"),
                Some(_) => "clock ?".to_owned(),
                None => "start".to_owned(),
            };
            let (arrow, color) = if e.from_a {
                ("A |------>| B", C_CYAN())
            } else {
                ("A |<------| B", C_GREEN())
            };
            let mark = if current == e.no { ">" } else { " " };
            Line::from(vec![
                Span::styled(
                    format!("{mark} #{:<7} {arrow}", e.no),
                    Style::default().fg(color),
                ),
                Span::raw(format!("  {gap:>14}   {} B", e.bytes)),
            ])
        })
        .collect()
}

pub(super) fn timeline(app: &App, packet: &Packet, height: usize) -> Vec<Line<'static>> {
    let mut lines = vec![];
    let events = if let Some(stream) = app.active_investigation_stream() {
        lines.push(Line::styled(
            "TCP payload timeline | capture order | gap from previous segment",
            heading(),
        ));
        stream
            .segments
            .iter()
            .map(|s| Event {
                no: s.packet_no,
                time: s.timestamp,
                from_a: s.from_client,
                bytes: s.length,
            })
            .collect()
    } else if crate::analysis::dns_transactions::udp_payload(packet).is_some() {
        let key = FlowKey::from_packet(packet);
        lines.push(Line::styled(
            format!(
                "UDP frames | A {}:{}  B {}:{} | nearby same flow",
                key.ep1.0, key.ep1.1, key.ep2.0, key.ep2.1
            ),
            heading(),
        ));
        app.nearby_evidence(packet.no)
            .filter(|p| {
                (packet.timestamp - p.timestamp).abs() <= 30. && FlowKey::from_packet(p) == key
            })
            .map(|p| Event {
                no: p.no,
                time: p.timestamp,
                from_a: p.src == key.ep1.0 && p.src_port == Some(key.ep1.1),
                bytes: p.length as usize,
            })
            .collect()
    } else {
        return lines;
    };
    let body = rows(events, packet.no, height);
    if body.is_empty() {
        return vec![];
    }
    lines.extend(body);
    lines
}

#[cfg(test)]
#[path = "../../../../tests/unit/flow_ladder.rs"]
mod tests;
