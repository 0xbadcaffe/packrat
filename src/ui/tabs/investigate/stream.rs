use super::*;

pub(super) fn draw_flow(f: &mut Frame, app: &App, packet: &Packet, area: Rect) {
    let rows: Vec<Row> = app
        .core
        .flow_tracker
        .get_for_packet(packet)
        .into_iter()
        .map(|flow| {
            Row::new(vec![
                Cell::from(format!(
                    "{}:{} <-> {}:{}",
                    flow.key.ep1.0, flow.key.ep1.1, flow.key.ep2.0, flow.key.ep2.1
                )),
                Cell::from(flow.key.proto.clone()),
                Cell::from(flow.packets.to_string()),
                Cell::from(flow.bytes.to_string()),
                Cell::from(format!("{:.1}", flow.beacon_score)),
            ])
        })
        .collect();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(0)])
        .split(area);

    if rows.is_empty() {
        f.render_widget(
            Paragraph::new("No retained flow summary covers this packet.")
                .block(panel("Flow Context"))
                .wrap(Wrap { trim: false }),
            chunks[0],
        );
    } else {
        let table = Table::new(
            rows,
            [
                Constraint::Percentage(48),
                Constraint::Length(8),
                Constraint::Length(8),
                Constraint::Length(10),
                Constraint::Length(8),
            ],
        )
        .header(
            Row::new(["Flow", "Proto", "Packets", "Bytes", "Beacon"])
                .style(Style::default().fg(C_FG2())),
        )
        .block(panel("Flow Context"));
        f.render_widget(table, chunks[0]);
    }

    let timeline = ladder::timeline(
        app,
        packet,
        usize::from(chunks[1].height.saturating_sub(3)).min(9),
    );
    if app.active_investigation_stream().is_none() && !timeline.is_empty() {
        render_wrapped_panel(f, app, timeline, "Conversation timeline", chunks[1]);
    } else {
        draw_stream_context(f, app, chunks[1], timeline);
    }
}

fn draw_stream_context(f: &mut Frame, app: &App, area: Rect, timeline: Vec<Line<'static>>) {
    let Some(stream) = app.active_investigation_stream() else {
        f.render_widget(
            Paragraph::new("No reassembled TCP stream is available for this packet.\n\nFor UDP protocols such as DTLS, use Headers for record fields and Security/Encrypted for context.")
                .block(panel("Stream Reassembly"))
                .wrap(Wrap { trim: false }),
            area,
        );
        return;
    };

    let mut lines = timeline;
    lines.extend([
        Line::from(vec![Span::styled(stream.key.id(), heading())]),
        Line::from(format!(
            "A bytes: {}   B bytes: {}   Segments: {}   Closed: {}   s: follow stream",
            stream.client_data.len(),
            stream.server_data.len(),
            stream.segments.len(),
            stream.closed,
        )),
        Line::from(format!(
            "First seen: {:.6}s   Last seen: {:.6}s",
            stream.first_seen, stream.last_seen
        )),
        Line::from(format!(
            "Pending: {}  Dropped: {}  Truncated: {}  Reset: {}  Epoch ambiguous: {}",
            stream.pending_segments(),
            stream.dropped_segments,
            stream.truncated,
            stream.reset,
            stream.epoch_ambiguous
        )),
        Line::raw("Enter next payload frame  u pin TCP payload  t transactions"),
    ]);
    if app.offline_review() {
        lines.insert(
            0,
            Line::from("Retained evidence only; stream coverage may be incomplete"),
        );
    }
    let active = app.active_investigation_packet().map(|packet| packet.no);
    lines.extend(stream_segment_lines(stream, active));
    render_wrapped_panel(f, app, lines, "Stream Reassembly", area);
}

fn stream_segment_lines(stream: &ReassembledStream, active: Option<u64>) -> Vec<Line<'static>> {
    if stream.segments.is_empty() {
        return vec![Line::from(
            "The stream exists, but no payload bytes have been reassembled yet.",
        )];
    }

    stream
        .segments
        .iter()
        .enumerate()
        .map(|(index, segment)| {
            let data = if segment.from_client {
                &stream.client_data
            } else {
                &stream.server_data
            };
            let end = segment
                .offset
                .saturating_add(segment.length)
                .min(data.len());
            let preview = if segment.offset < end {
                printable_bytes(&data[segment.offset..end], 96)
            } else {
                String::new()
            };
            let direction = if segment.from_client { "A->B" } else { "B->A" };
            let color = if segment.from_client {
                C_CYAN()
            } else {
                C_GREEN()
            };
            Line::from(vec![
                Span::styled(
                    format!(
                        "{}{:>3} {} ",
                        if active == Some(segment.packet_no) {
                            ">"
                        } else {
                            " "
                        },
                        index + 1,
                        direction
                    ),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "#{} {:.6}s len={} bytes {}..{}  ",
                        segment.packet_no, segment.timestamp, segment.length, segment.offset, end
                    ),
                    Style::default().fg(C_FG2()),
                ),
                Span::styled(preview, Style::default().fg(color)),
            ])
        })
        .collect()
}
