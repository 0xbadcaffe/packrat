use super::*;

pub(super) fn observed(app: &App, request: &[u64], response: &[u64]) -> Line<'static> {
    Line::raw(breakdown(request, response, |no| {
        app.evidence_packet(no).map(|p| p.timestamp)
    }))
}

fn breakdown(request: &[u64], response: &[u64], timestamp: impl Fn(u64) -> Option<f64>) -> String {
    let span = |frames: &[u64]| {
        let mut first = f64::INFINITY;
        let mut last = f64::NEG_INFINITY;
        for &no in frames {
            let time = timestamp(no).filter(|t| t.is_finite())?;
            first = first.min(time);
            last = last.max(time);
        }
        (!frames.is_empty()).then_some((first, last))
    };
    let Some((start, sent)) = span(request) else {
        return "Timing unavailable: missing request evidence".into();
    };
    let Some((received, end)) = span(response) else {
        return "Timing unavailable: missing response evidence".into();
    };
    if end < start || received < start || !((end - start) * 1000.).is_finite() {
        return "Timing unavailable: inconsistent capture timestamps".into();
    }
    let wait = if received < sent {
        "overlap".into()
    } else {
        format!("{:.3} ms", (received - sent) * 1000.)
    };
    format!(
        "Observed: request {:.3} ms | wait {wait} | response {:.3} ms | span {:.3} ms",
        (sent - start) * 1000.,
        (end - received) * 1000.,
        (end.max(sent) - start) * 1000.
    )
}

#[cfg(test)]
#[path = "../../../../tests/unit/transaction_timing.rs"]
mod tests;
