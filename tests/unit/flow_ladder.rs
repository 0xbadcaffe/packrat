use super::*;

#[test]
fn timeline_centers_capture_order_marks_direction_and_clock_regression() {
    let data = [4, 2, 1, 3, 5]
        .into_iter()
        .map(|no| Event {
            no,
            time: if no == 4 { 0. } else { no as f64 },
            from_a: no % 2 == 1,
            bytes: 12,
        })
        .collect();
    let text: Vec<_> = rows(data, 3, 3).iter().map(ToString::to_string).collect();
    assert!(text[0].contains("#2") && text[0].contains("<------"));
    assert!(text[1].starts_with("> #3") && text[1].contains("+1000.000 ms"));
    assert!(text[2].contains("clock ?"));
    assert!(rows(vec![], 3, 0).is_empty());
}
