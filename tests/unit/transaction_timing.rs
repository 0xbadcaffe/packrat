use super::*;

#[test]
fn timing_uses_capture_extrema_not_reassembly_order() {
    let time = |no| Some(no as f64 / 1000.);
    assert_eq!(
        breakdown(&[2, 1], &[8, 5], time),
        "Observed: request 1.000 ms | wait 3.000 ms | response 3.000 ms | span 7.000 ms"
    );
    assert!(breakdown(&[1, 5], &[4], time).contains("overlap"));
    assert!(breakdown(&[5], &[1], time).contains("inconsistent"));
}

#[test]
fn missing_or_nonfinite_evidence_never_becomes_a_zero_delay() {
    assert!(breakdown(&[1], &[], |_| Some(0.)).contains("missing response"));
    assert!(breakdown(&[1, 2], &[3], |n| (n != 2).then_some(1.)).contains("missing request"));
    assert!(breakdown(&[1], &[2], |_| Some(f64::NAN)).contains("unavailable"));
}
