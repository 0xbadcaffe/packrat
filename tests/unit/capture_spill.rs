use super::*;

#[test]
fn spill_wraps_without_overwriting_unread_records() {
    let temp = tempfile::tempdir().unwrap();
    let mut spill = CaptureSpill::open(temp.path(), 96).unwrap();
    let timestamp = CaptureTimestamp {
        ticks: 123,
        offset_seconds: -2,
        resolution: TimestampResolution::Decimal(6),
    };
    assert!(spill.push(timestamp, 32, &[1; 32]));
    assert!(spill.push(timestamp, 8, &[2; 8]));
    assert!(!spill.push(timestamp, 12, &[3; 12]));
    assert_eq!(spill.pop(), Some((timestamp, 32, &[1; 32][..])));
    assert!(spill.push(timestamp, 40, &[3; 16]));
    assert_eq!(spill.pop(), Some((timestamp, 8, &[2; 8][..])));
    assert_eq!(spill.pop(), Some((timestamp, 40, &[3; 16][..])));
    assert!(spill.push(timestamp, 32, &[4; 32]));
    assert_eq!(spill.pop(), Some((timestamp, 32, &[4; 32][..])));
    assert!(spill.pop().is_none());
}
