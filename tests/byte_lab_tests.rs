use packrat_tui::analysis::byte_lab::*;

#[test]
fn hypotheses_require_multiple_observations_and_distinguish_constant_fields() {
    let samples: &[&[u8]] = &[&[9, 4, 20, 0], &[9, 5, 21, 0, 1], &[9, 7, 22, 0, 2, 3, 4]];
    let result = hypotheses(samples).join("\n");
    assert!(result.contains("+0001 u8 BE possible payload length"));
    assert!(result.contains("+0002 u8 BE possible counter (+1)"));
    assert!(result.contains("+0003 possible boundary: constant"));
    assert!(
        !hypotheses(&samples[..2])
            .join("\n")
            .contains("possible counter")
    );
    assert!(
        !hypotheses(&[b"abc", b"abc", b"abc"])
            .join("\n")
            .contains("possible payload length")
    );
}

#[test]
fn entropy_reports_constant_and_uniform_data_and_bounds_rows() {
    assert!(entropy(&[7; 100])[0].contains("0.000"));
    let uniform = (0..=255).collect::<Vec<u8>>();
    assert!(entropy(&uniform)[0].contains("8.000"));
    assert!(entropy(&[0; 65535]).len() <= 65);
}

#[test]
fn repeated_patterns_include_peer_offsets_and_overlap_counts() {
    let lines = patterns(b"aaaa", &[(6, b"zaaaa"), (8, b"aa")]).join("\n");
    assert!(lines.contains("#6 at 0x0001"));
    assert!(!lines.contains("#8"));
    assert!(lines.contains("x3  [61, 61]"));
}
