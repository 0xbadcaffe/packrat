use super::*;

#[test]
fn correlation_compares_the_same_occurrence_and_distinguishes_absence() {
    let field = |v: &str| PacketField {
        layer: "VLAN".into(),
        path: "vlan.id".into(),
        label: "ID".into(),
        value: v.into(),
        offset: None,
        length: None,
    };
    let mut view = Correlation::new(&[field("1"), field("2")], 1, 1).unwrap();
    view.compare(1, "2", Some(vec![field("1"), field("2")]));
    view.compare(2, "2", Some(vec![field("3"), field("2")]));
    view.compare(3, "2", Some(vec![field("2"), field("4")]));
    view.compare(4, "2", Some(vec![field("2")]));
    view.compare(5, "2", None);
    assert_eq!(
        view.rows.iter().map(|r| r.state).collect::<Vec<_>>(),
        ["reference", "same", "changed", "absent", "unavailable"]
    );
}
