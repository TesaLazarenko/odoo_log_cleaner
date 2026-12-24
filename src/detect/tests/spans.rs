//! How the findings of several rules are joined.

use std::ops::Range;

use crate::config::Settings;
use crate::detect::{Method, Rule, Span, join_overlapping};
use crate::masking::kind::Kind;
use crate::masking::mask::{Key, Mode};

fn span(range: Range<usize>, method: Method, kind: Kind) -> Span {
    Span {
        range,
        kind,
        rule: Rule::new(method, "rule"),
        is_unlabelled: false,
    }
}

#[test]
fn a_disabled_kind_does_not_open_other_secrets() {
    let settings = |disabled: Vec<Kind>| Settings {
        disabled,
        ..Settings::default()
    };
    let clean = |disabled: Vec<Kind>, text: &str| {
        let key = Key::random().unwrap();
        let engine = settings(disabled).engine(Mode::Redact, &key).unwrap();
        String::from_utf8(engine.clean_text(text.as_bytes()).0).unwrap()
    };
    let text = "{'display_name': 'Olena <olena@acme.example>', 'street': 'Main 1, +380671234567'}";
    let expected = "{'display_name': 'Olena <[EMAIL]>', 'street': 'Main 1, [PHONE]'}";
    assert_eq!(clean(vec![Kind::Name, Kind::Address], text), expected);
    let text = "{'birthday': '1990-05-06'}";
    assert_eq!(clean(vec![Kind::Identity], text), text);
}

#[test]
fn the_more_reliable_rule_names_the_joined_span() {
    let from_the_most_reliable = [
        Method::Custom,
        Method::Place,
        Method::Field,
        Method::Shape,
        Method::Known,
    ];
    for pair in from_the_most_reliable.windows(2) {
        let joined = join_overlapping(vec![
            span(0..10, pair[1], Kind::Password),
            span(5..15, pair[0], Kind::Ip),
        ]);
        assert_eq!(joined, [span(0..15, pair[0], Kind::Ip)]);
    }
}

#[test]
fn touching_spans_stay_apart() {
    let spans = [
        span(0..5, Method::Field, Kind::Token),
        span(5..8, Method::Field, Kind::Token),
    ];
    assert_eq!(join_overlapping(spans.to_vec()), spans);
}

#[test]
fn spans_are_sorted() {
    let [first, second] = [0..2, 7..9].map(|range| span(range, Method::Shape, Kind::Ip));
    let joined = join_overlapping(vec![second.clone(), first.clone()]);
    assert_eq!(joined, [first, second]);
}
