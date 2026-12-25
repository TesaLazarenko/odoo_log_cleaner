//! The dictionary of secrets found by context, to hide them where there is no context.

use std::collections::HashMap;
use std::mem::take;
use std::ops::Range;

use crate::bytes::{Bytes, has_shape, is_word, starts_word};
use crate::detect::{Method, Rule, Span, classify, join_overlapping};
use crate::masking::kind::Kind;

const SHORTEST: usize = 8;
const LONGEST: usize = 4096;
const CAPACITY: usize = 1_000_000;

#[derive(Default)]
pub(crate) struct Collector {
    values: HashMap<Box<[u8]>, Kind>,
    pub(crate) is_full: bool,
}

impl Collector {
    /// Remembers the value unless it is an ordinary word or has an unsuitable length; returns
    /// whether it is new.
    pub(crate) fn add(&mut self, value: &[u8], kind: Kind) -> bool {
        is_searchable(value, kind) && self.insert(value.into(), kind)
    }

    pub(crate) fn merge(&mut self, other: Self) {
        for (value, kind) in other.values {
            self.insert(value, kind);
        }
        self.is_full |= other.is_full;
    }

    fn insert(&mut self, value: Box<[u8]>, kind: Kind) -> bool {
        if let Some(known) = self.values.get_mut(&value) {
            *known = kind.min(*known);
            return false;
        }
        self.is_full |= self.values.len() >= CAPACITY;
        if !self.is_full {
            self.values.insert(value, kind);
        }
        !self.is_full
    }

    pub(crate) fn len(&self) -> usize {
        self.values.len()
    }
}

fn is_searchable(value: &[u8], kind: Kind) -> bool {
    if !(SHORTEST..=LONGEST).contains(&value.len()) {
        return false;
    }
    let is_plain_word = value
        .iter()
        .all(|&byte| byte.is_ascii_alphabetic() || byte == b'_');
    let is_field_name = || is_plain_word && classify(value).is_some();
    match kind {
        Kind::Password | Kind::Token => !is_field_name(),
        Kind::Login | Kind::Name | Kind::Address => !is_plain_word,
        Kind::Identity => !is_date(value),
        _ => true,
    }
}

/// Tells a birthday, which may be the date of an ordinary event, from a number of a document.
fn is_date(value: &[u8]) -> bool {
    const SHAPES: [&[u8]; 6] = [
        b"0000-00-00",
        b"0000/00/00",
        b"00.00.0000",
        b"00/00/0000",
        b"00-00-0000",
        b"0000, 0",
    ];
    SHAPES
        .iter()
        .any(|shape| has_shape(value.cut(0, shape.len()), shape))
}

/// The dictionary; when it is full, the values not seen for the longest time are forgotten.
#[derive(Default)]
pub(crate) struct Known {
    recent: HashMap<Box<[u8]>, Kind>,
    earlier: HashMap<Box<[u8]>, Kind>,
    lengths_by_beginning: HashMap<u64, Vec<usize>>,
    seen_beginnings: Vec<u64>,
}

impl Known {
    pub(crate) fn new(collector: Collector) -> Self {
        let mut lengths_by_beginning = HashMap::new();
        for value in collector.values.keys() {
            index(&mut lengths_by_beginning, value);
        }
        let size = lengths_by_beginning.len() / 2;
        Self {
            seen_beginnings: beginnings_filter(&lengths_by_beginning, size),
            lengths_by_beginning,
            recent: collector.values,
            earlier: HashMap::new(),
        }
    }

    /// Remembers the value or that it was seen again; returns whether masks may change.
    pub(crate) fn add(&mut self, value: &[u8], kind: Kind) -> bool {
        self.add_within(value, kind, CAPACITY / 2)
    }

    fn add_within(&mut self, value: &[u8], kind: Kind, limit: usize) -> bool {
        let before = self.kind(value);
        if before.is_none() && !is_searchable(value, kind) {
            return false;
        }
        let kind = before.map_or(kind, |before| before.min(kind));
        if let Some(recent) = self.recent.get_mut(value) {
            *recent = kind;
            return before != Some(kind);
        }
        if self.recent.len() >= limit {
            self.forget_earlier();
        }
        self.recent.insert(value.into(), kind);
        if !self.earlier.contains_key(value) {
            self.index(value);
        }
        before != Some(kind)
    }

    fn forget_earlier(&mut self) {
        self.earlier = take(&mut self.recent);
        self.lengths_by_beginning = HashMap::new();
        for value in self.earlier.keys() {
            index(&mut self.lengths_by_beginning, value);
        }
        let size = self.lengths_by_beginning.len();
        self.seen_beginnings = beginnings_filter(&self.lengths_by_beginning, size);
    }

    fn index(&mut self, value: &[u8]) {
        index(&mut self.lengths_by_beginning, value);
        let count = self.lengths_by_beginning.len();
        if count > self.seen_beginnings.len() {
            self.seen_beginnings = beginnings_filter(&self.lengths_by_beginning, count * 2);
        } else {
            mark(&mut self.seen_beginnings, beginning_of(value));
        }
    }

    /// Tells whether adding the value would change nothing.
    pub(crate) fn is_fresh(&self, value: &[u8], kind: Kind) -> bool {
        let recent = self.recent.get(value);
        recent.map_or_else(
            || !self.earlier.contains_key(value) && !is_searchable(value, kind),
            |&recent| recent <= kind,
        )
    }

    pub(crate) fn kind(&self, value: &[u8]) -> Option<Kind> {
        let earlier = || self.earlier.get(value);
        self.recent.get(value).or_else(earlier).copied()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.lengths_by_beginning.is_empty()
    }

    pub(crate) fn is_in(&self, text: &[u8]) -> bool {
        let mut found = Vec::new();
        self.scan(text, 0..text.len(), &mut found);
        !found.is_empty()
    }

    pub(crate) fn extend(&self, text: &[u8], spans: &mut Vec<Span>) {
        if self.is_empty() {
            return;
        }
        let mut found = Vec::new();
        let mut start = 0;
        for end in spans
            .iter()
            .filter(|span| !span.is_guess())
            .map(|span| span.range.clone())
            .chain(std::iter::once(text.len()..text.len()))
        {
            self.scan(text, start..end.start, &mut found);
            start = end.end;
        }
        if !found.is_empty() {
            found.append(spans);
            *spans = join_overlapping(found);
        }
    }

    fn scan(&self, text: &[u8], gap: Range<usize>, found: &mut Vec<Span>) {
        let region = text.cut(gap.start, gap.end);
        let mut skip_to = 0;
        for (index, window) in region.windows(SHORTEST).enumerate() {
            let Ok(window) = <[u8; SHORTEST]>::try_from(window) else {
                continue;
            };
            let beginning = u64::from_le_bytes(window);
            let (word, bit) = filter_bit(beginning, self.seen_beginnings.len());
            if self
                .seen_beginnings
                .get(word)
                .is_none_or(|word| word & bit == 0)
                || index < skip_to
            {
                continue;
            }
            let at = gap.start + index;
            if let Some((length, kind)) = self.longest(text, at, gap.end, beginning) {
                found.push(Span {
                    range: at..at + length,
                    kind,
                    rule: Rule::new(Method::Known, "seen-elsewhere"),
                    is_unlabelled: false,
                });
                skip_to = index + length;
            }
        }
    }

    fn longest(
        &self,
        text: &[u8],
        at: usize,
        limit: usize,
        beginning: u64,
    ) -> Option<(usize, Kind)> {
        self.lengths_by_beginning
            .get(&beginning)?
            .iter()
            .find_map(|&length| {
                let end = at + length;
                let kind = self.kind(text.cut(at, end)).filter(|_| end <= limit)?;
                let needs_borders = matches!(
                    kind,
                    Kind::Login | Kind::Name | Kind::Address | Kind::Ip | Kind::Identity
                );
                let has_borders = starts_word(text, at) && !is_word(text.at(end));
                (!needs_borders || has_borders).then_some((length, kind))
            })
    }
}

fn index(lengths: &mut HashMap<u64, Vec<usize>>, value: &[u8]) {
    let entry = lengths.entry(beginning_of(value)).or_default();
    if let Err(place) = entry.binary_search_by(|length| value.len().cmp(length)) {
        entry.insert(place, value.len());
    }
}

fn beginnings_filter(lengths: &HashMap<u64, Vec<usize>>, size: usize) -> Vec<u64> {
    let mut filter = vec![0; size.next_power_of_two().max(1024)];
    for &beginning in lengths.keys() {
        mark(&mut filter, beginning);
    }
    filter
}

fn mark(filter: &mut [u64], beginning: u64) {
    let (word, bit) = filter_bit(beginning, filter.len());
    if let Some(word) = filter.get_mut(word) {
        *word |= bit;
    }
}

fn beginning_of(value: &[u8]) -> u64 {
    let first = value.first_chunk::<SHORTEST>();
    first.map_or(0, |bytes| u64::from_le_bytes(*bytes))
}

#[inline]
fn filter_bit(beginning: u64, size: usize) -> (usize, u64) {
    let hash = beginning.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let hash = hash ^ (hash >> 29);
    let word = usize::try_from(hash >> 6).unwrap_or(usize::MAX) & (size - 1);
    (word, 1 << (hash & 63))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(values: &[(&[u8], Kind)]) -> Known {
        let mut collector = Collector::default();
        for (value, kind) in values {
            collector.add(value, *kind);
        }
        Known::new(collector)
    }

    fn find(known: &Known, text: &[u8]) -> Vec<(Vec<u8>, Kind)> {
        let mut spans = Vec::new();
        known.extend(text, &mut spans);
        spans
            .into_iter()
            .map(|span| (text[span.range].to_vec(), span.kind))
            .collect()
    }

    #[test]
    fn the_longest_known_value_wins() {
        let known = known(&[(b"abcdefgh", Kind::Token), (b"abcdefgh-12", Kind::Session)]);
        let found = find(&known, b"x abcdefgh-12, xabcdefghx");
        assert_eq!(found[0], (b"abcdefgh-12".to_vec(), Kind::Session));
        assert_eq!(found[1], (b"abcdefgh".to_vec(), Kind::Token));
    }

    #[test]
    fn values_can_be_added_later() {
        let mut known = Known::default();
        let text = b"value-0000042 value-0003000 value-0000042-long";
        assert_eq!(find(&known, text).len(), 0);
        for number in 0..3000 {
            let value = format!("{number:07}-value");
            assert!(known.add(value.as_bytes(), Kind::Token));
        }
        assert!(known.add(b"value-0000042", Kind::Token));
        assert!(known.add(b"value-0000042-long", Kind::Token));
        assert!(!known.add(b"value-0000042", Kind::Session));
        let found: Vec<_> = find(&known, text).into_iter().map(|item| item.0).collect();
        assert_eq!(found, [&b"value-0000042"[..], b"value-0000042-long"]);
        for number in 0..3000 {
            assert_eq!(
                find(&known, format!("{number:07}-value").as_bytes()).len(),
                1
            );
        }
    }

    #[test]
    fn values_not_seen_for_a_long_time_are_forgotten() {
        let mut known = Known::default();
        assert!(known.add_within(b"seen-again", Kind::Token, 100));
        assert!(known.add_within(b"seen-once", Kind::Token, 100));
        for number in 0..1000 {
            known.add_within(format!("{number:07}-value").as_bytes(), Kind::Token, 100);
            assert!(!known.add_within(b"seen-again", Kind::Token, 100));
        }
        assert_eq!(find(&known, b"seen-again 0000999-value").len(), 2);
        assert_eq!(find(&known, b"seen-once 0000001-value").len(), 0);
        assert!(known.recent.len() + known.earlier.len() <= 200);
    }

    #[test]
    fn a_value_seen_again_when_the_dictionary_is_full_stays_searchable() {
        let mut known = Known::default();
        for value in ["seen-again", "value-0001", "value-0002", "seen-again"] {
            known.add_within(value.as_bytes(), Kind::Token, 1);
        }
        known.add_within(b"value-0002", Kind::Token, 1);
        assert_eq!(find(&known, b"value-0002").len(), 1);
    }

    #[test]
    fn a_stricter_kind_changes_masks_and_stays() {
        let mut known = Known::default();
        assert!(known.add(b"value-01", Kind::Login));
        assert!(!known.is_fresh(b"value-01", Kind::Password));
        assert!(known.add(b"value-01", Kind::Password));
        assert!(known.is_fresh(b"value-01", Kind::Login));
        assert!(!known.add(b"value-01", Kind::Login));
        assert_eq!(known.kind(b"value-01"), Some(Kind::Password));
    }

    #[test]
    fn merging_a_full_collector_keeps_its_values() {
        let mut full = Collector::default();
        full.add(b"value-0000042", Kind::Token);
        full.is_full = true;
        let mut all = Collector::default();
        all.merge(full);
        assert_eq!((all.len(), all.is_full), (1, true));
    }

    #[test]
    fn names_are_found_only_as_whole_words() {
        let known = known(&[(b"Olena Kovalenko", Kind::Name)]);
        assert_eq!(find(&known, b"Dear Olena Kovalenko,").len(), 1);
        assert_eq!(find(&known, b"Olena Kovalenkova").len(), 0);
    }

    #[test]
    fn ordinary_words_are_not_remembered() {
        let mut collector = Collector::default();
        assert!(!collector.add(b"password", Kind::Password));
        assert!(!collector.add(b"access_token", Kind::Password));
        assert!(!collector.add(b"Administrator", Kind::Name));
        assert!(collector.add(b"correcthorse", Kind::Password));
    }

    #[test]
    fn only_values_of_a_searchable_length_are_remembered() {
        let value = |length: usize| "7".repeat(length).into_bytes();
        let mut collector = Collector::default();
        assert!(!collector.add(&value(SHORTEST - 1), Kind::Token));
        assert!(!collector.add(&value(LONGEST + 1), Kind::Token));
        for length in [SHORTEST, LONGEST] {
            let value = value(length);
            let known = known(&[(&value, Kind::Token)]);
            assert_eq!(find(&known, &value), [(value.clone(), Kind::Token)]);
        }
    }

    #[test]
    fn found_spans_are_not_searched_again() {
        let known = known(&[(b"abcdefgh", Kind::Token)]);
        let second = Span {
            range: 9..17,
            kind: Kind::Session,
            rule: Rule::new(Method::Field, "session"),
            is_unlabelled: false,
        };
        let mut spans = vec![second.clone()];
        known.extend(b"abcdefgh abcdefgh", &mut spans);
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].range, 0..8);
        assert_eq!(spans[1], second);
    }

    #[test]
    fn the_more_dangerous_kind_of_a_value_wins() {
        let (login, password) = (Kind::Login, Kind::Password);
        for kinds in [[login, password], [password, login]] {
            let known = known(&kinds.map(|kind| (&b"value-01"[..], kind)));
            assert_eq!(known.kind(b"value-01"), Some(password));
        }
    }
}
