//! The dictionary of secrets found by context, to hide them where there is no context.

use std::collections::HashMap;
use std::ops::Range;

use crate::bytes::{Bytes, is_word, starts_word};
use crate::detect::{Method, Rule, Span, classify};
use crate::kind::Kind;

/// Shortest value that is looked for everywhere.
const SHORTEST: usize = 8;
/// Longest value that is remembered.
const LONGEST: usize = 4096;
/// Most values that are remembered.
const CAPACITY: usize = 1_000_000;

/// Values with their kinds.
pub(crate) type Values = HashMap<Box<[u8]>, Kind>;

/// Collects the values.
#[derive(Default)]
pub(crate) struct Collector {
    values: Values,
    /// Some values did not fit.
    pub(crate) is_full: bool,
}

impl Collector {
    /// Remembers the value if it can be looked for without harming ordinary words.
    pub(crate) fn add(&mut self, value: &[u8], kind: Kind) {
        if is_searchable(value, kind) {
            self.insert(value.into(), kind);
        }
    }

    /// Adds the values of another collector.
    pub(crate) fn merge(&mut self, other: Self) {
        self.is_full |= other.is_full;
        for (value, kind) in other.values {
            self.insert(value, kind);
        }
    }

    fn insert(&mut self, value: Box<[u8]>, kind: Kind) {
        if let Some(known) = self.values.get_mut(&value) {
            *known = kind.min(*known);
        } else if self.values.len() < CAPACITY {
            self.values.insert(value, kind);
        } else {
            self.is_full = true;
        }
    }

    /// Number of values.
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
    match kind {
        // "password", "access_token": names of fields, not secrets.
        Kind::Password | Kind::Token => !is_plain_word || classify(value).is_none(),
        Kind::Login | Kind::Name | Kind::Address => !is_plain_word,
        _ => true,
    }
}

/// Looks for the collected values in a text.
pub(crate) struct Known {
    values: Values,
    /// Lengths of the values that start with these eight bytes.
    lengths: HashMap<u64, Vec<usize>>,
    /// Bits set for the beginnings of the values: most of the text is rejected by them.
    filter: Vec<u64>,
}

impl Known {
    /// Prepares the search.
    pub(crate) fn new(collector: Collector) -> Self {
        let mut lengths: HashMap<u64, Vec<usize>> = HashMap::new();
        for value in collector.values.keys() {
            let entry = lengths.entry(beginning(value, 0)).or_default();
            if !entry.contains(&value.len()) {
                entry.push(value.len());
            }
        }
        for entry in lengths.values_mut() {
            entry.sort_unstable_by(|first, second| second.cmp(first));
        }
        let size = (lengths.len() / 2).next_power_of_two().max(1024);
        let mut filter = vec![0; size];
        for &start in lengths.keys() {
            let (word, bit) = place(start, size);
            if let Some(word) = filter.get_mut(word) {
                *word |= bit;
            }
        }
        Self {
            values: collector.values,
            lengths,
            filter,
        }
    }

    /// Returns the kind of a value.
    pub(crate) fn kind(&self, value: &[u8]) -> Option<Kind> {
        self.values.get(value).copied()
    }

    /// Finds known values between the spans that are already found and adds them.
    pub(crate) fn extend(&self, text: &[u8], spans: &mut Vec<Span>) {
        if self.values.is_empty() {
            return;
        }
        let mut found = Vec::new();
        let mut start = 0;
        for end in spans
            .iter()
            .map(|span| span.range.clone())
            .chain(std::iter::once(text.len()..text.len()))
        {
            self.scan(text, start..end.start, &mut found);
            start = end.end;
        }
        if !found.is_empty() {
            spans.append(&mut found);
            spans.sort_by_key(|span| span.range.start);
        }
    }

    fn scan(&self, text: &[u8], gap: Range<usize>, found: &mut Vec<Span>) {
        let region = text.cut(gap.start, gap.end);
        let mut skip_to = 0;
        for (index, window) in region.windows(SHORTEST).enumerate() {
            let Ok(window) = <[u8; SHORTEST]>::try_from(window) else {
                continue;
            };
            let start = u64::from_le_bytes(window);
            let (word, bit) = place(start, self.filter.len());
            if self.filter.get(word).is_none_or(|word| word & bit == 0) || index < skip_to {
                continue;
            }
            let at = gap.start + index;
            if let Some((length, kind)) = self.longest(text, at, gap.end, start) {
                found.push(Span {
                    range: at..at + length,
                    kind,
                    rule: Rule::new(Method::Known, "seen-elsewhere"),
                    plain: false,
                });
                skip_to = index + length;
            }
        }
    }

    /// Returns the longest known value at `at` that ends before `limit`.
    fn longest(&self, text: &[u8], at: usize, limit: usize, start: u64) -> Option<(usize, Kind)> {
        self.lengths.get(&start)?.iter().find_map(|&length| {
            let end = at + length;
            let kind = self.kind(text.cut(at, end)).filter(|_| end <= limit)?;
            let needs_borders = matches!(kind, Kind::Login | Kind::Name | Kind::Address | Kind::Ip);
            let has_borders = starts_word(text, at) && !is_word(text.at(end));
            (!needs_borders || has_borders).then_some((length, kind))
        })
    }
}

fn beginning(value: &[u8], at: usize) -> u64 {
    <[u8; SHORTEST]>::try_from(value.cut(at, at + SHORTEST)).map_or(0, u64::from_le_bytes)
}

/// Returns the word of the filter and the bit in it for eight bytes of text.
#[inline]
fn place(start: u64, size: usize) -> (usize, u64) {
    let hash = start.wrapping_mul(0x9E37_79B9_7F4A_7C15);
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
    fn names_are_found_only_as_whole_words() {
        let known = known(&[(b"Olena Kovalenko", Kind::Name)]);
        assert_eq!(find(&known, b"Dear Olena Kovalenko,").len(), 1);
        assert_eq!(find(&known, b"Olena Kovalenkova").len(), 0);
    }

    #[test]
    fn ordinary_words_are_not_remembered() {
        let mut collector = Collector::default();
        collector.add(b"short", Kind::Password);
        collector.add(b"password", Kind::Password);
        collector.add(b"Administrator", Kind::Name);
        assert_eq!(collector.len(), 0);
    }
}
