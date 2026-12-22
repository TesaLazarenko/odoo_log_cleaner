//! Reading the value that follows a field name: `key=value`, `'key': 'value'`, `"key" = 'value'`,
//! `(b'key', b'value')`, `('key', '=', 'value')`, `<key>value</key>`.

use std::ops::Range;

use memchr::memchr_iter;

use crate::bytes::{Bytes, is_blank, is_quote, is_word};
use crate::view::View;

/// Longest value that may take several lines; a longer one means that the quotes do not match.
const MULTILINE_LIMIT: usize = 8192;
/// Longest number or expression in a list of strings.
const ITEM_LIMIT: usize = 1024;

/// How the value is attached to the field name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Link {
    /// `key=value` in a link or in a text.
    Tight,
    /// `key = value`, `"key" = value`, `key IN (...)`.
    Loose,
    /// `'key': value`.
    Entry,
    /// `key: value` in a text.
    Colon,
    /// `(b'key', b'value')`.
    Pair,
    /// `<key>value</key>`.
    Tag,
}

/// A quoted string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Quoted {
    /// Offset of the first character inside the quotes.
    pub(crate) start: usize,
    /// Offset after the last character inside the quotes.
    pub(crate) end: usize,
    /// Offset after the closing quote.
    pub(crate) after: usize,
}

impl Quoted {
    /// The contents of the string.
    pub(crate) fn range(self) -> Range<usize> {
        self.start..self.end
    }
}

/// Finds the value of the field whose name ends at `end`; returns its offset.
pub(crate) fn link(text: &[u8], name: &Range<usize>) -> Option<(Link, usize)> {
    let closed = text.skip(name.end, |byte| {
        matches!(byte, b'\\' | b'\'' | b'"' | b']' | b')')
    });
    let in_quotes = text
        .cut(name.end, closed)
        .iter()
        .any(|&byte| is_quote(byte));
    let next = text.skip(closed, is_blank);
    let spaced = next > closed;
    // In the parameters of a link a space is written as `+`.
    let value =
        |from: usize| text.skip(from, |byte| is_blank(byte) || matches!(byte, b'\n' | b'+'));
    match text.at(next) {
        b'=' if text.at(next + 1) == b'>' => None,
        b'=' => {
            let after = text.skip(next, |byte| byte == b'=');
            let loose = spaced || closed > name.end;
            let start = if loose {
                text.skip(after, is_blank)
            } else {
                after
            };
            Some((if loose { Link::Loose } else { Link::Tight }, start))
        }
        b':' if text.at(next + 1) == b':' || text.at(next + 1) == b'/' => None,
        b':' if in_quotes => Some((Link::Entry, value(next + 1))),
        b':' => Some((Link::Colon, text.skip(next + 1, is_blank))),
        b',' if in_quotes => pair(text, name, value(next + 1)),
        b'>' if matches!(text.before(name.start), b'<' | b':') => Some((Link::Tag, next + 1)),
        _ if in_quotes && spaced => attribute(text, next).or_else(|| operator(text, next)),
        _ if spaced => operator(text, next),
        _ => None,
    }
}

/// Reads `(b'key', b'value')` of header lists and `('key', '=', 'value')` of search domains.
fn pair(text: &[u8], name: &Range<usize>, start: usize) -> Option<(Link, usize)> {
    let second = string(text, start)?;
    let word = text.cut(second.start, second.end);
    let next = text.skip(second.after, is_blank);
    if is_operator(word) && text.at(next) == b',' {
        return Some((Link::Loose, text.skip(next + 1, is_blank)));
    }
    let key = text.cut(name.start, name.end);
    let is_bytes = text.at(name.start.saturating_sub(2)) == b'b';
    let is_header = key.contains(&b'-')
        || [&b"cookie"[..], b"authorization"]
            .iter()
            .any(|known| key.eq_ignore_ascii_case(known));
    (is_bytes || is_header).then_some((Link::Pair, start))
}

fn is_operator(word: &[u8]) -> bool {
    const OPERATORS: [&[u8]; 11] = [
        b"=",
        b"!=",
        b"<>",
        b"in",
        b"not in",
        b"like",
        b"ilike",
        b"=like",
        b"=ilike",
        b"not like",
        b"not ilike",
    ];
    OPERATORS
        .iter()
        .any(|known| word.eq_ignore_ascii_case(known))
}

/// Reads the value of an HTML field: `name="csrf_token" value="..."`.
fn attribute(text: &[u8], start: usize) -> Option<(Link, usize)> {
    let known: [&[u8]; 2] = [b"value=", b"content="];
    let found = known
        .iter()
        .find(|name| text.tail(start).starts_with(name))?;
    Some((Link::Entry, start + found.len()))
}

/// Reads SQL conditions: `login IN (...)`, `email ILIKE '...'`.
fn operator(text: &[u8], start: usize) -> Option<(Link, usize)> {
    let mut next = start;
    let words: [&[u8]; 7] = [
        b"not ", b"in ", b"like ", b"ilike ", b"!= ", b"<> ", b"=ilike ",
    ];
    for word in words {
        if text.cut(next, next + word.len()).eq_ignore_ascii_case(word) {
            next += word.len();
        }
    }
    let first = text.at(next);
    (next > start && (is_quote(first) || matches!(first, b'(' | b'E')))
        .then_some((Link::Loose, next))
}

/// Reads the string literal at `start`, with an optional prefix such as `b`.
pub(crate) fn string(text: &[u8], start: usize) -> Option<Quoted> {
    let prefixed = matches!(text.at(start), b'b' | b'B' | b'u' | b'r' | b'E' | b'N');
    let start = start + usize::from(prefixed);
    let open = text.skip(start, |byte| byte == b'\\');
    if !is_quote(text.at(open)) {
        return None;
    }
    Some(closing(text, open - start, open))
}

/// Finds the end of the string opened at `open` by a quote with `slashes` backslashes before it.
fn closing(text: &[u8], slashes: usize, open: usize) -> Quoted {
    let quote = text.at(open);
    let start = open + 1;
    let period = (slashes + 2).next_power_of_two();
    let mut skip_to = start;
    for found in memchr_iter(quote, text.tail(start)).map(|offset| start + offset) {
        if found < skip_to {
            continue;
        }
        let run = found
            - text
                .cut(start, found)
                .skip_back(found - start, |byte| byte == b'\\')
            - start;
        let doubled =
            quote == b'\'' && run == slashes && found > start && text.at(found + 1) == quote;
        if slashes == 0 && doubled {
            skip_to = found + 2;
        } else if run <= slashes || (run - slashes).is_multiple_of(period) {
            return limited(text, start, found - run.min(slashes), found + 1);
        }
    }
    let end = text.line_end(start);
    Quoted {
        start,
        end,
        after: end,
    }
}

/// Cuts a suspiciously long multi-line string to its first line.
fn limited(text: &[u8], start: usize, end: usize, after: usize) -> Quoted {
    if end - start > MULTILINE_LIMIT {
        let line = start + text.cut(start, end).line_end(0);
        if line < end {
            return Quoted {
                start,
                end: line,
                after: line,
            };
        }
    }
    Quoted { start, end, after }
}

/// Calls `emit` for every string of the list that starts at `start`; returns the offset after it.
pub(crate) fn list(text: &[u8], start: usize, mut emit: impl FnMut(Quoted)) -> usize {
    let mut next = start + 1;
    loop {
        next = text.skip(next, |byte| is_blank(byte) || matches!(byte, b',' | b'\n'));
        if let Some(item) = string(text, next) {
            emit(item);
            next = item.after;
        } else if matches!(
            text.at(next),
            b']' | b')' | b'}' | b'(' | b'[' | b'{' | b'\n' | 0
        ) {
            break;
        } else {
            let rest = text.cut(next, next + ITEM_LIMIT);
            let length = rest.skip(0, |byte| !matches!(byte, b',' | b']' | b')' | b'}' | b'\n'));
            if length == rest.len() {
                break;
            }
            next += length;
        }
    }
    next
}

/// Returns the end of the value without quotes that starts at `start`.
///
/// `strict` ends the value only where it certainly ends: a password may contain punctuation.
pub(crate) fn bare(view: &View<'_>, start: usize, link: Link, strict: bool) -> usize {
    let text = view.text();
    let depth = view.depth(start.saturating_sub(1));
    let in_query = link == Link::Tight && follows_query(text, start);
    let mut end = start;
    while end < text.len() {
        let byte = text.at(end);
        let stop = match byte {
            0..=b' ' | b'"' | b'\'' | b'<' | b'>' => true,
            b'\\' => matches!(text.at(end + 1), b'n' | b'r' | b't' | b'"' | b'\'' | b'\\'),
            b'&' => view.depth(end) <= depth && (in_query || !strict || starts_pair(text, end + 1)),
            b';' => !strict || starts_pair(text, text.skip(end + 1, is_blank)),
            b',' | b'}' => !strict || link == Link::Entry,
            b')' | b']' | b'|' | b'(' | b'[' | b'{' => !strict,
            b'#' => in_query && view.depth(end) <= depth,
            _ => false,
        };
        if stop {
            break;
        }
        end += 1;
    }
    end
}

/// Tells whether the value belongs to a link with parameters: `?a=1&key=value`.
fn follows_query(text: &[u8], start: usize) -> bool {
    let head = text.cut(start.saturating_sub(4096), start);
    let word = head.tail(head.skip_back(head.len(), |byte| byte > b' ' && !is_quote(byte)));
    word.iter().any(|&byte| matches!(byte, b'?' | b'&'))
}

/// Tells whether `name=` stands at `start`.
fn starts_pair(text: &[u8], start: usize) -> bool {
    let end = text.skip(start, |byte| {
        is_word(byte) || matches!(byte, b'-' | b'.' | b'[' | b']')
    });
    end > start && text.at(end) == b'='
}

/// Values that carry no data: `None`, `%s`, `***` and values that are already masked.
pub(crate) fn is_empty(value: &[u8]) -> bool {
    const WORDS: [&[u8]; 10] = [
        b"none",
        b"true",
        b"false",
        b"null",
        b"undefined",
        b"[redacted]",
        b"(redacted)",
        b"<redacted>",
        b"n/a",
        b"...",
    ];
    value.is_empty()
        || value.iter().all(|&byte| byte == b'x')
        || value
            .iter()
            .all(|&byte| matches!(byte, b'*' | b'?' | b' ' | b'-' | b'.'))
        || (value.starts_with(b"%") && value.ends_with(b"s") && value.len() < 48)
        || WORDS.iter().any(|word| value.eq_ignore_ascii_case(word))
        || mask_length(value) == Some(value.len())
}

/// Returns the length of our own mask at the beginning of `text`: `[EMAIL:9c1f03ab72de]`.
pub(crate) fn mask_length(text: &[u8]) -> Option<usize> {
    if text.first() != Some(&b'[') {
        return None;
    }
    let name = text.skip(1, |byte| {
        byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
    });
    let end = match text.at(name) {
        b':' => text.skip(name + 1, |byte| {
            byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
        }),
        _ => name,
    };
    let sized = end == name || end == name + 13;
    (name > 2 && sized && text.at(end) == b']').then_some(end + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefix::Prefix;

    fn value(text: &[u8], key: &str) -> Vec<u8> {
        let start = memchr::memmem::find(text, key.as_bytes()).unwrap();
        let (link, at) = link(text, &(start..start + key.len())).unwrap();
        let view = View::new(text, 0, Prefix::None);
        let range =
            string(text, at).map_or_else(|| at..bare(&view, at, link, false), Quoted::range);
        text[range].to_vec()
    }

    #[test]
    fn every_way_to_attach_a_value_is_read() {
        let cases: [(&[u8], &[u8]); 15] = [
            (b"GET /x?key=abc&y=1 HTTP", b"abc"),
            (b"{'key': 'a b', 'c': 1}", b"a b"),
            (b"{'key': \"it's\"}", b"it's"),
            (br"{'key': 'it\'s'}", br"it\'s"),
            (br#"{\"key\": \"a\\\"b\", \"c\": 1}"#, br#"a\\\"b"#),
            (br#"{"key": "end\\", "c": 1}"#, br"end\\"),
            (b"(b'key',\n  b'v=1; x')", b"v=1; x"),
            (b"[('key', '=', 'olena')]", b"olena"),
            (b"\"t\".\"key\" = 'O''Brien'", b"O''Brien"),
            (b"lower(key)='x y'", b"x y"),
            (b"key ILIKE '%ol%'", b"%ol%"),
            (b"<ns:key>v1</ns:key>", b"v1"),
            (b"name=\"key\" value=\"v2\"", b"v2"),
            (b"key: v3 next", b"v3"),
            (b"{'key': 123}", b"123"),
        ];
        for (text, expected) in cases {
            let found = value(text, "key");
            assert_eq!(found, expected, "{}", String::from_utf8_lossy(text));
        }
    }

    #[test]
    fn lists_of_columns_are_not_values() {
        for text in [
            &b"['key', 'name']"[..],
            b"key::text",
            b"\"key\", \"b\"",
            b"key => 1",
        ] {
            assert_eq!(
                link(
                    text,
                    &(memchr::memmem::find(text, b"key")
                        .map(|at| at..at + 3)
                        .unwrap())
                ),
                None
            );
        }
    }

    #[test]
    fn password_punctuation_stays_inside() {
        let text = b"password=a&b;c)d, next";
        let view = View::new(text, 0, Prefix::None);
        assert_eq!(&text[9..bare(&view, 9, Link::Tight, true)], b"a&b;c)d,");
        let text = b"password=a&login=b";
        let view = View::new(text, 0, Prefix::None);
        assert_eq!(bare(&view, 9, Link::Tight, true), 10);
    }

    #[test]
    fn delimiters_of_a_nested_link_end_the_value() {
        let text = b"?redirect=%2Fx%3Ftoken%3Dabc%26a%3D1&b=2";
        let view = View::new(text, 0, Prefix::None);
        let at = memchr::memmem::find(view.text(), b"abc").unwrap();
        assert_eq!(bare(&view, at, Link::Tight, false), at + 3);
        let text = b"?password=a%26b&c=1";
        let view = View::new(text, 0, Prefix::None);
        assert_eq!(&view.text()[10..bare(&view, 10, Link::Tight, true)], b"a&b");
    }

    #[test]
    fn masked_values_are_empty() {
        for text in [
            &b"[REDACTED]"[..],
            b"[EMAIL:0123456789ab]",
            b"[PASSWORD]",
            b"None",
            b"%s",
            b"***",
        ] {
            assert!(is_empty(text), "{}", String::from_utf8_lossy(text));
        }
        assert!(!is_empty(b"[EMAIL:zz]x"));
    }
}
