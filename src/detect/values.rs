//! Reading the value that follows a field name.

use std::ops::Range;

use memchr::memchr_iter;

use crate::bytes::{Bytes, is_blank, is_quote, is_word};
use crate::mask::mask_length;
use crate::view::View;

const MULTILINE_LIMIT: usize = 8192;
const ITEM_LIMIT: usize = 1024;
const SPACE_IN_LINK: u8 = b'+';

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Link {
    Assignment,
    Operator,
    Entry,
    Colon,
    HeaderPair,
    Tag,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Quoted {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) after: usize,
}

impl Quoted {
    pub(crate) fn range(self) -> Range<usize> {
        self.start..self.end
    }
}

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
    let after_gap = |from: usize| text.skip(from, is_gap);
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
            Some((
                if loose {
                    Link::Operator
                } else {
                    Link::Assignment
                },
                start,
            ))
        }
        b':' if text.at(next + 1) == b':' || text.at(next + 1) == b'/' => None,
        b':' if in_quotes => Some((Link::Entry, after_gap(next + 1))),
        b':' => Some((Link::Colon, text.skip(next + 1, is_blank))),
        b',' if in_quotes => pair(text, name, after_gap(next + 1)),
        b'>' if matches!(text.before(name.start), b'<' | b':') => Some((Link::Tag, next + 1)),
        _ if in_quotes && spaced => attribute(text, next).or_else(|| operator(text, next)),
        _ if spaced => operator(text, next),
        _ => None,
    }
}

fn is_gap(byte: u8) -> bool {
    is_blank(byte) || matches!(byte, b'\n' | SPACE_IN_LINK)
}

/// Reads `(b'key', b'value')` of header lists and `('key', '=', 'value')` of search domains.
fn pair(text: &[u8], name: &Range<usize>, start: usize) -> Option<(Link, usize)> {
    let second = string(text, start)?;
    let word = text.cut(second.start, second.end);
    let next = text.skip(second.after, is_blank);
    if is_operator(word) && text.at(next) == b',' {
        return Some((Link::Operator, text.skip(next + 1, is_blank)));
    }
    let key = text.cut(name.start, name.end);
    let is_bytes = text.at(name.start.saturating_sub(2)) == b'b';
    let is_header = key.contains(&b'-')
        || [&b"cookie"[..], b"authorization"]
            .iter()
            .any(|known| key.eq_ignore_ascii_case(known));
    (is_bytes || is_header).then_some((Link::HeaderPair, start))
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
        .then_some((Link::Operator, next))
}

pub(crate) fn string(text: &[u8], start: usize) -> Option<Quoted> {
    let prefixed = matches!(text.at(start), b'b' | b'B' | b'u' | b'r' | b'E' | b'N');
    let start = start + usize::from(prefixed);
    let open = text.skip(start, |byte| byte == b'\\');
    if !is_quote(text.at(open)) {
        return None;
    }
    Some(closing(text, open - start, open))
}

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
            return cut_unmatched(text, start, found - run.min(slashes), found + 1);
        }
    }
    let end = text.line_end(start);
    Quoted {
        start,
        end,
        after: end,
    }
}

/// Ends a too long value at its first line: its quotes do not match.
fn cut_unmatched(text: &[u8], start: usize, end: usize, after: usize) -> Quoted {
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

pub(crate) fn list(text: &[u8], start: usize) -> Vec<Range<usize>> {
    let mut items = Vec::new();
    let mut next = start + 1;
    loop {
        next = text.skip(next, |byte| is_blank(byte) || matches!(byte, b',' | b'\n'));
        if let Some(item) = string(text, next) {
            items.push(item.range());
            next = item.after;
        } else if matches!(
            text.at(next),
            b']' | b')' | b'}' | b'(' | b'[' | b'{' | b'\n' | 0
        ) {
            return items;
        } else {
            let rest = text.cut(next, next + ITEM_LIMIT);
            let length = rest.skip(0, |byte| !matches!(byte, b',' | b']' | b')' | b'}' | b'\n'));
            if length == rest.len() {
                return items;
            }
            next += length;
        }
    }
}

/// Returns the end of the value without quotes that starts at `start`.
pub(crate) fn bare(view: &View<'_>, start: usize, link: Link, may_have_punctuation: bool) -> usize {
    let text = view.text();
    let depth = view.percent_depth(start.saturating_sub(1));
    let in_query = link == Link::Assignment && follows_query(text, start);
    let mut end = start;
    while end < text.len() {
        let byte = text.at(end);
        let stop = match byte {
            0..=b' ' | b'"' | b'\'' | b'<' | b'>' => true,
            b'\\' => matches!(text.at(end + 1), b'n' | b'r' | b't' | b'"' | b'\'' | b'\\'),
            b'&' => {
                view.percent_depth(end) <= depth
                    && (in_query || !may_have_punctuation || starts_assignment(text, end + 1))
            }
            b';' => !may_have_punctuation || starts_assignment(text, text.skip(end + 1, is_blank)),
            b',' | b'}' => !may_have_punctuation || link == Link::Entry,
            b')' | b']' | b'|' | b'(' | b'[' | b'{' => !may_have_punctuation,
            b'#' => in_query && view.percent_depth(end) <= depth,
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

fn starts_assignment(text: &[u8], start: usize) -> bool {
    let end = text.skip(start, |byte| {
        is_word(byte) || matches!(byte, b'-' | b'.' | b'[' | b']')
    });
    end > start && text.at(end) == b'='
}

/// Tells whether the value carries no data: `None`, `%s`, `***` or a mask.
pub(crate) fn is_placeholder(value: &[u8]) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefix::Prefix;

    fn place(text: &[u8], name: &[u8]) -> Range<usize> {
        let start = memchr::memmem::find(text, name).unwrap();
        start..start + name.len()
    }

    #[test]
    fn every_way_to_attach_a_value_is_read() {
        let cases: [(&[u8], Link, &[u8]); 18] = [
            (b"GET /x?key=abc&y=1 HTTP", Link::Assignment, b"abc"),
            (b"{'key': 'a b', 'c': 1}", Link::Entry, b"a b"),
            (b"{'key': \"it's\"}", Link::Entry, b"it's"),
            (br"{'key': 'it\'s'}", Link::Entry, br"it\'s"),
            (
                br#"{\"key\": \"a\\\"b\", \"c\": 1}"#,
                Link::Entry,
                br#"a\\\"b"#,
            ),
            (br#"{"key": "end\\", "c": 1}"#, Link::Entry, br"end\\"),
            (
                br#"{\\\"key\\\": \\\"a b\\\", \\\"c\\\": 1}"#,
                Link::Entry,
                b"a b",
            ),
            (b"(b'key',\n  b'v=1; x')", Link::HeaderPair, b"v=1; x"),
            (b"[('key', '=', 'olena')]", Link::Operator, b"olena"),
            (b"key = v5", Link::Operator, b"v5"),
            (b"\"t\".\"key\" = 'O''Brien'", Link::Operator, b"O''Brien"),
            (b"lower(key)='x y'", Link::Operator, b"x y"),
            (b"key ILIKE '%ol%'", Link::Operator, b"%ol%"),
            (b"key IN 'v6'", Link::Operator, b"v6"),
            (b"<ns:key>v1</ns:key>", Link::Tag, b"v1"),
            (b"name=\"key\" value=\"v2\"", Link::Entry, b"v2"),
            (b"key: v3 next", Link::Colon, b"v3"),
            (b"{'key': 123}", Link::Entry, b"123"),
        ];
        for (text, expected_link, expected) in cases {
            let (link, start) = link(text, &place(text, b"key")).unwrap();
            let view = View::new(text, 0, Prefix::None);
            let end_of_bare = || start..bare(&view, start, link, false);
            let value = string(text, start).map_or_else(end_of_bare, Quoted::range);
            let shown = String::from_utf8_lossy(text);
            assert_eq!((link, &text[value]), (expected_link, expected), "{shown}");
        }
    }

    #[test]
    fn names_without_values_are_skipped() {
        for text in [
            &b"['key', 'name']"[..],
            b"key::text",
            b"\"key\", \"b\"",
            b"key => 1",
        ] {
            let shown = String::from_utf8_lossy(text);
            assert_eq!(link(text, &place(text, b"key")), None, "{shown}");
        }
    }

    #[test]
    fn a_long_value_ends_with_its_line() {
        let content = |length: usize| format!("first\n{}", "x".repeat(length - 6));
        let read = |content: &str| {
            let text = format!("'{content}' next");
            string(text.as_bytes(), 0).unwrap().range()
        };
        assert_eq!(read(&content(MULTILINE_LIMIT)), 1..MULTILINE_LIMIT + 1);
        assert_eq!(read(&content(MULTILINE_LIMIT + 1)), 1..6);
    }

    #[test]
    fn a_value_without_the_closing_quote_ends_with_its_line() {
        assert_eq!(string(b"'abc\ndef", 0).unwrap().range(), 1..4);
    }

    #[test]
    fn a_list_stops_at_a_huge_item() {
        let strings = |length: usize| {
            let text = format!("[{}, 'a']", "1".repeat(length));
            list(text.as_bytes(), 0).len()
        };
        assert_eq!(strings(ITEM_LIMIT - 1), 1);
        assert_eq!(strings(ITEM_LIMIT), 0);
    }

    #[test]
    fn password_punctuation_stays_inside() {
        let text = b"password=a&b;c)d, next";
        let view = View::new(text, 0, Prefix::None);
        assert_eq!(
            &text[9..bare(&view, 9, Link::Assignment, true)],
            b"a&b;c)d,"
        );
        let text = b"password=a&login=b";
        let view = View::new(text, 0, Prefix::None);
        assert_eq!(bare(&view, 9, Link::Assignment, true), 10);
    }

    #[test]
    fn delimiters_of_a_nested_link_end_the_value() {
        let text = b"?redirect=%2Fx%3Ftoken%3Dabc%26a%3D1&b=2";
        let view = View::new(text, 0, Prefix::None);
        let at = memchr::memmem::find(view.text(), b"abc").unwrap();
        assert_eq!(bare(&view, at, Link::Assignment, false), at + 3);
        let text = b"?password=a%26b&c=1";
        let view = View::new(text, 0, Prefix::None);
        assert_eq!(
            &view.text()[10..bare(&view, 10, Link::Assignment, true)],
            b"a&b"
        );
    }

    #[test]
    fn placeholders_and_masks_carry_no_data() {
        for text in [
            &b"[REDACTED]"[..],
            b"[EMAIL:0123456789ab]",
            b"[PASSWORD]",
            b"None",
            b"%s",
            b"***",
        ] {
            assert!(is_placeholder(text), "{}", String::from_utf8_lossy(text));
        }
        assert!(!is_placeholder(b"[EMAIL:zz]x"));
    }
}
