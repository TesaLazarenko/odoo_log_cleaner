//! Reading the value that follows a field name.

use std::ops::Range;

use memchr::{memchr_iter, memchr2_iter, memmem};

use super::links::Link;
use crate::bytes::{Bytes, is_blank, is_quote, is_word};
use crate::masking::mask::mask_length;
use crate::masking::view::View;

const MULTILINE_LIMIT: usize = 8192;
const ITEM_LIMIT: usize = 1024;
const ARGUMENTS_LIMIT: usize = 4096;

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
    let end = line_text_end(text, start);
    Quoted {
        start,
        end,
        after: end,
    }
}

/// Returns the end of the line without `\r`.
pub(crate) fn line_text_end(text: &[u8], start: usize) -> usize {
    let end = text.line_end(start);
    end - usize::from(end > start && text.before(end) == b'\r')
}

/// Returns the end of a header: of its line, also if the line break is written as `\\r\\n`.
pub(crate) fn header_end(text: &[u8], start: usize) -> usize {
    let mut signs = memchr2_iter(b'\\', b'\n', text.tail(start)).map(|offset| start + offset);
    let end = signs.find(|&sign| text.at(sign) == b'\n' || text.cut(sign, sign + 4) == b"\\r\\n");
    let end = end.unwrap_or(text.len());
    end - usize::from(end > start && text.before(end) == b'\r')
}

/// Reads `'''value'''`.
pub(crate) fn triple_quoted(text: &[u8], start: usize) -> Option<Range<usize>> {
    let quote = text.at(start);
    let marks = [quote; 3];
    if !is_quote(quote) || text.cut(start, start + 3) != marks {
        return None;
    }
    let rest = text.cut(start + 3, start + 3 + MULTILINE_LIMIT);
    let length = memmem::find(rest, &marks)?;
    (length > 0).then(|| start + 3..start + 3 + length)
}

/// Returns the offset of the first argument of a call: `Markup('value')`.
fn first_argument(text: &[u8], start: usize) -> Option<usize> {
    let is_name = text.at(start).is_ascii_alphabetic() || text.at(start) == b'_';
    let end = text.skip(start, |byte| is_word(byte) || byte == b'.');
    (is_name && text.at(end) == b'(').then(|| text.skip(end + 1, is_blank))
}

/// Goes inside calls such as `lower(unaccent('value'))` and returns the offset and the depth.
pub(crate) fn innermost_argument(text: &[u8], start: usize) -> (usize, usize) {
    const DEPTH_LIMIT: usize = 4;
    let mut inner = start;
    for depth in 0..DEPTH_LIMIT {
        let Some(argument) = first_argument(text, inner) else {
            return (inner, depth);
        };
        inner = argument;
    }
    (inner, DEPTH_LIMIT)
}

/// Returns the arguments of a call that start at `start`: `1990, 5, 6)`.
pub(crate) fn arguments(text: &[u8], start: usize) -> Option<Range<usize>> {
    let is_end = |byte: u8| matches!(byte, b')' | b'\n') || is_quote(byte);
    let near = text.cut(0, start + ARGUMENTS_LIMIT);
    let mut end = start;
    while end < near.len() {
        end = near.skip(end, |byte| !is_end(byte));
        match near.at(end) {
            b')' => return Some(start..end),
            quote if is_quote(quote) => {
                end = string(text, end).map_or(end + 1, |quoted| quoted.after);
            }
            _ => return None,
        }
    }
    None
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

/// Returns the strings of the list and the offset where it ends.
pub(crate) fn list(text: &[u8], start: usize) -> (Vec<Range<usize>>, usize) {
    let mut items = Vec::new();
    let mut next = start + 1;
    loop {
        next = text.skip(next, |byte| {
            is_blank(byte) || matches!(byte, b',' | b'\r' | b'\n')
        });
        if let Some(item) = string(text, next) {
            items.push(item.range());
            next = item.after;
        } else if matches!(
            text.at(next),
            b']' | b')' | b'}' | b'(' | b'[' | b'{' | b'\n' | 0
        ) {
            return (items, next);
        } else {
            let rest = text.cut(next, next + ITEM_LIMIT);
            let length = rest.skip(0, |byte| !matches!(byte, b',' | b']' | b')' | b'}' | b'\n'));
            if length == rest.len() {
                return (items, next);
            }
            next += length;
        }
    }
}

/// A value inside brackets, maybe with a name: `'bob': 'x'` or `login='bob'`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) name: Range<usize>,
    pub(crate) content: Range<usize>,
    pub(crate) is_quoted: bool,
}

/// Returns the values inside the bracket at `start` and inside its inner brackets, and the offset
/// where the reading ends.
pub(crate) fn items(text: &[u8], start: usize) -> (Vec<Item>, usize) {
    let mut items = Vec::new();
    let mut name = start..start;
    let mut brackets = Vec::new();
    let mut next = start;
    let is_between = |byte: u8| byte.is_ascii_whitespace() || matches!(byte, b',' | b':' | b'=');
    loop {
        next = text.skip(next, is_between);
        let quoted = string(text, next);
        let content = quoted.map_or_else(|| word(text, next), Quoted::range);
        let after = quoted.map_or(content.end, |quoted| quoted.after);
        let is_closed = quoted.is_some() || is_quote(text.at(after));
        let sign = text.skip(after, |byte| byte.is_ascii_whitespace());
        match (text.at(next), text.at(sign)) {
            (bracket @ (b'[' | b'(' | b'{'), _) => {
                brackets.push(bracket);
                next += 1;
            }
            (b']' | b')' | b'}', _) => {
                brackets.pop();
                name = next..next;
                next += 1;
                if brackets.is_empty() {
                    return (items, next);
                }
            }
            _ if after == next => return (items, next),
            (_, b'=') => {
                name = content;
                next = sign + 1;
            }
            (_, b':') if quoted.is_none() || brackets.last() == Some(&b'{') => {
                name = content;
                next = sign + 1;
            }
            (_, b'(') if quoted.is_none() => next = sign,
            (_, sign) if is_closed || matches!(sign, b',' | b']' | b')' | b'}' | 0) => {
                items.push(Item {
                    name: name.clone(),
                    content,
                    is_quoted: quoted.is_some(),
                });
                name = after..after;
                next = after;
            }
            _ if text.cut(after, sign).contains(&b'\n') => return (items, next),
            _ => next = sign,
        }
    }
}

/// Reads `access: x, refresh: 'y'`, which has no brackets around it.
pub(crate) fn pairs(text: &[u8], start: usize) -> Vec<Item> {
    let mut pairs = Vec::new();
    let mut next = start;
    let content = |start: usize| {
        let quoted = string(text, start);
        let content = quoted.map_or_else(|| word(text, start), Quoted::range);
        let after = quoted.map_or(content.end, |quoted| quoted.after);
        (content, after, quoted.is_some())
    };
    loop {
        let (name, sign, _) = content(next);
        let value = text.skip(sign + 1, is_blank);
        if name.is_empty() || text.at(sign) != b':' || value == sign + 1 {
            return pairs;
        }
        let (content, after, is_quoted) = content(value);
        if after == value {
            return pairs;
        }
        pairs.push(Item {
            name,
            content,
            is_quoted,
        });
        if text.at(after) != b',' {
            return pairs;
        }
        next = text.skip(after + 1, is_blank);
    }
}

/// Returns the place of a value without quotes: `4821`, `None` or `abc12`.
pub(crate) fn word(text: &[u8], start: usize) -> Range<usize> {
    let near = text.cut(0, start + ITEM_LIMIT);
    let is_part = |byte: u8| byte > b' ' && !is_quote(byte) && !b",:=()[]{}".contains(&byte);
    start..near.skip(start, is_part)
}

/// Where a value without quotes ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ending {
    is_entry: bool,
    may_have_punctuation: bool,
    is_in_query: bool,
    percent_depth: u8,
}

impl Ending {
    pub(crate) fn new(
        view: &View<'_>,
        start: usize,
        link: Link,
        may_have_punctuation: bool,
    ) -> Self {
        Self {
            is_entry: link == Link::Entry,
            may_have_punctuation: may_have_punctuation && link != Link::Pair,
            is_in_query: link == Link::Assignment && follows_query(view.text(), start),
            percent_depth: view.percent_depth(start.saturating_sub(1)),
        }
    }

    /// Returns the end of the value that starts at `start`.
    pub(crate) fn find(self, view: &View<'_>, start: usize) -> usize {
        let text = view.text();
        let mut end = start;
        while end < text.len() && !self.is_at(view, end) {
            end += 1;
        }
        end
    }

    fn is_at(self, view: &View<'_>, index: usize) -> bool {
        let text = view.text();
        let is_simple = !self.may_have_punctuation;
        let is_shallow = || view.percent_depth(index) <= self.percent_depth;
        match text.at(index) {
            0..=b' ' | b'"' | b'\'' | b'<' | b'>' => true,
            b'\\' => matches!(
                text.at(index + 1),
                b'n' | b'r' | b't' | b'"' | b'\'' | b'\\'
            ),
            b'&' => {
                let is_border = self.is_in_query || is_simple || starts_assignment(text, index + 1);
                is_shallow() && is_border
            }
            b';' => is_simple || starts_assignment(text, text.skip(index + 1, is_blank)),
            b',' | b'}' => is_simple || self.is_entry,
            b')' | b']' | b'|' | b'(' | b'[' | b'{' => is_simple,
            b'#' => self.is_in_query && is_shallow(),
            _ => false,
        }
    }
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

fn is_format_code(value: &[u8]) -> bool {
    value == b"%s" || (value.starts_with(b"%(") && value.ends_with(b")s"))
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
            .all(|&byte| matches!(byte, b'*' | b'?' | b' ' | b'-' | b'.' | b'='))
        || is_format_code(value)
        || WORDS.iter().any(|word| value.eq_ignore_ascii_case(word))
        || mask_length(value) == Some(value.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::prefix::Prefix;

    fn bare_end(view: &View<'_>, start: usize, link: Link, may_have_punctuation: bool) -> usize {
        Ending::new(view, start, link, may_have_punctuation).find(view, start)
    }

    #[test]
    fn only_format_codes_are_placeholders() {
        for (text, expected) in [
            (&b"%s"[..], true),
            (b"%(password)s", true),
            (b"%olenas", false),
            (b"%Tr0ub4dors", false),
        ] {
            assert_eq!(is_placeholder(text), expected);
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
            list(text.as_bytes(), 0).0.len()
        };
        assert_eq!(strings(ITEM_LIMIT - 1), 1);
        assert_eq!(strings(ITEM_LIMIT), 0);
    }

    #[test]
    fn password_punctuation_stays_inside() {
        let text = b"password=a&b;c)d, next";
        let view = View::new(text, 0, Prefix::None.lines_of(b""));
        assert_eq!(
            &text[9..bare_end(&view, 9, Link::Assignment, true)],
            b"a&b;c)d,"
        );
        let text = b"password=a&login=b";
        let view = View::new(text, 0, Prefix::None.lines_of(b""));
        assert_eq!(bare_end(&view, 9, Link::Assignment, true), 10);
    }

    #[test]
    fn delimiters_of_a_nested_link_end_the_value() {
        let text = b"?redirect=%2Fx%3Ftoken%3Dabc%26a%3D1&b=2";
        let view = View::new(text, 0, Prefix::None.lines_of(b""));
        let at = memmem::find(view.text(), b"abc").unwrap();
        assert_eq!(bare_end(&view, at, Link::Assignment, false), at + 3);
        let text = b"?password=a%26b&c=1";
        let view = View::new(text, 0, Prefix::None.lines_of(b""));
        assert_eq!(
            &view.text()[10..bare_end(&view, 10, Link::Assignment, true)],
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
