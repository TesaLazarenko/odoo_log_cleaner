//! Finding the strings of a JSON record without rebuilding it.

use std::ops::Range;

use memchr::memchr2;

use crate::bytes::Bytes;

/// A value of a JSON record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Value {
    /// Name of the nearest field.
    pub(crate) name: Range<usize>,
    /// Place of the value; for a string, without the quotes.
    pub(crate) range: Range<usize>,
    /// It is a string, not a number or a constant.
    pub(crate) is_string: bool,
}

impl Value {
    /// Returns the same value of a record that starts `offset` bytes earlier.
    pub(crate) fn shifted(&self, offset: usize) -> Self {
        let shift = |range: &Range<usize>| range.start + offset..range.end + offset;
        Self {
            name: shift(&self.name),
            range: shift(&self.range),
            is_string: self.is_string,
        }
    }
}

/// Returns the values of the record, or `None` if it is not a complete JSON object.
///
/// A list of two strings is a header: the first string is the name of the second one.
pub(crate) fn values(text: &[u8]) -> Option<Vec<Value>> {
    let mut found: Vec<Value> = Vec::new();
    let mut names: Vec<Option<Range<usize>>> = Vec::new();
    let mut name = 0..0;
    let mut next = text.skip(0, |byte| byte.is_ascii_whitespace());
    if text.at(next) != b'{' {
        return None;
    }
    while next < text.len() {
        match text.at(next) {
            b'{' => names.push(None),
            b'[' => names.push(Some(name.clone())),
            b'}' | b']' => {
                names.pop()?;
                if names.is_empty() {
                    let rest = text.skip(next + 1, |byte| byte.is_ascii_whitespace());
                    return (rest == text.len()).then_some(found);
                }
            }
            b'"' => {
                let end = string_end(text, next + 1)?;
                let range = next + 1..end;
                let after = text.skip(end + 1, |byte| byte.is_ascii_whitespace());
                let in_list = names.last().is_some_and(Option::is_some);
                if !in_list && text.at(after) == b':' {
                    name = range;
                    next = after + 1;
                    continue;
                }
                let is_first = in_list && text.before(next) == b'[';
                found.push(Value {
                    name: name.clone(),
                    range: range.clone(),
                    is_string: true,
                });
                if is_first {
                    name = range;
                }
                next = end;
            }
            b',' | b':' | b' ' | b'\t' | b'\r' | b'\n' => {}
            _ => {
                let end = text.skip(next, |byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'+' | b'.')
                });
                if end == next {
                    return None;
                }
                found.push(Value {
                    name: name.clone(),
                    range: next..end,
                    is_string: false,
                });
                next = end;
                continue;
            }
        }
        next += 1;
    }
    None
}

/// Finds the closing quote of the string whose contents start at `start`.
fn string_end(text: &[u8], start: usize) -> Option<usize> {
    let mut next = start;
    loop {
        next += memchr2(b'"', b'\\', text.tail(next))?;
        if text.at(next) == b'"' {
            return Some(next);
        }
        next += 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_found_with_their_names() {
        let text =
            br#"{"a": "x\"y", "b": {"c": 12}, "d": [["cookie", "k=v"], ["n", "w"]], "e": null}"#;
        let found: Vec<(&[u8], &[u8])> = values(text)
            .unwrap()
            .iter()
            .map(|value| (&text[value.name.clone()], &text[value.range.clone()]))
            .collect();
        let expected: [(&[u8], &[u8]); 7] = [
            (b"a", br#"x\"y"#),
            (b"c", b"12"),
            (b"d", b"cookie"),
            (b"cookie", b"k=v"),
            (b"cookie", b"n"),
            (b"n", b"w"),
            (b"e", b"null"),
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn broken_objects_are_rejected() {
        for text in [
            &b"{\"a\": \"x"[..],
            b"[1]",
            b"{\"a\": 1} tail",
            b"{\"a\" 'b'}",
        ] {
            assert_eq!(values(text), None, "{}", String::from_utf8_lossy(text));
        }
    }
}
