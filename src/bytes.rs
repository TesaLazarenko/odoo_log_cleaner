//! Panic-free helpers for working with raw log bytes.

use memchr::{memchr, memchr_iter, memrchr};

pub(crate) trait Bytes {
    fn at(&self, index: usize) -> u8;
    fn before(&self, index: usize) -> u8;
    fn cut(&self, start: usize, end: usize) -> &[u8];
    fn tail(&self, start: usize) -> &[u8];
    fn line_start(&self, index: usize) -> usize;
    fn line_end(&self, index: usize) -> usize;
    fn skip(&self, index: usize, accept: impl Fn(u8) -> bool) -> usize;
    fn skip_back(&self, index: usize, accept: impl Fn(u8) -> bool) -> usize;
}

impl Bytes for [u8] {
    #[inline]
    fn at(&self, index: usize) -> u8 {
        self.get(index).copied().unwrap_or(0)
    }

    #[inline]
    fn before(&self, index: usize) -> u8 {
        index.checked_sub(1).map_or(0, |prev| self.at(prev))
    }

    #[inline]
    fn cut(&self, start: usize, end: usize) -> &[u8] {
        self.get(start..end.min(self.len())).unwrap_or_default()
    }

    #[inline]
    fn tail(&self, start: usize) -> &[u8] {
        self.get(start..).unwrap_or_default()
    }

    fn line_start(&self, index: usize) -> usize {
        memrchr(b'\n', self.cut(0, index)).map_or(0, |found| found + 1)
    }

    fn line_end(&self, index: usize) -> usize {
        memchr(b'\n', self.tail(index)).map_or(self.len(), |found| index + found)
    }

    fn skip(&self, index: usize, accept: impl Fn(u8) -> bool) -> usize {
        let rest = self.tail(index);
        index
            + rest
                .iter()
                .position(|&byte| !accept(byte))
                .unwrap_or(rest.len())
    }

    fn skip_back(&self, index: usize, accept: impl Fn(u8) -> bool) -> usize {
        let head = self.cut(0, index);
        head.iter()
            .rposition(|&byte| !accept(byte))
            .map_or(0, |found| found + 1)
    }
}

pub(crate) fn count_lines(text: &[u8]) -> usize {
    memchr_iter(b'\n', text).count()
}

#[inline]
pub(crate) fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

#[inline]
pub(crate) fn is_blank(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

#[inline]
pub(crate) fn is_quote(byte: u8) -> bool {
    byte == b'\'' || byte == b'"'
}

#[inline]
pub(crate) fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

#[inline]
pub(crate) fn is_base64(byte: u8) -> bool {
    is_token(byte) || matches!(byte, b'+' | b'/' | b'=')
}

#[inline]
pub(crate) fn hex(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

#[inline]
pub(crate) fn hex_pair(text: &[u8], index: usize) -> Option<u8> {
    Some(hex(text.at(index))? << 4 | hex(text.at(index + 1))?)
}

fn is_escape_letter(text: &[u8], index: usize) -> bool {
    text.before(index) == b'\\' && matches!(text.at(index), b'n' | b'r' | b't')
}

pub(crate) fn starts_word(text: &[u8], index: usize) -> bool {
    let is_after_escape = || {
        index
            .checked_sub(1)
            .is_some_and(|previous| is_escape_letter(text, previous))
    };
    !is_word(text.before(index)) || is_after_escape()
}

/// Moves `start` past an escape letter that a backward scan swallowed.
pub(crate) fn skip_escape(text: &[u8], start: usize) -> usize {
    start + usize::from(is_escape_letter(text, start))
}

/// Compares the text with a sample where `0` stands for any digit.
pub(crate) fn has_shape(text: &[u8], sample: &[u8]) -> bool {
    text.len() == sample.len()
        && text.iter().zip(sample).all(|(&byte, &expected)| {
            if expected == b'0' {
                byte.is_ascii_digit()
            } else {
                byte == expected
            }
        })
}

pub(crate) fn number(text: &[u8]) -> Option<u64> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_past_the_end_is_safe() {
        let text = b"ab\ncd".as_slice();
        assert_eq!(text.at(99), 0);
        assert_eq!(text.before(0), 0);
        assert_eq!(text.cut(3, 99), b"cd");
        assert_eq!(text.cut(4, 2), b"");
        assert_eq!((text.line_start(4), text.line_end(0)), (3, 2));
    }

    #[test]
    fn escape_letters_are_not_a_part_of_the_word() {
        let text = br"x\nolena".as_slice();
        assert!(starts_word(text, 3));
        assert_eq!(skip_escape(text, 2), 3);
        assert!(!starts_word(b"xnolena", 2));
    }
}
