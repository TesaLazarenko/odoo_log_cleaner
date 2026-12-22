//! Panic-free helpers for working with raw log bytes.

use memchr::{memchr, memchr_iter, memrchr};

/// Bounds-checked access to a byte string.
pub(crate) trait Bytes {
    /// Returns the byte at `index`, or 0 past the end.
    fn at(&self, index: usize) -> u8;
    /// Returns the byte before `index`, or 0 at the beginning.
    fn before(&self, index: usize) -> u8;
    /// Returns the range `start..end` clipped to the available bytes.
    fn cut(&self, start: usize, end: usize) -> &[u8];
    /// Returns everything from `start` on.
    fn tail(&self, start: usize) -> &[u8];
    /// Returns the start of the line that contains `index`.
    fn line_start(&self, index: usize) -> usize;
    /// Returns the end of the line that contains `index`, without the line break.
    fn line_end(&self, index: usize) -> usize;
    /// Moves `index` forward while `accept` holds.
    fn skip(&self, index: usize, accept: impl Fn(u8) -> bool) -> usize;
    /// Moves `index` backward while `accept` holds for the preceding byte.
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

/// Counts line breaks.
pub(crate) fn count_lines(text: &[u8]) -> usize {
    memchr_iter(b'\n', text).count()
}

/// Letters, digits, the underscore and any non-ASCII byte.
#[inline]
pub(crate) fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// Spaces and tabs.
#[inline]
pub(crate) fn is_blank(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

/// Single and double quotes.
#[inline]
pub(crate) fn is_quote(byte: u8) -> bool {
    byte == b'\'' || byte == b'"'
}

/// Characters of URL-safe tokens.
#[inline]
pub(crate) fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// Characters of standard and URL-safe base64.
#[inline]
pub(crate) fn is_base64(byte: u8) -> bool {
    is_token(byte) || matches!(byte, b'+' | b'/' | b'=')
}

/// Numeric value of a hexadecimal digit.
#[inline]
pub(crate) fn hex(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// Decodes two hexadecimal digits at `index`.
#[inline]
pub(crate) fn hex_pair(text: &[u8], index: usize) -> Option<u8> {
    Some(hex(text.at(index))? << 4 | hex(text.at(index + 1))?)
}

/// Tells whether a word can start at `index`: nothing word-like stands before it.
///
/// The letter of an escape such as `\n` does not count as a part of the word.
pub(crate) fn starts_word(text: &[u8], index: usize) -> bool {
    !is_word(text.before(index)) || after_escape(text, index)
}

/// Tells whether the byte before `index` is the letter of a `\n`, `\r` or `\t` escape.
pub(crate) fn after_escape(text: &[u8], index: usize) -> bool {
    index >= 2 && matches!(text.before(index), b'n' | b'r' | b't') && text.at(index - 2) == b'\\'
}

/// Moves `start` past the letter of a `\n`, `\r` or `\t` escape that a backward scan swallowed.
pub(crate) fn skip_escape(text: &[u8], start: usize) -> usize {
    if text.before(start) == b'\\' && matches!(text.at(start), b'n' | b'r' | b't') {
        start + 1
    } else {
        start
    }
}

/// Parses an ASCII decimal number.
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
    }
}
