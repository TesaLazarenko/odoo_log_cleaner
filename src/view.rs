//! The text as the rules see it: wrapped literals are joined, encoded characters are decoded.
//!
//! A view remembers which raw bytes every character came from, so a value found in the decoded
//! text is masked in the original one.

use std::borrow::Cow;
use std::iter;
use std::ops::Range;

use memchr::{memchr, memchr_iter, memmem};

use crate::bytes::{Bytes, hex_pair, is_blank, is_quote};
use crate::prefix::{Prefix, docker_json_end};

/// Raw bytes `start..end` that produced one character.
type Origin = (u32, u32);

/// Decoded text with the way back to the raw bytes.
pub(crate) struct View<'a> {
    text: Cow<'a, [u8]>,
    origins: Option<Vec<Origin>>,
    /// How many times each character was percent-encoded; empty when nothing was.
    depths: Vec<u8>,
    base: usize,
    shell: Shell,
    /// The codes of a quoted-printable letter are decoded.
    is_letter: bool,
}

/// What the message is wrapped in.
#[derive(Clone, Copy)]
enum Shell {
    /// The lines have prefixes; the one of the first line is not a part of the view.
    Lines(Prefix),
    /// The message is a JSON string.
    Json,
}

impl<'a> View<'a> {
    /// Builds a view of a message whose first byte is at `base` in the record.
    pub(crate) fn new(raw: &'a [u8], base: usize, prefix: Prefix) -> Self {
        Self::raw(raw, base, Shell::Lines(prefix)).decode_all()
    }

    /// Builds a view of the contents of a JSON string.
    pub(crate) fn from_json(raw: &'a [u8], base: usize) -> Self {
        Self::raw(raw, base, Shell::Json).decode_all()
    }

    /// Builds another view of a letter, if this is one, with its codes as they are.
    ///
    /// Only some parts of a record are encoded; in the others `token=71af` is not `tokenqaf`.
    pub(crate) fn without_letter(&self, raw: &'a [u8]) -> Option<Self> {
        let view = || Self::raw(raw, self.base, self.shell).join_literals();
        self.is_letter.then(|| view().decode_percents())
    }

    /// Builds a view where only the prefixes of the lines are removed.
    pub(crate) fn shell(raw: &'a [u8], base: usize, prefix: Prefix) -> Self {
        Self::raw(raw, base, Shell::Lines(prefix))
    }

    fn raw(raw: &'a [u8], base: usize, shell: Shell) -> Self {
        Self {
            text: Cow::Borrowed(raw),
            origins: None,
            depths: Vec::new(),
            base,
            shell,
            is_letter: false,
        }
        .without_shell()
    }

    /// Takes the message out of its shell.
    fn without_shell(self) -> Self {
        let has = |byte: u8| memchr(byte, &self.text).is_some();
        match self.shell {
            Shell::Json if has(b'\\') => self.map(json_step),
            Shell::Lines(Prefix::DockerJson) => self.map(docker_json_step),
            Shell::Lines(prefix) if prefix != Prefix::None && has_more_lines(&self.text) => self
                .map(match prefix {
                    Prefix::Service => service_step,
                    Prefix::Time => time_step,
                    _ => journal_step,
                }),
            _ => self,
        }
    }

    fn decode_all(self) -> Self {
        let mut view = self.join_literals();
        if memmem::find(&view.text, b"quoted-printable").is_some() {
            view = view.map(quoted_printable_step);
            view.is_letter = true;
        }
        view.decode_percents()
    }

    fn join_literals(self) -> Self {
        if has_wrapped_literal(&self.text) {
            self.map(unwrap_step)
        } else {
            self
        }
    }

    fn decode_percents(mut self) -> Self {
        if has_percent_code(&self.text) {
            return self.map(percent_step);
        }
        self.depths = Vec::new();
        self
    }

    /// The decoded text.
    pub(crate) fn text(&self) -> &[u8] {
        &self.text
    }

    /// Tells how many times the character was percent-encoded.
    pub(crate) fn depth(&self, index: usize) -> u8 {
        self.depths.at(index)
    }

    /// Returns the raw byte ranges, relative to the record, that make up `span`.
    pub(crate) fn pieces(&self, span: &Range<usize>) -> Vec<Range<usize>> {
        let Some(origins) = &self.origins else {
            return iter::once(self.base + span.start..self.base + span.end).collect();
        };
        let mut pieces: Vec<Range<usize>> = Vec::new();
        for &(start, end) in origins.get(span.clone()).unwrap_or_default() {
            let (start, end) = (self.base + start as usize, self.base + end as usize);
            match pieces.last_mut() {
                Some(last) if last.end >= start => last.end = last.end.max(end),
                _ => pieces.push(start..end),
            }
        }
        pieces
    }

    /// Rewrites the text; `step` consumes bytes at an offset and tells what they stand for.
    fn map(self, step: fn(&[u8], usize) -> Step) -> Self {
        let source = &self.text;
        let mut text = Vec::with_capacity(source.len());
        let mut origins = Vec::with_capacity(source.len());
        let mut depths = Vec::with_capacity(source.len());
        let mut index = 0;
        while index < source.len() {
            let Step {
                length,
                depth,
                output,
            } = step(source, index);
            let origin = self.origin(index, index + length);
            for &byte in output.as_slice() {
                text.push(byte);
                origins.push(origin);
                depths.push(depth);
            }
            index += length;
        }
        Self {
            text: Cow::Owned(text),
            origins: Some(origins),
            depths,
            base: self.base,
            shell: self.shell,
            is_letter: self.is_letter,
        }
    }

    fn origin(&self, start: usize, end: usize) -> Origin {
        let Some(origins) = &self.origins else {
            let offset = |index: usize| u32::try_from(index).unwrap_or(u32::MAX);
            return (offset(start), offset(end));
        };
        let first = origins.get(start).copied().unwrap_or_default();
        let last = origins.get(end - 1).copied().unwrap_or(first);
        (first.0, last.1)
    }
}

/// What the bytes at some offset stand for.
struct Step {
    /// How many bytes were consumed, at least one.
    length: usize,
    /// How many times the character was percent-encoded.
    depth: u8,
    /// The characters they stand for.
    output: Output,
}

/// Up to four bytes: one decoded character.
struct Output {
    bytes: [u8; 4],
    length: usize,
}

impl Output {
    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or_default()
    }
}

impl Step {
    fn byte(length: usize, byte: u8) -> Self {
        Self {
            length,
            depth: 0,
            output: Output {
                bytes: [byte, 0, 0, 0],
                length: 1,
            },
        }
    }

    fn nothing(length: usize) -> Self {
        Self {
            length,
            depth: 0,
            output: Output {
                bytes: [0; 4],
                length: 0,
            },
        }
    }

    fn character(length: usize, character: char) -> Self {
        let mut bytes = [0; 4];
        let size = character.encode_utf8(&mut bytes).len();
        Self {
            length,
            depth: 0,
            output: Output {
                bytes,
                length: size,
            },
        }
    }
}

/// Returns the message without the prefixes of its lines.
///
/// The prefix of the first line must be already cut off.
pub(crate) fn without_prefixes(raw: &[u8], prefix: Prefix) -> Cow<'_, [u8]> {
    View::shell(raw, 0, prefix).text
}

/// Tells whether there is another line after the first one.
fn has_more_lines(text: &[u8]) -> bool {
    memchr(b'\n', text).is_some_and(|found| found + 1 < text.len())
}

fn service_step(text: &[u8], index: usize) -> Step {
    prefix_step(text, index, Prefix::Service)
}

fn time_step(text: &[u8], index: usize) -> Step {
    prefix_step(text, index, Prefix::Time)
}

fn journal_step(text: &[u8], index: usize) -> Step {
    prefix_step(text, index, Prefix::Journal)
}

/// Drops the prefix at the beginning of a line.
fn prefix_step(text: &[u8], index: usize, prefix: Prefix) -> Step {
    if text.before(index) == b'\n' {
        let length = prefix.length(text.tail(index));
        if length > 0 {
            return Step::nothing(length);
        }
    }
    Step::byte(1, text.at(index))
}

/// Joins the strings from the lines `{"log":"…","stream":"…","time":"…"}`.
///
/// Docker cuts long lines, so the pieces are joined without a line break unless they have it.
fn docker_json_step(text: &[u8], index: usize) -> Step {
    let step = prefix_step(text, index, Prefix::DockerJson);
    if step.output.length == 0 {
        return step;
    }
    match text.at(index) {
        b'"' => docker_json_end(text.tail(index)).map_or(step, Step::nothing),
        b'\\' => json_step(text, index),
        _ => step,
    }
}

/// Decodes the escapes of a JSON string.
fn json_step(text: &[u8], index: usize) -> Step {
    let byte = text.at(index);
    if byte != b'\\' {
        return Step::byte(1, byte);
    }
    match text.at(index + 1) {
        b'n' => Step::byte(2, b'\n'),
        b'r' => Step::byte(2, b'\r'),
        b't' => Step::byte(2, b'\t'),
        b'b' | b'f' => Step::byte(2, b' '),
        b'u' => json_unicode(text, index),
        0 => Step::byte(1, byte),
        other => Step::byte(2, other),
    }
}

fn json_unicode(text: &[u8], index: usize) -> Step {
    let unit = |start: usize| {
        let high = u32::from(hex_pair(text, start)?);
        Some(high << 8 | u32::from(hex_pair(text, start + 2)?))
    };
    let Some(first) = unit(index + 2) else {
        return Step::byte(1, b'\\');
    };
    if let Some(character) = char::from_u32(first) {
        return Step::character(6, character);
    }
    let second = (text.cut(index + 6, index + 8) == b"\\u")
        .then(|| unit(index + 8))
        .flatten();
    let joined = second.and_then(|low| {
        let offset = low.checked_sub(0xDC00).filter(|&rest| rest < 0x400)?;
        char::from_u32(0x10000 + ((first - 0xD800) << 10) + offset)
    });
    joined.map_or_else(
        || Step::character(6, '\u{FFFD}'),
        |character| Step::character(12, character),
    )
}

/// Returns the length of `'⏎  b'` at `index`: the end of one literal and the start of the next.
fn wrap_length(text: &[u8], index: usize) -> Option<usize> {
    if !is_quote(text.at(index)) || text.at(index + 1) != b'\n' {
        return None;
    }
    let mut next = text.skip(index + 2, is_blank);
    if next == index + 2 {
        return None;
    }
    if matches!(text.at(next), b'b' | b'B') {
        next += 1;
    }
    is_quote(text.at(next)).then(|| next + 1 - index)
}

fn has_wrapped_literal(text: &[u8]) -> bool {
    memchr_iter(b'\n', text).any(|index| index > 0 && wrap_length(text, index - 1).is_some())
}

fn unwrap_step(text: &[u8], index: usize) -> Step {
    match wrap_length(text, index) {
        Some(length) => Step::nothing(length),
        None => Step::byte(1, text.at(index)),
    }
}

/// Decodes `=3D` and soft line breaks of email bodies, real or written as `=\r\n` escapes.
fn quoted_printable_step(text: &[u8], index: usize) -> Step {
    let byte = text.at(index);
    if byte != b'=' {
        return Step::byte(1, byte);
    }
    let breaks: [&[u8]; 4] = [b"=\\r\\n", b"=\r\n", b"=\\n", b"=\n"];
    if let Some(soft) = breaks
        .iter()
        .find(|soft| text.tail(index).starts_with(soft))
    {
        return Step::nothing(soft.len());
    }
    match hex_pair(text, index + 1) {
        Some(decoded) if !text.at(index + 1).is_ascii_lowercase() => Step::byte(3, decoded),
        _ => Step::byte(1, byte),
    }
}

fn has_percent_code(text: &[u8]) -> bool {
    memchr_iter(b'%', text).any(|index| hex_pair(text, index + 1).is_some())
}

/// Decodes `%40`, and `%2540` as well: a link inside a link is encoded twice.
fn percent_step(text: &[u8], index: usize) -> Step {
    let mut byte = text.at(index);
    let mut length = 1;
    let mut depth = 0;
    while depth < 4 && byte == b'%' {
        let Some(decoded) = hex_pair(text, index + length) else {
            break;
        };
        byte = decoded;
        length += 2;
        depth += 1;
    }
    Step {
        depth,
        ..Step::byte(length, byte)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_of<'a>(raw: &'a [u8], view: &View<'_>, needle: &[u8]) -> Vec<&'a [u8]> {
        let start = memmem::find(view.text(), needle).unwrap();
        let pieces = view.pieces(&(start..start + needle.len()));
        pieces.into_iter().map(|piece| &raw[piece]).collect()
    }

    #[test]
    fn plain_text_is_borrowed() {
        let view = View::new(b"100% sure", 7, Prefix::None);
        assert!(view.origins.is_none());
        assert_eq!(view.pieces(&(0..3)).first(), Some(&(7..10)));
    }

    #[test]
    fn wrapped_literals_are_joined() {
        let raw = b"(b'session_id=abc'\n  b'def; Path=/')";
        let view = View::new(raw, 0, Prefix::None);
        assert_eq!(raw_of(raw, &view, b"abcdef"), [b"abc", b"def"]);
    }

    #[test]
    fn nested_percent_codes_are_decoded() {
        let raw = b"mail%3Dbuyer%2540acme.example";
        let view = View::new(raw, 0, Prefix::None);
        assert_eq!(view.text(), b"mail=buyer@acme.example");
        assert_eq!((view.depth(0), view.depth(4), view.depth(10)), (0, 1, 2));
        assert_eq!(raw_of(raw, &view, b"buyer@acme"), [b"buyer%2540acme"]);
    }

    #[test]
    fn quoted_printable_links_are_joined() {
        let raw = br"Encoding: quoted-printable\r\n?token=3DoTIv=\r\n69kh\r\n";
        let view = View::new(raw, 0, Prefix::None);
        assert_eq!(
            raw_of(raw, &view, b"token=oTIv69kh"),
            [&b"token=3DoTIv"[..], b"69kh"]
        );
    }

    #[test]
    fn prefixes_do_not_break_values() {
        let raw = b"one 'abc'\nodoo-1  |   b'def'\nodoo-1  | end\n";
        let view = View::new(raw, 0, Prefix::Service);
        assert_eq!(view.text(), b"one 'abcdef'\nend\n");
        assert_eq!(raw_of(raw, &view, b"abcdef"), [b"abc", b"def"]);

        let end = r#"","stream":"stderr","time":"2026-12-22T16:05:02Z"}"#;
        let raw = format!("say \\\"ab{end}\n{{\"log\":\"cd\\\"\\n{end}\n");
        let view = View::new(raw.as_bytes(), 0, Prefix::DockerJson);
        assert_eq!(view.text(), b"say \"abcd\"\n");
        assert_eq!(raw_of(raw.as_bytes(), &view, b"abcd"), [b"ab", b"cd"]);
    }

    #[test]
    fn json_escapes_are_decoded() {
        let raw = br#"a\n\"\u041e\ud83d\ude00\" x"#;
        let view = View::from_json(raw, 0);
        assert_eq!(view.text(), "a\n\"О😀\" x".as_bytes());
        assert_eq!(raw_of(raw, &view, "О".as_bytes()), [br"\u041e"]);
    }
}
