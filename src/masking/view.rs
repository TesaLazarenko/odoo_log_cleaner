//! The text as the rules see it: wrapped literals are joined, encoded characters are decoded.

use std::borrow::Cow;
use std::iter;
use std::ops::Range;

use memchr::{memchr, memchr_iter, memmem};

use crate::bytes::{Bytes, hex_pair, is_blank, is_quote};
use crate::log::prefix::{Lines, Prefix, docker_json_end};

const PERCENT_DEPTH_LIMIT: u8 = 4;

type Origin = (u32, u32);

pub(crate) struct View<'a> {
    raw: &'a [u8],
    text: Cow<'a, [u8]>,
    origins: Option<Vec<Origin>>,
    percent_depths: Vec<u8>,
    base: usize,
    wrapping: Wrapping,
    has_quoted_printable: bool,
}

#[derive(Clone, Copy)]
enum Wrapping {
    NextLines(Lines),
    JsonString,
}

impl<'a> View<'a> {
    pub(crate) fn new(raw: &'a [u8], base: usize, lines: Lines) -> Self {
        Self::raw(raw, base, Wrapping::NextLines(lines)).decode_all()
    }

    pub(crate) fn from_json(raw: &'a [u8], base: usize) -> Self {
        Self::raw(raw, base, Wrapping::JsonString).decode_all()
    }

    /// Returns the view with the quoted-printable codes left as they are, if some were decoded.
    pub(crate) fn without_quoted_printable(&self) -> Option<Self> {
        let view = || Self::raw(self.raw, self.base, self.wrapping).join_literals();
        self.has_quoted_printable.then(|| view().decode_percents())
    }

    /// Returns the view with `&lt;password&gt;` read as `<password>`, if there are such codes.
    pub(crate) fn with_decoded_xml(&self) -> Option<Self> {
        let has_codes = memmem::find(&self.text, b"&lt;").is_some();
        has_codes.then(|| self.map(xml_step))
    }

    pub(crate) fn without_prefixes(raw: &'a [u8], base: usize, lines: Lines) -> Self {
        Self::raw(raw, base, Wrapping::NextLines(lines))
    }

    fn raw(raw: &'a [u8], base: usize, wrapping: Wrapping) -> Self {
        Self {
            raw,
            text: Cow::Borrowed(raw),
            origins: None,
            percent_depths: Vec::new(),
            base,
            wrapping,
            has_quoted_printable: false,
        }
        .unwrapped()
    }

    fn unwrapped(self) -> Self {
        let has = |byte: u8| memchr(byte, &self.text).is_some();
        match self.wrapping {
            Wrapping::JsonString if has(b'\\') => self.map(json_step),
            Wrapping::NextLines(lines) if lines.prefix == Prefix::DockerJson => {
                self.map(docker_json_step)
            }
            Wrapping::NextLines(lines)
                if lines.prefix != Prefix::None && has_more_lines(&self.text) =>
            {
                self.map(|text, index| line_step(text, index, lines))
            }
            _ => self,
        }
    }

    fn decode_all(self) -> Self {
        let mut view = self.join_literals();
        if memmem::find(&view.text, b"quoted-printable").is_some() {
            view = view.map(quoted_printable_step);
            view.has_quoted_printable = true;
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

    fn decode_percents(self) -> Self {
        if has_percent_code(&self.text) {
            self.map(percent_step)
        } else {
            self
        }
    }

    pub(crate) fn text(&self) -> &[u8] {
        &self.text
    }

    pub(crate) fn percent_depth(&self, index: usize) -> u8 {
        self.percent_depths.at(index)
    }

    /// Returns the parts of the original text that `span` was decoded from.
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
    fn map(&self, step: impl Fn(&[u8], usize) -> Step) -> Self {
        let source = &self.text;
        let mut text = Vec::with_capacity(source.len());
        let mut origins = Vec::with_capacity(source.len());
        let mut percent_depths = Vec::with_capacity(source.len());
        let mut index = 0;
        while index < source.len() {
            let Step {
                consumed,
                percent_depth,
                output,
            } = step(source, index);
            let origin = self.origin(index, index + consumed);
            for &byte in output.as_slice() {
                text.push(byte);
                origins.push(origin);
                percent_depths.push(percent_depth);
            }
            index += consumed;
        }
        Self {
            raw: self.raw,
            text: Cow::Owned(text),
            origins: Some(origins),
            percent_depths,
            base: self.base,
            wrapping: self.wrapping,
            has_quoted_printable: self.has_quoted_printable,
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

struct Step {
    consumed: usize,
    percent_depth: u8,
    output: Output,
}

struct Output {
    bytes: [u8; 4],
    length: usize,
}

impl Output {
    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or_default()
    }

    fn is_empty(&self) -> bool {
        self.length == 0
    }
}

impl Step {
    fn byte(consumed: usize, byte: u8) -> Self {
        Self {
            consumed,
            percent_depth: 0,
            output: Output {
                bytes: [byte, 0, 0, 0],
                length: 1,
            },
        }
    }

    fn nothing(consumed: usize) -> Self {
        Self {
            consumed,
            percent_depth: 0,
            output: Output {
                bytes: [0; 4],
                length: 0,
            },
        }
    }

    fn character(consumed: usize, character: char) -> Self {
        let mut bytes = [0; 4];
        let length = character.encode_utf8(&mut bytes).len();
        Self {
            consumed,
            percent_depth: 0,
            output: Output { bytes, length },
        }
    }
}

/// Returns the message without the prefixes of its lines.
///
/// The prefix of the first line must be already cut off.
pub(crate) fn without_prefixes(raw: &[u8], lines: Lines) -> Cow<'_, [u8]> {
    View::without_prefixes(raw, 0, lines).text
}

pub(crate) fn without_json_escapes(raw: &[u8]) -> Cow<'_, [u8]> {
    View::raw(raw, 0, Wrapping::JsonString).text
}

fn has_more_lines(text: &[u8]) -> bool {
    memchr(b'\n', text).is_some_and(|found| found + 1 < text.len())
}

/// Drops the prefixes and joins the lines that Kubernetes cut.
fn line_step(text: &[u8], index: usize, lines: Lines) -> Step {
    let is_partial = || match text.line_start(index) {
        0 => lines.is_first_partial,
        start => lines.prefix.is_partial(text.cut(start, index)),
    };
    if text.at(index) == b'\n' && is_partial() {
        return Step::nothing(1);
    }
    prefix_step(text, index, lines.prefix)
}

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
fn docker_json_step(text: &[u8], index: usize) -> Step {
    let step = prefix_step(text, index, Prefix::DockerJson);
    if step.output.is_empty() {
        return step;
    }
    match text.at(index) {
        b'"' => docker_json_end(text.tail(index)).map_or(step, Step::nothing),
        b'\\' => json_step(text, index),
        _ => step,
    }
}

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
    let line_break = index + 1 + usize::from(text.at(index + 1) == b'\r');
    if !is_quote(text.at(index)) || text.at(line_break) != b'\n' {
        return None;
    }
    let mut next = text.skip(line_break + 1, is_blank);
    if next == line_break + 1 {
        return None;
    }
    if matches!(text.at(next), b'b' | b'B') {
        next += 1;
    }
    is_quote(text.at(next)).then(|| next + 1 - index)
}

fn has_wrapped_literal(text: &[u8]) -> bool {
    memchr_iter(b'\n', text).any(|line_break| {
        let end = line_break - usize::from(text.before(line_break) == b'\r');
        end > 0 && wrap_length(text, end - 1).is_some()
    })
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

fn xml_step(text: &[u8], index: usize) -> Step {
    const CODES: [(&[u8], u8); 8] = [
        (b"&lt;", b'<'),
        (b"&gt;", b'>'),
        (b"&quot;", b'"'),
        (b"&#34;", b'"'),
        (b"&#x22;", b'"'),
        (b"&apos;", b'\''),
        (b"&#39;", b'\''),
        (b"&#x27;", b'\''),
    ];
    let byte = text.at(index);
    let rest = if byte == b'&' { text.tail(index) } else { b"" };
    let known = CODES.iter().find(|(code, _)| rest.starts_with(code));
    known.map_or(Step::byte(1, byte), |(code, sign)| {
        Step::byte(code.len(), *sign)
    })
}

fn has_percent_code(text: &[u8]) -> bool {
    memchr_iter(b'%', text).any(|index| hex_pair(text, index + 1).is_some())
}

/// Decodes `%40`, and `%2540` as well: a link inside a link is encoded twice.
fn percent_step(text: &[u8], index: usize) -> Step {
    match percent_code(text, index) {
        Some(code) => Step {
            percent_depth: code.depth,
            ..Step::byte(code.length, code.byte)
        },
        None => Step::byte(1, text.at(index)),
    }
}

pub(crate) struct PercentCode {
    pub(crate) length: usize,
    pub(crate) byte: u8,
    depth: u8,
}

/// Reads `%40` or `%2540`.
pub(crate) fn percent_code(text: &[u8], index: usize) -> Option<PercentCode> {
    let mut code = PercentCode {
        length: 1,
        byte: text.at(index),
        depth: 0,
    };
    while code.depth < PERCENT_DEPTH_LIMIT && code.byte == b'%' {
        let Some(decoded) = hex_pair(text, index + code.length) else {
            break;
        };
        code.byte = decoded;
        code.length += 2;
        code.depth += 1;
    }
    (code.depth > 0).then_some(code)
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
        let view = View::new(b"100% sure", 7, Prefix::None.lines_of(b""));
        assert!(view.origins.is_none());
        assert_eq!(view.pieces(&(0..3)).first(), Some(&(7..10)));
    }

    #[test]
    fn wrapped_literals_are_joined() {
        let raw = b"(b'session_id=abc'\n  b'def; Path=/')";
        let view = View::new(raw, 0, Prefix::None.lines_of(b""));
        assert_eq!(raw_of(raw, &view, b"abcdef"), [b"abc", b"def"]);
    }

    #[test]
    fn nested_percent_codes_are_decoded() {
        let raw = b"mail%3Dbuyer%2540acme.example";
        let view = View::new(raw, 0, Prefix::None.lines_of(b""));
        assert_eq!(view.text(), b"mail=buyer@acme.example");
        assert_eq!([0, 4, 10].map(|index| view.percent_depth(index)), [0, 1, 2]);
        assert_eq!(raw_of(raw, &view, b"buyer@acme"), [b"buyer%2540acme"]);
    }

    #[test]
    fn percent_codes_are_decoded_up_to_the_limit() {
        let view = View::new(b"%25252540", 0, Prefix::None.lines_of(b""));
        assert_eq!((view.text(), view.percent_depth(0)), (&b"@"[..], 4));
        let view = View::new(b"%2525252540", 0, Prefix::None.lines_of(b""));
        assert_eq!(view.text(), b"%40");
    }

    #[test]
    fn quoted_printable_links_are_joined() {
        let raw = br"Encoding: quoted-printable\r\n?token=3DoTIv=\r\n69kh\r\n";
        let view = View::new(raw, 0, Prefix::None.lines_of(b""));
        assert_eq!(
            raw_of(raw, &view, b"token=oTIv69kh"),
            [&b"token=3DoTIv"[..], b"69kh"]
        );
    }

    #[test]
    fn prefixes_do_not_break_values() {
        let raw = b"one 'abc'\nodoo-1  |   b'def'\nodoo-1  | end\n";
        let view = View::new(raw, 0, Prefix::Compose.lines_of(b""));
        assert_eq!(view.text(), b"one 'abcdef'\nend\n");
        assert_eq!(raw_of(raw, &view, b"abcdef"), [b"abc", b"def"]);
    }

    #[test]
    fn lines_cut_by_kubernetes_are_joined() {
        let stamp = "2026-12-22T16:05:02Z stdout";
        let record = format!("{stamp} P one\n{stamp} P  tw\n{stamp} F o\n{stamp} F end\n");
        let lines = Prefix::Time.lines_of(record.as_bytes());
        let raw = &record.as_bytes()[stamp.len() + 3..];
        let view = View::new(raw, 0, lines);
        assert_eq!(view.text(), b"one two\nend\n");
        assert_eq!(raw_of(raw, &view, b"two"), [&b"tw"[..], b"o"]);
    }

    #[test]
    fn lines_cut_by_docker_are_joined() {
        let end = r#"","stream":"stderr","time":"2026-12-22T16:05:02Z"}"#;
        let raw = format!("say \\\"ab{end}\n{{\"log\":\"cd\\\"\\n{end}\n");
        let view = View::new(raw.as_bytes(), 0, Prefix::DockerJson.lines_of(b""));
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

    #[test]
    fn broken_unicode_escapes_keep_the_offsets() {
        for (raw, text) in [
            (r"\ud83dX", "\u{FFFD}X"),
            (r"\ud83d\u0041X", "\u{FFFD}AX"),
            (r"\u12X", r"\u12X"),
            (r"X\", r"X\"),
        ] {
            let view = View::from_json(raw.as_bytes(), 0);
            assert_eq!(view.text(), text.as_bytes(), "{raw}");
            let found = memchr(b'X', view.text()).unwrap();
            let pieces = view.pieces(&(found..found + 1));
            let place = raw.find('X').unwrap();
            assert_eq!(pieces.first(), Some(&(place..place + 1)), "{raw}");
        }
    }
}
