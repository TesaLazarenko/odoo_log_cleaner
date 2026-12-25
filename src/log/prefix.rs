//! What Docker and journald write around every line of a log.

use std::ops::Range;

use memchr::memmem;

use crate::bytes::{Bytes, has_shape, is_token};
use crate::language::Language;
use crate::masking::mask::mask_length;

pub(crate) const PREFIX_LIMIT: usize = 512;
const DOCKER_JSON: &[u8] = b"{\"log\":\"";
/// Windows puts it at the start of a text.
const UTF8_MARK: &[u8] = b"\xef\xbb\xbf";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Prefix {
    None,
    Compose,
    Time,
    Journal,
    DockerJson,
}

/// How the lines of a record are written.
#[derive(Clone, Copy)]
pub(crate) struct Lines {
    pub(crate) prefix: Prefix,
    pub(crate) is_first_partial: bool,
}

impl Prefix {
    pub(crate) const ALL: [Self; 5] = [
        Self::None,
        Self::Compose,
        Self::Time,
        Self::Journal,
        Self::DockerJson,
    ];

    pub(crate) fn length(self, line: &[u8]) -> usize {
        let mark = mark_length(line);
        let line = line.cut(mark, PREFIX_LIMIT);
        let found = match self {
            Self::None => None,
            Self::Compose => compose(line).map(|next| moment(line, next).unwrap_or(next)),
            Self::Time => moment(line, 0),
            Self::Journal => journal(line),
            Self::DockerJson => line.starts_with(DOCKER_JSON).then_some(DOCKER_JSON.len()),
        };
        mark + found.unwrap_or(0)
    }

    /// Returns the places of the names of the container, the computer and the service.
    pub(crate) fn names(self, line: &[u8]) -> Vec<Range<usize>> {
        let mark = mark_length(line);
        let line = line.cut(mark, PREFIX_LIMIT);
        let names = match self {
            Self::Compose if self.length(line) > 0 => vec![container(line)],
            Self::Journal => journal_names(line).map_or_else(Vec::new, Vec::from),
            Self::None | Self::Compose | Self::Time | Self::DockerJson => Vec::new(),
        };
        let names = names.into_iter();
        names
            .map(|name| mark + name.start..mark + name.end)
            .collect()
    }

    pub(crate) fn lines_of(self, record: &[u8]) -> Lines {
        Lines {
            prefix: self,
            is_first_partial: self.is_partial(record.cut(0, record.line_end(0))),
        }
    }

    /// Tells whether Docker or Kubernetes may write a long line as several ones.
    pub(crate) fn may_split_lines(self) -> bool {
        matches!(self, Self::Time | Self::DockerJson)
    }

    /// Tells whether the next line continues this one.
    pub(crate) fn is_partial(self, line: &[u8]) -> bool {
        match self {
            Self::Time => line.cut(0, self.length(line)).ends_with(b" P "),
            Self::DockerJson => memmem::rfind(line, b"\",\"stream\":\"")
                .is_some_and(|end| !ends_with_line_break(line.cut(0, end))),
            Self::None | Self::Compose | Self::Journal => false,
        }
    }

    pub(crate) fn title(self, language: Language) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Compose => {
                Some(language.pick("вивід docker compose", "output of docker compose"))
            }
            Self::Time => {
                Some(language.pick("вивід Docker із часом", "output of Docker with time"))
            }
            Self::Journal => Some(language.pick("вивід journald", "output of journald")),
            Self::DockerJson => Some(language.pick("файл Docker json-file", "Docker json-file")),
        }
    }
}

fn mark_length(line: &[u8]) -> usize {
    if line.starts_with(UTF8_MARK) {
        UTF8_MARK.len()
    } else {
        0
    }
}

/// Tells the line break `\n` from the `\\n` of a text that was cut there.
fn ends_with_line_break(text: &[u8]) -> bool {
    text.strip_suffix(b"n").is_some_and(|head| {
        let slashes = head.len() - head.skip_back(head.len(), |byte| byte == b'\\');
        slashes % 2 == 1
    })
}

/// Returns the length of `","stream":"stderr","time":"…"}` and the line break after it.
pub(crate) fn docker_json_end(text: &[u8]) -> Option<usize> {
    let known: [&[u8]; 2] = [
        b"\",\"stream\":\"stderr\",\"time\":\"",
        b"\",\"stream\":\"stdout\",\"time\":\"",
    ];
    let start = known.iter().find(|known| text.starts_with(known))?.len();
    let end = text.skip(start, |byte| {
        byte.is_ascii_digit() || matches!(byte, b'T' | b'Z' | b':' | b'.' | b'-' | b'+')
    });
    let is_whole = text.tail(end).starts_with(b"\"}");
    is_whole.then(|| end + 2 + usize::from(text.at(end + 2) == b'\n'))
}

/// `odoo-1  | `; the name may be coloured.
fn compose(line: &[u8]) -> Option<usize> {
    let name = container(line);
    let bar = line.skip(name.end, |byte| byte == b' ');
    if name.is_empty() || line.at(bar) != b'|' {
        return None;
    }
    let next = bar + 1 + usize::from(line.at(bar + 1) == b' ');
    Some(skip_colours(line, next))
}

fn container(line: &[u8]) -> Range<usize> {
    let start = skip_colours(line, 0);
    let is_part = |byte: u8| is_token(byte) || matches!(byte, b'.' | b'*');
    start..skip_name(line, start, is_part)
}

/// Skips a name that may have masks in it.
fn skip_name(line: &[u8], start: usize, is_part: impl Fn(u8) -> bool) -> usize {
    let mut next = line.skip(start, &is_part);
    while let Some(length) = mask_length(line.tail(next)) {
        next = line.skip(next + length, &is_part);
    }
    next
}

/// `2026-12-22T16:05:02.123456789Z `, maybe with the `stdout F ` of Kubernetes after it.
fn moment(line: &[u8], start: usize) -> Option<usize> {
    let next = iso_time(line, start)?;
    let streams: [&[u8]; 4] = [b"stdout F ", b"stderr F ", b"stdout P ", b"stderr P "];
    let stream = streams
        .iter()
        .find(|name| line.tail(next).starts_with(name));
    Some(next + stream.map_or(0, |name| name.len()))
}

/// `Dec 22 16:05:02 host odoo[27]: `, also with the time as `2026-12-22T16:05:02+0200`.
fn journal(line: &[u8]) -> Option<usize> {
    let [_, unit] = journal_names(line)?;
    let end = line.skip(unit.end, |byte| byte > b' ' && byte != b':');
    Some(end + 1 + usize::from(line.at(end + 1) == b' '))
}

/// Returns the places of the names of the computer and the service.
fn journal_names(line: &[u8]) -> Option<[Range<usize>; 2]> {
    let start = iso_time(line, 0).or_else(|| short_time(line))?;
    let host = start..line.skip(start, |byte| byte > b' ');
    let start = host.end + 1;
    let unit = start..skip_name(line, start, |byte| {
        byte > b' ' && !matches!(byte, b':' | b'[')
    });
    let end = line.skip(unit.end, |byte| byte > b' ' && byte != b':');
    let has_names = !host.is_empty() && end > start && line.at(end) == b':';
    has_names.then_some([host, unit])
}

/// Returns the offset after `2026-12-22T16:05:02.123Z ` or a similar time.
fn iso_time(line: &[u8], start: usize) -> Option<usize> {
    let next = shape(line, start, b"0000-00-00T00:00:00")?;
    let next = fraction(line, next);
    let zone = match line.at(next) {
        b'Z' => next + 1,
        b'+' | b'-' => {
            let end = line.skip(next + 1, |byte| byte.is_ascii_digit() || byte == b':');
            (end >= next + 5).then_some(end)?
        }
        _ => return None,
    };
    (line.at(zone) == b' ').then_some(zone + 1)
}

/// Returns the offset after `Dec 22 16:05:02 `.
fn short_time(line: &[u8]) -> Option<usize> {
    let has_month = line.cut(0, 3).iter().all(u8::is_ascii_alphabetic);
    let is_padded = line.at(4) == b' ';
    let time = if is_padded {
        shape(line, 5, b"0 ")
    } else {
        shape(line, 4, b"00 ")
    }?;
    let next = fraction(line, shape(line, time, b"00:00:00")?);
    (has_month && line.at(3) == b' ' && line.at(next) == b' ').then_some(next + 1)
}

fn fraction(line: &[u8], start: usize) -> usize {
    if matches!(line.at(start), b'.' | b',') {
        line.skip(start + 1, |byte| byte.is_ascii_digit())
    } else {
        start
    }
}

/// Returns the offset after the text that looks like the sample.
fn shape(line: &[u8], start: usize, sample: &[u8]) -> Option<usize> {
    let end = start + sample.len();
    has_shape(line.get(start..end)?, sample).then_some(end)
}

pub(crate) fn skip_colours(line: &[u8], mut index: usize) -> usize {
    while line.at(index) == 0x1b && line.at(index + 1) == b'[' {
        index = line.skip(index + 2, |byte| byte.is_ascii_digit() || byte == b';') + 1;
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_docker_line_cut_after_an_escaped_line_break_is_partial() {
        let line =
            |text: &str| format!("{{\"log\":\"{text}\",\"stream\":\"stderr\",\"time\":\"1\"}}");
        for (text, is_partial) in [
            (r"end\n", false),
            (r"end\\n", true),
            (r"end\\\n", false),
            ("end", true),
            ("n", true),
        ] {
            let found = Prefix::DockerJson.is_partial(line(text).as_bytes());
            assert_eq!(found, is_partial, "{text}");
        }
    }

    #[test]
    fn prefixes_are_measured() {
        for (prefix, line) in [
            (Prefix::Compose, "odoo-1  | #"),
            (Prefix::Compose, "\x1b[36modoo_web.1 | \x1b[0m#"),
            (
                Prefix::Compose,
                "odoo-1  | 2026-12-22T16:05:02.123456789Z #",
            ),
            (Prefix::Time, "2026-12-22T16:05:02.123456789Z #"),
            (Prefix::Time, "2026-12-22T16:05:02.1+02:00 stderr F #"),
            (Prefix::Journal, "Dec 22 16:05:02 web odoo[27]: #"),
            (
                Prefix::Journal,
                "Dec  2 16:05:02.123456 web.example odoo: #",
            ),
            (
                Prefix::Journal,
                "2026-12-22T16:05:02+0200 web odoo-bin[27]: #",
            ),
            (Prefix::DockerJson, "{\"log\":\"#"),
        ] {
            assert_eq!(
                Some(prefix.length(line.as_bytes())),
                line.find('#'),
                "{line}"
            );
        }
    }

    #[test]
    fn other_lines_have_no_prefix() {
        for line in [
            "2026-12-22 16:05:02,123 27 INFO odoo odoo.http: a | b",
            "  File \"/a.py\", line 5",
            "{'password': 'x'} | y",
            "December 22 16:05:02 web odoo: x",
            "",
        ] {
            for prefix in Prefix::ALL {
                assert_eq!(prefix.length(line.as_bytes()), 0, "{prefix:?}: {line}");
            }
        }
    }

    #[test]
    fn unusual_ends_of_docker_lines_stay_in_the_text() {
        let end = b"\",\"stream\":\"stderr\",\"time\":\"2026-12-22T16:05:02.1Z\"}\nnext";
        assert_eq!(docker_json_end(end), Some(end.len() - 4));
        assert_eq!(
            docker_json_end(b"\",\"stream\":\"stderr\",\"attrs\":{\"key\":\"x\"}}"),
            None
        );
    }
}
