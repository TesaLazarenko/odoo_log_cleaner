//! Splitting a log into records and recognising the log format.

use memchr::memchr;
use memchr::memmem;

use crate::bytes::{Bytes, is_blank, number};
use crate::prefix::{Prefix, skip_colours};

/// Length of the `2026-12-22 16:26:04,108` stamp.
const STAMP: usize = 23;

/// How the records are written in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    /// The usual text log of Odoo; a record may take several lines.
    Text,
    /// One JSON object per line (`odoo.logging.JSONFormatter`, Odoo 20).
    Json,
    /// No Odoo records were recognised.
    Plain,
}

/// How the log is written: the format of the records and what stands before every line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    /// Format of the records.
    pub(crate) format: Format,
    /// Prefix of the lines.
    pub(crate) prefix: Prefix,
}

impl Layout {
    /// A text without records.
    pub(crate) const PLAIN: Self = Self {
        format: Format::Plain,
        prefix: Prefix::None,
    };

    /// Recognises the layout by the first lines of the log.
    pub(crate) fn detect(sample: &[u8]) -> Self {
        let lines = || sample.split(|&byte| byte == b'\n').take(1000);
        let prefixes = std::iter::once(Prefix::None).chain(Prefix::ALL);
        for prefix in prefixes {
            let records = || {
                lines().filter_map(move |line| {
                    let length = prefix.length(line);
                    (length > 0 || prefix == Prefix::None).then(|| line.tail(length))
                })
            };
            let format = if records().any(|line| Header::parse(line).is_some()) {
                Format::Text
            } else if records().any(|line| is_json_record(line, prefix)) {
                Format::Json
            } else {
                continue;
            };
            return Self { format, prefix };
        }
        Self::PLAIN
    }
}

fn is_json_record(line: &[u8], prefix: Prefix) -> bool {
    let name: &[u8] = if prefix == Prefix::DockerJson {
        b"\\\"levelname\\\""
    } else {
        b"\"levelname\""
    };
    line.first() == Some(&b'{') && memmem::find(line, name).is_some()
}

/// The fixed part at the beginning of a text record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header<'a> {
    /// Date and time as written in the log.
    pub(crate) stamp: &'a [u8],
    /// Process number.
    pub(crate) pid: &'a [u8],
    /// Level: `INFO`, `ERROR` and so on.
    pub(crate) level: &'a [u8],
    /// Database name or `?`.
    pub(crate) database: &'a [u8],
    /// Logger name.
    pub(crate) logger: &'a [u8],
    /// Offset of the message.
    pub(crate) body: usize,
}

impl<'a> Header<'a> {
    /// Parses `stamp pid LEVEL database logger: `, with or without terminal colours.
    pub(crate) fn parse(line: &'a [u8]) -> Option<Self> {
        if !is_stamp(line) {
            return None;
        }
        let (pid, next) = word(line, STAMP + 1)?;
        number(pid)?;
        let start = skip_colours(line, next);
        let end = line.skip(start, |byte| byte.is_ascii_uppercase());
        let after = skip_colours(line, end);
        if end - start < 4 || line.at(after) != b' ' {
            return None;
        }
        let (database, next) = word(line, after + 1)?;
        let stop =
            next + memmem::find(line.tail(next), b": ").or_else(|| last_colon(line, next))?;
        let logger = line.cut(next, stop);
        if logger.is_empty() || logger.iter().any(|&byte| is_blank(byte) || byte == b'\n') {
            return None;
        }
        Some(Self {
            stamp: line.cut(0, STAMP),
            pid,
            level: line.cut(start, end),
            database,
            logger,
            body: (stop + 2).min(line.len()),
        })
    }
}

/// Finds the colon of a record with an empty message, where the trailing space may be trimmed.
fn last_colon(line: &[u8], start: usize) -> Option<usize> {
    let end = line.line_end(start);
    (line.before(end) == b':').then(|| end - 1 - start)
}

/// Returns the word at `start` and the offset after the space that follows it.
fn word(line: &[u8], start: usize) -> Option<(&[u8], usize)> {
    let length = memchr(b' ', line.tail(start))?;
    (length > 0).then(|| (line.cut(start, start + length), start + length + 1))
}

fn is_stamp(line: &[u8]) -> bool {
    const SHAPE: &[u8; STAMP] = b"0000-00-00 00:00:00,000";
    line.len() > STAMP
        && line.at(4) == b'-'
        && line.at(STAMP) == b' '
        && line.iter().zip(SHAPE).all(|(&byte, &shape)| {
            if shape == b'0' {
                byte.is_ascii_digit()
            } else {
                byte == shape
            }
        })
}

/// Tells whether a record starts at the beginning of `line`.
pub(crate) fn starts_record(line: &[u8], layout: Layout) -> bool {
    match layout.format {
        Format::Text => {
            let line = line.tail(layout.prefix.length(line));
            is_stamp(line) && Header::parse(line.cut(0, 512)).is_some()
        }
        Format::Json => !line.is_empty(),
        Format::Plain => false,
    }
}

/// Finds the first record that starts after a line break at or after `from`.
pub(crate) fn next_record(data: &[u8], from: usize, layout: Layout) -> Option<usize> {
    let mut position = from;
    loop {
        position += memchr(b'\n', data.tail(position))? + 1;
        if starts_record(data.tail(position), layout) {
            return Some(position);
        }
    }
}

/// Iterates over the records of a text; everything before the first one is a record too.
pub(crate) struct Records<'a> {
    data: &'a [u8],
    start: usize,
    layout: Layout,
}

impl<'a> Records<'a> {
    /// Starts from the beginning of `data`.
    pub(crate) fn new(data: &'a [u8], layout: Layout) -> Self {
        Self {
            data,
            start: 0,
            layout,
        }
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = (usize, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.start >= self.data.len() {
            return None;
        }
        let start = self.start;
        self.start = next_record(self.data, start, self.layout).unwrap_or(self.data.len());
        Some((start, self.data.cut(start, self.start)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &[u8] = b"2026-12-22 16:26:04,108 34 INFO odoo18 odoo.http: Hello: world";

    #[test]
    fn header_is_split_into_fields() {
        let header = Header::parse(LINE).unwrap();
        assert_eq!(header.pid, b"34");
        assert_eq!(header.level, b"INFO");
        assert_eq!(header.database, b"odoo18");
        assert_eq!(header.logger, b"odoo.http");
        assert_eq!(LINE.tail(header.body), b"Hello: world");
    }

    #[test]
    fn coloured_header_is_recognised() {
        let line = b"2026-12-22 16:26:04,108 34 \x1b[1;32m\x1b[1;49mINFO\x1b[0m db odoo.http: Hi";
        let header = Header::parse(line).unwrap();
        assert_eq!((header.level, header.database), (&b"INFO"[..], &b"db"[..]));
    }

    #[test]
    fn continuation_lines_belong_to_the_record() {
        let text = b"noise\n2026-12-22 16:26:04,108 34 INFO db a.b: one\n {'x': 1}\n\
            2026-12-22 of something\n2026-12-22 16:26:04,109 34 INFO db a.b: two\n";
        let layout = Layout::detect(text);
        let starts: Vec<usize> = Records::new(text, layout).map(|item| item.0).collect();
        assert_eq!(starts.len(), 3);
        let joined: Vec<u8> = Records::new(text, layout)
            .flat_map(|item| item.1)
            .copied()
            .collect();
        assert_eq!(joined, text);
    }

    #[test]
    fn formats_are_recognised() {
        let json = r#"{"a": 1, "levelname": "INFO"}"#;
        let text = String::from_utf8_lossy(LINE);
        for (sample, format, prefix) in [
            (text.to_string(), Format::Text, Prefix::None),
            (json.to_owned(), Format::Json, Prefix::None),
            (
                format!("db-1 | x\nodoo-1 | {text}"),
                Format::Text,
                Prefix::Service,
            ),
            (format!("odoo-1 | {json}"), Format::Json, Prefix::Service),
            (
                format!("Dec 22 16:05:02 web odoo[1]: {text}"),
                Format::Text,
                Prefix::Journal,
            ),
            (
                format!("{{\"log\":\"{text}\\n\",\"stream\":\"stderr\"}}"),
                Format::Text,
                Prefix::DockerJson,
            ),
            ("hello\n".to_owned(), Format::Plain, Prefix::None),
        ] {
            let layout = Layout::detect(format!("banner\n{sample}\n").as_bytes());
            assert_eq!(layout, Layout { format, prefix }, "{sample}");
        }
    }
}
