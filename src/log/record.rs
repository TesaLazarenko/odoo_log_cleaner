//! Splitting a log into records and recognising the log format.

use std::ops::Range;

use memchr::{memchr, memmem};

use crate::bytes::{Bytes, has_shape, is_blank, number};
use crate::log::prefix::{PREFIX_LIMIT, Prefix, skip_colours};

pub(crate) const STAMP_SHAPE: &[u8; 23] = b"0000-00-00 00:00:00,000";
pub(crate) const SAMPLE_LINES: usize = 1000;
const HEADER_LIMIT: usize = 512;
pub(crate) const RECORD_START_LIMIT: usize = PREFIX_LIMIT + HEADER_LIMIT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    Json,
    Plain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) format: Format,
    pub(crate) prefix: Prefix,
}

impl Layout {
    pub(crate) const PLAIN: Self = Self {
        format: Format::Plain,
        prefix: Prefix::None,
    };

    pub(crate) fn has_split_json(self) -> bool {
        self.format == Format::Json && self.prefix.may_split_lines()
    }

    pub(crate) fn detect(sample: &[u8]) -> Self {
        let lines = || sample.split(|&byte| byte == b'\n').take(SAMPLE_LINES);
        for prefix in Prefix::ALL {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header<'a> {
    pub(crate) stamp: &'a [u8],
    pub(crate) pid: &'a [u8],
    pub(crate) level: &'a [u8],
    pub(crate) database: &'a [u8],
    pub(crate) logger: &'a [u8],
    names_start: usize,
    pub(crate) message_start: usize,
}

impl<'a> Header<'a> {
    /// Returns the places of the database and the logger.
    pub(crate) fn names(&self) -> [Range<usize>; 2] {
        let database = self.names_start..self.names_start + self.database.len();
        let logger = database.end + 1;
        [database, logger..logger + self.logger.len()]
    }

    /// Parses `stamp pid LEVEL database logger: `, with or without terminal colours.
    pub(crate) fn parse(line: &'a [u8]) -> Option<Self> {
        if !is_stamp(line) {
            return None;
        }
        let (pid, next) = word(line, STAMP_SHAPE.len() + 1)?;
        number(pid)?;
        let start = skip_colours(line, next);
        let end = line.skip(start, |byte| byte.is_ascii_uppercase());
        let after = skip_colours(line, end);
        if end - start < 4 || line.at(after) != b' ' {
            return None;
        }
        let (database, next) = word(line, after + 1)?;
        let logger_end = line.skip(next, |byte| !is_blank(byte) && byte != b'\n');
        let logger = line.cut(next, logger_end).strip_suffix(b":")?;
        if logger.is_empty() || line.at(logger_end) == b'\t' {
            return None;
        }
        Some(Self {
            stamp: line.cut(0, STAMP_SHAPE.len()),
            pid,
            level: line.cut(start, end),
            database,
            logger,
            names_start: after + 1,
            message_start: logger_end + usize::from(line.at(logger_end) == b' '),
        })
    }
}

fn word(line: &[u8], start: usize) -> Option<(&[u8], usize)> {
    let length = memchr(b' ', line.tail(start))?;
    (length > 0).then(|| (line.cut(start, start + length), start + length + 1))
}

fn is_stamp(line: &[u8]) -> bool {
    let end = STAMP_SHAPE.len();
    line.at(4) == b'-' && line.at(end) == b' ' && has_shape(line.cut(0, end), STAMP_SHAPE)
}

pub(crate) fn starts_record(line: &[u8], layout: Layout) -> bool {
    match layout.format {
        Format::Text => {
            let line = line.tail(layout.prefix.length(line));
            is_stamp(line) && Header::parse(line.cut(0, HEADER_LIMIT)).is_some()
        }
        Format::Json => !line.is_empty(),
        Format::Plain => false,
    }
}

/// Tells whether the JSON record of the line that ends at `end` goes on in the next line.
pub(crate) fn is_json_continued(data: &[u8], end: usize, layout: Layout) -> bool {
    layout.has_split_json() && {
        let line_break = end.saturating_sub(1);
        let line = data.cut(data.line_start(line_break), line_break);
        layout.prefix.is_partial(line)
    }
}

pub(crate) fn next_record(data: &[u8], from: usize, layout: Layout) -> Option<usize> {
    let mut position = from;
    loop {
        position += memchr(b'\n', data.tail(position))? + 1;
        if starts_record(data.tail(position), layout) && !is_json_continued(data, position, layout)
        {
            return Some(position);
        }
    }
}

pub(crate) struct Records<'a> {
    data: &'a [u8],
    start: usize,
    layout: Layout,
}

impl<'a> Records<'a> {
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
        assert_eq!(LINE.tail(header.message_start), b"Hello: world");
    }

    #[test]
    fn coloured_header_is_recognised() {
        let line = b"2026-12-22 16:26:04,108 34 \x1b[1;32m\x1b[1;49mINFO\x1b[0m db odoo.http: Hi";
        let header = Header::parse(line).unwrap();
        assert_eq!((header.level, header.database), (&b"INFO"[..], &b"db"[..]));
    }

    #[test]
    fn continuation_lines_belong_to_the_record() {
        let one = "2026-12-22 16:26:04,108 34 INFO db a.b: one\n {'x': 1}\n\
            2026-12-22 of something\n";
        let two = "2026-12-22 16:26:04,109 34 INFO db a.b: two\n";
        let text = format!("noise\n{one}{two}");
        let layout = Layout::detect(text.as_bytes());
        let records: Vec<&[u8]> = Records::new(text.as_bytes(), layout)
            .map(|item| item.1)
            .collect();
        assert_eq!(records, ["noise\n", one, two].map(str::as_bytes));
    }

    #[test]
    fn a_header_with_an_empty_message_is_recognised() {
        let start = "2026-12-22 16:26:04,108 34 INFO db a.b:";
        for message in ["", "\nkey: value"] {
            let line = format!("{start}{message}");
            let header = Header::parse(line.as_bytes()).unwrap();
            assert_eq!(header.logger, b"a.b");
            assert_eq!(&line[header.message_start..], message);
        }
    }

    #[test]
    fn parts_of_a_json_line_are_one_record() {
        let docker = |text: &str| {
            format!(
                "{{\"log\":\"{text}\",\"stream\":\"stderr\",\"time\":\"2026-12-22T16:05:02Z\"}}\n"
            )
        };
        let time = |mark: &str, text: &str| format!("2026-12-22T16:05:02Z stderr {mark} {text}\n");
        for (prefix, parts, whole) in [
            (
                Prefix::DockerJson,
                [docker("{\\\"a"), docker("\\\": 1}\\n")].concat(),
                docker("{}\\n"),
            ),
            (
                Prefix::Time,
                [time("P", "{\"a"), time("F", "\": 1}")].concat(),
                time("F", "{}"),
            ),
        ] {
            let layout = Layout {
                format: Format::Json,
                prefix,
            };
            let text = format!("{whole}{parts}{whole}");
            let records: Vec<&[u8]> = Records::new(text.as_bytes(), layout)
                .map(|item| item.1)
                .collect();
            assert_eq!(records, [&whole, &parts, &whole].map(String::as_bytes));
        }
    }

    #[test]
    fn a_header_is_read_up_to_its_limit() {
        let layout = Layout {
            format: Format::Text,
            prefix: Prefix::None,
        };
        let starts = |length: usize| {
            let start = "2026-12-22 16:26:04,108 34 INFO db ";
            let logger = "a".repeat(length - start.len() - 1);
            starts_record(format!("{start}{logger}: text").as_bytes(), layout)
        };
        assert!(starts(HEADER_LIMIT));
        assert!(!starts(HEADER_LIMIT + 1));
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
                Prefix::Compose,
            ),
            (format!("odoo-1 | {json}"), Format::Json, Prefix::Compose),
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
