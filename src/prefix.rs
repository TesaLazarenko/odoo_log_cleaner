//! What Docker and journald write around every line of a log.

use crate::bytes::{Bytes, is_token};

/// Beginning of a line in a file of the `json-file` driver of Docker.
const DOCKER_JSON: &[u8] = b"{\"log\":\"";

/// The kind of prefix, the same for all lines of a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Prefix {
    /// The lines are as Odoo wrote them.
    None,
    /// `odoo-1  | `, with or without the time: `docker compose logs`.
    Service,
    /// `2026-12-22T16:05:02.123456789Z `: `docker logs -t`, or `… stdout F ` of Kubernetes.
    Time,
    /// `Dec 22 16:05:02 host odoo[27]: `: `journalctl` and `syslog`.
    Journal,
    /// `{"log":"…\n","stream":"stderr","time":"…"}`: files in `/var/lib/docker/containers`.
    DockerJson,
}

impl Prefix {
    /// All kinds except [`Prefix::None`].
    pub(crate) const ALL: [Self; 4] = [Self::Service, Self::Time, Self::Journal, Self::DockerJson];

    /// Returns the length of the prefix of `line`, or 0 if it has none.
    pub(crate) fn length(self, line: &[u8]) -> usize {
        let line = line.cut(0, 512);
        let found = match self {
            Self::None => None,
            Self::Service => service(line).map(|next| moment(line, next).unwrap_or(next)),
            Self::Time => moment(line, 0),
            Self::Journal => journal(line),
            Self::DockerJson => line.starts_with(DOCKER_JSON).then_some(DOCKER_JSON.len()),
        };
        found.unwrap_or(0)
    }

    /// Name for reports.
    pub(crate) fn title(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Service => Some("вивід docker compose"),
            Self::Time => Some("вивід Docker із часом"),
            Self::Journal => Some("вивід journald"),
            Self::DockerJson => Some("файл Docker json-file"),
        }
    }
}

/// Returns the length of `","stream":"stderr","time":"…"}` and the line break after it.
///
/// Anything unusual there stays a part of the text, so that it is searched too.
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
fn service(line: &[u8]) -> Option<usize> {
    let start = skip_colours(line, 0);
    let end = line.skip(start, |byte| is_token(byte) || byte == b'.');
    let bar = line.skip(end, |byte| byte == b' ');
    if end == start || line.at(bar) != b'|' {
        return None;
    }
    let next = bar + 1 + usize::from(line.at(bar + 1) == b' ');
    Some(skip_colours(line, next))
}

/// `2026-12-22T16:05:02.123456789Z `, maybe with `stdout F ` after it.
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
    let host = iso_time(line, 0).or_else(|| short_time(line))?;
    let unit = line.skip(host, |byte| byte > b' ') + 1;
    let end = line.skip(unit, |byte| byte > b' ' && byte != b':');
    let has_names = unit > host + 1 && end > unit;
    (has_names && line.at(end) == b':').then(|| end + 1 + usize::from(line.at(end + 1) == b' '))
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
    // The day may be padded with a space.
    let day = if line.at(4) == b' ' { 5 } else { 4 };
    let time = shape(line, day, if day == 5 { b"0 " } else { b"00 " })?;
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

/// Compares the text with a sample where `0` stands for any digit; returns the offset after it.
fn shape(line: &[u8], start: usize, sample: &[u8]) -> Option<usize> {
    let end = start + sample.len();
    let part = line.get(start..end)?;
    let is_same = |(&byte, &sample): (&u8, &u8)| {
        if sample == b'0' {
            byte.is_ascii_digit()
        } else {
            byte == sample
        }
    };
    part.iter().zip(sample).all(is_same).then_some(end)
}

/// Skips the codes of terminal colours.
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
    fn prefixes_are_measured() {
        for (prefix, line) in [
            (Prefix::Service, "odoo-1  | #"),
            (Prefix::Service, "\x1b[36modoo_web.1 | \x1b[0m#"),
            (
                Prefix::Service,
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
    fn end_of_a_docker_line_is_strict() {
        let end = b"\",\"stream\":\"stderr\",\"time\":\"2026-12-22T16:05:02.1Z\"}\nnext";
        assert_eq!(docker_json_end(end), Some(end.len() - 4));
        assert_eq!(
            docker_json_end(b"\",\"stream\":\"stderr\",\"attrs\":{\"key\":\"x\"}}"),
            None
        );
    }
}
