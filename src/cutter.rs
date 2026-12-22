//! Cutting a sequence of bytes into blocks between records.

use std::io::{self, Read};
use std::mem;

use memchr::memrchr;

use crate::bytes::Bytes;
use crate::engine::Block;
use crate::record::{Format, Layout, next_record};

/// How far the end of a record is looked for.
pub(crate) const RECORD_LIMIT: usize = 64 << 20;
/// Context around a block that does not start or end between records.
pub(crate) const MARGIN: usize = 64 << 10;
/// The beginning of a line of this length is enough to tell whether a record starts there.
const HEAD: usize = 1024;

/// A line is longer than [`RECORD_LIMIT`].
#[derive(Debug)]
pub(crate) struct TooLong;

/// Collects bytes and gives them back in blocks.
pub(crate) struct Cutter {
    /// How the records are written.
    pub(crate) layout: Layout,
    data: Vec<u8>,
    /// Offset of `data` in the log.
    offset: u64,
    /// Start of the part that was not given back yet; the bytes before it are its context.
    start: usize,
    /// Lines that start here or earlier are already examined.
    searched: usize,
    /// Start of the last record.
    border: Option<usize>,
}

impl Cutter {
    /// Creates an empty cutter.
    pub(crate) fn new(layout: Layout) -> Self {
        Self {
            layout,
            data: Vec::new(),
            offset: 0,
            start: 0,
            searched: 0,
            border: None,
        }
    }

    /// The bytes that were not given back yet.
    pub(crate) fn pending(&self) -> &[u8] {
        self.data.tail(self.start)
    }

    /// Reads once, at most `limit` bytes; returns how many bytes were read.
    pub(crate) fn read_from(&mut self, input: &mut dyn Read, limit: usize) -> io::Result<usize> {
        let length = self.data.len();
        self.data.resize(length + limit, 0);
        let result = input.read(self.data.get_mut(length..).unwrap_or_default());
        self.data
            .truncate(length + result.as_ref().map_or(0, |&count| count));
        result
    }

    /// Adds bytes.
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    /// Returns the complete records once there are at least `least` bytes of them.
    ///
    /// A record without an end is cut between lines.
    pub(crate) fn cut(&mut self, least: usize) -> Result<Option<Block>, TooLong> {
        self.search();
        if let Some(border) = self.border.filter(|&border| border >= self.start + least) {
            return Ok(Some(self.split(border, border, 0)));
        }
        let limit = if self.layout.format == Format::Plain {
            least
        } else {
            RECORD_LIMIT
        };
        if self.data.len() < self.start + limit.max(HEAD) + MARGIN {
            return Ok(None);
        }
        if let Some(border) = self.border.filter(|&border| border > self.start) {
            return Ok(Some(self.split(border, border, 0)));
        }
        let end = self.data.len() - MARGIN;
        match self.line_break(end) {
            Some(line) => Ok(Some(self.split(line, line + MARGIN, MARGIN))),
            None if self.data.len() > self.start + RECORD_LIMIT => Err(TooLong),
            None => Ok(None),
        }
    }

    /// Returns all complete lines: the log is silent, so the last record is probably complete.
    ///
    /// Its beginning is kept as the context of the lines that may still follow.
    pub(crate) fn lines(&mut self) -> Option<Block> {
        self.search();
        let end = self.line_break(self.data.len())?;
        let record = match self.layout.format {
            Format::Json => end,
            Format::Text => self.border.unwrap_or(0),
            Format::Plain => 0,
        };
        Some(self.split(end, end, (end - record.min(end)).min(MARGIN)))
    }

    /// Returns everything that is left: the log is over.
    pub(crate) fn rest(&mut self) -> Option<Block> {
        let end = self.data.len();
        (end > self.start).then(|| self.split(end, end, 0))
    }

    /// Finds the end of the last line before `end` that was not given back yet.
    fn line_break(&self, end: usize) -> Option<usize> {
        memrchr(b'\n', self.data.cut(self.start, end)).map(|found| self.start + found + 1)
    }

    /// Looks for the starts of records in the new part of the data.
    fn search(&mut self) {
        if self.layout.format == Format::Plain {
            return;
        }
        while let Some(found) = next_record(&self.data, self.searched, self.layout) {
            self.border = Some(found);
            self.searched = found;
        }
        // Later lines may be incomplete.
        self.searched = self.searched.max(self.data.len().saturating_sub(HEAD));
        if self.layout.format == Format::Json && self.data.ends_with(b"\n") {
            self.border = Some(self.data.len());
        }
    }

    /// Gives back the part up to `core_end` together with the context up to `data_end`, keeping
    /// `context` bytes before `core_end`.
    fn split(&mut self, core_end: usize, data_end: usize, context: usize) -> Block {
        let from = core_end - context;
        let rest = self.data.tail(from).to_vec();
        let mut data = mem::replace(&mut self.data, rest);
        data.truncate(data_end);
        let block = Block {
            data,
            core: self.start..core_end,
            offset: self.offset,
        };
        self.offset += from as u64;
        self.start = context;
        self.searched = self.searched.saturating_sub(from);
        self.border = None;
        // The line at the new start is not examined yet.
        self.searched = self.searched.min(context.saturating_sub(1));
        block
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "2026-12-22 16:26:04,108 34 INFO db a.b: one\n  more\n";
    const TWO: &str = "2026-12-22 16:26:04,109 34 INFO db a.b: two\n";

    fn cutter(text: &str) -> Cutter {
        let mut cutter = Cutter::new(Layout::detect(text.as_bytes()));
        cutter.push(text.as_bytes());
        cutter
    }

    fn core(block: &Block) -> &str {
        std::str::from_utf8(&block.data[block.core.clone()]).unwrap()
    }

    #[test]
    fn a_record_is_complete_when_the_next_one_starts() {
        let mut cutter = cutter(ONE);
        assert!(cutter.cut(1).unwrap().is_none());
        // The header comes in two parts.
        cutter.push(&TWO.as_bytes()[..30]);
        assert!(cutter.cut(1).unwrap().is_none());
        cutter.push(&TWO.as_bytes()[30..]);
        assert_eq!(core(&cutter.cut(1).unwrap().unwrap()), ONE);
        assert!(cutter.cut(1).unwrap().is_none());
        assert_eq!(core(&cutter.rest().unwrap()), TWO);
        assert!(cutter.rest().is_none());
    }

    #[test]
    fn late_lines_keep_the_beginning_of_their_record() {
        let mut cutter = cutter(&format!("{TWO}{ONE}  par"));
        let block = cutter.lines().unwrap();
        assert_eq!(core(&block), format!("{TWO}{ONE}"));
        assert!(cutter.lines().is_none());
        cutter.push(b"tial\n");
        let block = cutter.lines().unwrap();
        assert_eq!(core(&block), "  partial\n");
        assert_eq!(block.data, format!("{ONE}  partial\n").as_bytes());
        cutter.push(TWO.as_bytes());
        assert!(cutter.cut(1).unwrap().is_none());
        assert_eq!(core(&cutter.lines().unwrap()), TWO);
    }

    #[test]
    fn json_lines_do_not_wait() {
        let line = "{\"levelname\": \"INFO\"}\n";
        let mut cutter = cutter(line);
        assert_eq!(core(&cutter.cut(1).unwrap().unwrap()), line);
        cutter.push(line.as_bytes());
        assert_eq!(core(&cutter.cut(1).unwrap().unwrap()), line);
        assert!(cutter.lines().is_none());
    }

    #[test]
    fn long_records_are_cut_between_lines() {
        let line = "x".repeat(999) + "\n";
        let mut cutter = cutter(ONE);
        let mut text = ONE.to_owned();
        while text.len() < RECORD_LIMIT + 2 * MARGIN {
            text.push_str(&line);
        }
        cutter.push(&text.as_bytes()[ONE.len()..]);
        let first = cutter.cut(1).unwrap().unwrap();
        assert!(core(&first).ends_with(&line));
        assert_eq!(first.data.len() - first.core.end, MARGIN);
        let last = cutter.rest().unwrap();
        assert_eq!(last.core.start, MARGIN);
        assert_eq!(last.offset, (first.core.end - MARGIN) as u64);
        assert_eq!(format!("{}{}", core(&first), core(&last)), text);
    }

    #[test]
    fn a_line_without_an_end_is_an_error() {
        let mut cutter = cutter(ONE);
        assert!(cutter.lines().is_some());
        cutter.push(&vec![b'x'; RECORD_LIMIT + 2 * MARGIN]);
        assert!(cutter.cut(1).is_err());
    }
}
