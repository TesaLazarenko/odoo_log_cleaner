//! Cutting a sequence of bytes into blocks between records.

use std::io::{self, Read};
use std::mem;

use memchr::memrchr;

use crate::bytes::Bytes;
use crate::engine::Block;
use crate::record::{Format, Layout, RECORD_START_LIMIT, next_record};

pub(crate) const RECORD_LIMIT: usize = 64 << 20;
pub(crate) const MARGIN: usize = 64 << 10;

#[derive(Debug)]
pub(crate) struct TooLong;

pub(crate) struct Cutter {
    pub(crate) layout: Layout,
    data: Vec<u8>,
    offset: u64,
    pending_start: usize,
    searched: usize,
    border: Option<usize>,
}

impl Cutter {
    pub(crate) fn new(layout: Layout) -> Self {
        Self {
            layout,
            data: Vec::new(),
            offset: 0,
            pending_start: 0,
            searched: 0,
            border: None,
        }
    }

    pub(crate) fn pending(&self) -> &[u8] {
        self.data.tail(self.pending_start)
    }

    pub(crate) fn read_from(&mut self, input: &mut dyn Read, limit: usize) -> io::Result<usize> {
        let length = self.data.len();
        self.data.resize(length + limit, 0);
        let result = input.read(self.data.get_mut(length..).unwrap_or_default());
        self.data
            .truncate(length + result.as_ref().map_or(0, |&count| count));
        result
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    /// Returns the complete records once there are at least `least` bytes of them.
    ///
    /// A record without an end is cut between lines.
    pub(crate) fn cut(&mut self, least: usize) -> Result<Option<Block>, TooLong> {
        self.search();
        if let Some(border) = self
            .border
            .filter(|&border| border >= self.pending_start + least)
        {
            return Ok(Some(self.split(border, border, 0)));
        }
        let limit = if self.layout.format == Format::Plain {
            least
        } else {
            RECORD_LIMIT
        };
        if self.data.len() < self.pending_start + limit.max(RECORD_START_LIMIT) + MARGIN {
            return Ok(None);
        }
        if let Some(border) = self.border.filter(|&border| border > self.pending_start) {
            return Ok(Some(self.split(border, border, 0)));
        }
        let end = self.data.len() - MARGIN;
        match self.line_break(end) {
            Some(line) => Ok(Some(self.split(line, line + MARGIN, MARGIN))),
            None if self.data.len() > self.pending_start + RECORD_LIMIT => Err(TooLong),
            None => Ok(None),
        }
    }

    /// Returns all complete lines; the beginning of their record is kept as context.
    pub(crate) fn complete_lines(&mut self) -> Option<Block> {
        self.search();
        let end = self.line_break(self.data.len())?;
        let record = match self.layout.format {
            Format::Json => end,
            Format::Text => self.border.unwrap_or(0),
            Format::Plain => 0,
        };
        Some(self.split(end, end, (end - record.min(end)).min(MARGIN)))
    }

    pub(crate) fn rest(&mut self) -> Option<Block> {
        let end = self.data.len();
        (end > self.pending_start).then(|| self.split(end, end, 0))
    }

    fn line_break(&self, end: usize) -> Option<usize> {
        memrchr(b'\n', self.data.cut(self.pending_start, end))
            .map(|found| self.pending_start + found + 1)
    }

    fn search(&mut self) {
        if self.layout.format == Format::Plain {
            return;
        }
        while let Some(found) = next_record(&self.data, self.searched, self.layout) {
            self.border = Some(found);
            self.searched = found;
        }
        let certain_end = self.data.len().saturating_sub(RECORD_START_LIMIT);
        self.searched = self.searched.max(certain_end);
        if self.layout.format == Format::Json && self.data.ends_with(b"\n") {
            self.border = Some(self.data.len());
        }
    }

    fn split(&mut self, core_end: usize, data_end: usize, context: usize) -> Block {
        let from = core_end - context;
        let rest = self.data.tail(from).to_vec();
        let mut data = mem::replace(&mut self.data, rest);
        data.truncate(data_end);
        let block = Block {
            data,
            core: self.pending_start..core_end,
            offset: self.offset,
        };
        self.offset += from as u64;
        self.pending_start = context;
        let break_before_pending = context.saturating_sub(1);
        self.searched = self.searched.saturating_sub(from).min(break_before_pending);
        self.border = None;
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
        let (header_start, rest) = TWO.split_at(30);
        cutter.push(header_start.as_bytes());
        assert!(cutter.cut(1).unwrap().is_none());
        cutter.push(rest.as_bytes());
        assert_eq!(core(&cutter.cut(1).unwrap().unwrap()), ONE);
        assert!(cutter.cut(1).unwrap().is_none());
        assert_eq!(core(&cutter.rest().unwrap()), TWO);
        assert!(cutter.rest().is_none());
    }

    #[test]
    fn late_lines_keep_the_beginning_of_their_record() {
        let mut cutter = cutter(&format!("{TWO}{ONE}  par"));
        let block = cutter.complete_lines().unwrap();
        assert_eq!(core(&block), format!("{TWO}{ONE}"));
        assert!(cutter.complete_lines().is_none());
        cutter.push(b"tial\n");
        let block = cutter.complete_lines().unwrap();
        assert_eq!(core(&block), "  partial\n");
        assert_eq!(block.data, format!("{ONE}  partial\n").as_bytes());
        cutter.push(TWO.as_bytes());
        assert!(cutter.cut(1).unwrap().is_none());
        assert_eq!(core(&cutter.complete_lines().unwrap()), TWO);
    }

    #[test]
    fn json_lines_do_not_wait() {
        let line = "{\"levelname\": \"INFO\"}\n";
        let mut cutter = cutter(line);
        assert_eq!(core(&cutter.cut(1).unwrap().unwrap()), line);
        cutter.push(line.as_bytes());
        assert_eq!(core(&cutter.cut(1).unwrap().unwrap()), line);
        assert!(cutter.complete_lines().is_none());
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
        assert!(cutter.complete_lines().is_some());
        cutter.push(&vec![b'x'; RECORD_LIMIT + MARGIN - 1]);
        assert!(cutter.cut(1).unwrap().is_none());
        cutter.push(b"x");
        assert!(cutter.cut(1).is_err());
    }

    #[test]
    fn plain_text_is_cut_between_lines() {
        let least = 2 * MARGIN;
        let text = "x".repeat(99) + "\n";
        let text = text.repeat((least + MARGIN) / text.len() + 1);
        let mut cutter = Cutter::new(Layout::PLAIN);
        cutter.push(&text.as_bytes()[..least + MARGIN - 1]);
        assert!(cutter.cut(least).unwrap().is_none());
        cutter.push(&text.as_bytes()[least + MARGIN - 1..least + MARGIN]);
        let block = cutter.cut(least).unwrap().unwrap();
        assert_eq!(block.core, 0..least / 100 * 100);
    }

    #[test]
    fn the_context_of_late_lines_is_limited() {
        let mut cutter = cutter(ONE);
        cutter.push("  line\n".repeat(MARGIN / 3).as_bytes());
        assert_eq!(cutter.complete_lines().unwrap().core.start, 0);
        cutter.push(b"  late\n");
        let block = cutter.complete_lines().unwrap();
        assert_eq!((core(&block), block.core.start), ("  late\n", MARGIN));
    }
}
