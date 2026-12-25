//! Cutting a sequence of bytes into blocks between records.

use std::io::{self, Read};
use std::mem;

use memchr::memrchr;

use crate::bytes::Bytes;
use crate::log::record::{Format, Layout, RECORD_START_LIMIT, is_json_continued, next_record};
use crate::masking::engine::Block;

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
    beginning_of_cut_record: Option<Vec<u8>>,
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
            beginning_of_cut_record: None,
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
            Some(line) => Ok(Some(self.split(line, line + MARGIN, line.min(MARGIN)))),
            None if self.data.len() > self.pending_start + RECORD_LIMIT => Err(TooLong),
            None => Ok(None),
        }
    }

    /// Adds the complete lines after the block, to learn their secrets before it is shown.
    pub(crate) fn add_next_lines(&self, block: &mut Block) {
        if block.data.len() > block.core.end {
            return;
        }
        let next = self.pending();
        let mut end = memrchr(b'\n', next).map_or(0, |found| found + 1);
        while end > 0 && self.layout.prefix.is_partial(last_line(next.cut(0, end))) {
            end = next.line_start(end - 1);
        }
        block.data.extend_from_slice(next.cut(0, end));
    }

    /// Returns all complete lines; the beginning of their record is kept as context.
    pub(crate) fn complete_lines(&mut self) -> Option<Block> {
        self.search();
        let end = self.line_break(self.data.len())?;
        let record = match self.layout.format {
            Format::Json | Format::Text => self.border.unwrap_or(0),
            Format::Plain => 0,
        };
        Some(self.split(end, end, (end - record.min(end)).min(MARGIN)))
    }

    /// Returns everything that is left of the file and gets ready for another one.
    ///
    /// A long line that Docker has written as several ones may go on there.
    pub(crate) fn end_file(&mut self) -> Option<Block> {
        let is_continued = self.layout.prefix.is_partial(last_line(&self.data));
        let rest = if is_continued && self.data.ends_with(b"\n") {
            self.complete_lines()
        } else {
            self.rest()
        };
        if !is_continued {
            *self = Self::new(self.layout);
        }
        rest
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
        let end = self.data.len();
        if self.layout.format == Format::Json
            && self.data.ends_with(b"\n")
            && !is_json_continued(&self.data, end, self.layout)
        {
            self.border = Some(end);
        }
    }

    /// Returns the beginning of the record that is before `end` and loses it after a cut at `from`.
    fn beginning_after_cut(&self, end: usize, from: usize) -> Option<Vec<u8>> {
        let own_start = self.border.filter(|&border| border <= end);
        if own_start == Some(end) || self.layout.format == Format::Plain {
            return None;
        }
        match (own_start, &self.beginning_of_cut_record) {
            (None, Some(beginning)) => Some(beginning.clone()),
            (start, _) => {
                let start = start.unwrap_or(0);
                (start < from).then(|| self.data.cut(start, start + RECORD_START_LIMIT).to_vec())
            }
        }
    }

    fn split(&mut self, core_end: usize, data_end: usize, context: usize) -> Block {
        let from = core_end - context;
        let next_beginning = self.beginning_after_cut(core_end, from);
        let beginning = mem::replace(&mut self.beginning_of_cut_record, next_beginning);
        let rest = self.data.tail(from).to_vec();
        let mut data = mem::replace(&mut self.data, rest);
        data.truncate(data_end);
        let block = Block {
            data,
            core: self.pending_start..core_end,
            offset: self.offset,
            beginning_of_cut_record: beginning,
        };
        self.offset += from as u64;
        self.pending_start = context;
        let break_before_pending = context.saturating_sub(1);
        self.searched = self.searched.saturating_sub(from).min(break_before_pending);
        self.border = None;
        block
    }
}

fn last_line(text: &[u8]) -> &[u8] {
    let line_break = text.len().saturating_sub(1);
    text.cut(text.line_start(line_break), line_break)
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
    fn complete_lines_after_a_block_are_added() {
        let next = format!("{TWO}  more\n");
        let mut whole = cutter(&format!("{ONE}{next}  par"));
        let mut block = whole.cut(1).unwrap().unwrap();
        whole.add_next_lines(&mut block);
        assert_eq!(core(&block), ONE);
        assert_eq!(block.data, format!("{ONE}{next}").as_bytes());
        assert_eq!(core(&whole.rest().unwrap()), format!("{next}  par"));
    }

    #[test]
    fn lines_cut_by_docker_are_not_added() {
        let line = |mark: &str, text: &str| format!("2026-12-22T16:05:02Z stderr {mark} {text}");
        let one = line("F", TWO);
        let mut cutter = cutter(&format!("{one}{}", line("P", TWO)));
        let mut block = cutter.cut(1).unwrap().unwrap();
        cutter.add_next_lines(&mut block);
        assert_eq!(block.data, one.as_bytes());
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
    fn the_beginning_of_a_long_record_is_remembered() {
        let mut cutter = cutter(&(TWO.to_owned() + ONE + &"  line\n".repeat(MARGIN / 6)));
        let mut beginnings = Vec::new();
        for text in ["  late\n", "  later\n", TWO, "  end\n"] {
            let block = cutter.complete_lines().unwrap();
            let beginning = block.beginning_of_cut_record;
            beginnings.push(beginning.map(|text| text[..ONE.len()].to_vec()));
            cutter.push(text.as_bytes());
        }
        let one = Some(ONE.as_bytes().to_vec());
        assert_eq!(beginnings, [None, one.clone(), one.clone(), one]);
        assert_eq!(cutter.rest().unwrap().beginning_of_cut_record, None);
    }

    #[test]
    fn a_new_file_does_not_continue_the_old_record() {
        for old in [ONE, ONE.trim_end()] {
            let mut cutter = cutter(old);
            cutter.complete_lines();
            cutter.end_file();
            cutter.push(b"banner\n");
            let block = cutter.complete_lines().unwrap();
            assert_eq!(block.beginning_of_cut_record, None);
            assert_eq!(block.data, b"banner\n");
        }
    }

    #[test]
    fn a_line_cut_by_docker_goes_on_in_the_next_file() {
        let first = format!(
            "2026-12-22T16:05:02Z stderr P {}\n",
            ONE.lines().next().unwrap()
        );
        let mut cutter = cutter(&first);
        assert_eq!(core(&cutter.end_file().unwrap()), first);
        cutter.push(b"2026-12-22T16:05:02Z stderr F rest\n");
        let block = cutter.complete_lines().unwrap();
        assert!(block.data.starts_with(first.as_bytes()));
        assert_eq!(core(&block), "2026-12-22T16:05:02Z stderr F rest\n");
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
    fn a_cut_json_line_waits_for_its_end() {
        let stamp = "2026-12-22T16:05:02Z stdout";
        let first = format!("{stamp} P {{\"levelname\": \n");
        let last = format!("{stamp} F \"INFO\"}}\n");
        let mut cutter = cutter(&first);
        assert_eq!(cutter.layout.format, Format::Json);
        assert!(cutter.cut(1).unwrap().is_none());
        assert_eq!(core(&cutter.complete_lines().unwrap()), first);
        cutter.push(last.as_bytes());
        let block = cutter.cut(1).unwrap().unwrap();
        assert_eq!(core(&block), last);
        assert_eq!(block.data, format!("{first}{last}").as_bytes());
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

    fn joined_cores(cutter: &mut Cutter) -> String {
        let mut joined = String::new();
        while let Some(block) = cutter.cut(1).unwrap() {
            joined.push_str(core(&block));
        }
        joined
    }

    #[test]
    fn plain_text_cut_near_its_beginning_is_whole() {
        let text = ("x".repeat(59) + "\n").repeat(2 * MARGIN / 60 + 1);
        let mut cutter = Cutter::new(Layout::PLAIN);
        let mut joined = String::new();
        for _ in 0..3 {
            cutter.push(text.as_bytes());
            joined.push_str(&joined_cores(&mut cutter));
        }
        joined.push_str(core(&cutter.rest().unwrap()));
        assert_eq!(joined, text.repeat(3));
    }

    #[test]
    fn a_short_line_before_a_long_one_is_cut_without_loss() {
        let text = format!("{ONE}{}\n", "x".repeat(RECORD_LIMIT + MARGIN));
        let mut cutter = cutter(&text);
        let first = cutter.cut(1).unwrap().unwrap();
        assert_eq!(core(&first), ONE);
        assert_eq!(core(&cutter.rest().unwrap()), &text[ONE.len()..]);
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
