//! Finding records in a file without reading it from the beginning.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

use memchr::{memchr, memrchr};

use crate::bytes::Bytes;
use crate::error::{Action, Error, Result};
use crate::language::tr;
use crate::log::record::{
    Format, Layout, RECORD_START_LIMIT, is_json_continued, next_record, starts_record,
};
use crate::masking::engine::Block;
use crate::reading::cutter::{MARGIN, RECORD_LIMIT};

pub(crate) const BLOCK: usize = 2 << 20;
const STEP: u64 = 64 << 10;
const BACK_STEP: u64 = 1 << 20;

#[derive(Clone, Copy)]
pub(crate) struct Text<'a> {
    pub(crate) path: &'a Path,
    pub(crate) file: &'a File,
    pub(crate) layout: Layout,
    pub(crate) size: u64,
}

/// The beginning of the last record that starts before the offset.
#[derive(Clone)]
pub(crate) struct Beginning {
    pub(crate) offset: u64,
    pub(crate) text: Option<Vec<u8>>,
}

#[derive(Clone, Copy)]
pub(crate) struct Border {
    pub(crate) offset: u64,
    is_inside_record: bool,
}

impl Text<'_> {
    /// Reads the records that start in the block with this number; one over the limit is cut
    /// between lines.
    pub(crate) fn block(&self, index: usize) -> Result<Block> {
        let start = self.border((index * BLOCK) as u64)?;
        let end = self.border(((index + 1) * BLOCK) as u64)?;
        if start.offset >= end.offset {
            return Ok(Block {
                data: Vec::new(),
                core: 0..0,
                offset: end.offset,
                beginning_of_cut_record: None,
            });
        }
        let context = |border: Border| {
            if border.is_inside_record {
                MARGIN as u64
            } else {
                0
            }
        };
        let from = start.offset.saturating_sub(context(start));
        let to = (end.offset + context(end)).min(self.size);
        let data = self.read(from, to)?;
        let offset = |place: u64| usize::try_from(place - from).unwrap_or(usize::MAX);
        Ok(Block {
            core: offset(start.offset)..offset(end.offset),
            data,
            offset: from,
            beginning_of_cut_record: None,
        })
    }

    /// Finds the record that starts before the offset and goes on after it.
    ///
    /// The search stops where `known` was found.
    pub(crate) fn beginning_of_record_before(
        &self,
        offset: u64,
        known: Option<Beginning>,
    ) -> Result<Beginning> {
        let known = known.filter(|known| known.offset <= offset);
        let mut end = offset;
        while end > 0 {
            if let Some(known) = known.as_ref().filter(|known| end <= known.offset) {
                let text = known.text.clone();
                return Ok(Beginning { offset, text });
            }
            let start = end.saturating_sub(BACK_STEP);
            let line_break = start.saturating_sub(1);
            let to = (end + RECORD_START_LIMIT as u64).min(self.size);
            let data = self.read(line_break, to)?;
            let mut last = (start == 0 && starts_record(&data, self.layout)).then_some(0);
            let limit = usize::try_from(end - line_break).unwrap_or(usize::MAX);
            while let Some(found) = next_record(&data, last.unwrap_or(0), self.layout) {
                if found >= limit {
                    break;
                }
                last = Some(found);
            }
            if let Some(last) = last {
                let text = Some(data.cut(last, last + RECORD_START_LIMIT).to_vec());
                return Ok(Beginning { offset, text });
            }
            end = start;
        }
        Ok(Beginning { offset, text: None })
    }

    pub(crate) fn border(&self, from: u64) -> Result<Border> {
        if from == 0 || from >= self.size {
            return Ok(Border {
                offset: from.min(self.size),
                is_inside_record: false,
            });
        }
        let mut line_break = None;
        let mut position = from - 1;
        while position < self.size && position < from + RECORD_LIMIT as u64 {
            let overlap = RECORD_START_LIMIT as u64;
            let previous_line = if self.layout.has_split_json() {
                position.min(MARGIN as u64)
            } else {
                0
            };
            let data_start = position - previous_line;
            let data = self.read(data_start, (position + STEP + overlap).min(self.size))?;
            let start = usize::try_from(previous_line).unwrap_or_default();
            if let Some(found) = next_record(&data, start, self.layout) {
                return Ok(Border {
                    offset: data_start + found as u64,
                    is_inside_record: false,
                });
            }
            let found = memchr(b'\n', data.tail(start)).map(|found| position + found as u64 + 1);
            line_break = line_break.or(found);
            if self.layout.format == Format::Plain && line_break.is_some() {
                break;
            }
            position += STEP;
        }
        if position >= self.size {
            return Ok(Border {
                offset: self.size,
                is_inside_record: false,
            });
        }
        line_break
            .map(|offset| Border {
                offset,
                is_inside_record: true,
            })
            .ok_or_else(|| too_long(self.path))
    }

    /// Finds where the complete records end; the last text record may still be incomplete.
    pub(crate) fn complete_records_end(&self) -> Result<u64> {
        if self.layout.has_split_json() {
            return self.complete_json_end();
        }
        if self.layout.format != Format::Text {
            return self.complete_lines_end();
        }
        self.find_last(|data| {
            let mut last = None;
            while let Some(found) = next_record(data, last.unwrap_or(0), self.layout) {
                last = Some(found);
            }
            last
        })
    }

    fn complete_json_end(&self) -> Result<u64> {
        self.find_last(|data| {
            let is_beginning = data.len() as u64 == self.size;
            let mut end = memrchr(b'\n', data)? + 1;
            while is_json_continued(data, end, self.layout) {
                end = data.line_start(end - 1);
            }
            (end > 0 || is_beginning).then_some(end)
        })
    }

    pub(crate) fn complete_lines_end(&self) -> Result<u64> {
        self.find_last(|data| memrchr(b'\n', data).map(|found| found + 1))
    }

    fn find_last(&self, find: impl Fn(&[u8]) -> Option<usize>) -> Result<u64> {
        let mut length = STEP;
        loop {
            let from = self.size.saturating_sub(length);
            if let Some(last) = find(&self.read(from, self.size)?) {
                return Ok(from + last as u64);
            }
            if from == 0 || length >= RECORD_LIMIT as u64 {
                return Ok(0);
            }
            length *= 4;
        }
    }

    /// Reads the bytes `from..to`, which must be inside the file.
    pub(crate) fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        let size = usize::try_from(to - from).unwrap_or(usize::MAX);
        let mut data = vec![0; size];
        self.file
            .read_exact_at(&mut data, from)
            .map_err(Error::file(Action::Read, self.path))?;
        Ok(data)
    }
}

pub(crate) fn too_long(path: &Path) -> Error {
    let path = path.display();
    Error::Invalid(tr!(
        "{path}: рядок довший за допустимий, лог не оброблено",
        "{path}: a line is too long, the log is not processed"
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::log::prefix::Prefix;

    const HEADER: &[u8] = b"2026-12-22 16:26:04,108 34 INFO db a.b: one\n";
    const LAYOUT: Layout = Layout {
        format: Format::Text,
        prefix: Prefix::None,
    };

    struct Sample {
        path: PathBuf,
        file: File,
    }

    impl Sample {
        fn new(name: &str, parts: &[(u64, &[u8])], size: u64) -> Self {
            let name = format!("olc-text-{name}-{}", std::process::id());
            let path = std::env::temp_dir().join(name);
            let options = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path);
            let file = options.unwrap();
            for (offset, part) in parts {
                file.write_all_at(part, *offset).unwrap();
            }
            file.set_len(size).unwrap();
            Self { path, file }
        }

        fn text(&self) -> Text<'_> {
            Text {
                path: &self.path,
                file: &self.file,
                layout: LAYOUT,
                size: self.file.metadata().unwrap().len(),
            }
        }
    }

    impl Drop for Sample {
        fn drop(&mut self) {
            fs::remove_file(&self.path).unwrap();
        }
    }

    #[test]
    fn the_beginning_of_a_long_record_is_found_from_its_middle() {
        let offset = 3 * BACK_STEP + 100;
        for place in [
            0,
            1,
            BACK_STEP,
            100 + BACK_STEP,
            101 + BACK_STEP,
            offset - 1,
        ] {
            let record = [b"\n", HEADER].concat();
            let parts: &[(u64, &[u8])] = match place {
                0 => &[(0, HEADER)],
                _ => &[(place - 1, &record)],
            };
            let sample = Sample::new("beginning", parts, offset + 2 * BACK_STEP);
            let beginning = sample
                .text()
                .beginning_of_record_before(offset, None)
                .unwrap()
                .text;
            assert!(beginning.unwrap().starts_with(HEADER), "{place}");
        }
        let after = [b"\n", HEADER].concat();
        let sample = Sample::new("no-beginning", &[(offset - 1, &after)], 2 * offset);
        let beginning = sample
            .text()
            .beginning_of_record_before(offset, None)
            .unwrap()
            .text;
        assert_eq!(beginning, None);
    }

    #[test]
    fn the_search_for_a_beginning_stops_at_the_known_one() {
        let record = [b"\n", HEADER].concat();
        let place = 2 * BACK_STEP;
        let sample = Sample::new("known", &[(0, HEADER), (place - 1, &record)], 6 * BACK_STEP);
        let known = |offset: u64| {
            Some(Beginning {
                offset,
                text: Some(b"known".to_vec()),
            })
        };
        let find = |offset: u64, known: Option<Beginning>| {
            let found = sample.text().beginning_of_record_before(offset, known);
            found.unwrap().text.unwrap()
        };
        assert_eq!(find(5 * BACK_STEP, known(4 * BACK_STEP)), b"known");
        assert_eq!(find(3 * BACK_STEP, known(3 * BACK_STEP)), b"known");
        assert!(find(3 * BACK_STEP, known(4 * BACK_STEP)).starts_with(HEADER));
        assert!(find(3 * BACK_STEP, known(BACK_STEP)).starts_with(HEADER));
    }

    #[test]
    fn a_header_on_the_edge_of_a_step_is_found() {
        let from = BLOCK as u64;
        for place in from + STEP - 2..=from + STEP + 1 {
            let record = [b"\n", HEADER].concat();
            let sample = Sample::new("edge", &[(place - 1, &record)], 2 * from);
            assert_eq!(sample.text().border(from).unwrap().offset, place);
        }
    }

    #[test]
    fn a_record_over_the_limit_is_cut_between_lines() {
        let line = "x".repeat(999) + "\n";
        let data = [HEADER, line.repeat(75_000).as_bytes()].concat();
        assert!(data.len() > RECORD_LIMIT);
        let sample = Sample::new("long-record", &[(0, &data)], data.len() as u64);
        let text = sample.text();
        let border = text.border(1).unwrap();
        assert_eq!(border.offset, HEADER.len() as u64);
        assert!(border.is_inside_record);
        assert_eq!(text.block(1).unwrap().core.start, MARGIN);
        let mut joined = Vec::new();
        for index in 0.. {
            let block = text.block(index).unwrap();
            joined.extend_from_slice(&block.data[block.core]);
            if joined.len() >= data.len() {
                break;
            }
            assert!(joined.ends_with(b"\n"));
        }
        assert!(joined == data);
    }

    #[test]
    fn a_line_over_the_limit_is_an_error() {
        let size = RECORD_LIMIT as u64 + STEP;
        let sample = Sample::new("long-line", &[], size);
        assert_eq!(sample.text().border(1).unwrap().offset, size);
        sample.file.set_len(size + 1).unwrap();
        assert!(sample.text().border(1).is_err());
    }

    #[test]
    fn the_last_record_is_found_behind_many_steps() {
        let records = HEADER.repeat(2);
        let start = HEADER.len() as u64;
        let sample = Sample::new("last", &[(0, &records)], start + 5 * STEP);
        let find = || sample.text().complete_records_end().unwrap();
        assert_eq!(find(), start);
        let size = start + RECORD_LIMIT as u64 + 1;
        sample.file.set_len(size).unwrap();
        assert_eq!(find(), 0);
    }
}
