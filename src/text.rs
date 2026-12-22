//! Finding records in a file without reading it from the beginning.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

use memchr::{memchr, memrchr};

use crate::cutter::{MARGIN, RECORD_LIMIT};
use crate::engine::Block;
use crate::error::{Error, Result};
use crate::record::{Format, Layout, next_record};

/// Size of a block.
pub(crate) const BLOCK: usize = 2 << 20;
/// How much is read at a time while looking for a border.
const STEP: u64 = 64 << 10;

/// The first `size` bytes of a log, divided into blocks between records.
#[derive(Clone, Copy)]
pub(crate) struct Text<'a> {
    /// Path for messages.
    pub(crate) path: &'a Path,
    /// The file.
    pub(crate) file: &'a File,
    /// How the log is written.
    pub(crate) layout: Layout,
    /// Everything after these bytes is ignored.
    pub(crate) size: u64,
}

/// A place between two blocks.
#[derive(Clone, Copy)]
pub(crate) struct Border {
    /// The place.
    pub(crate) offset: u64,
    /// The border is inside a record.
    soft: bool,
}

impl Text<'_> {
    /// Reads the block with this number; its size does not depend on the other blocks.
    pub(crate) fn block(&self, index: usize) -> Result<Block> {
        let start = self.border((index * BLOCK) as u64)?;
        let end = self.border(((index + 1) * BLOCK) as u64)?;
        if start.offset >= end.offset {
            return Ok(Block {
                data: Vec::new(),
                core: 0..0,
                offset: end.offset,
            });
        }
        let margin = |border: Border| if border.soft { MARGIN as u64 } else { 0 };
        let from = start.offset.saturating_sub(margin(start));
        let to = (end.offset + margin(end)).min(self.size);
        let data = self.read(from, to)?;
        let offset = |place: u64| usize::try_from(place - from).unwrap_or(usize::MAX);
        Ok(Block {
            core: offset(start.offset)..offset(end.offset),
            data,
            offset: from,
        })
    }

    /// Finds the first border between records at or after `from`.
    pub(crate) fn border(&self, from: u64) -> Result<Border> {
        if from == 0 || from >= self.size {
            return Ok(Border {
                offset: from.min(self.size),
                soft: false,
            });
        }
        let mut line_break = None;
        let mut position = from - 1;
        while position < self.size && position < from + RECORD_LIMIT as u64 {
            // The end of the step overlaps with the next one, so that no header is cut.
            let data = self.read(position, (position + STEP + 1024).min(self.size))?;
            if let Some(found) = next_record(&data, 0, self.layout) {
                return Ok(Border {
                    offset: position + found as u64,
                    soft: false,
                });
            }
            let found = memchr(b'\n', &data).map(|found| position + found as u64 + 1);
            line_break = line_break.or(found);
            if self.layout.format == Format::Plain && line_break.is_some() {
                break;
            }
            position += STEP;
        }
        if position >= self.size {
            return Ok(Border {
                offset: self.size,
                soft: false,
            });
        }
        line_break
            .map(|offset| Border { offset, soft: true })
            .ok_or_else(|| too_long(self.path))
    }

    /// Finds the start of the last record, which may be incomplete, or 0.
    ///
    /// The lines of other formats than the text one are complete by themselves.
    pub(crate) fn last_record(&self) -> Result<u64> {
        if self.layout.format != Format::Text {
            return self.last_line();
        }
        self.find_last(|data| {
            let mut last = None;
            while let Some(found) = next_record(data, last.unwrap_or(0), self.layout) {
                last = Some(found);
            }
            last
        })
    }

    /// Finds the end of the last complete line, or 0.
    pub(crate) fn last_line(&self) -> Result<u64> {
        self.find_last(|data| memrchr(b'\n', data).map(|found| found + 1))
    }

    /// Applies `find` to a longer and longer end of the text until it finds something.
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
            .map_err(Error::file("прочитати", self.path))?;
        Ok(data)
    }
}

/// The error about a line that cannot be processed safely.
pub(crate) fn too_long(path: &Path) -> Error {
    let path = path.display();
    Error::Invalid(format!(
        "{path}: рядок довший за допустимий, лог не оброблено"
    ))
}
