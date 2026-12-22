//! Reading logs in blocks.

use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::iter;
use std::ops::Range;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};

use memchr::memchr;

use crate::archive::{Packing, unpack};
use crate::cutter::{Cutter, MARGIN, RECORD_LIMIT};
use crate::engine::Block;
use crate::entry::Entry;
use crate::error::{Error, Result};
use crate::filter::{Filter, is_after, is_before};
use crate::record::{Format, Layout, Records, next_record};

/// Size of a block.
const BLOCK: usize = 2 << 20;
/// How much is read at a time while looking for a border.
const STEP: u64 = 64 << 10;
/// How much is read at a time from the beginning to the end.
pub(crate) const CHUNK: usize = 1 << 20;
/// The layout is recognised by this part of the log.
pub(crate) const SAMPLE: usize = 1 << 20;
/// Several processes write to the log, so the records near a moment may be out of order.
const SLACK: usize = 1;

/// A log opened for reading.
pub(crate) struct Source {
    /// Path as given by the user.
    pub(crate) path: PathBuf,
    /// How the log is written.
    pub(crate) layout: Layout,
    /// Size at the moment of opening; lines added later are not processed.
    pub(crate) size: u64,
    /// How the log is compressed.
    pub(crate) packing: Option<Packing>,
    /// Numbers of the blocks to read; an archive is always read as a whole.
    chosen: Range<usize>,
    file: File,
    metadata: Metadata,
}

/// A block that has to be processed.
pub(crate) enum Job {
    /// The block with this number is still in the file.
    Numbered(usize),
    /// The block came from an archive, which can be read only from the beginning to the end.
    Ready(Block),
}

/// A place between two blocks.
#[derive(Clone, Copy)]
struct Border {
    offset: u64,
    /// The border is inside a record.
    soft: bool,
}

/// Reads a part of a file without moving its cursor.
struct Part<'a> {
    file: &'a File,
    range: Range<u64>,
}

impl Read for Part<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = usize::try_from(self.range.end - self.range.start).unwrap_or(usize::MAX);
        let size = buffer.len().min(left);
        let buffer = buffer.get_mut(..size).unwrap_or_default();
        let count = self.file.read_at(buffer, self.range.start)?;
        self.range.start += count as u64;
        Ok(count)
    }
}

impl Source {
    /// Opens the file and recognises its layout.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(Error::file("відкрити", path))?;
        let metadata = file.metadata().map_err(Error::file("відкрити", path))?;
        if !metadata.is_file() {
            return Err(Error::Invalid(format!(
                "{} – не звичайний файл",
                path.display()
            )));
        }
        let mut source = Self {
            path: path.to_owned(),
            layout: Layout::PLAIN,
            size: metadata.len(),
            packing: None,
            chosen: 0..0,
            file,
            metadata,
        };
        source.chosen = 0..source.blocks();
        source.packing = Packing::detect(&source.read(0, source.size.min(4))?);
        let mut sample = Vec::new();
        let mut beginning = source.reader()?.take(SAMPLE as u64);
        beginning
            .read_to_end(&mut sample)
            .map_err(Error::file("прочитати", path))?;
        drop(beginning);
        source.layout = Layout::detect(&sample);
        Ok(source)
    }

    /// Information about the file at the moment of opening.
    pub(crate) fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// Gives the opened file away.
    pub(crate) fn into_file(self) -> File {
        self.file
    }

    /// Number of blocks in the file, some of which may be empty.
    fn blocks(&self) -> usize {
        usize::try_from(self.size.div_ceil(BLOCK as u64)).unwrap_or(usize::MAX)
    }

    /// Skips the blocks that cannot have records of the time chosen by the filter.
    ///
    /// The place is found without reading the whole file. If the time goes back somewhere, the
    /// file is read as a whole.
    pub(crate) fn select(&mut self, filter: &Filter) -> Result<()> {
        let (since, until) = (filter.since.as_deref(), filter.until.as_deref());
        let has_time = since.is_some() || until.is_some();
        let total = self.blocks();
        if !has_time || self.packing.is_some() || total == 0 {
            return Ok(());
        }
        let mut stamps = BTreeMap::new();
        for index in [0, total - 1] {
            stamps.extend(self.first_stamp(index..total)?);
        }
        let first = self.search(&mut stamps, |stamp| is_after(stamp, since))?;
        let mut last = self.search(&mut stamps, |stamp| !is_before(stamp, until))?;
        if !stamps.values().is_sorted() {
            return Ok(());
        }
        last = (last + SLACK).min(total);
        // A long record may go on in the blocks where no other record starts.
        while last < total && self.first_stamp(last..last + 1)?.is_none() {
            last += 1;
        }
        self.chosen = first.saturating_sub(1 + SLACK)..last;
        Ok(())
    }

    /// Finds the first block that starts with a suitable record.
    fn search(
        &self,
        stamps: &mut BTreeMap<usize, String>,
        is_suitable: impl Fn(&str) -> bool,
    ) -> Result<usize> {
        let (mut low, mut high) = (0, self.blocks());
        while low < high {
            let middle = low + (high - low) / 2;
            let Some((index, stamp)) = self.first_stamp(middle..high)? else {
                high = middle;
                continue;
            };
            if is_suitable(&stamp) {
                high = middle;
            } else {
                low = index + 1;
            }
            stamps.insert(index, stamp);
        }
        Ok(low)
    }

    /// Returns the date of the first record that starts in these blocks and its block.
    fn first_stamp(&self, blocks: Range<usize>) -> Result<Option<(usize, String)>> {
        for index in blocks {
            let block = self.block(index)?;
            let mut records = Records::new(&block.data, self.layout)
                .skip_while(|(start, _)| *start < block.core.start);
            let entry = records.find_map(|(_, record)| Entry::read(record, self.layout));
            if let Some(entry) = entry {
                return Ok(Some((index, entry.stamp.into_owned())));
            }
        }
        Ok(None)
    }

    /// Returns the blocks to process.
    pub(crate) fn jobs(&self) -> Result<Box<dyn Iterator<Item = Result<Job>> + Send + '_>> {
        if self.packing.is_none() {
            let numbers = self.chosen.clone();
            return Ok(Box::new(numbers.map(|index| Ok(Job::Numbered(index)))));
        }
        let mut input = self.reader()?;
        let mut cutter = Cutter::new(self.layout);
        Ok(Box::new(iter::from_fn(move || {
            let block = self.unpack_block(&mut input, &mut cutter).transpose()?;
            Some(block.map(Job::Ready))
        })))
    }

    fn unpack_block(&self, input: &mut dyn Read, cutter: &mut Cutter) -> Result<Option<Block>> {
        loop {
            let block = cutter.cut(BLOCK).map_err(|_| self.too_long())?;
            if block.is_some() {
                return Ok(block);
            }
            let count = cutter
                .read_from(input, CHUNK)
                .map_err(Error::file("прочитати", &self.path))?;
            if count == 0 {
                return Ok(cutter.rest());
            }
        }
    }

    /// Reads the block if it is not ready yet.
    pub(crate) fn load(&self, job: Job) -> Result<Block> {
        match job {
            Job::Numbered(index) => self.block(index),
            Job::Ready(block) => Ok(block),
        }
    }

    /// Reads the text of the chosen blocks from the beginning to the end.
    pub(crate) fn reader(&self) -> Result<Box<dyn Read + Send + '_>> {
        let part = |range| Part {
            file: &self.file,
            range,
        };
        if self.packing.is_none() {
            return Ok(Box::new(part(self.range()?)));
        }
        unpack(part(0..self.size)).map_err(Error::file("прочитати", &self.path))
    }

    /// Offsets of the chosen blocks in the file.
    pub(crate) fn range(&self) -> Result<Range<u64>> {
        let border = |index: usize| self.border((index * BLOCK) as u64);
        Ok(border(self.chosen.start)?.offset..border(self.chosen.end)?.offset)
    }

    fn block(&self, index: usize) -> Result<Block> {
        let start = self.border((index * BLOCK) as u64)?;
        let end = self.border(((index + 1) * BLOCK) as u64)?;
        if start.offset >= end.offset {
            return Ok(Block {
                data: Vec::new(),
                core: 0..0,
                offset: 0,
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
    fn border(&self, from: u64) -> Result<Border> {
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
            .ok_or_else(|| self.too_long())
    }

    /// The error about a line that cannot be processed safely.
    fn too_long(&self) -> Error {
        too_long(&self.path)
    }

    /// Reads the bytes `from..to`, which must be inside the file.
    pub(crate) fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        let size = usize::try_from(to - from).unwrap_or(usize::MAX);
        let mut data = vec![0; size];
        self.file
            .read_exact_at(&mut data, from)
            .map_err(Error::file("прочитати", &self.path))?;
        Ok(data)
    }

    /// Fails if the file has changed since it was opened.
    pub(crate) fn check_unchanged(&self) -> Result<()> {
        let now = fs::metadata(&self.path).map_err(Error::file("перевірити", &self.path))?;
        let mark = |data: &Metadata| (data.ino(), data.len(), data.mtime(), data.mtime_nsec());
        if mark(&now) == mark(&self.metadata) {
            return Ok(());
        }
        Err(Error::Invalid(format!(
            "{} змінився під час обробки, його не замінено; спершу виконайте ротацію лога",
            self.path.display()
        )))
    }
}

/// The error about a line that cannot be processed safely.
pub(crate) fn too_long(path: &Path) -> Error {
    let path = path.display();
    Error::Invalid(format!(
        "{path}: рядок довший за допустимий, лог не оброблено"
    ))
}
