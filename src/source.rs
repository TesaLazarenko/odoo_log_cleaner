//! Reading logs in blocks.

use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::iter;
use std::ops::Range;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::archive::{Packing, unpack};
use crate::cutter::Cutter;
use crate::engine::Block;
use crate::entry::Entry;
use crate::error::{Error, Result};
use crate::filter::{Filter, is_after, is_before};
use crate::record::{Layout, Records};
use crate::text::{BLOCK, Text, too_long};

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

/// Blocks of one log in the order of processing.
pub(crate) type Jobs<'a> = Box<dyn Iterator<Item = Result<Job>> + Send + 'a>;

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
            let block = self.text().block(index)?;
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
    pub(crate) fn jobs(&self) -> Result<Jobs<'_>> {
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

    /// Returns the blocks that [`Source::jobs`] skips.
    pub(crate) fn skipped_jobs(&self) -> impl Iterator<Item = Result<Job>> + Send + use<> {
        let total = match self.packing {
            None => self.blocks(),
            Some(_) => 0,
        };
        let numbers = (0..self.chosen.start.min(total)).chain(self.chosen.end..total);
        numbers.map(|index| Ok(Job::Numbered(index)))
    }

    fn unpack_block(&self, input: &mut dyn Read, cutter: &mut Cutter) -> Result<Option<Block>> {
        loop {
            let block = cutter.cut(BLOCK).map_err(|_| too_long(&self.path))?;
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
            Job::Numbered(index) => self.text().block(index),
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
        let text = self.text();
        let border = |index: usize| text.border((index * BLOCK) as u64);
        Ok(border(self.chosen.start)?.offset..border(self.chosen.end)?.offset)
    }

    /// The part of the file that existed at the moment of opening.
    fn text(&self) -> Text<'_> {
        Text {
            path: &self.path,
            file: &self.file,
            layout: self.layout,
            size: self.size,
        }
    }

    /// Reads the bytes `from..to`, which must be inside the file.
    pub(crate) fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        self.text().read(from, to)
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
