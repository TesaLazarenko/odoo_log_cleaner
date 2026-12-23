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

pub(crate) const CHUNK: usize = 1 << 20;
pub(crate) const SAMPLE: usize = 1 << 20;
const OUT_OF_ORDER_BLOCKS: usize = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileId {
    device: u64,
    inode: u64,
}

impl FileId {
    pub(crate) fn of(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

pub(crate) struct Source {
    pub(crate) path: PathBuf,
    pub(crate) layout: Layout,
    pub(crate) packing: Option<Packing>,
    chosen_blocks: Range<usize>,
    file: File,
    metadata: Metadata,
}

pub(crate) enum Job {
    Numbered(usize),
    Ready(Block),
}

pub(crate) type Jobs<'a> = Box<dyn Iterator<Item = Result<Job>> + Send + 'a>;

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
            packing: None,
            chosen_blocks: 0..0,
            file,
            metadata,
        };
        source.chosen_blocks = 0..source.blocks();
        source.packing = Packing::detect(&source.read(0, source.size_at_opening().min(4))?);
        let mut sample = Vec::new();
        let mut beginning = source.reader()?.take(SAMPLE as u64);
        beginning
            .read_to_end(&mut sample)
            .map_err(Error::file("прочитати", path))?;
        drop(beginning);
        source.layout = Layout::detect(&sample);
        Ok(source)
    }

    pub(crate) fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    pub(crate) fn size_at_opening(&self) -> u64 {
        self.metadata.len()
    }

    pub(crate) fn into_file(self) -> File {
        self.file
    }

    fn blocks(&self) -> usize {
        usize::try_from(self.size_at_opening().div_ceil(BLOCK as u64)).unwrap_or(usize::MAX)
    }

    /// Skips the blocks without records of the chosen time; reads everything if it notices that
    /// the time goes back between blocks.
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
        let last = self.search(&mut stamps, |stamp| !is_before(stamp, until))?;
        if !stamps.values().is_sorted() {
            return Ok(());
        }
        let last = (last + OUT_OF_ORDER_BLOCKS).min(total);
        let next_with_record = self.first_stamp(last..total)?;
        let last = next_with_record.map_or(total, |(index, _)| index);
        self.chosen_blocks = first.saturating_sub(1 + OUT_OF_ORDER_BLOCKS)..last;
        Ok(())
    }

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

    pub(crate) fn jobs(&self) -> Result<Jobs<'_>> {
        if self.packing.is_none() {
            let numbers = self.chosen_blocks.clone();
            return Ok(Box::new(numbers.map(|index| Ok(Job::Numbered(index)))));
        }
        let mut input = self.reader()?;
        let mut cutter = Cutter::new(self.layout);
        Ok(Box::new(iter::from_fn(move || {
            let block = self.unpack_block(&mut input, &mut cutter).transpose()?;
            Some(block.map(Job::Ready))
        })))
    }

    pub(crate) fn skipped_jobs(&self) -> impl Iterator<Item = Result<Job>> + Send + use<> {
        let total = match self.packing {
            None => self.blocks(),
            Some(_) => 0,
        };
        let numbers = (0..self.chosen_blocks.start.min(total)).chain(self.chosen_blocks.end..total);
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

    pub(crate) fn load(&self, job: Job) -> Result<Block> {
        match job {
            Job::Numbered(index) => self.text().block(index),
            Job::Ready(block) => Ok(block),
        }
    }

    pub(crate) fn reader(&self) -> Result<Box<dyn Read + Send + '_>> {
        let part = |range| Part {
            file: &self.file,
            range,
        };
        if self.packing.is_none() {
            return Ok(Box::new(part(self.chosen_bytes()?)));
        }
        unpack(part(0..self.size_at_opening())).map_err(Error::file("прочитати", &self.path))
    }

    pub(crate) fn chosen_bytes(&self) -> Result<Range<u64>> {
        let text = self.text();
        let border = |index: usize| text.border((index * BLOCK) as u64);
        Ok(border(self.chosen_blocks.start)?.offset..border(self.chosen_blocks.end)?.offset)
    }

    fn text(&self) -> Text<'_> {
        Text {
            path: &self.path,
            file: &self.file,
            layout: self.layout,
            size: self.size_at_opening(),
        }
    }

    pub(crate) fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        self.text().read(from, to)
    }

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
