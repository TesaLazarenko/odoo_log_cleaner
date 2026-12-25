//! Reading logs in blocks.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::iter;
use std::ops::Range;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::bytes::Bytes;
use crate::error::{Action, Error, Result};
use crate::language::tr;
use crate::log::entry::Entry;
use crate::log::filter::{Filter, is_after, is_before};
use crate::log::record::{Layout, Records, next_record};
use crate::masking::engine::Block;
use crate::reading::archive::{Packing, ZSTD_MAGIC, check_is_text, unpack};
use crate::reading::cutter::Cutter;
use crate::reading::parallel::in_order;
use crate::reading::text::{BLOCK, Beginning, Text, too_long};

pub(crate) const CHUNK: usize = 1 << 20;
pub(crate) const SAMPLE: usize = 1 << 20;
const OUT_OF_ORDER_BLOCKS: usize = 1;
const PROBE: usize = 16 << 10;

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
    needs_beginnings: bool,
    last_beginning: Mutex<Option<Beginning>>,
    file: File,
    metadata: Metadata,
}

/// The time of the records in a block.
struct Span {
    earliest: String,
    latest: String,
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
        let file = File::open(path).map_err(Error::file(Action::Open, path))?;
        let metadata = file.metadata().map_err(Error::file(Action::Open, path))?;
        if !metadata.is_file() {
            return Err(Error::Invalid(tr!(
                "{} – не звичайний файл",
                "{} is not a regular file",
                path.display()
            )));
        }
        let mut source = Self {
            path: path.to_owned(),
            layout: Layout::PLAIN,
            packing: None,
            chosen_blocks: 0..0,
            needs_beginnings: false,
            last_beginning: Mutex::new(None),
            file,
            metadata,
        };
        source.chosen_blocks = 0..source.blocks();
        let beginning = source.size_at_opening().min(ZSTD_MAGIC.len() as u64);
        source.packing = Packing::detect(&source.read(0, beginning)?);
        let mut sample = Vec::new();
        let mut beginning = source.reader()?.take(SAMPLE as u64);
        beginning
            .read_to_end(&mut sample)
            .map_err(Error::file(Action::Read, path))?;
        drop(beginning);
        check_is_text(&sample).map_err(Error::file(Action::Read, path))?;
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

    /// Skips the blocks without records of the chosen time; the time of every record is read.
    pub(crate) fn select(&mut self, filter: &Filter, threads: usize) -> Result<()> {
        self.needs_beginnings = filter.needs_fields();
        if !filter.has_time() || self.packing.is_some() {
            return Ok(());
        }
        let numbers = (0..self.blocks()).map(Ok);
        let mut spans = Vec::with_capacity(self.blocks());
        let find_span = |index| {
            let block = self.text().block(index)?;
            Ok(self.span_of(block.data.cut(block.core.start, block.core.end)))
        };
        in_order(numbers, threads, find_span, |span| {
            spans.push(span);
            Ok(())
        })?;
        let is_chosen = |span: &Option<Span>| {
            span.as_ref().is_some_and(|span| {
                is_after(&span.latest, filter.since.as_deref())
                    && is_before(&span.earliest, filter.until.as_deref())
            })
        };
        let first = spans.iter().position(is_chosen).unwrap_or(0);
        let last = spans.iter().rposition(is_chosen);
        let last = last.map_or(0, |last| {
            let rest = spans.iter().skip(last + 1);
            last + 1 + rest.take_while(|span| span.is_none()).count()
        });
        self.chosen_blocks = first..last;
        Ok(())
    }

    fn span_of(&self, records: &[u8]) -> Option<Span> {
        let records = Records::new(records, self.layout);
        let entries = records.filter_map(|(_, record)| Entry::read(record, self.layout));
        entries.fold(None, |span, entry| {
            let Some(mut span) = span else {
                return Some(Span {
                    earliest: entry.stamp.to_string(),
                    latest: entry.stamp.into_owned(),
                });
            };
            if *entry.stamp < *span.earliest {
                span.earliest = entry.stamp.into_owned();
            } else if *entry.stamp > *span.latest {
                span.latest = entry.stamp.into_owned();
            }
            Some(span)
        })
    }

    /// Does the same by the first record of every block, for a log that is still being written.
    ///
    /// Reads everything if some block begins earlier than the one before it.
    pub(crate) fn select_quickly(&mut self, filter: &Filter) -> Result<()> {
        self.needs_beginnings = filter.needs_fields();
        let (since, until) = (filter.since.as_deref(), filter.until.as_deref());
        if !filter.has_time() || self.packing.is_some() {
            return Ok(());
        }
        let mut stamps = Vec::new();
        for index in 0..self.blocks() {
            if let Some(stamp) = self.first_stamp(index)? {
                stamps.push((index, stamp));
            }
        }
        if !stamps.iter().map(|(_, stamp)| stamp).is_sorted() {
            return Ok(());
        }
        let total = self.blocks();
        let block = |place: usize| stamps.get(place).map_or(total, |(index, _)| *index);
        let first = stamps.partition_point(|(_, stamp)| !is_after(stamp, since));
        let last = stamps.partition_point(|(_, stamp)| is_before(stamp, until));
        let first = first.saturating_sub(1 + OUT_OF_ORDER_BLOCKS);
        let first = if first == 0 { 0 } else { block(first) };
        self.chosen_blocks = first..block(last + OUT_OF_ORDER_BLOCKS);
        Ok(())
    }

    /// Returns the time of the first record that starts in the block.
    fn first_stamp(&self, index: usize) -> Result<Option<String>> {
        let start = (index * BLOCK) as u64;
        let end = (start + BLOCK as u64).min(self.size_at_opening());
        let line_break = start.saturating_sub(1);
        let mut length = PROBE;
        while length < BLOCK {
            let data = self.read(line_break, (line_break + length as u64).min(end))?;
            let first = if index == 0 {
                Some(0)
            } else {
                next_record(&data, 0, self.layout)
            };
            let stamp = first.and_then(|first| self.stamp_in(data.tail(first)));
            if stamp.is_some() {
                return Ok(stamp);
            }
            length *= 8;
        }
        let block = self.text().block(index)?;
        Ok(self.stamp_in(block.data.tail(block.core.start)))
    }

    fn stamp_in(&self, records: &[u8]) -> Option<String> {
        let mut records = Records::new(records, self.layout);
        let entry = records.find_map(|(_, record)| Entry::read(record, self.layout));
        entry.map(|entry| entry.stamp.into_owned())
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
                .map_err(Error::file(Action::Read, &self.path))?;
            if count == 0 {
                return Ok(cutter.rest());
            }
        }
    }

    pub(crate) fn load(&self, job: Job) -> Result<Block> {
        match job {
            Job::Numbered(index) => self.numbered_block(index),
            Job::Ready(block) => Ok(block),
        }
    }

    fn numbered_block(&self, index: usize) -> Result<Block> {
        let text = self.text();
        let mut block = text.block(index)?;
        if self.needs_beginnings && block.core.start > 0 {
            let known = self.last_beginning.lock().map_or(None, |last| last.clone());
            let found = text.beginning_of_record_before(block.offset, known)?;
            if let Ok(mut last) = self.last_beginning.lock() {
                *last = Some(found.clone());
            }
            block.beginning_of_cut_record = found.text;
        }
        Ok(block)
    }

    pub(crate) fn reader(&self) -> Result<Box<dyn Read + Send + '_>> {
        let part = |range| Part {
            file: &self.file,
            range,
        };
        if self.packing.is_none() {
            return Ok(Box::new(part(self.chosen_bytes()?)));
        }
        unpack(part(0..self.size_at_opening())).map_err(Error::file(Action::Read, &self.path))
    }

    /// Reads the last block and all that was written after the opening.
    pub(crate) fn growth(&self) -> Result<impl Read> {
        let last_block = self.blocks().saturating_sub(1) * BLOCK;
        let start = self.text().border(last_block as u64)?.offset;
        Ok(Part {
            file: &self.file,
            range: start..u64::MAX,
        })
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
        let now = fs::metadata(&self.path).map_err(Error::file(Action::Examine, &self.path))?;
        let mark = |data: &Metadata| (data.ino(), data.len(), data.mtime(), data.mtime_nsec());
        if mark(&now) == mark(&self.metadata) {
            return Ok(());
        }
        Err(Error::Invalid(tr!(
            "{} змінився під час обробки, його не замінено; спершу виконайте ротацію лога",
            "{} changed during the work, it is not replaced; rotate the log first",
            self.path.display()
        )))
    }
}
