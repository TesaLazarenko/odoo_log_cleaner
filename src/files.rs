//! Reading logs in blocks and writing results safely.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process;

use memchr::memchr;

use crate::bytes::Bytes;
use crate::engine::Block;
use crate::error::{Error, Result};
use crate::record::{Format, next_record};

/// Size of a block.
const BLOCK: u64 = 2 << 20;
/// How far the end of a record is looked for.
const RECORD_LIMIT: u64 = 64 << 20;
/// Context around a block that does not start or end between records.
const MARGIN: u64 = 64 << 10;
/// How much is read at a time while looking for a border.
const STEP: u64 = 64 << 10;

/// A log opened for reading.
pub(crate) struct Source {
    /// Path as given by the user.
    pub(crate) path: PathBuf,
    /// Recognised format.
    pub(crate) format: Format,
    /// Size at the moment of opening; lines added later are not processed.
    pub(crate) size: u64,
    file: File,
    metadata: Metadata,
}

/// A place between two blocks.
#[derive(Clone, Copy)]
struct Border {
    offset: u64,
    /// The border is inside a record.
    soft: bool,
}

impl Source {
    /// Opens the file and recognises its format.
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
            format: Format::Plain,
            size: metadata.len(),
            file,
            metadata,
        };
        let sample = source.read(0, source.size.min(1 << 20))?;
        if [&b"\x1f\x8b"[..], b"\x28\xb5\x2f\xfd"]
            .iter()
            .any(|magic| sample.starts_with(magic))
        {
            let path = path.display();
            return Err(Error::Invalid(format!(
                "{path} – архів; розпакуйте його перед обробкою"
            )));
        }
        source.format = Format::detect(&sample);
        Ok(source)
    }

    /// Number of blocks, some of which may be empty.
    pub(crate) fn blocks(&self) -> usize {
        usize::try_from(self.size.div_ceil(BLOCK)).unwrap_or(usize::MAX)
    }

    /// Reads the block with this number.
    pub(crate) fn block(&self, index: usize) -> Result<Block> {
        let index = index as u64;
        let start = self.border(index * BLOCK)?;
        let end = self.border((index + 1) * BLOCK)?;
        if start.offset >= end.offset {
            return Ok(Block {
                data: Vec::new(),
                core: 0..0,
                offset: 0,
            });
        }
        let from = start
            .offset
            .saturating_sub(if start.soft { MARGIN } else { 0 });
        let to = (end.offset + if end.soft { MARGIN } else { 0 }).min(self.size);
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
        while position < self.size && position < from + RECORD_LIMIT {
            // The end of the step overlaps with the next one, so that no header is cut.
            let data = self.read(position, (position + STEP + 1024).min(self.size))?;
            if let Some(found) = next_record(&data, 0, self.format) {
                return Ok(Border {
                    offset: position + found as u64,
                    soft: false,
                });
            }
            let found = memchr(b'\n', &data).map(|found| position + found as u64 + 1);
            line_break = line_break.or(found);
            if self.format == Format::Plain && line_break.is_some() {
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
            .ok_or_else(|| {
                let path = self.path.display();
                Error::Invalid(format!(
                    "{path}: рядок довший за допустимий, файл не оброблено"
                ))
            })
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
    fn check_unchanged(&self) -> Result<()> {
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

/// A result that appears under its name only when it is complete.
pub(crate) struct Target {
    path: PathBuf,
    draft: PathBuf,
    file: File,
    is_done: bool,
}

impl Target {
    /// Starts writing a file that must not exist unless `force` is set.
    pub(crate) fn create(path: &Path, force: bool) -> Result<Self> {
        if !force && path.symlink_metadata().is_ok() {
            let path = path.display();
            return Err(Error::Invalid(format!(
                "{path} уже існує; щоб перезаписати, додайте --force"
            )));
        }
        let name = path
            .file_name()
            .ok_or_else(|| Error::Invalid(format!("{} – не ім'я файлу", path.display())))?;
        let draft = format!(".{}.olc-{}", name.to_string_lossy(), process::id());
        let draft = path.with_file_name(draft);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&draft)
            .map_err(Error::file("створити", &draft))?;
        Ok(Self {
            path: path.to_owned(),
            draft,
            file,
            is_done: false,
        })
    }

    /// Starts writing a replacement of the source itself.
    pub(crate) fn replace(source: &Source) -> Result<Self> {
        let path = fs::canonicalize(&source.path).map_err(Error::file("знайти", &source.path))?;
        let target = Self::create(&path, true)?;
        let (uid, gid) = (source.metadata.uid(), source.metadata.gid());
        let own = target
            .file
            .metadata()
            .map_err(Error::file("перевірити", &target.draft))?;
        if (own.uid(), own.gid()) != (uid, gid) {
            std::os::unix::fs::fchown(&target.file, Some(uid), Some(gid))
                .map_err(Error::file("зберегти власника файлу", &path))?;
        }
        let mode = fs::Permissions::from_mode(source.metadata.mode() & 0o7777);
        target
            .file
            .set_permissions(mode)
            .map_err(Error::file("зберегти права", &path))?;
        Ok(target)
    }

    /// Appends data.
    pub(crate) fn write(&mut self, data: &[u8]) -> Result<()> {
        self.file
            .write_all(data)
            .map_err(Error::file("записати", &self.draft))
    }

    /// Gives the file its name.
    pub(crate) fn finish(mut self, replaced: Option<&Source>) -> Result<()> {
        self.file
            .sync_all()
            .map_err(Error::file("записати", &self.draft))?;
        if let Some(source) = replaced {
            source.check_unchanged()?;
        }
        fs::rename(&self.draft, &self.path).map_err(Error::file("створити", &self.path))?;
        self.is_done = true;
        Ok(())
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        if !self.is_done {
            // Nothing can be done if the draft is already gone.
            let _ = fs::remove_file(&self.draft);
        }
    }
}

/// Tells whether both paths lead to the same file.
pub(crate) fn is_same_file(first: &Path, second: &Path) -> bool {
    match (fs::metadata(first), fs::metadata(second)) {
        (Ok(first), Ok(second)) => (first.dev(), first.ino()) == (second.dev(), second.ino()),
        _ => false,
    }
}

/// Counts line breaks.
pub(crate) fn count_lines(text: &[u8]) -> usize {
    memchr::memchr_iter(b'\n', text.tail(0)).count()
}
