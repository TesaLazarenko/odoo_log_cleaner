//! Finding the logs that rotation has put beside the log that is followed.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::bytes::Bytes;
use crate::language::tr;
use crate::log::entry::Entry;
use crate::log::record::{Format, Layout, Records};
use crate::log::time;
use crate::reading::archive::{Packing, ZSTD_MAGIC, unpack};
use crate::reading::source::{FileId, SAMPLE};

const BEGINNING: usize = 128;
const RECENT: usize = 64 << 10;
/// Processes of Odoo go over to the new log at different moments.
const OVERLAP: Duration = Duration::from_secs(2);

/// What was read of the followed logs.
#[derive(Default)]
pub(crate) struct History {
    beginnings: Vec<Vec<u8>>,
    beginning: Vec<u8>,
    layout: Option<Layout>,
    last_stamp: Option<String>,
}

impl History {
    /// Starts at the offset, before which the log counts as read.
    pub(crate) fn before(file: &File, offset: u64) -> io::Result<Self> {
        let mut history = Self::default();
        if file.metadata()?.len() == 0 {
            history.last_stamp = Some(time::stamp(time::now()));
        }
        let mut beginning = vec![0; BEGINNING.min(usize::try_from(offset).unwrap_or(BEGINNING))];
        file.read_exact_at(&mut beginning, 0)?;
        history.beginning = beginning;
        let length = RECENT.min(usize::try_from(offset).unwrap_or(RECENT));
        let mut recent = vec![0; length];
        file.read_exact_at(&mut recent, offset - length as u64)?;
        history.remember_stamp(&recent);
        Ok(history)
    }

    pub(crate) fn extend(&mut self, chunk: &[u8]) {
        let missing = BEGINNING.saturating_sub(self.beginning.len());
        self.beginning.extend_from_slice(chunk.cut(0, missing));
        self.remember_stamp(chunk.tail(chunk.len().saturating_sub(RECENT)));
    }

    fn remember_stamp(&mut self, text: &[u8]) {
        let found = || Some(Layout::detect(text)).filter(|layout| layout.format != Format::Plain);
        self.layout = self.layout.or_else(found);
        let Some(layout) = self.layout else {
            return;
        };
        let entries = Records::new(text, layout).filter_map(|(_, text)| Entry::read(text, layout));
        if let Some(last) = entries.last() {
            self.last_stamp = Some(last.stamp.into_owned());
        }
    }

    pub(crate) fn end_file(&mut self) {
        if !self.beginning.is_empty() {
            self.beginnings.push(std::mem::take(&mut self.beginning));
        }
        self.layout = None;
    }

    /// Finds the earliest unread log that was written before `next`.
    pub(crate) fn find_missed_log(&mut self, path: &Path, next: &File) -> Option<File> {
        let least = time::before(self.last_stamp.as_deref()?, OVERLAP)?;
        let next_log = OldLog::read(path.to_owned(), next.try_clone().ok()?);
        let next_stamp = next_log.as_ref().and_then(|log| log.stamp.as_deref());
        let is_missed = |log: &OldLog| {
            let is_in_time = |stamp: &str| {
                stamp >= least.as_str() && next_stamp.is_none_or(|next| stamp <= next)
            };
            let is_next = next_log
                .as_ref()
                .is_some_and(|next| log.begins_like(&next.beginning));
            log.stamp.as_deref().is_some_and(is_in_time)
                && !is_next
                && !self.beginnings.iter().any(|read| log.begins_like(read))
        };
        let logs = neighbours(path, next).filter(|name| is_old_name(path, name));
        let logs = logs.filter_map(|path| OldLog::read(path.clone(), File::open(path).ok()?));
        let (packed, plain): (Vec<_>, Vec<_>) =
            logs.filter(is_missed).partition(|log| log.is_packed);
        for log in packed {
            let path = log.path.display();
            eprintln!(
                "{}",
                tr!(
                    "Увага: {path} уже стиснено, його записів тут не буде. Очистьте його \
                    окремо: olc clean {path} -o <файл>",
                    "Warning: {path} is already compressed, its records will not be here. Clean \
                    it separately: olc clean {path} -o <file>"
                )
            );
            self.beginnings.push(log.beginning);
        }
        let earliest = plain.into_iter().min_by(|one, other| {
            let by_stamp = one.stamp.cmp(&other.stamp);
            by_stamp.then_with(|| other.size.cmp(&one.size))
        });
        earliest.map(|log| log.file)
    }
}

struct OldLog {
    path: PathBuf,
    file: File,
    size: u64,
    is_packed: bool,
    beginning: Vec<u8>,
    stamp: Option<String>,
}

impl OldLog {
    fn read(path: PathBuf, file: File) -> Option<Self> {
        let size = file.metadata().ok()?.len();
        let mut magic = [0; ZSTD_MAGIC.len()];
        let count = file.read_at(&mut magic, 0).ok()?;
        let is_packed = Packing::detect(magic.cut(0, count)).is_some();
        let mut sample = Vec::new();
        if is_packed {
            let input = unpack(File::open(&path).ok()?).ok()?;
            input.take(SAMPLE as u64).read_to_end(&mut sample).ok()?;
        } else {
            sample.resize(SAMPLE.min(usize::try_from(size).unwrap_or(SAMPLE)), 0);
            let count = file.read_at(&mut sample, 0).ok()?;
            sample.truncate(count);
        }
        let layout = Layout::detect(&sample);
        let mut records = Records::new(&sample, layout);
        let first = records.find_map(|(_, record)| Entry::read(record, layout));
        Some(Self {
            path,
            size,
            is_packed,
            beginning: sample.cut(0, BEGINNING).to_vec(),
            stamp: first.map(|entry| entry.stamp.into_owned()),
            file,
        })
    }

    /// Recognises copies of one log, which may have different lengths.
    fn begins_like(&self, beginning: &[u8]) -> bool {
        let length = self.beginning.len().min(beginning.len());
        length > 0 && self.beginning.cut(0, length) == beginning.cut(0, length)
    }
}

/// Lists the other files of the folder.
pub(crate) fn neighbours(path: &Path, own: &File) -> impl Iterator<Item = PathBuf> + use<> {
    let folder = path.parent().filter(|path| !path.as_os_str().is_empty());
    let own = own.metadata().ok().map(|data| FileId::of(&data));
    let entries = fs::read_dir(folder.unwrap_or(Path::new("."))).ok();
    entries
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(move |entry| {
            let data = entry.metadata().ok()?;
            (data.is_file() && Some(FileId::of(&data)) != own).then(|| entry.path())
        })
}

/// Recognises the names that `logrotate` gives: `odoo.log.1`, `odoo.log-20261224`, `odoo.1.log`
/// and `odoo-20261224.log`.
fn is_old_name(log: &Path, other: &Path) -> bool {
    let text = |part: Option<&std::ffi::OsStr>| part.map(|part| part.as_encoded_bytes().to_vec());
    let (Some(name), Some(other)) = (text(log.file_name()), text(other.file_name())) else {
        return false;
    };
    let has_number = |rest: &[u8]| matches!(rest.at(0), b'.' | b'-') && rest.at(1).is_ascii_digit();
    if other.strip_prefix(name.as_slice()).is_some_and(has_number) {
        return true;
    }
    let (Some(stem), Some(extension)) = (text(log.file_stem()), text(log.extension())) else {
        return false;
    };
    let middle = other.strip_prefix(stem.as_slice());
    let middle = middle.and_then(|rest| rest.strip_suffix(extension.as_slice()));
    let Some(middle) = middle.and_then(|rest| rest.strip_suffix(b".")) else {
        return false;
    };
    let digits = middle.skip(1, |byte| byte.is_ascii_digit());
    match middle.at(0) {
        b'.' => digits > 1 && digits == middle.len(),
        b'-' => digits > 4,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_old_logs_are_recognised() {
        let is_old = |name: &str| is_old_name("logs/odoo.log".as_ref(), name.as_ref());
        for name in [
            "odoo.log.1",
            "odoo.log.12.gz",
            "odoo.log-20261224",
            "odoo.log-2026-12-24-1798142357",
            "odoo.1.log",
            "odoo-20261224.log",
            "odoo-2026-12-24.log",
        ] {
            assert!(is_old(name), "{name}");
        }
        for name in [
            "odoo.log",
            "odoo.log.bak",
            "odoo.log.",
            "odoo-debug.log",
            "odoo-17.log",
            "odoo..log",
            "odoo.1a.log",
            "odoo.log1",
            "other.log.1",
        ] {
            assert!(!is_old(name), "{name}");
        }
        assert!(is_old_name("log".as_ref(), "log.1".as_ref()));
    }
}
