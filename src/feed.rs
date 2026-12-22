//! Sources of a stream: a file, a pipe and a log that is still being written.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use crate::archive::unpack;
use crate::bytes::Bytes;
use crate::error::{Error, Result};
use crate::source::CHUNK;

/// The last record is considered complete after such a silence.
pub(crate) const SILENCE: Duration = Duration::from_millis(200);
/// Pause between the checks of a live log.
const PAUSE: Duration = Duration::from_millis(50);
/// Processes of Odoo pass to a new file one by one, so the old one is read for some time more.
const FAREWELL: Duration = Duration::from_secs(1);
/// How many of the last bytes are compared to notice that the file was written anew.
pub(crate) const MARK: usize = 128;

/// What has happened in the source.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// New bytes.
    Data(Vec<u8>),
    /// There was nothing new for a while.
    Silence,
    /// The file is over and another one goes on instead of it.
    Rotation,
    /// The source is over.
    End,
}

/// A source of bytes.
pub(crate) trait Feed {
    /// Waits for the next event.
    fn next(&mut self) -> Result<Event>;
}

/// A file that is read to its end.
pub(crate) struct Reading<'a> {
    /// Path for messages.
    pub(crate) path: &'a Path,
    /// The text.
    pub(crate) input: Box<dyn Read + Send + 'a>,
}

impl Feed for Reading<'_> {
    fn next(&mut self) -> Result<Event> {
        let chunk = read_chunk(&mut self.input).map_err(Error::file("прочитати", self.path))?;
        Ok(chunk.map_or(Event::End, Event::Data))
    }
}

/// Reads some bytes; returns `None` at the end.
fn read_chunk(input: &mut dyn Read) -> io::Result<Option<Vec<u8>>> {
    let mut chunk = vec![0; CHUNK];
    loop {
        match input.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(count) => {
                chunk.truncate(count);
                return Ok(Some(chunk));
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// A pipe, read by a separate thread to notice silence.
pub(crate) struct Pipe {
    path: PathBuf,
    chunks: Receiver<io::Result<Vec<u8>>>,
}

impl Pipe {
    /// Starts reading.
    pub(crate) fn new(input: impl Read + Send + 'static, path: &Path) -> Self {
        let (sender, chunks) = sync_channel(4);
        thread::spawn(move || {
            let mut input = match unpack(input) {
                Ok(input) => input,
                Err(error) => return drop(sender.send(Err(error))),
            };
            while let Some(chunk) = read_chunk(&mut input).transpose() {
                let is_last = chunk.is_err();
                if sender.send(chunk).is_err() || is_last {
                    break;
                }
            }
        });
        Self {
            path: path.to_owned(),
            chunks,
        }
    }
}

impl Feed for Pipe {
    fn next(&mut self) -> Result<Event> {
        match self.chunks.recv_timeout(SILENCE) {
            Ok(chunk) => chunk
                .map(Event::Data)
                .map_err(Error::file("прочитати", &self.path)),
            Err(RecvTimeoutError::Timeout) => Ok(Event::Silence),
            Err(RecvTimeoutError::Disconnected) => Ok(Event::End),
        }
    }
}

/// A live log. Its rotation is noticed whether the file is renamed or copied and truncated.
pub(crate) struct Follower {
    path: PathBuf,
    file: File,
    offset: u64,
    /// The last bytes that were read.
    mark: Vec<u8>,
    /// The files that go on instead of this one, and when to pass to them.
    next: VecDeque<(File, Instant)>,
}

impl Follower {
    /// Starts reading the opened log from the offset.
    ///
    /// The path may already lead to another file: that is noticed as a rotation.
    pub(crate) fn new(path: &Path, file: File, offset: u64) -> Result<Self> {
        let size = offset.min(MARK as u64);
        let mut mark = vec![0; usize::try_from(size).unwrap_or(MARK)];
        file.read_exact_at(&mut mark, offset - size)
            .map_err(Error::file("прочитати", path))?;
        Ok(Self {
            path: path.to_owned(),
            file,
            offset,
            mark,
            next: VecDeque::new(),
        })
    }

    /// Reads what was added since the last time.
    fn read(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut chunk = vec![0; CHUNK];
        let count = self.file.read_at(&mut chunk, self.offset)?;
        if count == 0 {
            return Ok(None);
        }
        chunk.truncate(count);
        self.offset += count as u64;
        self.mark
            .extend_from_slice(chunk.tail(count.saturating_sub(MARK)));
        self.mark.drain(..self.mark.len().saturating_sub(MARK));
        Ok(Some(chunk))
    }

    /// Tells whether the bytes before the offset are the ones that were read from there.
    fn has_mark(&self, file: &File) -> bool {
        let mut bytes = vec![0; self.mark.len()];
        let start = self.offset - self.mark.len() as u64;
        file.read_exact_at(&mut bytes, start).is_ok() && bytes == self.mark
    }

    /// Finds the copy that was made before the log was truncated: it has the last records.
    fn find_copy(&self) -> Option<File> {
        let stem = self.path.file_stem().map_or(&b""[..], OsStr::as_bytes);
        let own = self.file.metadata().ok()?;
        let folder = self.path.parent()?;
        let folder = if folder.as_os_str().is_empty() {
            Path::new(".")
        } else {
            folder
        };
        let copies = fs::read_dir(folder).ok()?.flatten().filter(|entry| {
            let is_other = entry
                .metadata()
                .is_ok_and(|data| data.is_file() && data.ino() != own.ino());
            is_other && entry.file_name().as_bytes().starts_with(stem)
        });
        copies
            .filter_map(|entry| File::open(entry.path()).ok())
            .find(|file| self.has_mark(file))
    }

    /// Notices that another file has taken the place of the last known one.
    fn find_next(&self) -> Option<File> {
        let last = self.next.back().map_or(&self.file, |(file, _)| file);
        let own = last.metadata().ok()?;
        let other = File::open(&self.path).ok()?;
        let data = other.metadata().ok()?;
        ((data.dev(), data.ino()) != (own.dev(), own.ino())).then_some(other)
    }

    /// Prepares to read the log from the beginning after it was truncated.
    fn restart(&mut self) -> Result<Option<Event>> {
        let same = self.file.try_clone();
        let same = same.map_err(Error::file("відкрити", &self.path))?;
        if let Some(copy) = self.find_copy() {
            self.file = copy;
            self.next.push_front((same, Instant::now()));
            return Ok(None);
        }
        eprintln!(
            "Увага: {} обрізано, а його копії поруч немає. Записи, зроблені просто перед цим, \
            могли загубитися.",
            self.path.display()
        );
        Ok(Some(self.pass_to(same)))
    }

    fn pass_to(&mut self, file: File) -> Event {
        self.file = file;
        self.offset = 0;
        self.mark.clear();
        Event::Rotation
    }
}

impl Feed for Follower {
    fn next(&mut self) -> Result<Event> {
        let start = Instant::now();
        loop {
            if let Some(file) = self.find_next() {
                self.next.push_back((file, Instant::now() + FAREWELL));
            }
            if !self.has_mark(&self.file)
                && let Some(event) = self.restart()?
            {
                return Ok(event);
            }
            let chunk = self.read().map_err(Error::file("прочитати", &self.path))?;
            if let Some(chunk) = chunk {
                return Ok(Event::Data(chunk));
            }
            if let Some((_, since)) = self.next.front()
                && *since <= Instant::now()
                && let Some((file, _)) = self.next.pop_front()
            {
                return Ok(self.pass_to(file));
            }
            if start.elapsed() >= SILENCE {
                return Ok(Event::Silence);
            }
            thread::sleep(PAUSE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rotation_before_the_start_is_noticed() {
        let folder = std::env::temp_dir().join(format!("olc-feed-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("odoo.log");
        fs::write(&path, "read already\nleft\n").unwrap();
        let file = File::open(&path).unwrap();
        fs::rename(&path, folder.join("odoo.log.1")).unwrap();
        fs::write(&path, "new\n").unwrap();

        let mut follower = Follower::new(&path, file, 13).unwrap();
        let mut events = Vec::new();
        while events.len() < 3 {
            match follower.next().unwrap() {
                Event::Silence => {}
                event => events.push(event),
            }
        }
        fs::remove_dir_all(&folder).unwrap();
        let expected = [
            Event::Data(b"left\n".to_vec()),
            Event::Rotation,
            Event::Data(b"new\n".to_vec()),
        ];
        assert_eq!(events, expected);
    }
}
