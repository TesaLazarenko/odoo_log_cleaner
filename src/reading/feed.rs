//! Sources of a stream: a file, a pipe and a log that is still being written.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::mem::replace;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use crate::bytes::Bytes;
use crate::error::{Action, Error, Result};
use crate::language::tr;
use crate::reading::archive::unpack;
use crate::reading::rotation::{History, neighbours};
use crate::reading::source::{CHUNK, FileId};

pub(crate) const SILENCE: Duration = Duration::from_millis(200);
pub(crate) const PAUSE: Duration = Duration::from_millis(50);
pub(crate) const FAREWELL: Duration = Duration::from_secs(1);
const TAIL_LIMIT: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Data(Vec<u8>),
    Silence,
    Rotation,
    End,
}

pub(crate) trait Feed {
    fn next(&mut self) -> Result<Event>;
}

pub(crate) struct Reading<'a> {
    pub(crate) path: &'a Path,
    pub(crate) input: Box<dyn Read + Send + 'a>,
}

impl Feed for Reading<'_> {
    fn next(&mut self) -> Result<Event> {
        let chunk = read_chunk(&mut self.input).map_err(Error::file(Action::Read, self.path))?;
        Ok(chunk.map_or(Event::End, Event::Data))
    }
}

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

pub(crate) struct Pipe {
    path: PathBuf,
    chunks: Receiver<io::Result<Vec<u8>>>,
    failure: Option<io::Error>,
}

impl Pipe {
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
            failure: None,
        }
    }

    /// Adds what was read while the previous data was being masked.
    fn add_waiting(&mut self, text: &mut Vec<u8>) {
        while text.len() < CHUNK
            && let Ok(chunk) = self.chunks.try_recv()
        {
            match chunk {
                Ok(chunk) => text.extend(chunk),
                Err(error) => self.failure = Some(error),
            }
        }
    }
}

impl Feed for Pipe {
    fn next(&mut self) -> Result<Event> {
        if let Some(error) = self.failure.take() {
            return Err(Error::file(Action::Read, &self.path)(error));
        }
        match self.chunks.recv_timeout(SILENCE) {
            Ok(chunk) => {
                let mut text = chunk.map_err(Error::file(Action::Read, &self.path))?;
                self.add_waiting(&mut text);
                Ok(Event::Data(text))
            }
            Err(RecvTimeoutError::Timeout) => Ok(Event::Silence),
            Err(RecvTimeoutError::Disconnected) => Ok(Event::End),
        }
    }
}

#[derive(Default)]
pub(crate) struct Tail {
    pub(crate) end: u64,
    bytes: Vec<u8>,
}

impl Tail {
    pub(crate) fn before(file: &File, end: u64) -> io::Result<Self> {
        let length = end.min(TAIL_LIMIT as u64);
        let mut bytes = vec![0; usize::try_from(length).unwrap_or(TAIL_LIMIT)];
        file.read_exact_at(&mut bytes, end - length)?;
        Ok(Self { end, bytes })
    }

    pub(crate) fn is_in(&self, file: &File) -> bool {
        let mut found = vec![0; self.bytes.len()];
        let start = self.end - self.bytes.len() as u64;
        file.read_exact_at(&mut found, start).is_ok() && found == self.bytes
    }

    fn extend(&mut self, chunk: &[u8]) {
        let last = chunk.tail(chunk.len().saturating_sub(TAIL_LIMIT));
        self.bytes.extend_from_slice(last);
        self.bytes
            .drain(..self.bytes.len().saturating_sub(TAIL_LIMIT));
        self.end += chunk.len() as u64;
    }
}

pub(crate) fn find_copy_made_before_truncation(
    path: &Path,
    file: &File,
    tail: &Tail,
) -> Option<File> {
    let stem = path.file_stem().map_or(&b""[..], OsStr::as_bytes);
    let is_similar = |path: &PathBuf| {
        let name = path.file_name().map_or(&b""[..], OsStr::as_bytes);
        name.starts_with(stem)
    };
    let copies = neighbours(path, file).filter(is_similar);
    copies
        .filter_map(|path| File::open(path).ok())
        .find(|copy| tail.is_in(copy))
}

struct Successor {
    file: File,
    ready_at: Instant,
}

pub(crate) struct Follower {
    path: PathBuf,
    file: File,
    tail: Tail,
    history: History,
    is_missed_log: bool,
    successors: VecDeque<Successor>,
    pause: Duration,
}

impl Follower {
    /// Starts reading the opened log from the offset; the path may already lead to another file.
    pub(crate) fn new(path: &Path, file: File, offset: u64) -> Result<Self> {
        let tail = Tail::before(&file, offset).map_err(Error::file(Action::Read, path))?;
        let history = History::before(&file, offset).map_err(Error::file(Action::Read, path))?;
        Ok(Self {
            path: path.to_owned(),
            file,
            tail,
            history,
            is_missed_log: false,
            successors: VecDeque::new(),
            pause: PAUSE,
        })
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        let mut chunk = vec![0; CHUNK];
        let count = self.file.read_at(&mut chunk, self.tail.end)?;
        chunk.truncate(count);
        Ok(chunk)
    }

    fn find_successor(&self) -> Option<File> {
        let last = self.successors.back();
        let last = last.map_or(&self.file, |successor| &successor.file);
        let own = last.metadata().ok()?;
        let other = File::open(&self.path).ok()?;
        let data = other.metadata().ok()?;
        (FileId::of(&data) != FileId::of(&own)).then_some(other)
    }

    fn continue_after_truncation(&mut self) -> Result<Option<Event>> {
        let same = self.file.try_clone();
        let same = same.map_err(Error::file(Action::Open, &self.path))?;
        if let Some(copy) = find_copy_made_before_truncation(&self.path, &self.file, &self.tail) {
            self.file = copy;
            self.successors.push_front(Successor {
                file: same,
                ready_at: Instant::now(),
            });
            return Ok(None);
        }
        eprintln!(
            "{}",
            tr!(
                "Увага: {} обрізано, а його копії поруч немає. Записи, зроблені просто перед \
                цим, могли загубитися.",
                "Warning: {} was truncated, and there is no copy next to it. The records made \
                just before that may be lost.",
                self.path.display()
            )
        );
        Ok(Some(self.pass_to(same)))
    }

    fn pass_to(&mut self, file: File) -> Event {
        self.history.end_file();
        self.tail = Tail::default();
        self.file = file;
        self.is_missed_log = false;
        self.pass_to_missed_log();
        Event::Rotation
    }

    /// Puts off the file, of which nothing was read yet, if another log was written before it.
    fn pass_to_missed_log(&mut self) -> bool {
        let Some(missed) = self.history.find_missed_log(&self.path, &self.file) else {
            return false;
        };
        self.successors.push_front(Successor {
            file: replace(&mut self.file, missed),
            ready_at: Instant::now() + FAREWELL,
        });
        self.is_missed_log = true;
        true
    }
}

impl Feed for Follower {
    fn next(&mut self) -> Result<Event> {
        let start = Instant::now();
        loop {
            if let Some(file) = self.find_successor() {
                self.successors.push_back(Successor {
                    file,
                    ready_at: Instant::now() + FAREWELL,
                });
            }
            let chunk = self.read().map_err(Error::file(Action::Read, &self.path))?;
            let is_from_the_same_text = self.tail.is_in(&self.file);
            if !is_from_the_same_text {
                match self.continue_after_truncation()? {
                    Some(event) => return Ok(event),
                    None => continue,
                }
            }
            if !chunk.is_empty() {
                let is_first = self.tail.end == 0 && !self.is_missed_log;
                if is_first && self.pass_to_missed_log() {
                    return Ok(Event::Rotation);
                }
                self.tail.extend(&chunk);
                self.history.extend(&chunk);
                return Ok(Event::Data(chunk));
            }
            let is_ready = |successor: &mut Successor| successor.ready_at <= Instant::now();
            if let Some(successor) = self.successors.pop_front_if(is_ready) {
                return Ok(self.pass_to(successor.file));
            }
            if start.elapsed() >= SILENCE {
                return Ok(Event::Silence);
            }
            thread::sleep(self.pause);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use super::*;

    const ROTATIONS: usize = 100;

    fn log_folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("olc-feed-{name}-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(ErrorKind::Other.into())
        }
    }

    #[test]
    fn all_that_waits_in_a_pipe_comes_together() {
        let input = b"one\n".chain(&b"two\n"[..]).chain(Broken);
        let mut pipe = Pipe::new(input, Path::new("pipe"));
        thread::sleep(SILENCE);
        let expected = Event::Data(b"one\ntwo\n".to_vec());
        assert_eq!(pipe.next().unwrap(), expected);
        assert!(pipe.next().is_err());
    }

    fn next_event(follower: &mut Follower) -> Event {
        loop {
            match follower.next().unwrap() {
                Event::Silence => {}
                event => return event,
            }
        }
    }

    #[test]
    fn a_rotation_before_the_start_is_noticed() {
        let folder = log_folder("rotation");
        let path = folder.join("odoo.log");
        fs::write(&path, "read already\nleft\n").unwrap();
        let file = File::open(&path).unwrap();
        fs::rename(&path, folder.join("odoo.log.1")).unwrap();
        fs::write(&path, "new\n").unwrap();

        let mut follower = Follower::new(&path, file, 13).unwrap();
        let events = [(); 3].map(|()| next_event(&mut follower));
        fs::remove_dir_all(&folder).unwrap();
        let expected = [
            Event::Data(b"left\n".to_vec()),
            Event::Rotation,
            Event::Data(b"new\n".to_vec()),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    fn a_log_truncated_without_a_copy_is_read_from_the_beginning() {
        let folder = log_folder("truncation");
        let path = folder.join("odoo.log");
        fs::write(&path, "old text\n").unwrap();
        let mut follower = Follower::new(&path, File::open(&path).unwrap(), 0).unwrap();
        let mut events = vec![next_event(&mut follower)];
        fs::write(&path, "new\n").unwrap();
        events.extend([(); 2].map(|()| next_event(&mut follower)));
        fs::remove_dir_all(&folder).unwrap();
        let expected = [
            Event::Data(b"old text\n".to_vec()),
            Event::Rotation,
            Event::Data(b"new\n".to_vec()),
        ];
        assert_eq!(events, expected);
    }

    /// Every new log is longer than the one before, so an old offset is always inside it.
    fn rotate_by_copying(path: &Path, is_read: &Receiver<()>) {
        let mut log = File::options().append(true).open(path).unwrap();
        for number in 1..=ROTATIONS {
            fs::copy(path, path.with_extension(number.to_string())).unwrap();
            log.set_len(0).unwrap();
            log.write_all(&text_after_rotation(number)).unwrap();
            is_read.recv().unwrap();
        }
    }

    fn text_after_rotation(number: usize) -> Vec<u8> {
        format!("{number}\n").repeat(20 * (number + 1)).into_bytes()
    }

    fn read_text(follower: &mut Follower, length: usize) -> Vec<u8> {
        let mut text = Vec::new();
        while text.len() < length {
            if let Event::Data(chunk) = next_event(follower) {
                text.extend(chunk);
            }
        }
        text
    }

    #[test]
    fn a_log_truncated_during_reading_is_read_from_the_beginning() {
        let folder = log_folder("race");
        let path = folder.join("odoo.log");
        fs::write(&path, text_after_rotation(0)).unwrap();
        let mut follower = Follower::new(&path, File::open(&path).unwrap(), 0).unwrap();
        follower.pause = Duration::ZERO;
        let first = next_event(&mut follower);
        let (sender, is_read) = sync_channel(1);
        let log = path.as_path();
        let texts: Vec<Vec<u8>> = thread::scope(|scope| {
            scope.spawn(move || rotate_by_copying(log, &is_read));
            let mut texts = Vec::new();
            for number in 1..=ROTATIONS {
                texts.push(read_text(&mut follower, text_after_rotation(number).len()));
                sender.send(()).unwrap();
            }
            texts
        });
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!(first, Event::Data(text_after_rotation(0)));
        let expected: Vec<Vec<u8>> = (1..=ROTATIONS).map(text_after_rotation).collect();
        assert_eq!(texts, expected);
    }
}
