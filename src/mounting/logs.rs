//! The logs of one virtual directory: their present files and those that rotation has replaced.

use std::ffi::OsString;
use std::fs;
use std::mem::replace;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crate::error::{Action, Error, Result};
use crate::language::tr;
use crate::log::record::{Format, Layout};
use crate::masking::engine::Engine;
use crate::mounting::window::Window;
use crate::reading::feed::{FAREWELL, PAUSE};
use crate::reading::parallel::lock;
use crate::reading::source::{FileId, Source};

const NUMBER_OF_FOLDER: u64 = 1;

pub(crate) struct Logs {
    pub(crate) list: Vec<Log>,
    replaced: Mutex<Vec<Replaced>>,
    engine: Arc<Engine>,
    format: Option<Format>,
    ahead: usize,
    last_number: AtomicU64,
}

pub(crate) struct Log {
    pub(crate) name: OsString,
    path: PathBuf,
    present: Mutex<Arc<Shown>>,
}

/// A file of a log; another one gets another number.
pub(crate) struct Shown {
    pub(crate) window: Arc<Window>,
    number: u64,
    id: FileId,
    users: AtomicUsize,
}

struct Replaced {
    file: Arc<Shown>,
    since: Instant,
}

impl Shown {
    fn new(window: Window, number: u64) -> Result<Self> {
        Ok(Self {
            id: FileId::of(&window.metadata()?),
            window: Arc::new(window),
            number,
            users: AtomicUsize::new(0),
        })
    }

    pub(crate) fn open(&self) {
        self.users.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn close(&self) {
        self.users.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Replaced {
    /// Programs go over to the new log at different moments.
    fn may_be_needed(&self) -> bool {
        self.since.elapsed() < FAREWELL || self.file.users.load(Ordering::Relaxed) > 0
    }
}

impl Logs {
    pub(crate) fn new(
        sources: Vec<Source>,
        engine: Engine,
        format: Option<Format>,
        ahead: usize,
    ) -> Result<Self> {
        let mut logs = Self {
            list: Vec::with_capacity(sources.len()),
            replaced: Mutex::default(),
            engine: Arc::new(engine),
            format,
            ahead,
            last_number: AtomicU64::new(NUMBER_OF_FOLDER),
        };
        for source in sources {
            let path = source.path.clone();
            let window = logs.window(source).skip_old_records()?;
            logs.list.push(Log {
                name: path.file_name().unwrap_or_default().to_owned(),
                path,
                present: Mutex::new(logs.shown(window)?),
            });
        }
        Ok(logs)
    }

    fn window(&self, source: Source) -> Window {
        Window::new(source, self.format, Arc::clone(&self.engine), self.ahead)
    }

    fn shown(&self, window: Window) -> Result<Arc<Shown>> {
        let number = self.last_number.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(Arc::new(Shown::new(window, number)?))
    }

    /// Returns the number of the file that the path of the log leads to now.
    pub(crate) fn current(&self, log: &Log) -> Result<u64> {
        let metadata = fs::metadata(&log.path).map_err(Error::file(Action::Open, &log.path))?;
        let mut present = lock(&log.present);
        if present.id != FileId::of(&metadata) {
            let next = self.open_next(log, present.window.layout())?;
            let file = replace(&mut *present, self.shown(next)?);
            lock(&self.replaced).push(Replaced {
                file,
                since: Instant::now(),
            });
        }
        Ok(present.number)
    }

    fn open_next(&self, log: &Log, layout_before_rotation: Layout) -> Result<Window> {
        let mut source = Source::open(&log.path)?;
        refuse_archive(&source)?;
        if source.layout.format == Format::Plain {
            source.layout = layout_before_rotation;
        }
        Ok(self.window(source).into_live())
    }

    pub(crate) fn file(&self, number: u64) -> Option<Arc<Shown>> {
        let present = self.list.iter().map(|log| Arc::clone(&lock(&log.present)));
        let is_wanted = |file: &Arc<Shown>| file.number == number;
        present.into_iter().find(is_wanted).or_else(|| {
            let replaced = lock(&self.replaced);
            let mut files = replaced.iter().map(|old| Arc::clone(&old.file));
            files.find(is_wanted)
        })
    }

    /// Adds to the dictionary the secrets of everything written so far to all the logs.
    ///
    /// The errors are met again and reported by those who read the log.
    pub(crate) fn catch_up(&self) {
        for log in &self.list {
            let _ = self.current(log);
        }
        for file in self.followed() {
            let _ = file.window.visible_size();
        }
    }

    fn followed(&self) -> Vec<Arc<Shown>> {
        let present = self.list.iter().map(|log| Arc::clone(&lock(&log.present)));
        let mut files: Vec<_> = present.collect();
        let mut replaced = lock(&self.replaced);
        files.extend(replaced.iter().map(|old| Arc::clone(&old.file)));
        replaced.retain(Replaced::may_be_needed);
        files
    }
}

pub(crate) fn refuse_archive(source: &Source) -> Result<()> {
    if source.packing.is_none() {
        return Ok(());
    }
    let path = source.path.display();
    Err(Error::Invalid(tr!(
        "{path} – архів, його не можна читати з довільного місця; для архівів є stream і \
            clean",
        "{path} is an archive, it cannot be read from any place; for archives there are \
            stream and clean"
    )))
}

/// Keeps the dictionary up to date while nobody reads; ends when it is dropped.
pub(crate) struct Learner {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Learner {
    pub(crate) fn start(logs: Arc<Logs>) -> Self {
        let (stop, stopped) = channel();
        let thread = thread::spawn(move || {
            while stopped.recv_timeout(PAUSE) == Err(RecvTimeoutError::Timeout) {
                logs.catch_up();
            }
        });
        Self {
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for Learner {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Settings;
    use crate::log::prefix::Prefix;
    use crate::masking::mask::{Key, Mode};

    struct Place(PathBuf);

    impl Place {
        fn new(name: &str, text: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("olc-{name}-{}", std::process::id()));
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join("odoo.log"), text).unwrap();
            Self(folder)
        }

        fn path(&self) -> PathBuf {
            self.0.join("odoo.log")
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn logs(source: Source) -> Logs {
        let engine = Settings::default().engine(Mode::SameLength, &Key::random().unwrap());
        Logs::new(vec![source], engine.unwrap(), None, 0).unwrap()
    }

    #[test]
    fn an_empty_log_after_rotation_keeps_the_layout() {
        let place = Place::new("empty", "");
        let logs = logs(Source::open(&place.path()).unwrap());
        let layout = Layout {
            format: Format::Text,
            prefix: Prefix::Compose,
        };
        let window = logs.open_next(&logs.list[0], layout);
        assert_eq!(window.unwrap().layout(), layout);
    }

    #[test]
    fn records_written_during_the_first_pass_are_learned() {
        let record = |secret: &str| {
            format!("2026-12-22 16:05:02,100 27 INFO db odoo.x: password={secret}\n")
        };
        let place = Place::new("first-pass", &record("Before2025y"));
        let source = Source::open(&place.path()).unwrap();
        let text = record("Before2025y") + &record("During2025y");
        fs::write(place.path(), text).unwrap();
        fs::rename(place.path(), place.0.join("odoo.log.1")).unwrap();
        fs::write(place.path(), record("Rotated2025y")).unwrap();
        let logs = logs(source);
        logs.catch_up();
        for secret in ["During2025y", "Rotated2025y"] {
            assert!(logs.engine.knows(secret.as_bytes()), "{secret}");
        }
    }
}
