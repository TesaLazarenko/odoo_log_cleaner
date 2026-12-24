//! Files that disappear unless they are finished.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::{process, thread};

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use signal_hook::low_level::emulate_default_handler;

const MOST_NAMES: u32 = 100;

static UNFINISHED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

pub(crate) struct Draft {
    pub(crate) file: File,
    path: PathBuf,
}

impl Draft {
    /// Creates a hidden file next to the path; only its owner can read it.
    pub(crate) fn beside(path: &Path) -> io::Result<Self> {
        let name = path.file_name().ok_or(ErrorKind::InvalidFilename)?;
        let name = name.to_string_lossy();
        let mut unfinished = unfinished();
        for number in 0..MOST_NAMES {
            let draft = format!(".{name}.olc-{}-{number}", process::id());
            let draft = path.with_file_name(draft);
            let mut options = OpenOptions::new();
            match options
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&draft)
            {
                Ok(file) => {
                    unfinished.push(draft.clone());
                    return Ok(Self { file, path: draft });
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(ErrorKind::AlreadyExists.into())
    }

    /// Gives the file its final name; replaces the file that has this name.
    pub(crate) fn replace(self, path: &Path) -> io::Result<()> {
        let mut unfinished = unfinished();
        fs::rename(&self.path, path)?;
        unfinished.retain(|draft| *draft != self.path);
        Ok(())
    }

    /// Gives the file its final name unless some file already has it.
    pub(crate) fn publish(&self, path: &Path) -> io::Result<()> {
        fs::hard_link(&self.path, path)
    }
}

impl Drop for Draft {
    fn drop(&mut self) {
        let mut unfinished = unfinished();
        if let Some(index) = unfinished.iter().position(|draft| *draft == self.path) {
            unfinished.swap_remove(index);
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn unfinished() -> MutexGuard<'static, Vec<PathBuf>> {
    UNFINISHED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Removes the drafts also when the program is interrupted.
///
/// Leaves alone the signals that the program was told to ignore, for example by `nohup`.
pub(crate) fn remove_on_signals() {
    let wanted = [SIGHUP, SIGINT, SIGTERM];
    let ignored = ignored_signals();
    let is_wanted = |signal: &i32| ignored >> (signal - 1) & 1 == 0;
    let Ok(mut signals) = Signals::new(wanted.into_iter().filter(is_wanted)) else {
        return;
    };
    thread::spawn(move || {
        if let Some(signal) = signals.forever().next() {
            let drafts = unfinished();
            for draft in drafts.iter() {
                let _ = fs::remove_file(draft);
            }
            let _ = emulate_default_handler(signal);
            process::exit(128 + signal);
        }
    });
}

/// Returns the mask of the ignored signals; the first bit is for the signal 1.
fn ignored_signals() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mask = status.lines().find_map(|line| line.strip_prefix("SigIgn:"));
    mask.and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .unwrap_or(0)
}
