//! Errors reported to the user.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// Result of an operation that can fail with [`Error`].
pub(crate) type Result<T> = std::result::Result<T, Error>;

/// A failure that stops the command.
#[derive(Debug)]
pub(crate) enum Error {
    /// An operation on a file failed.
    File {
        /// What was being done.
        action: &'static str,
        /// The file.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
    /// Writing the report failed.
    Output(io::Error),
    /// The input or the settings are wrong.
    Invalid(String),
    /// Another process has already told the user about it.
    Reported,
}

impl Error {
    /// Builds a converter that adds the action and the path to an I/O error.
    pub(crate) fn file(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Self {
        let path = path.to_owned();
        move |source| Self::File {
            action,
            path,
            source,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File {
                action,
                path,
                source,
            } => {
                write!(out, "не вдалося {action} {}: {source}", path.display())
            }
            Self::Output(source) => write!(out, "не вдалося вивести результат: {source}"),
            Self::Invalid(text) => out.write_str(text),
            Self::Reported => Ok(()),
        }
    }
}

impl From<io::Error> for Error {
    fn from(source: io::Error) -> Self {
        Self::Output(source)
    }
}
