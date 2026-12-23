//! Errors reported to the user.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub(crate) enum Error {
    File {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    Output(io::Error),
    Invalid(String),
    Reported,
}

impl Error {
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
