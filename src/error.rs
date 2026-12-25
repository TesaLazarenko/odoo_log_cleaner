//! Errors reported to the user.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::language::{pick, tr};

/// What the program was doing with a file when it failed.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Action {
    Read,
    Create,
    Find,
    Examine,
    KeepOwner,
    KeepPermissions,
    Write,
    Compress,
    Open,
    Run,
    MakeKeyFrom,
    ReadKey,
    CreateKey,
    Mount,
    WatchSignals,
}

impl Action {
    fn title(self) -> &'static str {
        match self {
            Self::Read => pick("прочитати", "read"),
            Self::Create => pick("створити", "create"),
            Self::Find => pick("знайти", "find"),
            Self::Examine => pick("перевірити", "examine"),
            Self::KeepOwner => pick("зберегти власника файлу", "keep the owner of"),
            Self::KeepPermissions => pick("зберегти права", "keep the permissions of"),
            Self::Write => pick("записати", "write"),
            Self::Compress => pick("стиснути", "compress"),
            Self::Open => pick("відкрити", "open"),
            Self::Run => pick("запустити", "run"),
            Self::MakeKeyFrom => pick("створити ключ із", "make a key from"),
            Self::ReadKey => pick("прочитати ключ", "read the key"),
            Self::CreateKey => pick("створити ключ", "create the key"),
            Self::Mount => pick("змонтувати", "mount"),
            Self::WatchSignals => pick("стежити за сигналами", "watch the signals of"),
        }
    }
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub(crate) enum Error {
    File {
        action: Action,
        path: PathBuf,
        source: io::Error,
    },
    Output(io::Error),
    Invalid(String),
    Reported,
}

impl Error {
    pub(crate) fn file(action: Action, path: &Path) -> impl FnOnce(io::Error) -> Self {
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
                let (action, path) = (action.title(), path.display());
                let text = tr!(
                    "не вдалося {action} {path}: {source}",
                    "cannot {action} {path}: {source}"
                );
                out.write_str(&text)
            }
            Self::Output(source) => out.write_str(&tr!(
                "не вдалося вивести результат: {source}",
                "cannot print the result: {source}"
            )),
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
