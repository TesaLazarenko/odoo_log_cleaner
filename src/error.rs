//! Errors reported to the user.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::language::tr;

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
    fn failure(self, path: &Path, source: &io::Error) -> String {
        let path = path.display();
        match self {
            Self::Read => tr!("cannot read {path}: {source}", path, source),
            Self::Create => tr!("cannot create {path}: {source}", path, source),
            Self::Find => tr!("cannot find {path}: {source}", path, source),
            Self::Examine => tr!("cannot examine {path}: {source}", path, source),
            Self::KeepOwner => tr!("cannot keep the owner of {path}: {source}", path, source),
            Self::KeepPermissions => tr!(
                "cannot keep the permissions of {path}: {source}",
                path,
                source
            ),
            Self::Write => tr!("cannot write {path}: {source}", path, source),
            Self::Compress => tr!("cannot compress {path}: {source}", path, source),
            Self::Open => tr!("cannot open {path}: {source}", path, source),
            Self::Run => tr!("cannot run {path}: {source}", path, source),
            Self::MakeKeyFrom => tr!("cannot make a key from {path}: {source}", path, source),
            Self::ReadKey => tr!("cannot read the key {path}: {source}", path, source),
            Self::CreateKey => tr!("cannot create the key {path}: {source}", path, source),
            Self::Mount => tr!("cannot mount {path}: {source}", path, source),
            Self::WatchSignals => tr!("cannot watch the signals of {path}: {source}", path, source),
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
            } => out.write_str(&action.failure(path, source)),
            Self::Output(source) => {
                out.write_str(&tr!("cannot print the result: {source}", source))
            }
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
