//! `olc unmount`: removes a virtual log.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Args, ValueHint};

use crate::bytes::Bytes;
use crate::error::{Action, Error, Result};
use crate::help;
use crate::language::{pick, tr};

pub(super) const SUBTYPE: &str = "olc";

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        value_name = pick("ПАПКА", "FOLDER"),
        value_hint = ValueHint::DirPath,
        help_heading = help::arguments(),
        help = pick("Папка, яку вказано в mount", "The folder given to mount")
    )]
    folder: PathBuf,
}

pub(super) fn no_helper() -> Error {
    Error::Invalid(
        pick(
            "не знайдено fusermount3; встановіть пакет fuse3",
            "fusermount3 is not found; install the package fuse3",
        )
        .to_owned(),
    )
}

pub(crate) fn run(options: &Options) -> Result<()> {
    let folder = real_path(&options.folder);
    if mounted_type(&folder)? != Some(format!("fuse.{SUBTYPE}")) {
        return Err(Error::Invalid(tr!(
            "у {} немає лога, змонтованого командою olc mount",
            "{} has no log mounted by olc mount",
            options.folder.display()
        )));
    }
    unmount_with_helper(&folder, &options.folder)
}

/// Unmounts with the program from FUSE: an ordinary user has no other way.
fn unmount_with_helper(folder: &Path, shown: &Path) -> Result<()> {
    for program in ["fusermount3", "fusermount"] {
        let command = Command::new(program)
            .env("LC_ALL", "C")
            .args(["-u", "--"])
            .arg(folder)
            .output();
        match command {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(Error::file(Action::Run, program.as_ref())(error)),
            Ok(result) if result.status.success() => return Ok(()),
            Ok(result) => return Err(refusal(shown, &result.stderr)),
        }
    }
    Err(no_helper())
}

fn refusal(folder: &Path, message: &[u8]) -> Error {
    let (folder, message) = (folder.display(), String::from_utf8_lossy(message));
    Error::Invalid(if message.contains("resource busy") {
        tr!(
            "{folder} ще використовується: закрийте програми, які читають лог, і повторіть",
            "{folder} is still in use: close the programs that read the log and try again"
        )
    } else {
        tr!(
            "не вдалося відмонтувати {folder}: {}",
            "cannot unmount {folder}: {}",
            message.trim()
        )
    })
}

fn real_path(path: &Path) -> PathBuf {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let by_parent = || {
        let parent = fs::canonicalize(parent.unwrap_or_else(|| Path::new("."))).ok()?;
        Some(parent.join(path.file_name()?))
    };
    let resolved = fs::canonicalize(path).ok().or_else(by_parent);
    resolved.unwrap_or_else(|| path.to_owned())
}

pub(super) fn mounted_type(folder: &Path) -> Result<Option<String>> {
    let list = Path::new("/proc/self/mounts");
    let mounts = fs::read(list).map_err(Error::file(Action::Read, list))?;
    Ok(topmost_mount(&mounts, &real_path(folder)))
}

fn topmost_mount(mounts: &[u8], folder: &Path) -> Option<String> {
    mounts.split(|&byte| byte == b'\n').rev().find_map(|line| {
        let mut words = line.split(|&byte| byte == b' ').skip(1);
        let target = PathBuf::from(OsString::from_vec(unescape(words.next()?)));
        let kind = String::from_utf8_lossy(words.next()?);
        (target == folder).then(|| kind.into_owned())
    })
}

/// Decodes `\040` and other codes that the kernel writes instead of spaces.
fn unescape(text: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(text.len());
    let mut index = 0;
    while index < text.len() {
        let code = std::str::from_utf8(text.cut(index + 1, index + 4)).ok();
        let code = code.filter(|code| text.at(index) == b'\\' && code.len() == 3);
        if let Some(byte) = code.and_then(|code| u8::from_str_radix(code, 8).ok()) {
            result.push(byte);
            index += 4;
        } else {
            result.push(text.at(index));
            index += 1;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_are_found_by_their_path() {
        let mounts = b"/dev/sda / ext4 rw 0 0\n\
            /logs/odoo\\040log /mnt/my\\040view fuse.olc ro 0 0\n\
            tmpfs /mnt/x tmpfs rw 0 0\nhost:/ /mnt/x fuse.sshfs rw 0 0\n";
        for (folder, expected) in [
            ("/mnt/my view", Some("fuse.olc")),
            ("/mnt/x", Some("fuse.sshfs")),
            ("/", Some("ext4")),
            ("/mnt", None),
        ] {
            let found = topmost_mount(mounts, Path::new(folder));
            assert_eq!(found.as_deref(), expected, "{folder}");
        }
    }
}
