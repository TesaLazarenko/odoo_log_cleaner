//! Writing results safely.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::error::{Action, Error, Result};
use crate::language::tr;
use crate::reading::archive::Packing;
use crate::reading::source::{FileId, Source};
use crate::writing::draft::Draft;

pub(crate) struct Target<'a> {
    path: PathBuf,
    draft: Draft,
    packing: Option<Packing>,
    replaced: Option<&'a Source>,
    is_empty: bool,
}

impl<'a> Target<'a> {
    pub(crate) fn create(path: &Path, force: bool) -> Result<Self> {
        let packing = Packing::of_name(path);
        let path = replaceable(path, force)?;
        let draft = Draft::beside(&path).map_err(Error::file(Action::Create, &path))?;
        Ok(Self {
            path,
            draft,
            packing,
            replaced: None,
            is_empty: true,
        })
    }

    pub(crate) fn replace(source: &'a Source) -> Result<Self> {
        let path =
            fs::canonicalize(&source.path).map_err(Error::file(Action::Find, &source.path))?;
        let mut target = Self::create(&path, true)?;
        target.packing = source.packing;
        target.replaced = Some(source);
        let original = source.metadata();
        let (uid, gid) = (original.uid(), original.gid());
        let file = &target.draft.file;
        let own = file
            .metadata()
            .map_err(Error::file(Action::Examine, &path))?;
        if (own.uid(), own.gid()) != (uid, gid) {
            std::os::unix::fs::fchown(file, Some(uid), Some(gid))
                .map_err(Error::file(Action::KeepOwner, &path))?;
        }
        let mode = fs::Permissions::from_mode(original.mode() & 0o7777);
        file.set_permissions(mode)
            .map_err(Error::file(Action::KeepPermissions, &path))?;
        Ok(target)
    }

    pub(crate) fn packing(&self) -> Option<Packing> {
        self.packing
    }

    /// Appends data that is already packed with [`Target::packing`].
    pub(crate) fn write(&mut self, data: &[u8]) -> Result<()> {
        self.is_empty &= data.is_empty();
        let file = &mut self.draft.file;
        file.write_all(data)
            .map_err(Error::file(Action::Write, &self.path))
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        if self.is_empty
            && let Some(packing) = self.packing
        {
            let nothing = packing.pack(&[]);
            self.write(&nothing.map_err(Error::file(Action::Compress, &self.path))?)?;
        }
        let file = &self.draft.file;
        file.sync_all()
            .map_err(Error::file(Action::Write, &self.path))?;
        if let Some(source) = self.replaced {
            source.check_unchanged()?;
        }
        self.draft
            .replace(&self.path)
            .map_err(Error::file(Action::Create, &self.path))
    }
}

/// Returns the ordinary file that may be replaced: the path itself or the target of the link.
pub(crate) fn replaceable(path: &Path, force: bool) -> Result<PathBuf> {
    if path.symlink_metadata().is_err() {
        return Ok(path.to_owned());
    }
    let shown = path.display();
    let file = fs::canonicalize(path).map_err(Error::file(Action::Find, path))?;
    let is_ordinary = file.metadata().is_ok_and(|data| data.is_file());
    if !is_ordinary {
        return Err(Error::Invalid(tr!(
            "{shown} – не звичайний файл; для каналу чи пристрою є stream",
            "{shown} is not a regular file; for a pipe or a device there is stream"
        )));
    }
    if !force {
        return Err(Error::Invalid(tr!(
            "{shown} уже існує; щоб перезаписати, додайте --force",
            "{shown} already exists; to overwrite it, add --force"
        )));
    }
    Ok(file)
}

/// Tells whether both paths lead to one file, which may not exist yet.
pub(crate) fn is_same_file(first: &Path, second: &Path) -> bool {
    match (fs::metadata(first), fs::metadata(second)) {
        (Ok(first), Ok(second)) => FileId::of(&first) == FileId::of(&second),
        (Err(_), Err(_)) => new_file(first).is_some_and(|path| Some(path) == new_file(second)),
        _ => false,
    }
}

fn new_file(path: &Path) -> Option<PathBuf> {
    let folder = path.parent()?;
    let is_current = folder.as_os_str().is_empty();
    let folder = if is_current { Path::new(".") } else { folder };
    Some(fs::canonicalize(folder).ok()?.join(path.file_name()?))
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::process;

    use super::*;

    #[test]
    fn a_log_that_has_grown_is_not_replaced() {
        let folder = std::env::temp_dir().join(format!("olc-target-{}", process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("odoo.log");
        fs::write(&path, "one\n").unwrap();
        let source = Source::open(&path).unwrap();
        let mut target = Target::replace(&source).unwrap();
        target.write(b"clean").unwrap();
        let mut log = OpenOptions::new().append(true).open(&path).unwrap();
        log.write_all(b"two\n").unwrap();
        let result = target.finish();
        let (text, files) = (fs::read(&path).unwrap(), fs::read_dir(&folder).unwrap());
        let count = files.count();
        fs::remove_dir_all(&folder).unwrap();
        assert!(result.is_err());
        assert_eq!((text.as_slice(), count), (&b"one\ntwo\n"[..], 1));
    }
}
