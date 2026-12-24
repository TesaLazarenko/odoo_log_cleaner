//! Writing results safely.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process;

use crate::archive::Packing;
use crate::error::{Error, Result};
use crate::source::{FileId, Source};

pub(crate) struct Target<'a> {
    path: PathBuf,
    draft: PathBuf,
    file: File,
    packing: Option<Packing>,
    replaced: Option<&'a Source>,
    is_empty: bool,
    is_done: bool,
}

impl<'a> Target<'a> {
    pub(crate) fn create(path: &Path, force: bool) -> Result<Self> {
        let packing = Packing::of_name(path);
        let path = &replaceable(path, force)?;
        let name = path
            .file_name()
            .ok_or_else(|| Error::Invalid(format!("{} – не ім'я файлу", path.display())))?;
        let draft = format!(".{}.olc-{}", name.to_string_lossy(), process::id());
        let draft = path.with_file_name(draft);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&draft)
            .map_err(Error::file("створити", &draft))?;
        Ok(Self {
            path: path.to_owned(),
            draft,
            file,
            packing,
            replaced: None,
            is_empty: true,
            is_done: false,
        })
    }

    pub(crate) fn replace(source: &'a Source) -> Result<Self> {
        let path = fs::canonicalize(&source.path).map_err(Error::file("знайти", &source.path))?;
        let mut target = Self::create(&path, true)?;
        target.packing = source.packing;
        target.replaced = Some(source);
        let original = source.metadata();
        let (uid, gid) = (original.uid(), original.gid());
        let own = target
            .file
            .metadata()
            .map_err(Error::file("перевірити", &target.draft))?;
        if (own.uid(), own.gid()) != (uid, gid) {
            std::os::unix::fs::fchown(&target.file, Some(uid), Some(gid))
                .map_err(Error::file("зберегти власника файлу", &path))?;
        }
        let mode = fs::Permissions::from_mode(original.mode() & 0o7777);
        target
            .file
            .set_permissions(mode)
            .map_err(Error::file("зберегти права", &path))?;
        Ok(target)
    }

    pub(crate) fn packing(&self) -> Option<Packing> {
        self.packing
    }

    /// Appends data that is already packed with [`Target::packing`].
    pub(crate) fn write(&mut self, data: &[u8]) -> Result<()> {
        self.is_empty &= data.is_empty();
        self.file
            .write_all(data)
            .map_err(Error::file("записати", &self.draft))
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        if self.is_empty
            && let Some(packing) = self.packing
        {
            let nothing = packing.pack(&[]);
            self.write(&nothing.map_err(Error::file("стиснути", &self.path))?)?;
        }
        self.file
            .sync_all()
            .map_err(Error::file("записати", &self.draft))?;
        if let Some(source) = self.replaced {
            source.check_unchanged()?;
        }
        fs::rename(&self.draft, &self.path).map_err(Error::file("створити", &self.path))?;
        self.is_done = true;
        Ok(())
    }
}

/// Returns the ordinary file that may be replaced: the path itself or the target of the link.
fn replaceable(path: &Path, force: bool) -> Result<PathBuf> {
    if path.symlink_metadata().is_err() {
        return Ok(path.to_owned());
    }
    let shown = path.display();
    let file = fs::canonicalize(path).map_err(Error::file("знайти", path))?;
    let is_ordinary = file.metadata().is_ok_and(|data| data.is_file());
    if !is_ordinary {
        return Err(Error::Invalid(format!(
            "{shown} – не звичайний файл; для каналу чи пристрою є stream"
        )));
    }
    if !force {
        return Err(Error::Invalid(format!(
            "{shown} уже існує; щоб перезаписати, додайте --force"
        )));
    }
    Ok(file)
}

impl Drop for Target<'_> {
    fn drop(&mut self) {
        if !self.is_done {
            let _ = fs::remove_file(&self.draft);
        }
    }
}

pub(crate) fn is_same_file(first: &Path, second: &Path) -> bool {
    match (fs::metadata(first), fs::metadata(second)) {
        (Ok(first), Ok(second)) => FileId::of(&first) == FileId::of(&second),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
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
