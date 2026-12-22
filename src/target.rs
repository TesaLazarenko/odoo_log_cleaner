//! Writing results safely.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process;

use crate::archive::Packing;
use crate::error::{Error, Result};
use crate::source::Source;

/// A result that appears under its name only when it is complete.
pub(crate) struct Target {
    path: PathBuf,
    draft: PathBuf,
    file: File,
    packing: Option<Packing>,
    is_empty: bool,
    is_done: bool,
}

impl Target {
    /// Starts writing a file that must not exist unless `force` is set.
    pub(crate) fn create(path: &Path, force: bool) -> Result<Self> {
        if !force && path.symlink_metadata().is_ok() {
            let path = path.display();
            return Err(Error::Invalid(format!(
                "{path} уже існує; щоб перезаписати, додайте --force"
            )));
        }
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
            packing: Packing::of_name(path),
            is_empty: true,
            is_done: false,
        })
    }

    /// Starts writing a replacement of the source itself.
    pub(crate) fn replace(source: &Source) -> Result<Self> {
        let path = fs::canonicalize(&source.path).map_err(Error::file("знайти", &source.path))?;
        let mut target = Self::create(&path, true)?;
        target.packing = source.packing;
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

    /// How the data must be compressed.
    pub(crate) fn packing(&self) -> Option<Packing> {
        self.packing
    }

    /// Appends data, already compressed if [`Target::packing`] requires it.
    pub(crate) fn write(&mut self, data: &[u8]) -> Result<()> {
        self.is_empty &= data.is_empty();
        self.file
            .write_all(data)
            .map_err(Error::file("записати", &self.draft))
    }

    /// Gives the file its name.
    pub(crate) fn finish(mut self, replaced: Option<&Source>) -> Result<()> {
        if self.is_empty
            && let Some(packing) = self.packing
        {
            let nothing = packing.pack(&[]);
            self.write(&nothing.map_err(Error::file("стиснути", &self.path))?)?;
        }
        self.file
            .sync_all()
            .map_err(Error::file("записати", &self.draft))?;
        if let Some(source) = replaced {
            source.check_unchanged()?;
        }
        fs::rename(&self.draft, &self.path).map_err(Error::file("створити", &self.path))?;
        self.is_done = true;
        Ok(())
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        if !self.is_done {
            // Nothing can be done if the draft is already gone.
            let _ = fs::remove_file(&self.draft);
        }
    }
}

/// Tells whether both paths lead to the same file.
pub(crate) fn is_same_file(first: &Path, second: &Path) -> bool {
    match (fs::metadata(first), fs::metadata(second)) {
        (Ok(first), Ok(second)) => (first.dev(), first.ino()) == (second.dev(), second.ino()),
        _ => false,
    }
}
