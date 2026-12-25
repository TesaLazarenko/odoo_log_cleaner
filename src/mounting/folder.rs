//! The virtual directory with masked logs, as the kernel sees it through FUSE.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use fuser::{
    Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, InitFlags,
    KernelConfig, LockOwner, OpenAccMode, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, Request, SessionACL,
};

use crate::error::{Action, Error, Result};
use crate::language::tr;
use crate::mounting::logs::{Learner, Log, Logs, Shown};

const NO_CACHING: Duration = Duration::ZERO;

type Answer<T> = std::result::Result<T, Errno>;

pub(crate) struct Folder {
    logs: Arc<Logs>,
    _learner: Learner,
    access: Access,
    prints_errors: bool,
    owner: (u32, u32),
    born: SystemTime,
}

/// Who may read the masked logs.
#[derive(Clone, Copy)]
pub(crate) enum Access {
    Owner,
    Everyone,
}

impl Access {
    pub(crate) fn session(self) -> SessionACL {
        match self {
            Self::Owner => SessionACL::Owner,
            Self::Everyone => SessionACL::All,
        }
    }

    fn of_folder(self) -> u16 {
        match self {
            Self::Owner => 0o500,
            Self::Everyone => 0o555,
        }
    }

    fn of_file(self) -> u16 {
        match self {
            Self::Owner => 0o400,
            Self::Everyone => 0o444,
        }
    }
}

impl Folder {
    pub(crate) fn new(logs: Logs, access: Access, prints_errors: bool) -> Result<Self> {
        let logs = Arc::new(logs);
        Ok(Self {
            _learner: Learner::start(Arc::clone(&logs)),
            logs,
            access,
            prints_errors,
            owner: process_owner()?,
            born: SystemTime::now(),
        })
    }

    /// Finds the file once the secrets of all logs are known.
    fn shown(&self, number: INodeNo) -> Answer<Arc<Shown>> {
        self.logs.catch_up();
        self.logs.file(number.0).ok_or(Errno::ESTALE)
    }

    fn file(&self, number: INodeNo) -> Answer<FileAttr> {
        let window = &self.shown(number)?.window;
        let size = window.visible_size().map_err(|error| self.report(error))?;
        let metadata = window.metadata().map_err(|error| self.report(error))?;
        Ok(FileAttr {
            size,
            blocks: size.div_ceil(512),
            kind: FileType::RegularFile,
            perm: self.access.of_file(),
            nlink: 1,
            ..self.attributes(number, metadata.modified().unwrap_or(self.born))
        })
    }

    fn attributes(&self, number: INodeNo, time: SystemTime) -> FileAttr {
        FileAttr {
            ino: number,
            size: 0,
            blocks: 0,
            atime: time,
            mtime: time,
            ctime: time,
            crtime: time,
            kind: FileType::Directory,
            perm: self.access.of_folder(),
            nlink: 2,
            uid: self.owner.0,
            gid: self.owner.1,
            rdev: 0,
            blksize: 128 << 10,
            flags: 0,
        }
    }

    fn report(&self, error: Error) -> Errno {
        let is_missing = matches!(&error, Error::File { source, .. }
            if source.kind() == io::ErrorKind::NotFound);
        if self.prints_errors && !is_missing {
            eprintln!("{}", tr!("Помилка: {error}", "Error: {error}"));
        }
        match error {
            Error::File { source, .. } => source.into(),
            _ => Errno::EIO,
        }
    }

    fn find(&self, parent: INodeNo, name: &OsStr) -> Answer<FileAttr> {
        let is_wanted = |log: &&Log| parent == INodeNo::ROOT && log.name == name;
        let log = self.logs.list.iter().find(is_wanted).ok_or(Errno::ENOENT)?;
        let number = self.logs.current(log).map_err(|error| self.report(error))?;
        self.file(INodeNo(number))
    }
}

fn process_owner() -> Result<(u32, u32)> {
    let path = Path::new("/proc/self");
    let own = fs::metadata(path).map_err(Error::file(Action::Examine, path))?;
    Ok((own.uid(), own.gid()))
}

/// An old kernel does not offer it; most programs manage without it.
fn allow_memory_mapping(config: &mut KernelConfig) {
    for wanted in [
        InitFlags::FUSE_DIRECT_IO_ALLOW_MMAP,
        InitFlags::FUSE_AUTO_INVAL_DATA,
    ] {
        let _ = config.add_capabilities(wanted);
    }
}

impl Filesystem for Folder {
    fn init(&mut self, _request: &Request, config: &mut KernelConfig) -> io::Result<()> {
        allow_memory_mapping(config);
        Ok(())
    }

    fn lookup(&self, _request: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        match self.find(parent, name) {
            Ok(file) => reply.entry(&NO_CACHING, &file, Generation(0)),
            Err(error) => reply.error(error),
        }
    }

    fn getattr(
        &self,
        _request: &Request,
        number: INodeNo,
        _handle: Option<FileHandle>,
        reply: ReplyAttr,
    ) {
        let found = if number == INodeNo::ROOT {
            Ok(self.attributes(number, self.born))
        } else {
            self.file(number)
        };
        match found {
            Ok(file) => reply.attr(&NO_CACHING, &file),
            Err(error) => reply.error(error),
        }
    }

    fn open(
        &self,
        _request: &Request,
        number: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        if flags.acc_mode() != OpenAccMode::O_RDONLY {
            return reply.error(Errno::EROFS);
        }
        let Some(file) = self.logs.file(number.0) else {
            return reply.error(Errno::ESTALE);
        };
        file.open();
        reply.opened(FileHandle(0), FopenFlags::FOPEN_DIRECT_IO);
    }

    fn read(
        &self,
        _request: &Request,
        number: INodeNo,
        _handle: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let text = self.shown(number).and_then(|file| {
            let text = file.window.read(offset, size as usize);
            text.map_err(|error| self.report(error))
        });
        match text {
            Ok(text) => reply.data(&text),
            Err(error) => reply.error(error),
        }
    }

    fn release(
        &self,
        _request: &Request,
        number: INodeNo,
        _handle: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        if let Some(file) = self.logs.file(number.0) {
            file.close();
        }
        reply.ok();
    }

    fn readdir(
        &self,
        _request: &Request,
        number: INodeNo,
        _handle: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        if number != INodeNo::ROOT {
            return reply.error(Errno::ENOTDIR);
        }
        let dots = [".", ".."].map(|name| (number.0, FileType::Directory, OsStr::new(name)));
        let logs = self.logs.list.iter().filter_map(|log| {
            let number = self.logs.current(log).ok()?;
            Some((number, FileType::RegularFile, log.name.as_os_str()))
        });
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let entries = dots.into_iter().chain(logs).zip(1..).skip(start);
        for ((number, kind, name), next) in entries {
            if reply.add(INodeNo(number), next, kind, name) {
                break;
            }
        }
        reply.ok();
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Instant;

    use fuser::{Config, Session};

    use super::*;
    use crate::bytes::Bytes;
    use crate::config::Settings;
    use crate::masking::mask::{Key, Mode};
    use crate::reading::archive::Packing;
    use crate::reading::feed::{FAREWELL, SILENCE};
    use crate::reading::source::Source;

    const LOOKUP: u32 = 1;
    const GETATTR: u32 = 3;
    const OPEN: u32 = 14;
    const READ: u32 = 15;
    const RELEASE: u32 = 18;
    const INIT: u32 = 26;
    const READDIR: u32 = 28;
    const DESTROY: u32 = 38;
    const RECORD: &str = "2026-12-22 16:05:02,100 27 INFO db odoo.x: password=hunter2\n";
    const MASKED: &str = "2026-12-22 16:05:02,100 27 INFO db odoo.x: password=*******\n";
    const NEW: &str = "Newpass2025y";
    const LEARNING: Duration = Duration::from_millis(400);

    struct Kernel {
        socket: UnixDatagram,
        requests: u64,
        user: u32,
    }

    impl Kernel {
        fn ask(
            &mut self,
            operation: u32,
            node: u64,
            body: &[u8],
        ) -> std::result::Result<Vec<u8>, i32> {
            self.requests += 1;
            let length = u32::try_from(40 + body.len()).unwrap();
            let mut request = [length, operation].map(u32::to_ne_bytes).concat();
            request.extend([self.requests, node].map(u64::to_ne_bytes).concat());
            request.extend([self.user, 0, 0, 0].map(u32::to_ne_bytes).concat());
            request.extend(body);
            self.socket.send(&request).unwrap();
            let mut answer = vec![0; 200_000];
            let length = self.socket.recv(&mut answer).unwrap();
            answer.truncate(length);
            assert_eq!(number(&answer, 8), self.requests);
            let error = i32::from_ne_bytes(answer[4..8].try_into().unwrap());
            if error == 0 {
                Ok(answer.split_off(16))
            } else {
                Err(-error)
            }
        }

        fn lookup(&mut self, name: &str) -> std::result::Result<(u64, u64), i32> {
            let answer = self.ask(LOOKUP, 1, format!("{name}\0").as_bytes())?;
            Ok((number(&answer, 0), number(&answer, 48)))
        }

        fn size(&mut self, node: u64) -> std::result::Result<u64, i32> {
            Ok(number(&self.ask(GETATTR, node, &[0; 16])?, 24))
        }

        fn read(&mut self, node: u64, offset: u64, size: u32) -> std::result::Result<String, i32> {
            let answer = self.ask(READ, node, &read_body(offset, size))?;
            Ok(String::from_utf8(answer).unwrap())
        }

        fn wait_for_size(&mut self, node: u64, size: usize) {
            for _ in 0..500 {
                if self.size(node).unwrap() == size as u64 {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("the size is not {size}");
        }
    }

    fn read_body(offset: u64, size: u32) -> Vec<u8> {
        let mut body = [0, offset, u64::from(size), 0, 0]
            .map(u64::to_ne_bytes)
            .concat();
        body.truncate(40);
        body
    }

    fn number(text: &[u8], start: usize) -> u64 {
        u64::from_ne_bytes(text.cut(start, start + 8).try_into().unwrap())
    }

    fn record(text: &str) -> String {
        format!("2026-12-22 16:05:02,100 27 INFO db odoo.x: {text}\n")
    }

    fn append(path: &Path, text: &str) {
        let mut file = OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    struct Place(PathBuf);

    impl Place {
        fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("olc-{name}-{}", std::process::id()));
            fs::create_dir_all(&folder).unwrap();
            Self(folder)
        }

        fn folder(&self, names: &[&str], access: Access) -> Folder {
            let sources = names.iter().map(|name| Source::open(&self.0.join(name)));
            let settings = Settings::load(None, None).unwrap();
            let engine = settings.engine(Mode::SameLength, &Key::random().unwrap());
            let sources = sources.map(|source| source.unwrap()).collect();
            let logs = Logs::new(sources, engine.unwrap(), None, 2).unwrap();
            Folder::new(logs, access, false).unwrap()
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn with_folder(name: &str, text: &str, check: impl FnOnce(&mut Kernel, &PathBuf)) {
        let place = Place::new(name);
        let path = place.0.join("odoo.log");
        fs::write(&path, text).unwrap();
        let folder = place.folder(&["odoo.log"], Access::Owner);
        serve(folder, |kernel| check(kernel, &path));
    }

    fn serve(folder: Folder, check: impl FnOnce(&mut Kernel)) {
        let (kernel, device) = UnixDatagram::pair().unwrap();
        let server = thread::spawn(move || {
            let (config, access) = (Config::default(), folder.access.session());
            let session = Session::from_fd(folder, device.into(), access, config);
            session.unwrap().run().unwrap();
        });
        let mut kernel = Kernel {
            socket: kernel,
            requests: 0,
            user: fs::metadata("/proc/self").unwrap().uid(),
        };
        let limit = Some(Duration::from_secs(20));
        kernel.socket.set_read_timeout(limit).unwrap();
        let version = [7_u32, 40, 128 << 10, u32::MAX]
            .map(u32::to_ne_bytes)
            .concat();
        kernel
            .ask(INIT, 0, &[version, vec![0; 48]].concat())
            .unwrap();
        check(&mut kernel);
        kernel.ask(DESTROY, 0, &[]).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn the_kernel_sees_a_masked_file() {
        with_folder("masked", &RECORD.repeat(3), |kernel, _| {
            let (node, _) = kernel.lookup("odoo.log").unwrap();
            assert_eq!(kernel.lookup("other.log"), Err(2));
            kernel.wait_for_size(node, RECORD.len() * 3);
            kernel.ask(OPEN, node, &[0; 8]).unwrap();
            assert_eq!(kernel.read(node, 0, 131_072).unwrap(), MASKED.repeat(3));
            let place = RECORD.len() as u64 + 50;
            assert_eq!(kernel.read(node, place, 5).unwrap(), MASKED[50..55]);
            assert_eq!(kernel.read(node, 1 << 40, 5).unwrap(), "");
            kernel.ask(RELEASE, node, &[0; 24]).unwrap();
        });
    }

    #[test]
    fn a_file_cannot_be_opened_for_writing() {
        with_folder("locked", RECORD, |kernel, _| {
            let (node, _) = kernel.lookup("odoo.log").unwrap();
            let flags = [1_u32, 0].map(u32::to_ne_bytes).concat();
            assert_eq!(kernel.ask(OPEN, node, &flags), Err(30));
        });
    }

    #[test]
    fn the_kernel_is_told_to_keep_nothing() {
        with_folder("no-caching", RECORD, |kernel, _| {
            let entry = kernel.ask(LOOKUP, 1, b"odoo.log\0").unwrap();
            assert_eq!(entry[16..40], [0; 24]);
            let node = number(&entry, 0);
            let attributes = kernel.ask(GETATTR, node, &[0; 16]).unwrap();
            assert_eq!(attributes[..12], [0; 12]);
            let opened = kernel.ask(OPEN, node, &[0; 8]).unwrap();
            let flags = u32::from_ne_bytes(opened[8..12].try_into().unwrap());
            assert!(FopenFlags::from_bits_retain(flags).contains(FopenFlags::FOPEN_DIRECT_IO));
        });
    }

    #[test]
    fn other_users_see_nothing() {
        with_folder("others", RECORD, |kernel, _| {
            kernel.user += 1;
            assert_eq!(kernel.lookup("odoo.log"), Err(13));
            kernel.user -= 1;
            assert!(kernel.lookup("odoo.log").is_ok());
        });
    }

    #[test]
    fn the_directory_lists_the_logs() {
        with_folder("list", RECORD, |kernel, _| {
            let list = kernel.ask(READDIR, 1, &read_body(0, 4096)).unwrap();
            let text = String::from_utf8_lossy(&list);
            assert!(text.contains("odoo.log"), "{text:?}");
            assert_eq!(list.len(), 32 + 32 + 32);
            let rest = kernel.ask(READDIR, 1, &read_body(3, 4096)).unwrap();
            assert_eq!(rest.len(), 0);
        });
    }

    #[test]
    fn a_missing_log_is_not_listed() {
        with_folder("missing", RECORD, |kernel, path| {
            fs::remove_file(path).unwrap();
            assert_eq!(kernel.lookup("odoo.log"), Err(2));
            let list = kernel.ask(READDIR, 1, &read_body(0, 4096)).unwrap();
            assert_eq!(list.len(), 32 + 32);
        });
    }

    #[test]
    fn a_rotated_log_becomes_another_file() {
        with_folder("rotated", RECORD, |kernel, path| {
            let (old, _) = kernel.lookup("odoo.log").unwrap();
            fs::rename(path, path.with_extension("log.1")).unwrap();
            fs::write(path, RECORD.repeat(2)).unwrap();
            let (new, _) = kernel.lookup("odoo.log").unwrap();
            assert_ne!(old, new);
            kernel.wait_for_size(new, RECORD.len() * 2);
            assert_eq!(kernel.read(new, 0, 4096).unwrap(), MASKED.repeat(2));
        });
    }

    #[test]
    fn an_opened_file_is_readable_after_rotation() {
        with_folder("opened", RECORD, |kernel, path| {
            let (old, _) = kernel.lookup("odoo.log").unwrap();
            kernel.wait_for_size(old, RECORD.len());
            kernel.ask(OPEN, old, &[0; 8]).unwrap();
            let mut file = OpenOptions::new().append(true).open(path).unwrap();
            fs::rename(path, path.with_extension("log.1")).unwrap();
            fs::write(path, RECORD.repeat(3)).unwrap();
            kernel.lookup("odoo.log").unwrap();
            file.write_all(RECORD.as_bytes()).unwrap();
            kernel.wait_for_size(old, RECORD.len() * 2);
            assert_eq!(kernel.read(old, 0, 4096).unwrap(), MASKED.repeat(2));
            kernel.ask(RELEASE, old, &[0; 24]).unwrap();
            thread::sleep(FAREWELL + LEARNING);
            assert_eq!(kernel.size(old), Err(116));
        });
    }

    #[test]
    fn an_unfinished_line_of_a_rotated_log_is_not_visible() {
        with_folder("unfinished", RECORD, |kernel, path| {
            kernel.lookup("odoo.log").unwrap();
            fs::rename(path, path.with_extension("log.1")).unwrap();
            let unfinished = "2026-12-22 16:05:03,100 27 INFO db odoo.x: token=abc";
            fs::write(path, format!("{RECORD}{unfinished}")).unwrap();
            let (new, _) = kernel.lookup("odoo.log").unwrap();
            thread::sleep(SILENCE * 2);
            assert_eq!(kernel.size(new), Ok(RECORD.len() as u64));
            assert_eq!(kernel.read(new, 0, 4096).unwrap(), MASKED);
        });
    }

    #[test]
    fn an_archive_in_place_of_the_log_is_refused() {
        with_folder("archive", RECORD, |kernel, path| {
            kernel.lookup("odoo.log").unwrap();
            fs::rename(path, path.with_extension("log.1")).unwrap();
            let archive = Packing::Gzip.pack(RECORD.as_bytes()).unwrap();
            fs::write(path, archive).unwrap();
            assert_eq!(kernel.lookup("odoo.log"), Err(5));
        });
    }

    #[test]
    fn everyone_sees_the_logs_if_it_is_allowed() {
        for (access, of_folder, of_file) in [
            (Access::Owner, 0o40_500, 0o100_400),
            (Access::Everyone, 0o40_555, 0o100_444),
        ] {
            let place = Place::new("access");
            fs::write(place.0.join("odoo.log"), RECORD).unwrap();
            serve(place.folder(&["odoo.log"], access), |kernel| {
                let (node, _) = kernel.lookup("odoo.log").unwrap();
                for (node, expected) in [(1, of_folder), (node, of_file)] {
                    let attributes = kernel.ask(GETATTR, node, &[0; 16]).unwrap();
                    let mode = u32::from_ne_bytes(attributes[76..80].try_into().unwrap());
                    assert_eq!(mode, expected, "{mode:o}");
                }
                kernel.user += 1;
                let is_open = matches!(access, Access::Everyone);
                assert_eq!(kernel.lookup("odoo.log").is_ok(), is_open);
            });
        }
    }

    #[test]
    fn a_secret_is_learned_through_rotations_while_nobody_reads() {
        with_folder("unread", RECORD, |kernel, path| {
            for number in 0..4 {
                append(path, &record(&format!("password={}", secret(number))));
                fs::rename(path, path.with_extension(format!("log.{number}"))).unwrap();
                fs::write(path, RECORD).unwrap();
                thread::sleep(LEARNING);
            }
            append(path, &record(&format!("password={}", secret(4))));
            thread::sleep(LEARNING);
            fs::write(path, "").unwrap();
            thread::sleep(LEARNING);
            let mentions: String = (0..5).map(|number| secret(number) + " ").collect();
            append(path, &record(&mentions));
            thread::sleep(SILENCE * 2);
            let (node, size) = kernel.lookup("odoo.log").unwrap();
            assert_eq!(size, record(&mentions).len() as u64);
            let text = kernel.read(node, 0, 4096).unwrap();
            assert_eq!(text.len(), record(&mentions).len());
            assert!(!text.contains("Newpass"), "{text}");
        });
    }

    #[test]
    fn records_written_to_the_old_file_after_rotation_are_learned() {
        with_folder("late", RECORD, |kernel, path| {
            let mut old = OpenOptions::new().append(true).open(path).unwrap();
            fs::rename(path, path.with_extension("log.1")).unwrap();
            fs::write(path, record(&format!("again {NEW}"))).unwrap();
            thread::sleep(SILENCE * 2);
            let (node, _) = kernel.lookup("odoo.log").unwrap();
            assert!(kernel.read(node, 0, 4096).unwrap().contains(NEW));
            let late = record(&format!("password={NEW}"));
            old.write_all(late.as_bytes()).unwrap();
            assert!(!kernel.read(node, 0, 4096).unwrap().contains(NEW));
        });
    }

    #[test]
    fn a_file_opened_before_rotation_hides_what_the_new_one_reveals() {
        let text = record(&format!("sent {NEW}"));
        with_folder("opened-secret", &text, |kernel, path| {
            let (old, _) = kernel.lookup("odoo.log").unwrap();
            kernel.wait_for_size(old, text.len());
            kernel.ask(OPEN, old, &[0; 8]).unwrap();
            assert_eq!(kernel.read(old, 0, 4096).unwrap(), text);
            fs::rename(path, path.with_extension("log.1")).unwrap();
            fs::write(path, record(&format!("password={NEW}"))).unwrap();
            let shown = kernel.read(old, 0, 4096).unwrap();
            assert_eq!(shown.len(), text.len());
            assert!(!shown.contains(NEW), "{shown}");
        });
    }

    #[test]
    fn logs_share_the_dictionary() {
        let place = Place::new("shared");
        let names = ["one.log", "two.log"];
        for name in names {
            fs::write(place.0.join(name), RECORD).unwrap();
        }
        serve(place.folder(&names, Access::Owner), |kernel| {
            let mention = record(&format!("again {NEW}"));
            append(&place.0.join("two.log"), &mention);
            let (two, _) = kernel.lookup("two.log").unwrap();
            kernel.wait_for_size(two, RECORD.len() + mention.len());
            assert!(kernel.read(two, 0, 4096).unwrap().contains(NEW));
            append(
                &place.0.join("one.log"),
                &record(&format!("password={NEW}")),
            );
            let shown = kernel.read(two, 0, 4096).unwrap();
            assert_eq!(shown.len(), RECORD.len() + mention.len());
            assert!(!shown.contains(NEW), "{shown}");
        });
    }

    #[test]
    fn the_learning_ends_with_the_session() {
        let place = Place::new("ending");
        fs::write(place.0.join("odoo.log"), RECORD).unwrap();
        let folder = place.folder(&["odoo.log"], Access::Owner);
        let logs = Arc::downgrade(&folder.logs);
        serve(folder, |_| assert!(logs.upgrade().is_some()));
        assert!(logs.upgrade().is_none());
    }

    fn secret(number: usize) -> String {
        format!("Newpass{number:07}y")
    }

    /// Writes a mention of every secret before and after the record that reveals it.
    fn write_secrets(path: &Path, written: &AtomicUsize, rotates: bool, time: Duration) {
        let start = Instant::now();
        let mut file = OpenOptions::new().append(true).open(path).unwrap();
        for number in 1.. {
            if start.elapsed() > time {
                return;
            }
            let secret = secret(number);
            let mention = record(&format!("sent {secret} and"));
            let reveal = record(&format!("{{'password': '{secret}'}}"));
            let text = format!("{mention}{reveal}{mention}");
            file.write_all(text.as_bytes()).unwrap();
            written.store(number, Ordering::Release);
            if rotates && number % 500 == 0 {
                let old = path.with_extension(format!("log.{number}"));
                fs::rename(path, old).unwrap();
                file = File::create(path).unwrap();
            }
            if number % 20 == 0 {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn open_secrets(text: &[u8]) -> impl Iterator<Item = usize> {
        let places = memchr::memmem::find_iter(text, b"Newpass");
        places.filter_map(|place| {
            let number = text.get(place + 7..place + 14)?;
            std::str::from_utf8(number).ok()?.parse().ok()
        })
    }

    fn read_while_written(folder: &Folder, path: &Path, written: &AtomicUsize, seed: usize) {
        let original = File::open(path).unwrap();
        let mut place = seed;
        while written.load(Ordering::Acquire) < usize::MAX {
            let file = folder.find(INodeNo::ROOT, "odoo.log".as_ref());
            let Ok(file) = file else { continue };
            place = place.wrapping_mul(6_364_136_223_846_793_005) + seed;
            let from_end = (place >> 20)
                % if seed.is_multiple_of(2) {
                    100_000
                } else {
                    9 << 20
                };
            let offset = file.size.saturating_sub(from_end as u64);
            let known = written.load(Ordering::Acquire);
            let Ok(shown) = folder.shown(file.ino) else {
                continue;
            };
            let text = shown.window.read(offset, 128 << 10).unwrap();
            if known < usize::MAX {
                let least = open_secrets(&text).min();
                assert!(least.is_none_or(|least| least > known), "{least:?} {known}");
            }
            assert!(text.len() as u64 >= (file.size - offset).min(128 << 10));
            let is_same = shown.window.metadata().unwrap().ino() == original_number(&original);
            let mut expected = vec![0; text.len()];
            if is_same {
                original.read_exact_at(&mut expected, offset).unwrap();
                let breaks = |text: &[u8]| memchr::memchr_iter(b'\n', text).collect::<Vec<_>>();
                assert_eq!(breaks(&text), breaks(&expected));
            }
        }
    }

    fn original_number(file: &File) -> u64 {
        file.metadata().unwrap().ino()
    }

    #[test]
    fn no_known_secret_is_shown_while_the_log_is_written_fast() {
        for rotates in [false, true] {
            let place = Place::new("race");
            let path = place.0.join("odoo.log");
            let old_mentions =
                (1..70_000).map(|number| record(&format!("sent {}", secret(number))));
            fs::write(&path, old_mentions.collect::<String>()).unwrap();
            let folder = place.folder(&["odoo.log"], Access::Owner);
            let written = AtomicUsize::new(0);
            thread::scope(|scope| {
                for seed in 1..=5 {
                    let (folder, path, written) = (&folder, &path, &written);
                    scope.spawn(move || read_while_written(folder, path, written, seed));
                }
                write_secrets(&path, &written, rotates, Duration::from_secs(3));
                let count = written.swap(usize::MAX, Ordering::AcqRel);
                assert!(count > 500, "{count}");
            });
        }
    }
}
