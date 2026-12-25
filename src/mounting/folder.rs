//! The virtual directory with masked logs, as the kernel sees it through FUSE.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use fuser::{
    Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, InitFlags,
    KernelConfig, LockOwner, OpenAccMode, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, Request,
};

use crate::error::{Action, Error, Result};
use crate::language::tr;
use crate::log::record::{Format, Layout};
use crate::masking::engine::Engine;
use crate::mounting::window::Window;
use crate::reading::parallel::lock;
use crate::reading::source::{FileId, Source};

const NO_CACHING: Duration = Duration::ZERO;

type Answer<T> = std::result::Result<T, Errno>;

pub(crate) struct Log {
    pub(crate) name: OsString,
    pub(crate) path: PathBuf,
}

pub(crate) struct Folder {
    logs: Vec<Log>,
    engine: Arc<Engine>,
    format: Option<Format>,
    ahead: usize,
    prints_errors: bool,
    owner: (u32, u32),
    born: SystemTime,
    nodes: Mutex<Nodes>,
}

struct Node {
    window: Arc<Window>,
    log_id: FileId,
    users: usize,
}

struct Nodes {
    files: HashMap<u64, Node>,
    current: HashMap<OsString, u64>,
    next: u64,
}

impl Folder {
    pub(crate) fn new(
        logs: Vec<Log>,
        engine: Engine,
        format: Option<Format>,
        ahead: usize,
        prints_errors: bool,
    ) -> Result<Self> {
        let nodes = Nodes {
            files: HashMap::new(),
            current: HashMap::new(),
            next: INodeNo::ROOT.0 + 1,
        };
        Ok(Self {
            logs,
            engine: Arc::new(engine),
            format,
            ahead,
            prints_errors,
            owner: process_owner()?,
            born: SystemTime::now(),
            nodes: Mutex::new(nodes),
        })
    }

    fn current(&self, log: &Log) -> Result<u64> {
        let metadata = fs::metadata(&log.path).map_err(Error::file(Action::Open, &log.path))?;
        let mut nodes = lock(&self.nodes);
        let number = nodes.current.get(&log.name).copied();
        let old = number.and_then(|number| Some((number, nodes.files.get(&number)?)));
        let mut layout_before_rotation = None;
        if let Some((number, node)) = old {
            if node.log_id == FileId::of(&metadata) {
                return Ok(number);
            }
            layout_before_rotation = Some(node.window.layout());
        }
        let window = self.open_log(log, layout_before_rotation)?;
        let node = Node {
            log_id: FileId::of(&window.metadata()?),
            window: Arc::new(window),
            users: 0,
        };
        let next = nodes.next;
        nodes.next += 1;
        nodes.files.insert(next, node);
        nodes.current.insert(log.name.clone(), next);
        nodes.forget_unused();
        Ok(next)
    }

    fn open_log(&self, log: &Log, layout_before_rotation: Option<Layout>) -> Result<Window> {
        let mut source = Source::open(&log.path)?;
        refuse_archive(&source)?;
        source.layout = match layout_before_rotation {
            Some(before) if source.layout.format == Format::Plain => before,
            _ => source.layout,
        };
        let window = Window::new(source, self.format, Arc::clone(&self.engine), self.ahead);
        Ok(if layout_before_rotation.is_some() {
            window.into_live()
        } else {
            window
        })
    }

    fn window(&self, number: INodeNo) -> Answer<Arc<Window>> {
        let nodes = lock(&self.nodes);
        let node = nodes.files.get(&number.0).ok_or(Errno::ESTALE)?;
        Ok(Arc::clone(&node.window))
    }

    fn file(&self, number: INodeNo) -> Answer<FileAttr> {
        let window = self.window(number)?;
        let size = window.visible_size().map_err(|error| self.report(error))?;
        let metadata = window.metadata().map_err(|error| self.report(error))?;
        Ok(FileAttr {
            size,
            blocks: size.div_ceil(512),
            kind: FileType::RegularFile,
            perm: 0o400,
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
            perm: 0o500,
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
        let log = self.logs.iter().find(is_wanted).ok_or(Errno::ENOENT)?;
        let number = self.current(log).map_err(|error| self.report(error))?;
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

pub(crate) fn refuse_archive(source: &Source) -> Result<()> {
    if source.packing.is_none() {
        return Ok(());
    }
    let path = source.path.display();
    Err(Error::Invalid(tr!(
        "{path} – архів, його не можна читати з довільного місця; для архівів є stream і \
            clean",
        "{path} is an archive, it cannot be read from any place; for archives there are \
            stream and clean"
    )))
}

impl Nodes {
    fn forget_unused(&mut self) {
        let current = &self.current;
        self.files.retain(|number, node| {
            node.users > 0 || current.values().any(|current| current == number)
        });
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
        let mut nodes = lock(&self.nodes);
        let Some(node) = nodes.files.get_mut(&number.0) else {
            return reply.error(Errno::ESTALE);
        };
        node.users += 1;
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
        let text = self.window(number).and_then(|window| {
            let text = window.read(offset, size as usize);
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
        let mut nodes = lock(&self.nodes);
        if let Some(node) = nodes.files.get_mut(&number.0) {
            node.users = node.users.saturating_sub(1);
        }
        nodes.forget_unused();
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
        let logs = self.logs.iter().filter_map(|log| {
            let number = self.current(log).ok()?;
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
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::net::UnixDatagram;
    use std::thread;

    use fuser::{Config, Session, SessionACL};

    use super::*;
    use crate::bytes::Bytes;
    use crate::config::Settings;
    use crate::log::prefix::Prefix;
    use crate::masking::mask::{Key, Mode};
    use crate::reading::archive::Packing;
    use crate::reading::feed::SILENCE;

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

    fn with_folder(name: &str, text: &str, check: impl FnOnce(&mut Kernel, &PathBuf)) {
        let place = std::env::temp_dir().join(format!("olc-{name}-{}", std::process::id()));
        fs::create_dir_all(&place).unwrap();
        let path = place.join("odoo.log");
        fs::write(&path, text).unwrap();
        let settings = Settings::load(None, None).unwrap();
        let engine = settings.engine(Mode::SameLength, &Key::random().unwrap());
        let log = Log {
            name: "odoo.log".into(),
            path: path.clone(),
        };
        let folder = Folder::new(vec![log], engine.unwrap(), None, 2, false).unwrap();
        let (kernel, device) = UnixDatagram::pair().unwrap();
        let server = thread::spawn(move || {
            let config = Config::default();
            let session = Session::from_fd(folder, device.into(), SessionACL::Owner, config);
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
        check(&mut kernel, &path);
        kernel.ask(DESTROY, 0, &[]).unwrap();
        server.join().unwrap();
        fs::remove_dir_all(&place).unwrap();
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
    fn an_empty_log_after_rotation_keeps_the_layout() {
        let path = std::env::temp_dir().join(format!("olc-empty-{}", std::process::id()));
        fs::write(&path, "").unwrap();
        let log = Log {
            name: "odoo.log".into(),
            path: path.clone(),
        };
        let engine = Settings::default().engine(Mode::SameLength, &Key::random().unwrap());
        let folder = Folder::new(Vec::new(), engine.unwrap(), None, 0, false).unwrap();
        let layout = Layout {
            format: Format::Text,
            prefix: Prefix::Compose,
        };
        let window = folder.open_log(&log, Some(layout));
        fs::remove_file(&path).unwrap();
        assert_eq!(window.unwrap().layout(), layout);
    }
}
