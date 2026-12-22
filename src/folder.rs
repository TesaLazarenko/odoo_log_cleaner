//! The virtual directory with masked logs, as the kernel sees it through FUSE.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use fuser::{
    Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, InitFlags,
    KernelConfig, LockOwner, OpenAccMode, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, Request,
};

use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::parallel::lock;
use crate::record::{Format, Layout};
use crate::source::Source;
use crate::window::Window;

/// The size of a live log must not be remembered by the kernel.
const TTL: Duration = Duration::ZERO;

/// What the kernel receives.
type Answer<T> = std::result::Result<T, Errno>;

/// A log of the directory.
pub(crate) struct Log {
    /// Name in the directory.
    pub(crate) name: OsString,
    /// Absolute path of the original.
    pub(crate) path: PathBuf,
}

/// A directory where every file is a masked log.
pub(crate) struct Folder {
    logs: Vec<Log>,
    engine: Arc<Engine>,
    /// The format given by the user.
    format: Option<Format>,
    /// How many blocks are masked in advance.
    ahead: usize,
    /// Tell the user about the errors.
    is_loud: bool,
    /// The user and the group of this process.
    owner: (u32, u32),
    born: SystemTime,
    nodes: Mutex<Nodes>,
}

/// A file that was opened by its path at some moment.
struct Node {
    window: Arc<Window>,
    /// Device and number of the original: they tell that another file has taken its place.
    origin: (u64, u64),
    /// How many times it is open now.
    users: usize,
}

struct Nodes {
    files: HashMap<u64, Node>,
    /// The number of the current file of every log.
    current: Vec<Option<u64>>,
    next: u64,
}

impl Folder {
    /// Creates a directory with these logs.
    pub(crate) fn new(
        logs: Vec<Log>,
        engine: Engine,
        format: Option<Format>,
        ahead: usize,
        is_loud: bool,
    ) -> Result<Self> {
        // The files in `/proc/self` belong to the user of this process.
        let own = fs::metadata("/proc/self");
        let own = own.map_err(Error::file("перевірити", "/proc/self".as_ref()))?;
        let nodes = Nodes {
            files: HashMap::new(),
            current: vec![None; logs.len()],
            next: INodeNo::ROOT.0 + 1,
        };
        Ok(Self {
            logs,
            engine: Arc::new(engine),
            format,
            ahead,
            is_loud,
            owner: (own.uid(), own.gid()),
            born: SystemTime::now(),
            nodes: Mutex::new(nodes),
        })
    }

    /// Returns the number of the file that the path of the log leads to now.
    fn current(&self, index: usize) -> Result<u64> {
        let log = self.logs.get(index);
        let log = log.ok_or_else(|| Error::Invalid("невідомий лог".to_owned()))?;
        let metadata = fs::metadata(&log.path).map_err(Error::file("відкрити", &log.path))?;
        let mut nodes = lock(&self.nodes);
        let number = nodes.current.get(index).copied().flatten();
        let old = number.and_then(|number| Some((number, nodes.files.get(&number)?)));
        let mut previous = None;
        if let Some((number, node)) = old {
            if node.origin == (metadata.dev(), metadata.ino()) {
                return Ok(number);
            }
            previous = Some(node.window.layout());
        }
        let window = self.open_log(log, previous)?;
        let metadata = window.metadata()?;
        let node = Node {
            window: Arc::new(window),
            origin: (metadata.dev(), metadata.ino()),
            users: 0,
        };
        let next = nodes.next;
        nodes.next += 1;
        nodes.files.insert(next, node);
        if let Some(current) = nodes.current.get_mut(index) {
            *current = Some(next);
        }
        nodes.forget_unused();
        Ok(next)
    }

    /// Opens the log; after a rotation it may be still empty, then it has the layout of the
    /// previous file.
    fn open_log(&self, log: &Log, previous: Option<Layout>) -> Result<Window> {
        let source = Source::open(&log.path)?;
        check_packing(&source)?;
        let layout = if source.layout.format == Format::Plain {
            previous.unwrap_or(Layout::PLAIN)
        } else {
            source.layout
        };
        let opened = (log.path.clone(), source.into_file());
        let engine = Arc::clone(&self.engine);
        let window = Window::new(opened, layout, self.format, engine, self.ahead);
        Ok(if previous.is_some() {
            window.after_rotation()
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
        let size = window.size().map_err(|error| self.report(error))?;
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

    /// Shows the error if somebody can see it and turns it into a number for the kernel.
    fn report(&self, error: Error) -> Errno {
        let is_missing = matches!(&error, Error::File { source, .. }
            if source.kind() == io::ErrorKind::NotFound);
        if self.is_loud && !is_missing {
            eprintln!("Помилка: {error}");
        }
        match error {
            Error::File { source, .. } => source.into(),
            _ => Errno::EIO,
        }
    }

    fn find(&self, parent: INodeNo, name: &OsStr) -> Answer<FileAttr> {
        let index = self.logs.iter().position(|log| log.name == name);
        let index = index.filter(|_| parent == INodeNo::ROOT);
        let number = self.current(index.ok_or(Errno::ENOENT)?);
        self.file(INodeNo(number.map_err(|error| self.report(error))?))
    }
}

/// Fails if the log is an archive: it can be read only from the beginning.
pub(crate) fn check_packing(source: &Source) -> Result<()> {
    if source.packing.is_none() {
        return Ok(());
    }
    let path = source.path.display();
    Err(Error::Invalid(format!(
        "{path} – архів, його не можна читати з довільного місця; для архівів є stream і clean"
    )))
}

impl Nodes {
    /// Closes the files that were replaced by others and that nobody reads.
    fn forget_unused(&mut self) {
        let current = &self.current;
        self.files
            .retain(|number, node| node.users > 0 || current.contains(&Some(*number)));
    }
}

impl Filesystem for Folder {
    fn init(&mut self, _request: &Request, config: &mut KernelConfig) -> io::Result<()> {
        // Some programs map a file into memory instead of reading it. An old kernel does not
        // offer that, and they usually manage without it.
        for wanted in [
            InitFlags::FUSE_DIRECT_IO_ALLOW_MMAP,
            InitFlags::FUSE_AUTO_INVAL_DATA,
        ] {
            let _ = config.add_capabilities(wanted);
        }
        Ok(())
    }

    fn lookup(&self, _request: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        match self.find(parent, name) {
            Ok(file) => reply.entry(&TTL, &file, Generation(0)),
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
            Ok(file) => reply.attr(&TTL, &file),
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
        // The kernel must not keep the pages of a log that grows.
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
        let logs = self.logs.iter().enumerate().filter_map(|(index, log)| {
            let number = self.current(index).ok()?;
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
    use crate::mask::{Key, Mode};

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

    /// Talks to the file system in the way the kernel does, over a socket instead of `/dev/fuse`.
    struct Kernel {
        socket: UnixDatagram,
        requests: u64,
        /// Who asks.
        user: u32,
    }

    impl Kernel {
        /// Asks and returns the answer or the number of the error.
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

        /// Returns the number of the file and its size.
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

    /// Runs `check` with a directory that has the log `odoo.log`.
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
            // Writing is not possible.
            let flags = [1_u32, 0].map(u32::to_ne_bytes).concat();
            assert_eq!(kernel.ask(OPEN, node, &flags), Err(30));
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
        with_folder("list", RECORD, |kernel, path| {
            let list = kernel.ask(READDIR, 1, &read_body(0, 4096)).unwrap();
            let text = String::from_utf8_lossy(&list);
            assert!(text.contains("odoo.log"), "{text:?}");
            assert_eq!(list.len(), 32 + 32 + 32);
            let rest = kernel.ask(READDIR, 1, &read_body(3, 4096)).unwrap();
            assert_eq!(rest.len(), 0);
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
            kernel.wait_for_size(old, RECORD.len());
            kernel.ask(OPEN, old, &[0; 8]).unwrap();
            let mut file = OpenOptions::new().append(true).open(path).unwrap();
            fs::rename(path, path.with_extension("log.1")).unwrap();
            fs::write(path, RECORD.repeat(2)).unwrap();
            let (new, _) = kernel.lookup("odoo.log").unwrap();
            assert_ne!(old, new);
            kernel.wait_for_size(new, RECORD.len() * 2);
            // The one who has opened the old file still reads it, with the records added later.
            file.write_all(RECORD.as_bytes()).unwrap();
            kernel.wait_for_size(old, RECORD.len() * 2);
            assert_eq!(kernel.read(old, 0, 4096).unwrap(), MASKED.repeat(2));
            kernel.ask(RELEASE, old, &[0; 24]).unwrap();
            assert_eq!(kernel.size(old), Err(116));
            assert_eq!(kernel.read(new, 0, 4096).unwrap(), MASKED.repeat(2));
        });
    }
}
