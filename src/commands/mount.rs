//! `olc mount`: shows a log as a masked file without making a copy of it.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{self, Path, PathBuf};
use std::process::{self, ChildStderr, Command, Stdio};
use std::thread;

use clap::Args;
use fuser::{Config, MountOption, Session, SessionUnmounter};
use memchr::memchr;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use super::unmount::{NO_HELPER, SUBTYPE, mounted_type};
use super::{key, learn, open};
use crate::bytes::Bytes;
use crate::cli::{ReadOptions, RuleOptions};
use crate::config::Settings;
use crate::error::{Error, Result};
use crate::filter::Filter;
use crate::folder::{Folder, Log, check_packing};
use crate::mask::Mode;
use crate::source::Source;

/// Most blocks that are masked in advance: they must fit into the memory for ready blocks.
const AHEAD: usize = 8;
/// The background process writes this byte when the file is ready.
const READY: u8 = 0;

/// Options of the command.
#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Логи; кожен буде в папці під своїм ім'ям
    #[arg(required = true, value_name = "ЛОГ")]
    files: Vec<PathBuf>,
    /// Порожня папка; якщо її немає, буде створено
    #[arg(required = true, value_name = "ПАПКА")]
    folder: PathBuf,
    /// Спершу прочитати весь лог, щоб сховати вже знайдені секрети й там, де їх не видно за
    /// назвою поля, місцем або виглядом
    #[arg(long)]
    two_pass: bool,
    /// Файл із ключем; з тим самим ключем підставні значення ті самі
    #[arg(long, value_name = "ФАЙЛ")]
    key_file: Option<PathBuf>,
    /// Не переходити у фон; Ctrl+C завершує роботу
    #[arg(long)]
    foreground: bool,
    /// Set for the background process.
    #[arg(long, hide = true)]
    background: bool,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

/// Runs the command.
pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    if options.foreground || options.background {
        return serve(options);
    }
    start_in_background()?;
    let folder = options.folder.display();
    for file in &options.files {
        let name = file.file_name().unwrap_or_default();
        writeln!(output, "{}", options.folder.join(name).display())?;
    }
    eprintln!("Щоб прибрати: olc unmount {folder}");
    Ok(())
}

/// Starts this program once more and waits until the file is ready.
fn start_in_background() -> Result<()> {
    let failed = || Error::file("запустити", "olc".as_ref());
    let mut child = Command::new(env::current_exe().map_err(failed())?)
        .args(["mount", "--background"])
        .args(env::args_os().skip(2))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        // Ctrl+C in the terminal must not stop it.
        .process_group(0)
        .spawn()
        .map_err(failed())?;
    let is_ready = match child.stderr.take() {
        Some(messages) => pass_messages(messages)?,
        None => false,
    };
    if is_ready {
        return Ok(());
    }
    child.wait().map_err(failed())?;
    Err(Error::Reported)
}

/// Shows the messages of the background process; returns whether the file is ready.
fn pass_messages(mut messages: ChildStderr) -> Result<bool> {
    let mut buffer = [0; 4096];
    loop {
        let count = match messages.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        let text = buffer.cut(0, count);
        let end = memchr(READY, text);
        io::stderr().write_all(text.cut(0, end.unwrap_or(count)))?;
        if count == 0 || end.is_some() {
            return Ok(count > 0);
        }
    }
}

/// Mounts the directory and answers the kernel until it is unmounted.
fn serve(options: &Options) -> Result<()> {
    if !Path::new("/dev/fuse").exists() {
        return Err(Error::Invalid(
            "немає /dev/fuse, без нього віртуальний файл неможливий; у контейнері цей пристрій \
            дозволяють на хості. Без нього працюють stream і clean"
                .to_owned(),
        ));
    }
    let settings = Settings::load(
        options.rules.config.as_deref(),
        options.rules.known_values.as_deref(),
    )?;
    let folder = path::absolute(&options.folder).map_err(Error::file("знайти", &options.folder))?;
    prepare(&folder)?;
    let sources = open(&options.files, &options.read, &Filter::default())?;
    let logs = logs(&sources)?;
    let key = key(options.key_file.as_deref())?;
    let mut engine = settings.engine(Mode::SameLength, &key)?;
    let threads = options.read.threads();
    if options.two_pass {
        learn(&mut engine, &sources, threads)?;
    }
    drop(sources);
    let title = logs.first().map_or_default(|log| log.path.clone());
    let format = options.read.format.map(Into::into);
    let ahead = (threads - 1).min(AHEAD);
    let files = Folder::new(logs, engine, format, ahead, options.foreground)?;
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::RO,
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::NoExec,
        MountOption::Subtype(SUBTYPE.to_owned()),
        MountOption::FSName(title.to_string_lossy().into_owned()),
    ];
    config.n_threads = Some(threads.min(AHEAD));
    let failed = || Error::file("змонтувати", &folder);
    let mut session = match Session::new(files, &folder, &config) {
        Ok(session) => session,
        Err(error) if error.to_string().contains("no FUSE mount helper") => {
            return Err(Error::Invalid(NO_HELPER.to_owned()));
        }
        Err(error) => return Err(failed()(error)),
    };
    unmount_on_signal(session.unmount_callable())?;
    if options.background {
        // Otherwise the file system of the current directory could not be unmounted.
        env::set_current_dir("/").map_err(failed())?;
        io::stderr().write_all(&[READY])?;
    } else {
        eprintln!("Готово: {}. Ctrl+C завершує роботу.", folder.display());
    }
    session.run().map_err(failed())
}

/// Makes sure that the directory is there and that nothing will be hidden by the logs.
fn prepare(folder: &Path) -> Result<()> {
    if mounted_type(folder)?.is_some() {
        let folder = folder.display();
        return Err(Error::Invalid(format!(
            "у {folder} уже щось змонтовано; якщо це лог, спершу olc unmount {folder}"
        )));
    }
    let has_files = fs::read_dir(folder).map(|mut entries| entries.next().is_some());
    match has_files {
        Ok(false) => Ok(()),
        Ok(true) => {
            let folder = folder.display();
            Err(Error::Invalid(format!("папка {folder} не порожня")))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            fs::create_dir(folder).map_err(Error::file("створити", folder))
        }
        Err(error) => Err(Error::file("відкрити", folder)(error)),
    }
}

/// Returns the names of the files in the directory.
fn logs(sources: &[Source]) -> Result<Vec<Log>> {
    let mut logs: Vec<Log> = Vec::with_capacity(sources.len());
    for source in sources {
        check_packing(source)?;
        let path = path::absolute(&source.path).map_err(Error::file("знайти", &source.path))?;
        let name: OsString = path.file_name().unwrap_or_default().to_owned();
        if logs.iter().any(|log| log.name == name) {
            return Err(Error::Invalid(format!(
                "кілька логів мають однакову назву: {}",
                name.display()
            )));
        }
        logs.push(Log { name, path });
    }
    Ok(logs)
}

/// Unmounts the directory when the process is asked to stop; the second signal stops it at once.
fn unmount_on_signal(mut unmounter: SessionUnmounter) -> Result<()> {
    let failed = Error::file("стежити за сигналами", "olc".as_ref());
    let mut signals = Signals::new([SIGHUP, SIGINT, SIGTERM]).map_err(failed)?;
    thread::spawn(move || {
        for (count, signal) in signals.forever().enumerate() {
            if count > 0 || unmounter.unmount().is_err() {
                process::exit(128 + signal);
            }
        }
    });
    Ok(())
}
