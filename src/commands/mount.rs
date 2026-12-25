//! `olc mount`: shows a log as a masked file without making a copy of it.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{self, Path, PathBuf};
use std::process::{self, ChildStderr, Command, Stdio};
use std::thread;

use clap::{Args, ValueEnum, ValueHint};
use fuser::{Config, MountOption, Session, SessionUnmounter};
use memchr::memchr;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use super::unmount::{SUBTYPE, mounted_type, no_helper};
use super::{key, learn, open};
use crate::bytes::Bytes;
use crate::cli::{ReadOptions, RuleOptions};
use crate::error::{Action, Error, Result};
use crate::help;
use crate::language::{self, Language, pick, tr};
use crate::log::filter::Filter;
use crate::masking::mask::Mode;
use crate::mounting::folder::{Access, Folder};
use crate::mounting::logs::{Logs, refuse_archive};
use crate::reading::source::Source;

const MOST_SERVING_THREADS: usize = 8;
const READY: u8 = 0;

const BACKGROUND: &str = "OLC_MOUNT_IN_BACKGROUND";

/// The modes that keep the places of the original, so that any part can be read at once.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum MountMode {
    #[value(help = pick(
        "[EMAIL:9c1f03ab72de***]: мітка тієї самої довжини, що й значення",
        "[EMAIL:9c1f03ab72de***]: a label as long as the value"
    ))]
    PaddedLabel,
    #[value(help = pick(
        "Підставне значення тієї самої довжини",
        "A made-up value of the same length"
    ))]
    SameLength,
}

impl From<MountMode> for Mode {
    fn from(mode: MountMode) -> Self {
        match mode {
            MountMode::PaddedLabel => Self::PaddedLabel,
            MountMode::SameLength => Self::SameLength,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        required = true,
        value_name = pick("ЛОГ", "LOG"),
        value_hint = ValueHint::FilePath,
        help_heading = help::arguments(),
        help = pick(
            "Логи; кожен буде в папці під своїм ім'ям",
            "Logs; each will be in the folder under its own name"
        )
    )]
    files: Vec<PathBuf>,
    #[arg(
        required = true,
        value_name = pick("ПАПКА", "FOLDER"),
        value_hint = ValueHint::DirPath,
        help_heading = help::arguments(),
        help = pick(
            "Порожня папка; якщо її немає, буде створено",
            "An empty folder; created if it does not exist"
        )
    )]
    folder: PathBuf,
    #[arg(
        long,
        help_heading = help::masking(),
        help = pick(
            "Спершу прочитати весь лог, щоб ховати всюди й секрети, названі в його старих \
            записах; секрети нових записів ховаються всюди завжди",
            "Read the whole log first, to hide everywhere also the secrets named in its old \
            records; the secrets of new records are always hidden everywhere"
        )
    )]
    two_pass: bool,
    #[arg(
        long,
        value_enum,
        value_name = pick("РЕЖИМ", "MODE"),
        help_heading = help::masking(),
        help = pick(
            "Чим замінювати значення; типово padded-label",
            "What to replace values with; padded-label by default"
        )
    )]
    mode: Option<MountMode>,
    #[arg(
        long,
        value_name = pick("ФАЙЛ", "FILE"),
        value_hint = ValueHint::FilePath,
        help_heading = help::masking(),
        help = pick(
            "Файл із ключем міток; якщо його немає, буде створено",
            "File with the key of the labels; created if it does not exist"
        )
    )]
    key_file: Option<PathBuf>,
    #[arg(
        long,
        help_heading = help::reading(),
        help = pick(
            "Не переходити у фон; Ctrl+C завершує роботу",
            "Do not go to the background; Ctrl+C ends the work"
        )
    )]
    foreground: bool,
    #[arg(
        long,
        help_heading = help::reading(),
        help = pick(
            "Дозволити читати замаскований лог усім користувачам комп'ютера; типово його читає \
            лише той, хто запустив mount",
            "Let everyone on this computer read the masked log; by default only the user who \
            started mount reads it"
        )
    )]
    allow_other: bool,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    if options.foreground || is_in_background() {
        return serve(options);
    }
    start_in_background()?;
    let folder = options.folder.display();
    for file in &options.files {
        let name = file.file_name().unwrap_or_default();
        writeln!(output, "{}", options.folder.join(name).display())?;
    }
    eprintln!(
        "{}",
        tr!(
            "Щоб прибрати: olc unmount {folder}",
            "To remove it: olc unmount {folder}"
        )
    );
    Ok(())
}

/// A mode of the settings that changes the length is meant for the other commands.
fn choose_mode(argument: Option<MountMode>, setting: Option<Mode>) -> Mode {
    let setting = setting.filter(|mode| mode.keeps_length());
    argument
        .map(Into::into)
        .or(setting)
        .unwrap_or(Mode::PaddedLabel)
}

/// Tells whether this process is the one that `start_in_background` has started.
fn is_in_background() -> bool {
    env::var_os(BACKGROUND).is_some()
}

/// Starts the same command as a process that Ctrl+C in this terminal does not stop.
fn start_in_background() -> Result<()> {
    let failed = || Error::file(Action::Run, "olc".as_ref());
    let arguments = env::args_os().skip_while(|argument| argument != "mount");
    let arguments = arguments.skip(1);
    let mut child = Command::new(env::current_exe().map_err(failed())?)
        .arg("mount")
        .args(arguments)
        .env(BACKGROUND, "1")
        .env(language::VARIABLE, Language::current().code())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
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

fn pass_messages(mut messages: ChildStderr) -> Result<bool> {
    let mut buffer = [0; 4096];
    loop {
        let count = match messages.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(Error::file(Action::Run, "olc".as_ref())(error)),
        };
        let text = buffer.cut(0, count);
        let end = memchr(READY, text);
        io::stderr().write_all(text.cut(0, end.unwrap_or(count)))?;
        if count == 0 || end.is_some() {
            return Ok(count > 0);
        }
    }
}

fn serve(options: &Options) -> Result<()> {
    if !Path::new("/dev/fuse").exists() {
        return Err(Error::Invalid(
            pick(
                "немає /dev/fuse, без нього віртуальний файл неможливий; у контейнері цей \
                пристрій дозволяють на хості. Без нього працюють stream і clean",
                "there is no /dev/fuse, and a virtual file is impossible without it; for a \
                container this device is allowed on the host. stream and clean work without it",
            )
            .to_owned(),
        ));
    }
    let settings = options.rules.settings()?;
    let folder =
        path::absolute(&options.folder).map_err(Error::file(Action::Find, &options.folder))?;
    let is_folder_missing = is_missing(&folder)?;
    let sources = open(&options.files, &options.read, &Filter::default())?;
    let sources = with_full_paths(sources)?;
    let key = key(options.key_file.as_deref())?;
    let mode = choose_mode(options.mode, settings.mode);
    let mut engine = settings.engine(mode, &key)?;
    if is_folder_missing {
        fs::create_dir(&folder).map_err(Error::file(Action::Create, &folder))?;
    }
    let threads = options.read.threads();
    if options.two_pass {
        learn(&mut engine, &sources, threads)?;
    }
    let title = sources.first().map_or_default(|source| source.path.clone());
    let format = options.read.format.map(Into::into);
    let logs = Logs::new(sources, engine, format, threads - 1)?;
    let access = if options.allow_other {
        Access::Everyone
    } else {
        Access::Owner
    };
    let files = Folder::new(logs, access, options.foreground)?;
    let mut config = Config::default();
    config.acl = access.session();
    config.mount_options = vec![
        MountOption::RO,
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::NoExec,
        MountOption::Subtype(SUBTYPE.to_owned()),
        MountOption::FSName(title.to_string_lossy().into_owned()),
    ];
    config.n_threads = Some(threads.min(MOST_SERVING_THREADS));
    let failed = || Error::file(Action::Mount, &folder);
    let mut session = match Session::new(files, &folder, &config) {
        Ok(session) => session,
        Err(error) if error.to_string().contains("no FUSE mount helper") => {
            return Err(no_helper());
        }
        Err(error) if error.to_string().contains("user_allow_other") => {
            return Err(others_not_allowed());
        }
        Err(error) => return Err(failed()(error)),
    };
    unmount_on_signal(session.unmount_callable())?;
    if !options.two_pass {
        eprintln!(
            "{}",
            tr!(
                "Увага: без --two-pass ховається менше, ніж у clean: секрет, названий лише в \
                записах, зроблених до запуску mount, може лишитися відкритим в інших місцях",
                "Warning: without --two-pass less is hidden than by clean: a secret named only \
                in the records made before mount was started may stay open in other places"
            )
        );
    }
    if is_in_background() {
        leave_current_directory().map_err(failed())?;
        io::stderr().write_all(&[READY])?;
    } else {
        eprintln!(
            "{}",
            tr!(
                "Готово: {}. Ctrl+C завершує роботу.",
                "Ready: {}. Ctrl+C ends the work.",
                folder.display()
            )
        );
    }
    session.run().map_err(failed())
}

/// Lets the file system of the current directory be unmounted.
fn leave_current_directory() -> io::Result<()> {
    env::set_current_dir("/")
}

/// Refuses a folder that cannot be mounted; returns whether it must be created.
fn is_missing(folder: &Path) -> Result<bool> {
    if mounted_type(folder)?.is_some() {
        let folder = folder.display();
        return Err(Error::Invalid(tr!(
            "у {folder} уже щось змонтовано; якщо це лог, спершу olc unmount {folder}",
            "something is already mounted at {folder}; if it is a log, first run olc \
                unmount {folder}"
        )));
    }
    let has_files = fs::read_dir(folder).map(|mut entries| entries.next().is_some());
    match has_files {
        Ok(false) => Ok(false),
        Ok(true) => {
            let folder = folder.display();
            Err(Error::Invalid(tr!(
                "папка {folder} не порожня",
                "the folder {folder} is not empty"
            )))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(true),
        Err(error) => Err(Error::file(Action::Open, folder)(error)),
    }
}

/// Makes the paths absolute, because the process leaves its directory; refuses equal names.
fn with_full_paths(mut sources: Vec<Source>) -> Result<Vec<Source>> {
    let mut names: Vec<OsString> = Vec::with_capacity(sources.len());
    for source in &mut sources {
        refuse_archive(source)?;
        source.path =
            path::absolute(&source.path).map_err(Error::file(Action::Find, &source.path))?;
        let name = source.path.file_name().unwrap_or_default().to_owned();
        if names.contains(&name) {
            return Err(Error::Invalid(tr!(
                "кілька логів мають однакову назву: {}",
                "several logs have the same name: {}",
                name.display()
            )));
        }
        names.push(name);
    }
    Ok(sources)
}

fn others_not_allowed() -> Error {
    Error::Invalid(
        pick(
            "звичайному користувачеві не дозволено --allow-other; додайте рядок \
            user_allow_other до /etc/fuse.conf (це може зробити root) або приберіть \
            --allow-other",
            "an ordinary user is not allowed to use --allow-other; add the line \
            user_allow_other to /etc/fuse.conf (root can do it) or remove --allow-other",
        )
        .to_owned(),
    )
}

/// The second signal stops the process at once.
fn unmount_on_signal(mut unmounter: SessionUnmounter) -> Result<()> {
    let failed = Error::file(Action::WatchSignals, "olc".as_ref());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mode_of_the_view_always_keeps_the_length() {
        let padded = Mode::PaddedLabel;
        assert_eq!(choose_mode(None, None), padded);
        assert_eq!(choose_mode(None, Some(Mode::Label)), padded);
        assert_eq!(choose_mode(None, Some(Mode::SameLength)), Mode::SameLength);
        let argument = Some(MountMode::PaddedLabel);
        assert_eq!(choose_mode(argument, Some(Mode::SameLength)), padded);
    }
}
