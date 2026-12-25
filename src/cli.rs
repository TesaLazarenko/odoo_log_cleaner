//! Command-line interface.

use crate::help;
use crate::language::{self, Language, pick, tr};
use crate::usage;
use std::env;
use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;

use clap::builder::EnumValueParser;
use clap::{
    Arg, ArgAction, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum, ValueHint,
};

use crate::commands::{Outcome, check, clean, completions, inspect, label, rules, scan, stream};
#[cfg(target_os = "linux")]
use crate::commands::{mount, unmount};
use crate::config::Settings;
use crate::error::{Error, Result};
use crate::log::record::{Format, Layout};
use crate::masking::mask::Mode;

#[derive(Debug, Parser)]
#[command(
    name = "olc",
    version,
    about = pick(
        "Робота з логами Odoo 17–20: огляд, пошук чутливих даних і їх маскування",
        "Work with logs of Odoo 17–20: overview, search for sensitive data and masking"
    ),
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(about = pick(
        "Показати, що це за лог і що в ньому відбувається",
        "Show what the log is and what happens in it"
    ))]
    Inspect(inspect::Options),
    #[command(about = pick(
        "Знайти чутливі дані, нічого не змінюючи",
        "Find sensitive data without changing anything"
    ))]
    Scan(scan::Options),
    #[command(about = pick("Створити замаскований файл", "Create a masked file"))]
    Clean(clean::Options),
    #[command(about = pick(
        "Маскувати лог під час читання: файл, архів, стандартний вхід або живий лог",
        "Mask a log while reading: a file, an archive, the standard input or a live log"
    ))]
    Stream(stream::Options),
    #[command(about = pick(
        "Показати лог замаскованим файлом у папці, не створюючи копії",
        "Show the log as a masked file in a folder without making a copy"
    ))]
    #[cfg(target_os = "linux")]
    Mount(mount::Options),
    #[command(about = pick("Прибрати те, що зробив mount", "Remove what mount has made"))]
    #[cfg(target_os = "linux")]
    Unmount(unmount::Options),
    #[command(about = pick(
        "Перевірити, що у файлі не лишилося чутливих даних",
        "Check that no sensitive data is left in the file"
    ))]
    Check(check::Options),
    #[command(about = pick(
        "Дізнатися, яка мітка відповідає значенню",
        "Find out which label stands for a value"
    ))]
    Label(label::Options),
    #[command(about = pick(
        "Показати правила або перевірити їх на прикладі",
        "Show the rules or try them on an example"
    ))]
    Rules(rules::Options),
    #[command(about = pick(
        "Створити скрипт, щоб клавіша Tab доповнювала команди",
        "Make a script with which the Tab key completes the commands"
    ))]
    Completions(completions::Options),
}

#[derive(Debug, Args)]
#[command(next_help_heading = help::reading())]
pub(crate) struct ReadOptions {
    #[arg(
        long,
        value_enum,
        value_name = pick("ФОРМАТ", "FORMAT"),
        help = pick(
            "Формат лога; типово визначається автоматично",
            "Format of the log; detected automatically by default"
        )
    )]
    pub(crate) format: Option<FormatName>,
    #[arg(
        long,
        value_name = "N",
        help = pick(
            "Кількість потоків; типово за кількістю ядер",
            "Number of threads; by default as many as there are cores"
        )
    )]
    threads: Option<u16>,
}

impl ReadOptions {
    pub(crate) fn layout(&self, detected: Layout) -> Layout {
        Layout {
            format: self.format.map_or(detected.format, Format::from),
            ..detected
        }
    }

    pub(crate) fn threads(&self) -> usize {
        let chosen = self.threads.map(usize::from).filter(|&count| count > 0);
        chosen.unwrap_or_else(|| thread::available_parallelism().map_or(1, usize::from))
    }
}

#[derive(Debug, Args)]
#[command(next_help_heading = help::rules())]
pub(crate) struct RuleOptions {
    #[arg(
        long,
        value_name = pick("ФАЙЛ", "FILE"),
        value_hint = ValueHint::FilePath,
        help = pick(
            "Файл налаштувань; типово olc.toml у поточній папці",
            "Settings file; by default olc.toml in the current folder"
        )
    )]
    config: Option<PathBuf>,
    #[arg(
        long,
        value_name = pick("ФАЙЛ", "FILE"),
        value_hint = ValueHint::FilePath,
        help = pick(
            "Файл зі значеннями, які треба сховати обов'язково, по одному в рядку",
            "File with values that must be hidden, one per line"
        )
    )]
    known_values: Option<PathBuf>,
}

impl RuleOptions {
    pub(crate) fn settings(&self) -> Result<Settings> {
        Settings::load(self.config.as_deref(), self.known_values.as_deref())
    }

    pub(crate) fn known_values(&self) -> Option<&Path> {
        self.known_values.as_deref()
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum FormatName {
    #[value(help = pick("Звичайний текстовий лог Odoo", "Ordinary text log of Odoo"))]
    Text,
    #[value(help = pick("JSON-лог Odoo 20", "JSON log of Odoo 20"))]
    Json,
    #[value(help = pick("Довільний текст", "Any text"))]
    Plain,
}

impl From<FormatName> for Format {
    fn from(name: FormatName) -> Self {
        match name {
            FormatName::Text => Self::Text,
            FormatName::Json => Self::Json,
            FormatName::Plain => Self::Plain,
        }
    }
}

/// Returns the description of the whole command line in the chosen language.
pub(crate) fn command() -> clap::Command {
    let language = Arg::new("lang")
        .long("lang")
        .global(true)
        .value_name(pick("МОВА", "LANGUAGE"))
        .value_parser(EnumValueParser::<Language>::new())
        .hide_possible_values(true)
        .help_heading(help::general())
        .help(pick(
            "Мова програми: uk або en; типово en або змінна OLC_LANG",
            "Language of the program: uk or en; by default en or the variable OLC_LANG",
        ));
    let version = Arg::new("version")
        .short('V')
        .long("version")
        .action(ArgAction::Version)
        .help_heading(help::general())
        .help(pick("Показати версію", "Show the version"));
    let command = explained(Cli::command(), "olc");
    command
        .disable_version_flag(true)
        .args([language, version])
        .mut_subcommands(|command| {
            let name = command.get_name().to_owned();
            let command = explained(command, &name);
            command.mut_subcommands(|command| explained(command, ""))
        })
}

/// Adds the examples of the command and the option `--help` in the chosen language.
fn explained(command: clap::Command, name: &str) -> clap::Command {
    let help = Arg::new("help")
        .short('h')
        .long("help")
        .action(ArgAction::Help)
        .help_heading(help::general())
        .help(pick(
            "Показати довідку: -h – коротку, --help – з прикладами",
            "Show the help: -h is short, --help has examples",
        ));
    let command = command
        .disable_help_flag(true)
        .disable_help_subcommand(true)
        .subcommand_value_name(pick("КОМАНДА", "COMMAND"))
        .subcommand_help_heading(pick("Команди", "Commands"));
    let command = command.arg(help);
    match help::details(name) {
        Some(details) => command.after_long_help(details),
        None => command,
    }
}

/// Runs the program with the arguments of the process.
///
/// Returns 0 on success, 1 when `scan` or `check` found secrets and 2 on failure.
pub fn run() -> ExitCode {
    let arguments: Vec<OsString> = env::args_os().collect();
    if let Err(error) = language::choose(&arguments) {
        return failure(&error);
    }
    let parsed = command().try_get_matches_from(&arguments);
    let command = match parsed.and_then(|found| Cli::from_arg_matches(&found)) {
        Ok(cli) => cli.command,
        Err(error) => return usage::answer(&error, &arguments, &command()),
    };
    let output = &mut io::stdout().lock();
    let is_answer_in_code = matches!(command, Command::Scan(_) | Command::Check(_));
    let result: Result<Outcome> = match command {
        Command::Inspect(options) => inspect::run(&options, output).map(|()| Outcome::Done),
        Command::Scan(options) => scan::run(&options, output),
        Command::Clean(options) => clean::run(&options).map(|()| Outcome::Done),
        Command::Stream(options) => stream::run(&options, output).map(|()| Outcome::Done),
        #[cfg(target_os = "linux")]
        Command::Mount(options) => mount::run(&options, output).map(|()| Outcome::Done),
        #[cfg(target_os = "linux")]
        Command::Unmount(options) => unmount::run(&options).map(|()| Outcome::Done),
        Command::Check(options) => check::run(&options, output),
        Command::Label(options) => label::run(&options, output).map(|()| Outcome::Done),
        Command::Completions(options) => completions::run(&options, output).map(|()| Outcome::Done),
        Command::Rules(options) => rules::run(&options, output).map(|()| Outcome::Done),
    };
    match result {
        Ok(Outcome::Done) => ExitCode::SUCCESS,
        Ok(Outcome::SecretsFound) => ExitCode::from(1),
        Err(error) if is_reader_gone(&error) && !is_answer_in_code => ExitCode::SUCCESS,
        Err(Error::Reported) => ExitCode::from(2),
        Err(error) => failure(&error),
    }
}

fn failure(error: &Error) -> ExitCode {
    usage::complain(&tr!("Помилка: {error}\n", "Error: {error}\n"));
    ExitCode::from(2)
}

fn is_reader_gone(error: &Error) -> bool {
    matches!(error, Error::Output(source) if source.kind() == ErrorKind::BrokenPipe)
}

pub(crate) fn choose_mode(argument: Option<Mode>, setting: Option<Mode>) -> Mode {
    argument.or(setting).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interface_is_consistent() {
        command().debug_assert();
    }
}
