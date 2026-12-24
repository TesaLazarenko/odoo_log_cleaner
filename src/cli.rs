//! Command-line interface.

use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::commands::{Outcome, check, clean, inspect, label, rules, scan, stream};
#[cfg(target_os = "linux")]
use crate::commands::{mount, unmount};
use crate::config::Settings;
use crate::error::{Error, Result};
use crate::log::record::{Format, Layout};
use crate::masking::mask::Mode;

/// Робота з логами Odoo: огляд, пошук чутливих даних і їх маскування.
#[derive(Debug, Parser)]
#[command(
    name = "olc",
    version,
    arg_required_else_help = true,
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Показати, що це за лог і що в ньому відбувається
    Inspect(inspect::Options),
    /// Знайти чутливі дані, нічого не змінюючи
    Scan(scan::Options),
    /// Створити замаскований файл
    Clean(clean::Options),
    /// Маскувати лог під час читання: файл, архів, стандартний вхід або живий лог
    Stream(stream::Options),
    /// Показати лог замаскованим файлом у папці, не створюючи копії
    #[cfg(target_os = "linux")]
    Mount(mount::Options),
    /// Прибрати те, що зробив mount
    #[cfg(target_os = "linux")]
    Unmount(unmount::Options),
    /// Перевірити, що у файлі не лишилося чутливих даних
    Check(check::Options),
    /// Дізнатися, яка мітка відповідає значенню
    Label(label::Options),
    /// Показати правила або перевірити їх на прикладі
    Rules(rules::Options),
}

#[derive(Debug, Args)]
pub(crate) struct ReadOptions {
    /// Формат лога; типово визначається автоматично
    #[arg(long, value_enum, value_name = "ФОРМАТ")]
    pub(crate) format: Option<FormatName>,
    /// Кількість потоків; типово за кількістю ядер
    #[arg(long, value_name = "N")]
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
pub(crate) struct RuleOptions {
    /// Файл налаштувань; типово olc.toml у поточній папці
    #[arg(long, value_name = "ФАЙЛ")]
    config: Option<PathBuf>,
    /// Файл зі значеннями, які треба сховати обов'язково, по одному в рядку
    #[arg(long, value_name = "ФАЙЛ")]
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
    /// Звичайний текстовий лог Odoo
    Text,
    /// JSON-лог Odoo 20
    Json,
    /// Довільний текст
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

/// Runs the program with the arguments of the process.
///
/// Returns 0 on success, 1 when `scan` or `check` found secrets and 2 on failure.
pub fn run() -> ExitCode {
    let output = &mut io::stdout().lock();
    let command = Cli::parse().command;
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
        Command::Rules(options) => rules::run(&options, output).map(|()| Outcome::Done),
    };
    match result {
        Ok(Outcome::Done) => ExitCode::SUCCESS,
        Ok(Outcome::SecretsFound) => ExitCode::from(1),
        Err(error) if is_reader_gone(&error) && !is_answer_in_code => ExitCode::SUCCESS,
        Err(Error::Reported) => ExitCode::from(2),
        Err(error) => {
            eprintln!("Помилка: {error}");
            ExitCode::from(2)
        }
    }
}

fn is_reader_gone(error: &Error) -> bool {
    matches!(error, Error::Output(source) if source.kind() == ErrorKind::BrokenPipe)
}

pub(crate) fn choose_mode(argument: Option<Mode>, setting: Option<Mode>) -> Mode {
    argument.or(setting).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn the_interface_is_consistent() {
        Cli::command().debug_assert();
    }
}
