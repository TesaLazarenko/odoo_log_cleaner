//! Command-line interface.

use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::commands::{check, clean, inspect, label, rules, scan, stream};
#[cfg(target_os = "linux")]
use crate::commands::{mount, unmount};
use crate::error::{Error, Result};
use crate::mask::Mode;
use crate::record::Format;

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

/// Options of the commands that read logs.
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
    /// Number of threads to use.
    pub(crate) fn threads(&self) -> usize {
        let chosen = self.threads.map(usize::from).filter(|&count| count > 0);
        chosen.unwrap_or_else(|| thread::available_parallelism().map_or(1, usize::from))
    }
}

/// Options of the commands that look for secrets.
#[derive(Debug, Args)]
pub(crate) struct RuleOptions {
    /// Файл налаштувань; типово olc.toml у поточній папці
    #[arg(long, value_name = "ФАЙЛ")]
    pub(crate) config: Option<PathBuf>,
    /// Файл зі значеннями, які треба сховати обов'язково, по одному в рядку
    #[arg(long, value_name = "ФАЙЛ")]
    pub(crate) known_values: Option<PathBuf>,
}

/// Format names for the command line.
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
    let result: Result<bool> = match Cli::parse().command {
        Command::Inspect(options) => inspect::run(&options, output).map(|()| false),
        Command::Scan(options) => scan::run(&options, output),
        Command::Clean(options) => clean::run(&options).map(|()| false),
        Command::Stream(options) => stream::run(&options, output).map(|()| false),
        #[cfg(target_os = "linux")]
        Command::Mount(options) => mount::run(&options, output).map(|()| false),
        #[cfg(target_os = "linux")]
        Command::Unmount(options) => unmount::run(&options).map(|()| false),
        Command::Check(options) => check::run(&options, output),
        Command::Label(options) => label::run(&options, output).map(|()| false),
        Command::Rules(options) => rules::run(&options, output).map(|()| false),
    };
    match result {
        Ok(false) => ExitCode::SUCCESS,
        Ok(true) => ExitCode::from(1),
        // The reader of the output has seen enough, for example `head`.
        Err(Error::Output(error)) if error.kind() == ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(Error::Reported) => ExitCode::from(2),
        Err(error) => {
            eprintln!("Помилка: {error}");
            ExitCode::from(2)
        }
    }
}

/// Chooses the mode: the command line, then the settings, then the default one.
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
