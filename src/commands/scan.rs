//! `olc scan`: reports secrets without showing them.

use std::io::Write;
use std::path::PathBuf;

use clap::{Args, ValueHint};

use super::report::{Report, Style};
use super::{Outcome, learn, open};
use crate::cli::{ReadOptions, RuleOptions};
use crate::error::Result;
use crate::help;
use crate::language::pick;
use crate::log::filter::{Filter, FilterOptions};
use crate::masking::mask::{Key, Mode};

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        required = true,
        value_name = pick("ЛОГ", "LOG"),
        value_hint = ValueHint::FilePath,
        help_heading = help::arguments(),
        help = pick("Логи", "Logs")
    )]
    files: Vec<PathBuf>,
    #[arg(
        long,
        help_heading = help::result(),
        help = pick(
            "Показати кожну знахідку, а не лише підсумок",
            "Show every finding, not only the summary"
        )
    )]
    list: bool,
    #[arg(
        long,
        help_heading = help::result(),
        help = pick(
            "Вивести результат у JSON; разом із --list – по об'єкту в рядку",
            "Print the result as JSON; with --list one object per line"
        )
    )]
    json: bool,
    #[command(flatten)]
    filter: FilterOptions,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<Outcome> {
    let settings = options.rules.settings()?;
    let filter = Filter::new(&options.filter, settings.zone.as_ref())?;
    let sources = open(&options.files, &options.read, &filter)?;
    let mut engine = settings.engine(Mode::Redact, &Key::random()?)?;
    engine.set_filter(filter);
    let threads = options.read.threads();
    learn(&mut engine, &sources, threads)?;
    let style = Style {
        list: options.list,
        json: options.json,
    };
    let mut report = Report::new(&engine, style, output);
    for source in &sources {
        report.survey(source, threads)?;
    }
    report.print()?;
    Ok(report.outcome())
}
