//! `olc scan`: reports secrets without showing them.

use std::io::Write;
use std::path::PathBuf;

use clap::Args;

use super::report::{Report, Style};
use super::{Outcome, learn, open};
use crate::cli::{ReadOptions, RuleOptions};
use crate::error::Result;
use crate::log::filter::{Filter, FilterOptions};
use crate::masking::mask::{Key, Mode};

#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Логи
    #[arg(required = true, value_name = "ЛОГ")]
    files: Vec<PathBuf>,
    /// Показати кожну знахідку, а не лише підсумок
    #[arg(long)]
    list: bool,
    /// Вивести результат у JSON; разом із --list – по об'єкту в рядку
    #[arg(long)]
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
