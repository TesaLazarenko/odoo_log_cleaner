//! `olc inspect`: tells what the log is and what happens in it.
//!
//! The statistics are gathered from the masked text, so secrets cannot get into the report.

mod stats;

use std::io::Write;
use std::path::PathBuf;

use clap::{Args, ValueHint};

use super::{for_blocks, learn, open};
use crate::cli::{ReadOptions, RuleOptions};
use crate::error::Result;
use crate::help;
use crate::language::{Language, pick};
use crate::log::filter::{Filter, FilterOptions};
use crate::masking::engine::{Block, Engine};
use crate::masking::mask::{Key, Mode};
use crate::reading::source::Source;
use stats::Stats;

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
        value_name = "N",
        default_value_t = 10,
        help_heading = help::result(),
        help = pick(
            "Скільки рядків показувати в кожній таблиці",
            "How many lines to show in every table"
        )
    )]
    top: usize,
    #[arg(
        long,
        help_heading = help::result(),
        help = pick(
            "Вивести результат у JSON англійською, по об'єкту на файл",
            "Print the result as JSON in English, one object per file"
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

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let settings = options.rules.settings()?;
    let filter = Filter::new(&options.filter, settings.zone.as_ref())?;
    let sources = open(&options.files, &options.read, &filter)?;
    let mut engine = settings.engine(Mode::Redact, &Key::random()?)?;
    engine.set_filter(filter);
    learn(&mut engine, &sources, options.read.threads())?;
    let language = if options.json {
        Language::En
    } else {
        Language::current()
    };
    for (index, source) in sources.iter().enumerate() {
        let stats = gather(&engine, source, options, language)?;
        if options.json {
            writeln!(output, "{}", stats.to_json(source, options.top))?;
        } else {
            if index > 0 {
                writeln!(output)?;
            }
            stats.print(source, options.top, output)?;
        }
    }
    Ok(())
}

fn gather(
    engine: &Engine,
    source: &Source,
    options: &Options,
    language: Language,
) -> Result<Stats> {
    let (top, threads) = (options.top, options.read.threads());
    let work = |block: &Block| {
        let text = engine.clean(block, source.layout, |_, _| {});
        let mut stats = Stats::new(top, language);
        stats.read(&text, source.layout);
        Ok(stats)
    };
    let mut total = Stats::new(top, language);
    for_blocks(source, threads, work, |stats| {
        total.merge(stats);
        Ok(())
    })?;
    Ok(total)
}
