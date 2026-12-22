//! `olc inspect`: tells what the log is and what happens in it.
//!
//! The statistics are gathered from the masked text, so secrets cannot get into the report.

mod stats;

use std::io::Write;
use std::path::PathBuf;

use clap::Args;

use super::{for_blocks, learn, open};
use crate::cli::{ReadOptions, RuleOptions};
use crate::config::Settings;
use crate::engine::{Block, Engine};
use crate::error::Result;
use crate::filter::{Filter, FilterOptions};
use crate::mask::{Key, Mode};
use crate::source::Source;
use stats::Stats;

/// Options of the command.
#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Логи
    #[arg(required = true, value_name = "ЛОГ")]
    files: Vec<PathBuf>,
    /// Скільки рядків показувати в кожній таблиці
    #[arg(long, value_name = "N", default_value_t = 10)]
    top: usize,
    /// Вивести результат у JSON, по об'єкту на файл
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    filter: FilterOptions,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

/// Runs the command.
pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let settings = Settings::load(
        options.rules.config.as_deref(),
        options.rules.known_values.as_deref(),
    )?;
    let filter = Filter::new(&options.filter, settings.zone.as_ref())?;
    let sources = open(&options.files, &options.read, &filter)?;
    let mut engine = settings.engine(Mode::Redact, &Key::random()?)?;
    engine.set_filter(filter);
    let threads = options.read.threads();
    learn(&mut engine, &sources, threads)?;
    for (index, source) in sources.iter().enumerate() {
        let stats = gather(&engine, source, threads)?;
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

fn gather(engine: &Engine, source: &Source, threads: usize) -> Result<Stats> {
    let work = |block: &Block| {
        let text = engine.clean(block, source.layout, |_, _| {});
        let mut stats = Stats::default();
        stats.read(&text, source.layout);
        Ok(stats)
    };
    let mut total = Stats::default();
    for_blocks(source, threads, work, |stats| {
        total.merge(stats);
        Ok(())
    })?;
    Ok(total)
}
