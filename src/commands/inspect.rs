//! `olc inspect`: tells what the log is and what happens in it.
//!
//! The statistics are gathered from the masked text, so secrets cannot get into the report.

mod stats;

use std::io::Write;
use std::path::PathBuf;

use clap::Args;

use super::{for_blocks, learn, open};
use crate::cli::{ReadOptions, RuleOptions};
use crate::error::Result;
use crate::log::filter::{Filter, FilterOptions};
use crate::masking::engine::{Block, Engine};
use crate::masking::mask::{Key, Mode};
use crate::reading::source::Source;
use stats::Stats;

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

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let settings = options.rules.settings()?;
    let filter = Filter::new(&options.filter, settings.zone.as_ref())?;
    let sources = open(&options.files, &options.read, &filter)?;
    let mut engine = settings.engine(Mode::Redact, &Key::random()?)?;
    engine.set_filter(filter);
    let threads = options.read.threads();
    learn(&mut engine, &sources, threads)?;
    for (index, source) in sources.iter().enumerate() {
        let stats = gather(&engine, source, options.top, threads)?;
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

fn gather(engine: &Engine, source: &Source, top: usize, threads: usize) -> Result<Stats> {
    let work = |block: &Block| {
        let text = engine.clean(block, source.layout, |_, _| {});
        let mut stats = Stats::new(top);
        stats.read(&text, source.layout);
        Ok(stats)
    };
    let mut total = Stats::new(top);
    for_blocks(source, threads, work, |stats| {
        total.merge(stats);
        Ok(())
    })?;
    Ok(total)
}
