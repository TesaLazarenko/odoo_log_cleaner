//! `olc check`: makes sure that a cleaned log is safe to share.

use std::io::Write;
use std::path::PathBuf;

use clap::Args;

use super::report::{BlockPlaces, Report, Style, places};
use super::{Outcome, for_blocks, learn, open};
use crate::bytes::Bytes;
use crate::cli::{ReadOptions, RuleOptions};
use crate::engine::{Block, Engine, Finding};
use crate::error::{Error, Result};
use crate::filter::Filter;
use crate::known::Collector;
use crate::mask::{Key, Mode};
use crate::source::Source;

const COMPARED_SIZE: u64 = 1 << 20;

#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Очищені логи
    #[arg(required = true, value_name = "ЛОГ")]
    files: Vec<PathBuf>,
    /// Оригінал: перевірити, що знайдені в ньому значення зникли
    #[arg(long, value_name = "ОРИГІНАЛ")]
    against: Option<PathBuf>,
    /// Показати кожну знахідку, а не лише підсумок
    #[arg(long)]
    list: bool,
    /// Вивести результат у JSON; разом із --list – по об'єкту в рядку
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<Outcome> {
    let settings = options.rules.settings()?;
    let sources = open(&options.files, &options.read, &Filter::default())?;
    let mut engine = settings.engine(Mode::Redact, &Key::random()?)?;
    let threads = options.read.threads();
    let style = Style {
        list: options.list,
        json: options.json,
    };
    let Some(original) = &options.against else {
        learn(&mut engine, &sources, threads)?;
        let mut report = Report::new(&engine, style, output);
        for source in &sources {
            report.survey(source, threads)?;
        }
        report.print()?;
        return Ok(report.outcome());
    };
    let [source] = sources.as_slice() else {
        return Err(Error::Invalid(
            "із --against можна перевірити лише один лог".to_owned(),
        ));
    };
    let original = Source::open(original)?;
    learn(&mut engine, std::slice::from_ref(&original), threads)?;
    if seems_to_keep_offsets(&original, source)? {
        let mut report = Report::new(&engine, style, output);
        compare(&engine, (&original, source), threads, &mut report)?;
        report.print()?;
        return Ok(report.outcome());
    }
    let values = all_values(&engine, &original, threads)?;
    engine.set_known(values);
    let mut report = Report::new(&engine, style, output);
    report.survey(source, threads)?;
    report.print()?;
    Ok(report.outcome())
}

fn compare(
    engine: &Engine,
    (original, cleaned): (&Source, &Source),
    threads: usize,
    report: &mut Report<'_>,
) -> Result<()> {
    let work = |block: &Block| survivors(engine, original, cleaned, block);
    let mut line = 1;
    for_blocks(original, threads, work, |found| {
        report.add(cleaned, line, &found)?;
        line += found.lines;
        Ok(())
    })
}

fn seems_to_keep_offsets(original: &Source, cleaned: &Source) -> Result<bool> {
    let is_packed = original.packing.is_some() || cleaned.packing.is_some();
    if is_packed || original.size_at_opening() != cleaned.size_at_opening() {
        return Ok(false);
    }
    let size = original.size_at_opening().min(COMPARED_SIZE);
    let (first, second) = (original.read(0, size)?, cleaned.read(0, size)?);
    Ok(first
        .iter()
        .zip(&second)
        .all(|(one, two)| (*one == b'\n') == (*two == b'\n')))
}

fn survivors(
    engine: &Engine,
    original: &Source,
    cleaned: &Source,
    block: &Block,
) -> Result<BlockPlaces> {
    let copy = cleaned.read(block.offset, block.offset + block.data.len() as u64)?;
    let is_kept = |start: usize, finding: &Finding| {
        finding.pieces.iter().all(|piece| {
            let (from, to) = (start + piece.start, start + piece.end);
            block.data.cut(from, to) == copy.cut(from, to)
        })
    };
    Ok(places(engine, original.layout, block, is_kept))
}

fn all_values(engine: &Engine, original: &Source, threads: usize) -> Result<Collector> {
    let mut all = Collector::default();
    let work = |block: &Block| {
        let mut found = Collector::default();
        engine.visit(block, original.layout, |_, findings| {
            for finding in findings {
                found.add(&finding.value, finding.span.kind);
            }
        });
        Ok(found)
    };
    for_blocks(original, threads, work, |found| {
        all.merge(found);
        Ok(())
    })?;
    if all.is_full {
        eprintln!("Увага: різних значень в оригіналі забагато, перевірено лише частину.");
    }
    Ok(all)
}
