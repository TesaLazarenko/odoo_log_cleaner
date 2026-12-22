//! `olc check`: makes sure that a cleaned log is safe to share.

use std::io::Write;
use std::path::PathBuf;

use clap::Args;

use super::scan::{Place, Report, Style};
use super::{for_blocks, learn, open};
use crate::bytes::{Bytes, count_lines};
use crate::cli::{ReadOptions, RuleOptions};
use crate::config::Settings;
use crate::engine::{Block, Engine};
use crate::error::{Error, Result};
use crate::filter::Filter;
use crate::known::Collector;
use crate::mask::{Key, Mode};
use crate::source::Source;

/// How much of the files is compared to tell whether they have the same layout.
const SAMPLE: u64 = 1 << 20;

/// Options of the command.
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

/// Runs the command; returns whether any secrets are left.
pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<bool> {
    let rules = &options.rules;
    let settings = Settings::load(rules.config.as_deref(), rules.known_values.as_deref())?;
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
        return report.print();
    };
    let [source] = sources.as_slice() else {
        return Err(Error::Invalid(
            "із --against можна перевірити лише один лог".to_owned(),
        ));
    };
    let original = Source::open(original)?;
    learn(&mut engine, std::slice::from_ref(&original), threads)?;
    if has_same_layout(&original, source)? {
        let mut report = Report::new(&engine, style, output);
        compare(&engine, (&original, source), threads, &mut report)?;
        return report.print();
    }
    let values = all_values(&engine, &original, threads)?;
    engine.set_known(values);
    let mut report = Report::new(&engine, style, output);
    report.survey(source, threads)?;
    report.print()
}

/// Reports the secrets of the original that stand unchanged at the same places of the copy.
fn compare(
    engine: &Engine,
    (original, cleaned): (&Source, &Source),
    threads: usize,
    report: &mut Report<'_>,
) -> Result<()> {
    let work = |block: &Block| survivors(engine, original, cleaned, block);
    let mut lines = 1;
    for_blocks(original, threads, work, |(count, places)| {
        for mut place in places {
            place.line += lines;
            report.add(cleaned, &place)?;
        }
        lines += count;
        Ok(())
    })
}

/// Tells whether the second file is the first one with stand-ins of the same length.
fn has_same_layout(original: &Source, cleaned: &Source) -> Result<bool> {
    let is_packed = original.packing.is_some() || cleaned.packing.is_some();
    if is_packed || original.size != cleaned.size {
        return Ok(false);
    }
    let size = original.size.min(SAMPLE);
    let (first, second) = (original.read(0, size)?, cleaned.read(0, size)?);
    Ok(first
        .iter()
        .zip(&second)
        .all(|(one, two)| (*one == b'\n') == (*two == b'\n')))
}

/// Finds the unchanged secrets of one block.
fn survivors(
    engine: &Engine,
    original: &Source,
    cleaned: &Source,
    block: &Block,
) -> Result<(usize, Vec<Place>)> {
    let copy = cleaned.read(block.offset, block.offset + block.data.len() as u64)?;
    let mut found = Vec::new();
    engine.visit(block, original.layout, |start, findings| {
        for finding in findings {
            let is_same = finding.pieces.iter().all(|piece| {
                let (from, to) = (start + piece.start, start + piece.end);
                block.data.cut(from, to) == copy.cut(from, to)
            });
            if is_same {
                let line = count_lines(block.data.cut(block.core.start, start + finding.start()));
                found.push(Place {
                    line,
                    kind: finding.span.kind,
                    rule: finding.span.rule,
                });
            }
        }
    });
    Ok((
        count_lines(block.data.cut(block.core.start, block.core.end)),
        found,
    ))
}

/// Collects all secrets of the original.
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
