//! `olc check`: makes sure that a cleaned log is safe to share.

use std::io::Write;
use std::path::PathBuf;

use clap::{Args, ValueHint};

use super::report::{BlockPlaces, Report, Style, places};
use super::{Outcome, for_blocks, learn, open, open_log};
use crate::bytes::Bytes;
use crate::cli::{ReadOptions, RuleOptions};
use crate::error::{Error, Result};
use crate::help;
use crate::language::{pick, tr};
use crate::log::filter::Filter;
use crate::masking::engine::{Block, Engine, Finding};
use crate::masking::known::Collector;
use crate::masking::mask::{Key, Mode};
use crate::reading::source::Source;

const COMPARED_SIZE: u64 = 1 << 20;

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        required = true,
        value_name = pick("ЛОГ", "LOG"),
        value_hint = ValueHint::FilePath,
        help_heading = help::arguments(),
        help = pick("Очищені логи", "Cleaned logs")
    )]
    files: Vec<PathBuf>,
    #[arg(
        long,
        value_name = pick("ОРИГІНАЛ", "ORIGINAL"),
        value_hint = ValueHint::FilePath,
        help_heading = help::result(),
        help = pick(
            "Оригінал: перевірити, що знайдені в ньому значення зникли",
            "The original: check that the values found in it are gone"
        )
    )]
    against: Option<PathBuf>,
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
            pick(
                "із --against можна перевірити лише один лог",
                "with --against only one log can be checked",
            )
            .to_owned(),
        ));
    };
    let original = open_log(original, &options.read, &Filter::default())?;
    learn(&mut engine, std::slice::from_ref(&original), threads)?;
    let has_same_shape = seems_to_keep_offsets(&original, source)?;
    if has_same_shape {
        let mut report = Report::new(&engine, style, output);
        let is_text_kept = compare(&engine, (&original, source), threads, &mut report)?;
        if is_text_kept || matches!(report.outcome(), Outcome::SecretsFound) {
            report.print()?;
            return Ok(report.outcome());
        }
    }
    let values = all_values(&engine, &original, threads)?;
    engine.set_known(values);
    let mut report = Report::new(&engine, style, output);
    if has_same_shape {
        let is_from_original = |finding: &Finding| engine.knows(&finding.value);
        report.survey_chosen(source, threads, is_from_original)?;
    } else {
        report.survey(source, threads)?;
    }
    report.print()?;
    Ok(report.outcome())
}

/// Reports the secrets left at their places; returns whether the text around them is the same.
fn compare(
    engine: &Engine,
    (original, cleaned): (&Source, &Source),
    threads: usize,
    report: &mut Report<'_>,
) -> Result<bool> {
    let work = |block: &Block| survivors(engine, original, cleaned, block);
    let mut line = 1;
    let mut is_text_kept = true;
    for_blocks(original, threads, work, |found| {
        report.add(cleaned, line, &found.places)?;
        line += found.places.lines;
        is_text_kept &= found.is_text_kept;
        Ok(())
    })?;
    Ok(is_text_kept)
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

struct Survivors {
    places: BlockPlaces,
    is_text_kept: bool,
}

fn survivors(
    engine: &Engine,
    original: &Source,
    cleaned: &Source,
    block: &Block,
) -> Result<Survivors> {
    let copy = cleaned.read(block.offset, block.offset + block.data.len() as u64)?;
    let is_same = |from: usize, to: usize| block.data.cut(from, to) == copy.cut(from, to);
    let mut is_text_kept = true;
    let mut compared = block.core.start;
    let is_kept = |start: usize, finding: &Finding| {
        let mut is_secret_kept = true;
        for piece in &finding.pieces {
            let (from, to) = (start + piece.start, start + piece.end);
            is_text_kept &= from <= compared || is_same(compared, from);
            compared = compared.max(to);
            is_secret_kept &= is_same(from, to);
        }
        is_secret_kept
    };
    let places = places(engine, original.layout, block, is_kept);
    is_text_kept &= compared >= block.core.end || is_same(compared, block.core.end);
    Ok(Survivors {
        places,
        is_text_kept,
    })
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
        eprintln!(
            "{}",
            tr!(
                "Увага: різних значень в оригіналі забагато, перевірено лише частину.",
                "Warning: the original has too many different values, only a part was checked."
            )
        );
    }
    Ok(all)
}
