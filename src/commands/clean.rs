//! `olc clean`: writes a copy of the log with masks in place of secrets.

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::Args;

use super::{for_blocks, grouped, learn, open};
use crate::cli::{ReadOptions, RuleOptions, choose_mode};
use crate::config::Settings;
use crate::engine::{Block, Engine};
use crate::error::{Error, Result};
use crate::files::{Source, Target, is_same_file};
use crate::kind::Kind;
use crate::mask::{Key, Mode};

/// Options of the command.
#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Логи; кілька файлів обробляються разом, з однаковими мітками
    #[arg(required = true, value_name = "ЛОГ")]
    files: Vec<PathBuf>,
    /// Куди записати результат; для кількох логів – папка
    #[arg(short, long, value_name = "ШЛЯХ", required_unless_present = "in_place")]
    output: Option<PathBuf>,
    /// Замінити оригінал
    #[arg(long, conflicts_with = "output")]
    in_place: bool,
    /// Перезаписати наявний файл
    #[arg(long)]
    force: bool,
    /// Чим замінювати значення; типово label
    #[arg(long, value_enum, value_name = "РЕЖИМ")]
    mode: Option<Mode>,
    /// Файл із ключем міток; якщо його немає, буде створено
    #[arg(long, value_name = "ФАЙЛ")]
    key_file: Option<PathBuf>,
    /// Швидше, але без пошуку вже знайдених секретів в інших місцях лога
    #[arg(long)]
    one_pass: bool,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

/// Numbers of masked values by kind.
#[derive(Default)]
struct Summary {
    records: u64,
    kinds: BTreeMap<Kind, u64>,
}

/// Runs the command.
pub(crate) fn run(options: &Options) -> Result<()> {
    let settings = Settings::load(
        options.rules.config.as_deref(),
        options.rules.known_values.as_deref(),
    )?;
    let sources = open(&options.files, &options.read)?;
    let outputs = outputs(options)?;
    let key = key(options)?;
    let mode = choose_mode(options.mode, settings.mode);
    let mut engine = settings.engine(mode, &key)?;
    let threads = options.read.threads();
    if !options.one_pass {
        learn(&mut engine, &sources, threads)?;
    }
    for (source, output) in sources.iter().zip(&outputs) {
        let mut target = match output {
            Some(path) => Target::create(path, options.force)?,
            None => Target::replace(source)?,
        };
        let summary = clean(&engine, source, threads, &mut target)?;
        target.finish(output.is_none().then_some(source))?;
        report(&engine, output.as_ref().unwrap_or(&source.path), &summary);
    }
    Ok(())
}

fn key(options: &Options) -> Result<Key> {
    let Some(path) = &options.key_file else {
        return Key::random();
    };
    let key = Key::read_or_create(path)?;
    if Key::is_exposed(path) {
        eprintln!(
            "Увага: ключ {} можуть прочитати інші користувачі.",
            path.display()
        );
    }
    Ok(key)
}

/// Returns the paths of the results; `None` means that the original is replaced.
fn outputs(options: &Options) -> Result<Vec<Option<PathBuf>>> {
    let Some(output) = &options.output else {
        return Ok(vec![None; options.files.len()]);
    };
    if options.files.len() > 1 && !output.is_dir() {
        let output = output.display();
        return Err(Error::Invalid(format!(
            "{output} має бути наявною папкою: логів кілька"
        )));
    }
    let mut paths: Vec<Option<PathBuf>> = Vec::with_capacity(options.files.len());
    for file in &options.files {
        let name = file.file_name().unwrap_or_default();
        let path = if output.is_dir() {
            output.join(name)
        } else {
            output.clone()
        };
        if options.files.iter().any(|file| is_same_file(&path, file)) {
            let path = path.display();
            return Err(Error::Invalid(format!(
                "{path} – оригінал; щоб замінити його, є --in-place"
            )));
        }
        if paths.contains(&Some(path.clone())) {
            let path = path.display();
            return Err(Error::Invalid(format!(
                "кілька логів мають однакову назву: {path}"
            )));
        }
        paths.push(Some(path));
    }
    Ok(paths)
}

fn clean(engine: &Engine, source: &Source, threads: usize, target: &mut Target) -> Result<Summary> {
    let mut total = Summary::default();
    let work = |block: &Block| {
        let mut summary = Summary::default();
        let output = engine.clean(block, source.format, |_, findings| {
            summary.records += 1;
            for finding in findings {
                *summary.kinds.entry(finding.span.kind).or_default() += 1;
            }
        });
        Ok((output, summary))
    };
    for_blocks(source, threads, work, |(output, summary)| {
        total.records += summary.records;
        for (kind, count) in summary.kinds {
            *total.kinds.entry(kind).or_default() += count;
        }
        target.write(&output)
    })?;
    Ok(total)
}

fn report(engine: &Engine, path: &std::path::Path, summary: &Summary) {
    let total = summary.kinds.values().sum();
    eprintln!(
        "{}: записів {}, замасковано значень {}",
        path.display(),
        grouped(summary.records),
        grouped(total)
    );
    for (kind, count) in &summary.kinds {
        eprintln!(
            "  {:<10} {:>14}",
            engine.masker().names().name(*kind),
            grouped(*count)
        );
    }
}
