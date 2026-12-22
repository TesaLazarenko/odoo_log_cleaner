//! `olc clean`: writes a copy of the log with masks in place of secrets.

use std::path::{Path, PathBuf};

use clap::Args;

use super::{Summary, clean_blocks, grouped, key, learn, open};
use crate::cli::{ReadOptions, RuleOptions, choose_mode};
use crate::config::Settings;
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::filter::{Filter, FilterOptions};
use crate::mask::Mode;
use crate::source::Source;
use crate::target::{Target, is_same_file};

/// Options of the command.
#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Логи; кілька файлів обробляються разом, з однаковими мітками
    #[arg(required = true, value_name = "ЛОГ")]
    files: Vec<PathBuf>,
    /// Куди записати результат; для кількох логів – папка. Назва на .gz або .zst – стиснути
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
    filter: FilterOptions,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

/// Runs the command.
pub(crate) fn run(options: &Options) -> Result<()> {
    let settings = Settings::load(
        options.rules.config.as_deref(),
        options.rules.known_values.as_deref(),
    )?;
    let filter = Filter::new(&options.filter, settings.zone.as_ref())?;
    let period = filter.period();
    let sources = open(&options.files, &options.read, &filter)?;
    let outputs = outputs(options)?;
    let key = key(options.key_file.as_deref())?;
    let mode = choose_mode(options.mode, settings.mode);
    let mut engine = settings.engine(mode, &key)?;
    engine.set_filter(filter);
    let threads = options.read.threads();
    if let Some(period) = period {
        eprintln!("Записи за час (UTC): {period}");
    }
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
    let packing = target.packing();
    clean_blocks(engine, source, threads, packing, |text, summary| {
        total.records += summary.records;
        for (kind, count) in summary.kinds {
            *total.kinds.entry(kind).or_default() += count;
        }
        target.write(text)
    })?;
    Ok(total)
}

fn report(engine: &Engine, path: &Path, summary: &Summary) {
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
