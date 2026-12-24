//! `olc clean`: writes a copy of the log with masks in place of secrets.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;

use super::{Summary, clean_blocks, grouped, key, learn, open};
use crate::cli::{ReadOptions, RuleOptions, choose_mode};
use crate::config::Settings;
use crate::error::{Error, Result};
use crate::log::filter::{Filter, FilterOptions};
use crate::masking::engine::Engine;
use crate::masking::mask::Mode;
use crate::reading::source::Source;
use crate::writing::draft::remove_on_signals;
use crate::writing::target::{Target, is_same_file, replaceable};

#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Логи; кілька файлів обробляються разом, з однаковими мітками
    #[arg(required = true, value_name = "ЛОГ")]
    files: Vec<PathBuf>,
    /// Куди записати результат; для кількох логів – папка. Назва на .gz або .zst – стиснути
    #[arg(short, long, value_name = "ШЛЯХ", required_unless_present = "in_place")]
    output: Option<PathBuf>,
    /// Замінити оригінал; разом із відбором записів потребує --force
    #[arg(long, conflicts_with = "output")]
    in_place: bool,
    /// Перезаписати наявний файл; із --in-place і відбором – лишити в лозі тільки відібране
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

pub(crate) fn run(options: &Options) -> Result<()> {
    let settings = options.rules.settings()?;
    let filter = Filter::new(&options.filter, settings.zone.as_ref())?;
    if options.in_place && !filter.is_empty() && !options.force {
        return Err(Error::Invalid(
            "--in-place із відбором видалить з оригіналу всі інші записи; якщо це потрібно, \
            додайте --force, а якщо ні – запишіть результат в інший файл через -o"
                .to_owned(),
        ));
    }
    let period = filter.period();
    let sources = open(&options.files, &options.read, &filter)?;
    let outputs = outputs(options)?;
    for output in &outputs {
        refuse_own_files(output, options, &settings)?;
    }
    let key = key(options.key_file.as_deref())?;
    let mode = choose_mode(options.mode, settings.mode);
    let mut engine = settings.engine(mode, &key)?;
    engine.set_filter(filter);
    let threads = options.read.threads();
    remove_on_signals();
    if let Some(period) = period {
        eprintln!("Записи за час (UTC): {period}");
    }
    if !options.one_pass {
        learn(&mut engine, &sources, threads)?;
    }
    for (source, output) in sources.iter().zip(&outputs) {
        let (mut target, path) = match output {
            Output::File(path) => (Target::create(path, options.force)?, path),
            Output::InPlace => (Target::replace(source)?, &source.path),
        };
        let summary = clean(&engine, source, threads, &mut target)?;
        target.finish()?;
        report(&engine, path, &summary);
    }
    Ok(())
}

/// Protects the key, the settings and the list of values from being replaced with a log.
fn refuse_own_files(output: &Output, options: &Options, settings: &Settings) -> Result<()> {
    let Output::File(output) = output else {
        return Ok(());
    };
    let own = [
        (options.key_file.as_deref(), "ключ міток"),
        (settings.path.as_deref(), "файл налаштувань"),
        (options.rules.known_values(), "список значень"),
    ];
    for (path, title) in own {
        if path.is_some_and(|path| is_same_file(output, path)) {
            let output = output.display();
            return Err(Error::Invalid(format!(
                "{output} – це {title}; оберіть іншу назву для результату"
            )));
        }
    }
    Ok(())
}

fn leads_to(path: &Path, other: &Path) -> bool {
    let (path, other) = (fs::canonicalize(path), fs::canonicalize(other));
    path.is_ok_and(|path| other.is_ok_and(|other| path == other))
}

enum Output {
    File(PathBuf),
    InPlace,
}

fn outputs(options: &Options) -> Result<Vec<Output>> {
    let Some(output) = &options.output else {
        return Ok(options.files.iter().map(|_| Output::InPlace).collect());
    };
    if options.files.len() > 1 && !output.is_dir() {
        let output = output.display();
        return Err(Error::Invalid(format!(
            "{output} має бути наявною папкою: логів кілька"
        )));
    }
    let mut paths: Vec<PathBuf> = Vec::with_capacity(options.files.len());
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
        if path.is_symlink() {
            fs::canonicalize(&path).map_err(Error::file("знайти", &path))?;
        }
        if paths.contains(&path) {
            let path = path.display();
            return Err(Error::Invalid(format!(
                "кілька логів мають однакову назву: {path}"
            )));
        }
        if let Some(other) = paths.iter().find(|other| leads_to(&path, other)) {
            let (path, other) = (path.display(), other.display());
            return Err(Error::Invalid(format!(
                "{path} і {other} ведуть до одного файлу"
            )));
        }
        replaceable(&path, options.force)?;
        paths.push(path);
    }
    Ok(paths.into_iter().map(Output::File).collect())
}

fn clean(
    engine: &Engine,
    source: &Source,
    threads: usize,
    target: &mut Target<'_>,
) -> Result<Summary> {
    let mut total = Summary::default();
    let packing = target.packing();
    clean_blocks(engine, source, threads, packing, |text, summary| {
        total.records += summary.records;
        for (kind, count) in summary.masked_by_kind {
            *total.masked_by_kind.entry(kind).or_default() += count;
        }
        target.write(text)
    })?;
    Ok(total)
}

fn report(engine: &Engine, path: &Path, summary: &Summary) {
    let total = summary.masked_by_kind.values().sum();
    eprintln!(
        "{}: записів {}, замасковано значень {}",
        path.display(),
        grouped(summary.records),
        grouped(total)
    );
    for (kind, count) in &summary.masked_by_kind {
        eprintln!(
            "  {:<10} {:>14}",
            engine.masker().names().name(*kind),
            grouped(*count)
        );
    }
}
