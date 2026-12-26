//! `olc clean`: writes a copy of the log with masks in place of secrets.

use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, ValueHint};

use super::{Summary, clean_blocks, grouped, key, learn, open};
use crate::cli::{ReadOptions, RuleOptions, choose_mode};
use crate::config::Settings;
use crate::error::{Action, Error, Result};
use crate::help;
use crate::language::tr;
use crate::log::filter::{Filter, FilterOptions};
use crate::masking::engine::Engine;
use crate::masking::mask::Mode;
use crate::reading::source::Source;
use crate::writing::draft::remove_on_signals;
use crate::writing::target::{Target, is_same_file, replaceable};

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        required = true,
        value_name = tr!("LOG"),
        value_hint = ValueHint::FilePath,
        help_heading = help::arguments(),
        help = tr!("Logs; several files are processed together, with the same labels")
    )]
    files: Vec<PathBuf>,
    #[arg(
        short,
        long,
        value_name = tr!("PATH"),
        required_unless_present = "in_place",
        help_heading = help::result(),
        help = tr!("Where to write the result; a folder for several logs. A name with .gz or .zst \
            means to compress")
    )]
    output: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "output",
        help_heading = help::result(),
        help = tr!("Replace the original; together with a selection of records it needs --force")
    )]
    in_place: bool,
    #[arg(
        long,
        help_heading = help::result(),
        help = tr!("Overwrite an existing file; with --in-place and a selection, keep only the \
            selected records in the log")
    )]
    force: bool,
    #[arg(
        long,
        value_enum,
        value_name = tr!("MODE"),
        help_heading = help::masking(),
        help = tr!("What to replace values with; label by default")
    )]
    mode: Option<Mode>,
    #[arg(
        long,
        value_name = tr!("FILE"),
        value_hint = ValueHint::FilePath,
        help_heading = help::masking(),
        help = tr!("File with the key of the labels; created if it does not exist")
    )]
    key_file: Option<PathBuf>,
    #[arg(
        long,
        help_heading = help::masking(),
        help = tr!("Faster, but known secrets are not searched for in other places of the log")
    )]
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
            tr!(
                "--in-place with a selection will delete all other records from the original; \
                if you want this, add --force, and if not, write the result to another file \
                with -o"
            )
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
        eprintln!("{}", tr!("Records of the period (UTC): {period}", period));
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
    let is_own = |path: Option<&Path>| path.is_some_and(|path| is_same_file(output, path));
    let shown = output.display();
    let refusal = if is_own(options.key_file.as_deref()) {
        tr!(
            "{shown} is the key of the labels; choose another name for the result",
            shown
        )
    } else if is_own(settings.path.as_deref()) {
        tr!(
            "{shown} is the settings file; choose another name for the result",
            shown
        )
    } else if is_own(options.rules.known_values()) {
        tr!(
            "{shown} is the list of values; choose another name for the result",
            shown
        )
    } else {
        return Ok(());
    };
    Err(Error::Invalid(refusal))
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
        return Err(Error::Invalid(tr!(
            "{output} must be an existing folder: there are several logs",
            output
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
            return Err(Error::Invalid(tr!(
                "{path} is the original; to replace it, there is --in-place",
                path
            )));
        }
        if path.is_symlink() {
            fs::canonicalize(&path).map_err(Error::file(Action::Find, &path))?;
        }
        if paths.contains(&path) {
            let path = path.display();
            return Err(Error::Invalid(tr!(
                "several logs have the same name: {path}",
                path
            )));
        }
        if let Some(other) = paths.iter().find(|other| leads_to(&path, other)) {
            let (path, other) = (path.display(), other.display());
            return Err(Error::Invalid(tr!(
                "{path} and {other} lead to the same file",
                path,
                other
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
        "{}",
        tr!(
            "{path}: records: {records}, masked values: {values}",
            path = path.display(),
            records = grouped(summary.records),
            values = grouped(total)
        )
    );
    for (kind, count) in &summary.masked_by_kind {
        eprintln!(
            "  {:<10} {:>14}",
            engine.masker().names().name(*kind),
            grouped(*count)
        );
    }
}
