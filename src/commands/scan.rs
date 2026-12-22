//! `olc scan`: reports secrets without showing them.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

use clap::Args;
use serde_json::json;

use super::{for_blocks, grouped, learn, open};
use crate::bytes::{Bytes, count_lines};
use crate::cli::{ReadOptions, RuleOptions};
use crate::config::Settings;
use crate::detect::Rule;
use crate::engine::{Block, Engine};
use crate::error::Result;
use crate::filter::{Filter, FilterOptions};
use crate::kind::Kind;
use crate::mask::{Key, Mode};
use crate::parallel::in_order;
use crate::source::{CHUNK, Source};

/// Options of the command.
#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Логи
    #[arg(required = true, value_name = "ЛОГ")]
    files: Vec<PathBuf>,
    /// Показати кожну знахідку, а не лише підсумок
    #[arg(long)]
    list: bool,
    /// Вивести результат у JSON; разом із --list – по об'єкту в рядку
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    filter: FilterOptions,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

/// How findings are printed.
#[derive(Clone, Copy)]
pub(super) struct Style {
    /// Print every finding.
    pub(super) list: bool,
    /// Print JSON.
    pub(super) json: bool,
}

/// Where a secret was found.
pub(super) struct Place {
    pub(super) line: usize,
    pub(super) kind: Kind,
    pub(super) rule: Rule,
}

/// Findings of one kind made by one rule.
struct Group {
    count: u64,
    first: String,
}

/// Findings in all files.
pub(super) struct Report<'a> {
    engine: &'a Engine,
    style: Style,
    output: &'a mut dyn Write,
    groups: BTreeMap<(Kind, Rule), Group>,
}

/// Runs the command; returns whether anything was found.
pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<bool> {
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
    let style = Style {
        list: options.list,
        json: options.json,
    };
    let mut report = Report::new(&engine, style, output);
    for source in &sources {
        report.survey(source, threads)?;
    }
    report.print()
}

impl<'a> Report<'a> {
    /// Creates an empty report.
    pub(super) fn new(engine: &'a Engine, style: Style, output: &'a mut dyn Write) -> Self {
        Self {
            engine,
            style,
            output,
            groups: BTreeMap::new(),
        }
    }

    /// Searches the log and adds the findings to the report.
    pub(super) fn survey(&mut self, source: &Source, threads: usize) -> Result<()> {
        let engine = self.engine;
        let work = |block: &Block| Ok(places(engine, source, block));
        let mut lines = 1 + skipped_lines(source, threads)?;
        for_blocks(source, threads, work, |(count, places)| {
            for mut place in places {
                place.line += lines;
                self.add(source, &place)?;
            }
            lines += count;
            Ok(())
        })
    }

    /// Adds one finding and prints it if the user wants the full list.
    pub(super) fn add(&mut self, source: &Source, place: &Place) -> Result<()> {
        let Place { line, kind, rule } = *place;
        let group = self.groups.entry((kind, rule)).or_insert_with(|| Group {
            count: 0,
            first: format!("{}:{line}", source.path.display()),
        });
        group.count += 1;
        if self.style.list {
            let kind = self.engine.masker().names().name(kind);
            let (method, name) = (rule.method.name(), rule.name);
            let file = source.path.display();
            if self.style.json {
                let file = file.to_string();
                let rule = format!("{method}/{name}");
                writeln!(
                    self.output,
                    "{}",
                    json!({"file": file, "line": line, "kind": kind, "rule": rule})
                )?;
            } else {
                writeln!(self.output, "{file}:{line}: {kind} ({method}/{name})")?;
            }
        }
        Ok(())
    }

    /// Prints the summary; returns whether anything was found.
    pub(super) fn print(&mut self) -> Result<bool> {
        let style = self.style;
        let output = &mut self.output;
        let is_found = !self.groups.is_empty();
        let total: u64 = self.groups.values().map(|group| group.count).sum();
        let rows = self.groups.iter().map(|((kind, rule), group)| {
            let rule = format!("{}/{}", rule.method.name(), rule.name);
            (self.engine.masker().names().name(*kind), rule, group)
        });
        if style.json {
            if !style.list {
                let rows: Vec<_> = rows
                    .map(|(kind, rule, group)| {
                        json!({"kind": kind, "rule": rule, "count": group.count, "first": group.first})
                    })
                    .collect();
                writeln!(output, "{}", json!({"total": total, "groups": rows}))?;
            }
            return Ok(is_found);
        }
        if !is_found {
            writeln!(output, "Чутливих даних не знайдено.")?;
            return Ok(false);
        }
        writeln!(output, "Знайдено чутливих значень: {}\n", grouped(total))?;
        writeln!(
            output,
            "{:<10} {:<26} {:>12}  ПЕРШЕ МІСЦЕ",
            "ТИП", "ПРАВИЛО", "КІЛЬКІСТЬ"
        )?;
        for (kind, rule, group) in rows {
            let count = grouped(group.count);
            writeln!(output, "{kind:<10} {rule:<26} {count:>12}  {}", group.first)?;
        }
        Ok(true)
    }
}

/// Counts the lines before the first chosen block.
fn skipped_lines(source: &Source, threads: usize) -> Result<usize> {
    let end = source.range()?.start;
    let starts = (0..end).step_by(CHUNK).map(Ok);
    let work = |start: u64| {
        let text = source.read(start, end.min(start + CHUNK as u64))?;
        Ok(count_lines(&text))
    };
    let mut lines = 0;
    in_order(starts, threads, work, |count| {
        lines += count;
        Ok(())
    })?;
    Ok(lines)
}

/// Finds secrets in a block; the lines are counted from its beginning.
fn places(engine: &Engine, source: &Source, block: &Block) -> (usize, Vec<Place>) {
    let mut found = Vec::new();
    let mut line = 0;
    let mut counted = block.core.start;
    engine.visit(block, source.layout, |start, findings| {
        for finding in findings {
            let at = start + finding.start();
            line += count_lines(block.data.cut(counted, at));
            counted = counted.max(at);
            found.push(Place {
                line,
                kind: finding.span.kind,
                rule: finding.span.rule,
            });
        }
    });
    (
        count_lines(block.data.cut(block.core.start, block.core.end)),
        found,
    )
}
