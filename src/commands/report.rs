//! What `scan` and `check` print about the places of secrets.

use std::collections::BTreeMap;
use std::io::Write;

use serde_json::json;

use super::{Outcome, for_blocks, grouped};
use crate::bytes::{Bytes, count_lines};
use crate::detect::Rule;
use crate::error::Result;
use crate::language::{pick, tr};
use crate::log::record::Layout;
use crate::masking::engine::{Block, Engine, Finding};
use crate::masking::kind::Kind;
use crate::reading::parallel::in_order;
use crate::reading::source::{CHUNK, Source};

#[derive(Clone, Copy)]
pub(super) struct Style {
    pub(super) list: bool,
    pub(super) json: bool,
}

struct Place {
    lines_before: usize,
    kind: Kind,
    rule: Rule,
}

pub(super) struct BlockPlaces {
    pub(super) lines: usize,
    places: Vec<Place>,
}

struct Group {
    count: u64,
    first: String,
}

pub(super) struct Report<'a> {
    engine: &'a Engine,
    style: Style,
    output: &'a mut dyn Write,
    groups: BTreeMap<(Kind, Rule), Group>,
}

impl<'a> Report<'a> {
    pub(super) fn new(engine: &'a Engine, style: Style, output: &'a mut dyn Write) -> Self {
        Self {
            engine,
            style,
            output,
            groups: BTreeMap::new(),
        }
    }

    pub(super) fn survey(&mut self, source: &Source, threads: usize) -> Result<()> {
        self.survey_chosen(source, threads, |_| true)
    }

    pub(super) fn survey_chosen(
        &mut self,
        source: &Source,
        threads: usize,
        is_wanted: impl Fn(&Finding) -> bool + Sync,
    ) -> Result<()> {
        let engine = self.engine;
        let work = |block: &Block| {
            let is_wanted = |_, finding: &Finding| is_wanted(finding);
            Ok(places(engine, source.layout, block, is_wanted))
        };
        let mut line = 1 + skipped_lines(source, threads)?;
        for_blocks(source, threads, work, |found| {
            self.add(source, line, &found)?;
            line += found.lines;
            Ok(())
        })
    }

    pub(super) fn add(
        &mut self,
        source: &Source,
        first_line: usize,
        block: &BlockPlaces,
    ) -> Result<()> {
        for place in &block.places {
            let line = first_line + place.lines_before;
            let group = self.groups.entry((place.kind, place.rule));
            let group = group.or_insert_with(|| Group {
                count: 0,
                first: format!("{}:{line}", source.path.display()),
            });
            group.count += 1;
            if self.style.list {
                self.print_place(source, line, place)?;
            }
        }
        Ok(())
    }

    fn print_place(&mut self, source: &Source, line: usize, place: &Place) -> Result<()> {
        let kind = self.engine.masker().names().name(place.kind);
        let (method, name) = (place.rule.method.name(), place.rule.name);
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
        Ok(())
    }

    pub(super) fn outcome(&self) -> Outcome {
        if self.groups.is_empty() {
            Outcome::Done
        } else {
            Outcome::SecretsFound
        }
    }

    pub(super) fn print(&mut self) -> Result<()> {
        let style = self.style;
        let output = &mut self.output;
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
            return Ok(());
        }
        if self.groups.is_empty() {
            writeln!(
                output,
                "{}",
                tr!("Чутливих даних не знайдено.", "No sensitive data found.")
            )?;
            return Ok(());
        }
        writeln!(
            output,
            "{}",
            tr!(
                "Знайдено чутливих значень: {}\n",
                "Sensitive values found: {}\n",
                grouped(total)
            )
        )?;
        writeln!(
            output,
            "{}",
            tr!(
                "{:<10} {:<26} {:>12}  ПЕРШЕ МІСЦЕ",
                "{:<10} {:<26} {:>12}  FIRST PLACE",
                pick("ТИП", "KIND"),
                pick("ПРАВИЛО", "RULE"),
                pick("КІЛЬКІСТЬ", "COUNT")
            )
        )?;
        for (kind, rule, group) in rows {
            let count = grouped(group.count);
            writeln!(output, "{kind:<10} {rule:<26} {count:>12}  {}", group.first)?;
        }
        Ok(())
    }
}

fn skipped_lines(source: &Source, threads: usize) -> Result<usize> {
    let end = source.chosen_bytes()?.start;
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

pub(super) fn places(
    engine: &Engine,
    layout: Layout,
    block: &Block,
    mut is_wanted: impl FnMut(usize, &Finding) -> bool,
) -> BlockPlaces {
    let mut places = Vec::new();
    let mut lines_before = 0;
    let mut counted = block.core.start;
    engine.visit(block, layout, |start, findings| {
        for finding in findings {
            let at = start + finding.start();
            lines_before += count_lines(block.data.cut(counted, at));
            counted = counted.max(at);
            if is_wanted(start, finding) {
                places.push(Place {
                    lines_before,
                    kind: finding.span.kind,
                    rule: finding.span.rule,
                });
            }
        }
    });
    BlockPlaces {
        lines: count_lines(block.data.cut(block.core.start, block.core.end)),
        places,
    }
}
