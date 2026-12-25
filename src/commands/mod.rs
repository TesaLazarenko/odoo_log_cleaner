//! Commands of the program.

pub(crate) mod check;
pub(crate) mod clean;
pub(crate) mod completions;
pub(crate) mod inspect;
pub(crate) mod label;
#[cfg(target_os = "linux")]
pub(crate) mod mount;
mod report;
pub(crate) mod rules;
pub(crate) mod scan;
pub(crate) mod stream;
#[cfg(target_os = "linux")]
pub(crate) mod unmount;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::cli::ReadOptions;
use crate::error::{Action, Error, Result};
use crate::language::tr;
use crate::log::filter::Filter;
use crate::log::record::Format;
use crate::masking::engine::{Block, Engine};
use crate::masking::kind::Kind;
use crate::masking::known::Collector;
use crate::masking::mask::Key;
use crate::reading::archive::Packing;
use crate::reading::parallel::in_order;
use crate::reading::source::{Jobs, Source};

pub(crate) enum Outcome {
    Done,
    SecretsFound,
}

fn open(files: &[PathBuf], options: &ReadOptions, filter: &Filter) -> Result<Vec<Source>> {
    let mut sources = Vec::with_capacity(files.len());
    for path in files {
        sources.push(open_log(path, options, filter)?);
    }
    Ok(sources)
}

fn open_log(path: &Path, options: &ReadOptions, filter: &Filter) -> Result<Source> {
    let mut source = Source::open(path)?;
    source.layout = options.layout(source.layout);
    check_filter(&source, filter)?;
    source.select(filter, options.threads())?;
    Ok(source)
}

fn check_filter(source: &Source, filter: &Filter) -> Result<()> {
    if source.layout.format == Format::Plain && source.size_at_opening() > 0 && !filter.is_empty() {
        return Err(no_records(&source.path));
    }
    Ok(())
}

fn no_records(path: &Path) -> Error {
    let path = path.display();
    Error::Invalid(tr!(
        "{path}: записів Odoo не знайдено, а відбір працює лише з ними; якщо це лог Odoo, \
            вкажіть --format",
        "{path}: no records of Odoo are found, and only they can be selected; if this is a \
            log of Odoo, give --format"
    ))
}

fn key(path: Option<&Path>) -> Result<Key> {
    let Some(path) = path else {
        return Key::random();
    };
    let key = Key::read_or_create(path)?;
    if Key::is_exposed(path) {
        eprintln!(
            "{}",
            tr!(
                "Увага: ключ {} можуть прочитати інші користувачі.",
                "Warning: other users can read the key {}.",
                path.display()
            )
        );
    }
    Ok(key)
}

fn for_blocks<T: Send>(
    source: &Source,
    threads: usize,
    work: impl Fn(&Block) -> Result<T> + Sync,
    sink: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    let work = |job| work(&source.load(job)?);
    in_order(source.jobs()?, threads, work, sink)
}

#[derive(Default)]
struct Summary {
    records: u64,
    masked_by_kind: BTreeMap<Kind, u64>,
}

fn clean_blocks(
    engine: &Engine,
    source: &Source,
    threads: usize,
    packing: Option<Packing>,
    mut sink: impl FnMut(&[u8], Summary) -> Result<()>,
) -> Result<()> {
    let work = |block: &Block| {
        let mut summary = Summary::default();
        let text = engine.clean(block, source.layout, |_, findings| {
            summary.records += 1;
            for finding in findings {
                *summary.masked_by_kind.entry(finding.span.kind).or_default() += 1;
            }
        });
        let text = match packing {
            Some(packing) if !text.is_empty() => packing
                .pack(&text)
                .map_err(Error::file(Action::Compress, &source.path))?,
            _ => text,
        };
        Ok((text, summary))
    };
    for_blocks(source, threads, work, |(text, summary)| {
        sink(&text, summary)
    })
}

/// Collects the secrets recognised by context from the whole logs, whatever the filter is.
///
/// The chosen blocks go first: the number of remembered secrets is limited.
fn learn(engine: &mut Engine, sources: &[Source], threads: usize) -> Result<()> {
    let mut all = Collector::default();
    let mut collect = |source: &Source, jobs: Jobs<'_>| {
        let work = |job| {
            let mut found = Collector::default();
            engine.learn(&source.load(job)?, source.layout, &mut found);
            Ok(found)
        };
        in_order(jobs, threads, work, |found| {
            all.merge(found);
            Ok(())
        })
    };
    for source in sources {
        collect(source, source.jobs()?)?;
    }
    for source in sources {
        collect(source, Box::new(source.skipped_jobs()))?;
    }
    if all.is_full {
        warn_full(all.len());
    }
    engine.set_known(all);
    Ok(())
}

fn warn_full(count: usize) {
    eprintln!(
        "{}",
        tr!(
            "Увага: різних секретів понад {}. Решту буде сховано лише там, де їх видно за \
            назвою поля, місцем або виглядом.",
            "Warning: there are more than {} different secrets. The rest will be hidden only \
            where the name of the field, the place or the look gives them away.",
            grouped(count as u64)
        )
    );
}

fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::with_capacity(digits.len() * 2);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push('\u{a0}');
        }
        text.push(digit);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thousands_are_separated() {
        assert_eq!(grouped(7), "7");
        assert_eq!(grouped(1_234_567), "1\u{a0}234\u{a0}567");
    }
}
