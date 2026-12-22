//! Commands of the program.

pub(crate) mod check;
pub(crate) mod clean;
pub(crate) mod inspect;
pub(crate) mod label;
#[cfg(target_os = "linux")]
pub(crate) mod mount;
pub(crate) mod rules;
pub(crate) mod scan;
pub(crate) mod stream;
#[cfg(target_os = "linux")]
pub(crate) mod unmount;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::archive::Packing;
use crate::cli::ReadOptions;
use crate::engine::{Block, Engine};
use crate::error::{Error, Result};
use crate::filter::Filter;
use crate::kind::Kind;
use crate::known::Collector;
use crate::mask::Key;
use crate::parallel::in_order;
use crate::record::Format;
use crate::source::{Jobs, Source};

/// Opens the logs and finds the parts of them that may have records for the filter.
fn open(files: &[PathBuf], options: &ReadOptions, filter: &Filter) -> Result<Vec<Source>> {
    let mut sources = Vec::with_capacity(files.len());
    for path in files {
        let mut source = Source::open(path)?;
        if let Some(format) = options.format {
            source.layout.format = format.into();
        }
        check_filter(&source, filter)?;
        source.select(filter)?;
        sources.push(source);
    }
    Ok(sources)
}

/// Fails if the filter cannot be applied to the log.
fn check_filter(source: &Source, filter: &Filter) -> Result<()> {
    if source.layout.format == Format::Plain && source.size > 0 && !filter.is_empty() {
        return Err(no_records(&source.path));
    }
    Ok(())
}

fn no_records(path: &Path) -> Error {
    let path = path.display();
    Error::Invalid(format!(
        "{path}: записів Odoo не знайдено, а відбір працює лише з ними; якщо це лог Odoo, \
        вкажіть --format"
    ))
}

/// Reads the key of the labels or creates it.
fn key(path: Option<&Path>) -> Result<Key> {
    let Some(path) = path else {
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

/// Runs `work` for every chosen block of the log and passes the results to `sink` in order.
fn for_blocks<T: Send>(
    source: &Source,
    threads: usize,
    work: impl Fn(&Block) -> Result<T> + Sync,
    sink: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    let work = |job| work(&source.load(job)?);
    in_order(source.jobs()?, threads, work, sink)
}

/// Numbers of masked values by kind.
#[derive(Default)]
struct Summary {
    records: u64,
    kinds: BTreeMap<Kind, u64>,
}

/// Cleans the log and passes the text, compressed if necessary, to `sink`.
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
                *summary.kinds.entry(finding.span.kind).or_default() += 1;
            }
        });
        let text = match packing {
            Some(packing) if !text.is_empty() => packing
                .pack(&text)
                .map_err(Error::file("стиснути", &source.path))?,
            _ => text,
        };
        Ok((text, summary))
    };
    for_blocks(source, threads, work, |(text, summary)| {
        sink(&text, summary)
    })
}

/// The first pass: collects the secrets recognised by context and gives them to the engine.
///
/// The whole log is read, whatever the filter is: a secret of the chosen time may be recognisable
/// only in an earlier or a later record. The chosen time goes first, because the number of the
/// remembered secrets is limited.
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
        "Увага: різних секретів понад {}. Решту буде сховано лише там, де їх видно за назвою \
        поля, місцем або виглядом.",
        grouped(count as u64)
    );
}

/// Formats a number with spaces between thousands.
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
