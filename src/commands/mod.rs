//! Commands of the program.

pub(crate) mod check;
pub(crate) mod clean;
pub(crate) mod inspect;
pub(crate) mod label;
pub(crate) mod rules;
pub(crate) mod scan;

use std::path::PathBuf;

use crate::cli::ReadOptions;
use crate::engine::{Block, Engine};
use crate::error::Result;
use crate::files::Source;
use crate::known::Collector;
use crate::parallel::in_order;

/// Opens the logs.
fn open(files: &[PathBuf], options: &ReadOptions) -> Result<Vec<Source>> {
    let mut sources = Vec::with_capacity(files.len());
    for path in files {
        let mut source = Source::open(path)?;
        if let Some(format) = options.format {
            source.format = format.into();
        }
        sources.push(source);
    }
    Ok(sources)
}

/// Runs `work` for every block of the log and passes the results to `sink` in order.
fn for_blocks<T: Send>(
    source: &Source,
    threads: usize,
    work: impl Fn(&Block) -> Result<T> + Sync,
    sink: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    in_order(
        source.blocks(),
        threads,
        |index| work(&source.block(index)?),
        sink,
    )
}

/// The first pass: collects the secrets recognised by context and gives them to the engine.
fn learn(engine: &mut Engine, sources: &[Source], threads: usize) -> Result<()> {
    let mut all = Collector::default();
    for source in sources {
        let work = |block: &Block| {
            let mut found = Collector::default();
            engine.learn(block, source.format, &mut found);
            Ok(found)
        };
        for_blocks(source, threads, work, |found| {
            all.merge(found);
            Ok(())
        })?;
    }
    if all.is_full {
        eprintln!(
            "Увага: різних секретів понад {}. Решту буде сховано лише там, де їх видно за назвою \
            поля, місцем або виглядом.",
            grouped(all.len() as u64)
        );
    }
    engine.set_known(all);
    Ok(())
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
