//! Long values that were already read, so that the names inside them do not read them again.

use std::ops::Range;

use super::keys::Field;
use super::values::Ending;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Run {
    Bare(Ending),
    List(Field),
    HeaderLine(Field),
    Jwt,
    ServiceKey,
    RandomKey,
    Hash { has_colons: bool },
    PrivateKey,
    PathTokens,
    SlackPath,
    Curl,
    FailingRow,
}

#[derive(Default)]
pub(super) struct Runs {
    last: Vec<(Run, Range<usize>)>,
}

impl Runs {
    pub(super) fn covers(&self, run: Run, index: usize) -> bool {
        self.end(run, index).is_some()
    }

    /// Returns the end of the run if `index` is inside it.
    pub(super) fn end(&self, run: Run, index: usize) -> Option<usize> {
        let mut last = self.last.iter();
        let (_, range) = last.find(|(known, range)| *known == run && range.contains(&index))?;
        Some(range.end)
    }

    pub(super) fn remember(&mut self, run: Run, range: Range<usize>) {
        match self.last.iter_mut().find(|(known, _)| *known == run) {
            Some((_, last)) => *last = range,
            None => self.last.push((run, range)),
        }
    }
}
