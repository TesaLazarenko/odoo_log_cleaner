//! Statistics of scheduled jobs.

use super::timing::Lengths;
use crate::log::job::Step;

/// The runs of a job in a database.
#[derive(Default)]
pub(super) struct Runs {
    starts: u64,
    /// The ends whose length is known.
    pub(super) lengths: Lengths,
    /// The records of Odoo 19 and 20 that tell how a run ended.
    summaries: u64,
    failed_summaries: u64,
    failed_actions: u64,
}

impl Runs {
    pub(super) fn add(&mut self, step: Step) {
        match step {
            Step::Start => self.starts += 1,
            Step::End(length) => self.lengths.add(length),
            Step::Summary { length, is_failed } => {
                self.lengths.add(length);
                self.summaries += 1;
                self.failed_summaries += u64::from(is_failed);
            }
            Step::ActionFailure => self.failed_actions += 1,
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.starts += other.starts;
        self.lengths.merge(other.lengths);
        self.summaries += other.summaries;
        self.failed_summaries += other.failed_summaries;
        self.failed_actions += other.failed_actions;
    }

    /// Returns the number of runs; the log may begin in the middle of one.
    pub(super) fn count(&self) -> u64 {
        self.starts.max(self.finished())
    }

    pub(super) fn failures(&self) -> u64 {
        if self.summaries > 0 {
            self.failed_summaries
        } else {
            self.failed_actions
        }
    }

    pub(super) fn unfinished(&self) -> u64 {
        self.starts.saturating_sub(self.finished())
    }

    /// Odoo 17 and 18 write nothing at the end of a failed run.
    fn finished(&self) -> u64 {
        let without_end = if self.summaries > 0 {
            0
        } else {
            self.failed_actions
        };
        self.lengths.timed() + without_end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbers(steps: &[Step]) -> [u64; 4] {
        let mut runs = Runs::default();
        for step in steps {
            let mut one = Runs::default();
            one.add(*step);
            runs.merge(one);
        }
        let total = runs.lengths.total().unwrap_or_default();
        [runs.count(), runs.failures(), runs.unfinished(), total]
    }

    #[test]
    fn runs_are_counted() {
        let summary = |is_failed| Step::Summary {
            length: 10,
            is_failed,
        };
        for (steps, expected) in [
            (&[Step::Start, Step::End(5)][..], [1, 0, 0, 5]),
            (&[Step::Start, Step::ActionFailure], [1, 1, 0, 0]),
            (
                &[Step::Start, Step::ActionFailure, summary(true)],
                [1, 1, 0, 10],
            ),
            (&[Step::Start, Step::Start, summary(false)], [2, 0, 1, 10]),
            (&[Step::End(5), Step::Start], [1, 0, 0, 5]),
            (&[Step::End(5), Step::End(5), Step::Start], [2, 0, 0, 10]),
        ] {
            assert_eq!(numbers(steps), expected, "{steps:?}");
        }
    }
}
