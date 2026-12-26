//! Exact statistics of times in milliseconds.

use std::collections::BTreeMap;

use crate::log::access::Spent;

/// How many requests took every number of milliseconds.
#[derive(Default)]
pub(super) struct Lengths(BTreeMap<u32, u64>);

impl Lengths {
    pub(super) fn add(&mut self, length: u32) {
        *self.0.entry(length).or_default() += 1;
    }

    pub(super) fn merge(&mut self, other: Self) {
        for (length, count) in other.0 {
            *self.0.entry(length).or_default() += count;
        }
    }

    pub(super) fn timed(&self) -> u64 {
        self.0.values().sum()
    }

    /// Returns the sum, or nothing where no request has a time.
    pub(super) fn total(&self) -> Option<u64> {
        let total = self
            .0
            .iter()
            .map(|(length, count)| u64::from(*length) * count);
        (!self.0.is_empty()).then(|| total.sum())
    }

    pub(super) fn mean(&self) -> Option<u64> {
        ratio(self.total()?, self.timed())
    }

    pub(super) fn longest(&self) -> Option<u64> {
        self.0
            .last_key_value()
            .map(|(length, _)| u64::from(*length))
    }

    /// Returns the time of a real request, or nothing where it would always be the longest one.
    pub(super) fn percentile(&self, percent: u64) -> Option<u64> {
        let timed = self.timed();
        if percent > 50 && timed < 100 / (100 - percent) {
            return None;
        }
        let place = (percent * timed).div_ceil(100);
        let mut passed = 0;
        let mut found = self.0.iter().filter(|(_, count)| {
            passed += *count;
            passed >= place
        });
        found.next().map(|(length, _)| u64::from(*length))
    }
}

/// The requests of an endpoint, a database, a period or a whole log.
#[derive(Default)]
pub(super) struct Timing {
    pub(super) count: u64,
    pub(super) lengths: Lengths,
    sql: u64,
    queries: u64,
}

impl Timing {
    pub(super) fn add(&mut self, spent: Option<Spent>) {
        self.count += 1;
        if let Some(spent) = spent {
            self.lengths.add(spent.total());
            self.sql += u64::from(spent.sql);
            self.queries += u64::from(spent.queries);
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.count += other.count;
        self.lengths.merge(other.lengths);
        self.sql += other.sql;
        self.queries += other.queries;
    }

    pub(super) fn sql(&self) -> Option<u64> {
        self.lengths.total().map(|_| self.sql)
    }

    pub(super) fn python(&self) -> Option<u64> {
        let total = self.lengths.total()?;
        Some(total.saturating_sub(self.sql))
    }

    pub(super) fn share_of_sql(&self) -> Option<u64> {
        percent(self.sql, self.lengths.total()?)
    }

    pub(super) fn mean_queries(&self) -> Option<u64> {
        ratio(self.queries, self.lengths.timed())
    }
}

/// Divides and rounds a half up.
fn ratio(part: u64, whole: u64) -> Option<u64> {
    (2 * part + whole).checked_div(2 * whole)
}

pub(super) fn percent(part: u64, whole: u64) -> Option<u64> {
    ratio(100 * part, whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lengths(values: impl IntoIterator<Item = u32>) -> Lengths {
        let mut lengths = Lengths::default();
        values.into_iter().for_each(|value| lengths.add(value));
        lengths
    }

    fn percentiles(lengths: &Lengths) -> [Option<u64>; 3] {
        [50, 95, 99].map(|percent| lengths.percentile(percent))
    }

    #[test]
    fn percentiles_are_times_of_real_requests() {
        for (last, expected) in [
            (0, [None, None, None]),
            (1, [Some(1), None, None]),
            (19, [Some(10), None, None]),
            (20, [Some(10), Some(19), None]),
            (99, [Some(50), Some(95), None]),
            (100, [Some(50), Some(95), Some(99)]),
        ] {
            assert_eq!(percentiles(&lengths(1..=last)), expected, "{last}");
        }
        assert_eq!(percentiles(&lengths([7; 100])), [Some(7); 3]);
    }

    #[test]
    fn a_half_is_rounded_up() {
        assert_eq!(lengths([1, 2]).mean(), Some(2));
        assert_eq!(lengths([1, 1, 2]).mean(), Some(1));
        assert_eq!(lengths([]).mean(), None);
        assert_eq!((percent(1, 200), percent(0, 0)), (Some(1), None));
    }

    #[test]
    fn halves_give_the_same_as_the_whole() {
        let numbers =
            |lengths: &Lengths| (percentiles(lengths), lengths.total(), lengths.longest());
        let halves = || [lengths(0..70), lengths(50..130)];
        let whole = lengths((0..70).chain(50..130));
        for order in [[0, 1], [1, 0]] {
            let mut merged = Lengths::default();
            let mut parts = halves().map(Some);
            for index in order {
                merged.merge(parts[index].take().unwrap());
            }
            assert_eq!(numbers(&merged), numbers(&whole));
        }
    }

    #[test]
    fn requests_without_time_change_only_the_count() {
        let mut timing = Timing::default();
        timing.add(None);
        assert_eq!(
            (timing.count, timing.python(), timing.share_of_sql()),
            (1, None, None)
        );
        let (sql, python, queries) = (500, 1500, 7);
        timing.add(Some(Spent {
            sql,
            python,
            queries,
        }));
        assert_eq!((timing.count, timing.lengths.mean()), (2, Some(2000)));
        assert_eq!(
            (timing.python(), timing.share_of_sql()),
            (Some(1500), Some(25))
        );
        assert_eq!(timing.mean_queries(), Some(7));
    }
}
