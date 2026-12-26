//! Hours, days, weeks and months of the calendar in a time zone.

use clap::ValueEnum;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ToSpan};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Step {
    Hour,
    Day,
    Week,
    Month,
}

impl Step {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
        }
    }

    /// How much of a period at its edge may have no records: 5% of an hour or of a day.
    fn tolerance(self) -> SignedDuration {
        SignedDuration::from_mins(if self == Self::Hour { 3 } else { 72 })
    }
}

/// Divides time into periods. A period is named by its start in seconds of UTC.
#[derive(Clone, Debug)]
pub(crate) struct Calendar {
    pub(crate) step: Step,
    pub(crate) zone: TimeZone,
}

impl Calendar {
    pub(crate) fn start(&self, moment: Timestamp) -> Option<i64> {
        let local = moment.to_zoned_datetime(self.zone.clone());
        let date = local.date();
        let first = match self.step {
            Step::Hour => {
                let passed = i64::from(local.minute()) * 60 + i64::from(local.second());
                return Some(moment.as_second() - passed);
            }
            Step::Day => date,
            Step::Week => {
                let passed = i64::from(date.weekday().to_monday_zero_offset());
                date.checked_sub(passed.days()).ok()?
            }
            Step::Month => date.first_of_month(),
        };
        self.midnight(first)
    }

    fn next(&self, start: i64) -> Option<i64> {
        let date = || Some(moment(start)?.to_zoned_datetime(self.zone.clone()).date());
        let next = match self.step {
            Step::Hour => return Some(start + 3600),
            Step::Day => date()?.checked_add(1.day()),
            Step::Week => date()?.checked_add(1.week()),
            Step::Month => date()?.checked_add(1.month()),
        };
        self.midnight(next.ok()?)
    }

    fn midnight(&self, date: Date) -> Option<i64> {
        let start = date.to_zoned_datetime(self.zone.clone()).ok()?;
        Some(start.timestamp().as_second())
    }

    /// Counts the periods between two others.
    pub(crate) fn between(&self, one: i64, other: i64) -> u64 {
        let next = |start: &i64| self.next(*start).filter(|next| *next < other);
        let found = std::iter::successors(next(&one), next);
        found.count() as u64
    }

    pub(crate) fn label(&self, start: i64) -> String {
        let format = match self.step {
            Step::Hour => "%Y-%m-%d %H:%M",
            Step::Day | Step::Week => "%Y-%m-%d",
            Step::Month => "%Y-%m",
        };
        self.formatted(start, format)
    }

    pub(crate) fn label_with_offset(&self, start: i64) -> String {
        self.formatted(start, "%Y-%m-%dT%H:%M:%S%:z")
    }

    fn formatted(&self, start: i64, format: &str) -> String {
        let local = moment(start).map(|start| start.to_zoned_datetime(self.zone.clone()));
        local.map_or_else(String::new, |local| local.strftime(format).to_string())
    }

    pub(crate) fn has_whole_start(&self, start: i64, first: Timestamp) -> bool {
        let start = moment(start);
        start.is_none_or(|start| first.duration_since(start) <= self.step.tolerance())
    }

    pub(crate) fn has_whole_end(&self, start: i64, last: Timestamp) -> bool {
        let end = self.next(start).and_then(moment);
        end.is_none_or(|end| end.duration_since(last) <= self.step.tolerance())
    }
}

fn moment(second: i64) -> Option<Timestamp> {
    Timestamp::from_second(second).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::time::{timestamp, zone};

    fn calendar(step: Step, name: &str) -> Calendar {
        let zone = zone(name).unwrap();
        Calendar { step, zone }
    }

    fn at(stamp: &str) -> Timestamp {
        timestamp(&format!("{stamp},000")).unwrap()
    }

    fn period(step: Step, zone: &str, stamp: &str) -> (String, i64) {
        let calendar = calendar(step, zone);
        let start = calendar.start(at(stamp)).unwrap();
        let hours = (calendar.next(start).unwrap() - start) / 3600;
        (calendar.label(start), hours)
    }

    #[test]
    fn periods_follow_the_calendar_of_the_zone() {
        for (step, zone, stamp, label, hours) in [
            (
                Step::Hour,
                "UTC",
                "2026-12-22 16:59:59",
                "2026-12-22 16:00",
                1,
            ),
            (
                Step::Hour,
                "Asia/Kathmandu",
                "2026-12-22 16:20:00",
                "2026-12-22 22:00",
                1,
            ),
            (
                Step::Day,
                "Europe/Kyiv",
                "2026-12-21 22:00:00",
                "2026-12-22",
                24,
            ),
            (
                Step::Day,
                "Europe/Kyiv",
                "2026-03-29 12:00:00",
                "2026-03-29",
                23,
            ),
            (
                Step::Day,
                "Europe/Kyiv",
                "2026-10-25 12:00:00",
                "2026-10-25",
                25,
            ),
            (Step::Week, "UTC", "2027-01-02 12:00:00", "2026-12-28", 168),
            (Step::Week, "UTC", "2026-12-21 00:00:00", "2026-12-21", 168),
            (
                Step::Month,
                "UTC",
                "2026-02-28 23:59:59",
                "2026-02",
                28 * 24,
            ),
            (
                Step::Month,
                "UTC",
                "2028-02-29 12:00:00",
                "2028-02",
                29 * 24,
            ),
        ] {
            let expected = (label.to_owned(), hours);
            assert_eq!(period(step, zone, stamp), expected, "{step:?} {zone}");
        }
    }

    #[test]
    fn a_repeated_hour_is_two_periods() {
        let calendar = calendar(Step::Hour, "Europe/Kyiv");
        let hours = ["2026-10-25 00:30:00", "2026-10-25 01:30:00"];
        let starts = hours.map(|stamp| calendar.start(at(stamp)).unwrap());
        assert_eq!(
            starts.map(|start| calendar.label(start)),
            ["2026-10-25 03:00"; 2]
        );
        assert_eq!(
            starts.map(|start| calendar.label_with_offset(start)),
            ["2026-10-25T03:00:00+03:00", "2026-10-25T03:00:00+02:00"]
        );
    }

    #[test]
    fn missing_periods_are_counted() {
        let calendar = calendar(Step::Day, "Europe/Kyiv");
        let start = |stamp| calendar.start(at(stamp)).unwrap();
        let (one, other) = (start("2026-10-24 12:00:00"), start("2026-10-28 12:00:00"));
        assert_eq!(calendar.between(one, other), 3);
        assert_eq!(calendar.between(one, start("2026-10-25 12:00:00")), 0);
    }

    #[test]
    fn a_period_is_whole_up_to_the_tolerance() {
        for (step, first, last, expected) in [
            (
                Step::Hour,
                "2026-12-01 00:03:00",
                "2026-12-01 00:57:00",
                true,
            ),
            (
                Step::Hour,
                "2026-12-01 00:03:01",
                "2026-12-01 00:56:59",
                false,
            ),
            (
                Step::Day,
                "2026-12-01 01:12:00",
                "2026-12-01 22:48:00",
                true,
            ),
            (
                Step::Day,
                "2026-12-01 01:12:01",
                "2026-12-01 22:47:59",
                false,
            ),
            (
                Step::Month,
                "2026-12-01 01:12:00",
                "2026-12-31 22:48:00",
                true,
            ),
            (
                Step::Month,
                "2026-12-01 01:12:01",
                "2026-12-31 22:47:59",
                false,
            ),
        ] {
            let calendar = calendar(step, "UTC");
            let start = calendar.start(at(first)).unwrap();
            assert_eq!(calendar.has_whole_start(start, at(first)), expected);
            assert_eq!(calendar.has_whole_end(start, at(last)), expected);
        }
    }
}
