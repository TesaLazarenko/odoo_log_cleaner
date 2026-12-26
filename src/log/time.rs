//! Dates of the log. Odoo always writes them in UTC.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::{TimeZone, TimeZoneDatabase};

use crate::bytes::{Bytes, has_shape};
use crate::error::{Error, Result};
use crate::language::tr;
use crate::log::record::STAMP_SHAPE;

const DAY_START: &str = "0000-00-00 00:00:00,000";
const DAY_END: &str = "0000-00-00 23:59:59,999";
const TYPED_LENGTHS: [usize; 5] = [
    "2026-12-22".len(),
    "2026-12-22 16".len(),
    "2026-12-22 16:05".len(),
    "2026-12-22 16:05:01".len(),
    "2026-12-22 16:05:01,250".len(),
];

pub(crate) fn stamp(millis: u64) -> String {
    let millis = i64::try_from(millis).unwrap_or(i64::MAX);
    let time = Timestamp::from_millisecond(millis).unwrap_or(Timestamp::MAX);
    let date = TimeZone::UTC.to_datetime(time);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02},{:03}",
        date.year(),
        date.month(),
        date.day(),
        date.hour(),
        date.minute(),
        date.second(),
        date.millisecond()
    )
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the time of a record is a positive number far below the limits"
)]
pub(crate) fn stamp_of_seconds(seconds: f64) -> String {
    stamp((seconds.max(0.0) * 1000.0) as u64)
}

pub(crate) fn now() -> u64 {
    let passed = SystemTime::now().duration_since(UNIX_EPOCH);
    passed.map_or(0, |passed| {
        u64::try_from(passed.as_millis()).unwrap_or(u64::MAX)
    })
}

/// Reads the date of a record.
pub(crate) fn timestamp(stamp: &str) -> Option<Timestamp> {
    let date: DateTime = stamp.replace(',', ".").parse().ok()?;
    TimeZone::UTC.to_timestamp(date).ok()
}

/// Returns the date of a record that is earlier by this time.
pub(crate) fn before(stamp: &str, passed: Duration) -> Option<String> {
    let millis = timestamp(stamp)?.as_millisecond();
    let passed = u64::try_from(passed.as_millis()).ok()?;
    Some(self::stamp(
        u64::try_from(millis).ok()?.saturating_sub(passed),
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rounding {
    Down,
    Up,
}

/// Finds a time zone in the list of the system, which may be old, or in the built-in one.
pub(crate) fn zone(name: &str) -> Result<TimeZone> {
    let found = TimeZone::get(name).or_else(|_| TimeZoneDatabase::bundled().get(name));
    found.map_err(|_| {
        Error::Invalid(tr!(
            "unknown time zone \"{name}\"; examples: Europe/Kyiv, Europe/Warsaw, UTC",
            name
        ))
    })
}

/// Reads a moment typed by the user in this time zone and returns it as the date of a record.
///
/// It may be a date with a time of any precision, a time of the current day, or `15m`, `2h`, `3d`
/// before `now`.
pub(crate) fn moment(text: &str, now: u64, zone: &TimeZone, rounding: Rounding) -> Option<String> {
    let text = text.trim();
    if let Some(ago) = duration(text) {
        return Some(stamp(now.saturating_sub(ago)));
    }
    let mut date = text.replace('T', " ").replace('.', ",");
    if date.as_bytes().at(2) == b':' {
        let now = Timestamp::from_millisecond(i64::try_from(now).ok()?).ok()?;
        date.insert_str(0, &format!("{} ", zone.to_datetime(now).date()));
    }
    if !has_date_shape(date.as_bytes()) {
        return None;
    }
    let rest = match rounding {
        Rounding::Down => DAY_START,
        Rounding::Up => DAY_END,
    };
    date.push_str(rest.get(date.len()..)?);
    let local: DateTime = date.replace(',', ".").parse().ok()?;
    let found = zone.to_ambiguous_timestamp(local);
    let found = match rounding {
        Rounding::Down => found.earlier(),
        Rounding::Up => found.later(),
    };
    let millis = u64::try_from(found.ok()?.as_millisecond()).ok()?;
    Some(stamp(millis))
}

fn duration(text: &str) -> Option<u64> {
    let unit = match text.as_bytes().last()? {
        b's' => 1000,
        b'm' => 60_000,
        b'h' => 3_600_000,
        b'd' => 86_400_000,
        _ => return None,
    };
    let number: u64 = text.get(..text.len() - 1)?.parse().ok()?;
    number.checked_mul(unit)
}

fn has_date_shape(text: &[u8]) -> bool {
    TYPED_LENGTHS.contains(&text.len()) && has_shape(text, STAMP_SHAPE.cut(0, text.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_955_489_800;

    #[test]
    fn dates_match_the_calendar() {
        assert_eq!(stamp(0), "1970-01-01 00:00:00,000");
        assert_eq!(stamp(951_782_400_500), "2000-02-29 00:00:00,500");
        assert_eq!(stamp(4_107_456_000_000), "2100-02-28 00:00:00,000");
        assert_eq!(stamp(4_107_542_400_000), "2100-03-01 00:00:00,000");
        assert_eq!(stamp(NOW), "2026-12-22 16:04:49,800");
        assert_eq!(stamp_of_seconds(1_797_955_489.8), "2026-12-22 16:04:49,800");
    }

    fn period(text: &str, zone: &TimeZone) -> (Option<String>, Option<String>) {
        let find = |rounding| moment(text, NOW, zone, rounding);
        (find(Rounding::Down), find(Rounding::Up))
    }

    #[test]
    fn an_earlier_date_is_found() {
        let earlier = |stamp| before(stamp, Duration::from_secs(2));
        let expected = Some("2025-12-31 23:59:59,250".to_owned());
        assert_eq!(earlier("2026-01-01 00:00:01,250"), expected);
        assert_eq!(earlier("2026-13-01 00:00:01,250"), None);
    }

    #[test]
    fn moments_are_read() {
        for (text, first, last) in [
            (
                "2026-12-22",
                "2026-12-22 00:00:00,000",
                "2026-12-22 23:59:59,999",
            ),
            (
                "2026-12-22 16:05",
                "2026-12-22 16:05:00,000",
                "2026-12-22 16:05:59,999",
            ),
            (
                "2026-12-22T16:05:01.250",
                "2026-12-22 16:05:01,250",
                "2026-12-22 16:05:01,250",
            ),
            (
                "09:30",
                "2026-12-22 09:30:00,000",
                "2026-12-22 09:30:59,999",
            ),
            ("15m", "2026-12-22 15:49:49,800", "2026-12-22 15:49:49,800"),
            ("2d", "2026-12-20 16:04:49,800", "2026-12-20 16:04:49,800"),
        ] {
            let found = period(text, &TimeZone::UTC);
            assert_eq!(found, (Some(first.to_owned()), Some(last.to_owned())));
        }
        for text in [
            "",
            "h",
            "yesterday",
            "2026-13-01",
            "2026-02-30",
            "2026-12-22 25:00",
            "2026-12",
            "9:30",
        ] {
            assert_eq!(period(text, &TimeZone::UTC), (None, None), "{text}");
        }
    }

    fn assert_periods(zone_name: &str, cases: &[(&str, &str, &str)]) {
        let zone = zone(zone_name).unwrap();
        for (text, first, last) in cases {
            let expected = (Some((*first).to_owned()), Some((*last).to_owned()));
            assert_eq!(period(text, &zone), expected, "{text}");
        }
    }

    #[test]
    fn summer_and_winter_time_differ() {
        assert_periods(
            "Europe/Kyiv",
            &[
                (
                    "2026-11-01",
                    "2026-10-31 22:00:00,000",
                    "2026-11-01 21:59:59,999",
                ),
                (
                    "2026-07-01",
                    "2026-06-30 21:00:00,000",
                    "2026-07-01 20:59:59,999",
                ),
                (
                    "09:30",
                    "2026-12-22 07:30:00,000",
                    "2026-12-22 07:30:59,999",
                ),
            ],
        );
    }

    #[test]
    fn days_of_the_clock_change_have_25_and_23_hours() {
        assert_periods(
            "Europe/Kyiv",
            &[
                (
                    "2026-10-25",
                    "2026-10-24 21:00:00,000",
                    "2026-10-25 21:59:59,999",
                ),
                (
                    "2026-03-29",
                    "2026-03-28 22:00:00,000",
                    "2026-03-29 20:59:59,999",
                ),
            ],
        );
    }

    #[test]
    fn a_repeated_hour_is_taken_twice() {
        assert_periods(
            "Europe/Kyiv",
            &[(
                "2026-10-25 03",
                "2026-10-25 00:00:00,000",
                "2026-10-25 01:59:59,999",
            )],
        );
    }

    #[test]
    fn a_skipped_hour_is_not_an_error() {
        assert_periods(
            "Europe/Kyiv",
            &[(
                "2026-03-29 03:30",
                "2026-03-29 00:30:00,000",
                "2026-03-29 01:30:59,999",
            )],
        );
    }

    #[test]
    fn a_duration_does_not_depend_on_the_zone() {
        let ago = "2026-12-22 15:49:49,800";
        assert_periods("Europe/Kyiv", &[("15m", ago, ago)]);
    }

    #[test]
    fn the_current_day_is_that_of_the_zone() {
        assert_periods(
            "Asia/Tokyo",
            &[(
                "00:30",
                "2026-12-22 15:30:00,000",
                "2026-12-22 15:30:59,999",
            )],
        );
    }

    #[test]
    fn unknown_zones_are_errors() {
        assert!(zone("Kyiv").is_err());
    }
}
