//! Dates of the log. Odoo always writes them in UTC.

use std::time::{SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::{TimeZone, TimeZoneDatabase};

use crate::bytes::Bytes;
use crate::error::{Error, Result};

/// The date of a text record with the first moment of a day.
const FIRST: &str = "0000-00-00 00:00:00,000";
/// The same with the last moment of a day.
const LAST: &str = "0000-00-00 23:59:59,999";
/// Lengths of the dates that the user may type: a day, an hour, a minute, a second and the rest.
const LENGTHS: [usize; 5] = [10, 13, 16, 19, 23];

/// Formats milliseconds since 1970 as the date of a text record.
pub(crate) fn stamp(millis: u64) -> String {
    let (days, rest) = (millis / 86_400_000, millis % 86_400_000);
    // Days are counted from 0000-03-01, so that a leap day ends its year.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year + year / 4 - year / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year + era * 400 + u64::from(month <= 2);
    let (hours, minutes) = (rest / 3_600_000, rest / 60_000 % 60);
    let (seconds, millis) = (rest / 1000 % 60, rest % 1000);
    format!("{year:04}-{month:02}-{day:02} {hours:02}:{minutes:02}:{seconds:02},{millis:03}")
}

/// Formats the `created` field of a JSON record.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the time of a record is a positive number far below the limits"
)]
pub(crate) fn stamp_of_seconds(seconds: f64) -> String {
    stamp((seconds.max(0.0) * 1000.0) as u64)
}

/// Milliseconds since 1970.
pub(crate) fn now() -> u64 {
    let passed = SystemTime::now().duration_since(UNIX_EPOCH);
    passed.map_or(0, |passed| {
        u64::try_from(passed.as_millis()).unwrap_or(u64::MAX)
    })
}

/// Which end of the typed time is meant: `2026-12-22` is a whole day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Edge {
    First,
    Last,
}

/// Finds a time zone by its name, for example `Europe/Kyiv`.
pub(crate) fn zone(name: &str) -> Result<TimeZone> {
    // The list of the system may be old and lack a new name.
    let found = TimeZone::get(name).or_else(|_| TimeZoneDatabase::bundled().get(name));
    found.map_err(|_| {
        Error::Invalid(format!(
            "невідома часова зона \"{name}\"; приклади: Europe/Kyiv, Europe/Warsaw, UTC"
        ))
    })
}

/// Reads a moment typed by the user in this time zone and returns it as the date of a record.
///
/// It may be a date with a time of any precision, a time of the current day, or `15m`, `2h`, `3d`
/// before `now`.
pub(crate) fn moment(text: &str, now: u64, zone: &TimeZone, edge: Edge) -> Option<String> {
    let text = text.trim();
    if let Some(ago) = duration(text) {
        return Some(stamp(now.saturating_sub(ago)));
    }
    let mut date = text.replace('T', " ").replace('.', ",");
    if date.as_bytes().at(2) == b':' {
        let now = Timestamp::from_millisecond(i64::try_from(now).ok()?).ok()?;
        date.insert_str(0, &format!("{} ", zone.to_datetime(now).date()));
    }
    if !is_date(date.as_bytes()) {
        return None;
    }
    let rest = match edge {
        Edge::First => FIRST,
        Edge::Last => LAST,
    };
    date.push_str(rest.get(date.len()..)?);
    let local: DateTime = date.replace(',', ".").parse().ok()?;
    // When the clocks go back, an hour repeats: the period takes in both.
    let found = zone.to_ambiguous_timestamp(local);
    let found = match edge {
        Edge::First => found.earlier(),
        Edge::Last => found.later(),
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

/// Checks the shape only: the calendar is checked when the date is converted.
fn is_date(text: &[u8]) -> bool {
    let has_shape = text.iter().zip(FIRST.as_bytes()).all(|(&byte, &sample)| {
        if sample == b'0' {
            byte.is_ascii_digit()
        } else {
            byte == sample
        }
    });
    LENGTHS.contains(&text.len()) && has_shape
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_955_489_800;

    #[test]
    fn dates_match_the_calendar() {
        assert_eq!(stamp(0), "1970-01-01 00:00:00,000");
        assert_eq!(stamp(951_782_400_500), "2000-02-29 00:00:00,500");
        assert_eq!(stamp(NOW), "2026-12-22 16:04:49,800");
        assert_eq!(stamp_of_seconds(1_797_955_489.8), "2026-12-22 16:04:49,800");
    }

    fn period(text: &str, zone: &TimeZone) -> (Option<String>, Option<String>) {
        let find = |edge| moment(text, NOW, zone, edge);
        (find(Edge::First), find(Edge::Last))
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

    #[test]
    fn local_time_is_converted() {
        let kyiv = zone("Europe/Kyiv").unwrap();
        for (text, first, last) in [
            // Winter and summer time.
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
            // Days of 25 and of 23 hours.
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
            // This hour comes twice.
            (
                "2026-10-25 03",
                "2026-10-25 00:00:00,000",
                "2026-10-25 01:59:59,999",
            ),
            (
                "09:30",
                "2026-12-22 07:30:00,000",
                "2026-12-22 07:30:59,999",
            ),
            ("15m", "2026-12-22 15:49:49,800", "2026-12-22 15:49:49,800"),
        ] {
            let found = period(text, &kyiv);
            assert_eq!(
                found,
                (Some(first.to_owned()), Some(last.to_owned())),
                "{text}"
            );
        }
        // It is already the next day in Tokyo.
        let first = moment("00:30", NOW, &zone("Asia/Tokyo").unwrap(), Edge::First);
        assert_eq!(first.as_deref(), Some("2026-12-22 15:30:00,000"));
        assert!(zone("Kyiv").is_err());
    }
}
