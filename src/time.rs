//! Dates of the log. Odoo always writes them in UTC.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::bytes::Bytes;

/// The date of a text record.
const SHAPE: &[u8] = b"0000-00-00 00:00:00,000";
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

/// Reads a moment typed by the user and returns the beginning of the date in a record.
///
/// It may be a date with a time of any precision, a time of the current day, or `15m`, `2h`, `3d`
/// before `now`.
pub(crate) fn moment(text: &str, now: u64) -> Option<String> {
    let text = text.trim();
    if let Some(ago) = duration(text) {
        return Some(stamp(now.saturating_sub(ago)));
    }
    let mut date = text.replace('T', " ").replace('.', ",");
    if date.as_bytes().at(2) == b':' {
        let today: String = stamp(now).chars().take(11).collect();
        date.insert_str(0, &today);
    }
    is_date(date.as_bytes()).then_some(date)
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

fn is_date(text: &[u8]) -> bool {
    let has_shape = text.iter().zip(SHAPE).all(|(&byte, &sample)| {
        if sample == b'0' {
            byte.is_ascii_digit()
        } else {
            byte == sample
        }
    });
    let number = |start: usize| {
        let part = std::str::from_utf8(text.cut(start, start + 2)).ok();
        part.and_then(|part| part.parse::<u8>().ok()).unwrap_or(0)
    };
    LENGTHS.contains(&text.len())
        && has_shape
        && (1..=12).contains(&number(5))
        && (1..=31).contains(&number(8))
        && number(11) < 24
        && number(14) < 60
        && number(17) < 60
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

    #[test]
    fn moments_are_read() {
        for (text, expected) in [
            ("2026-12-22", "2026-12-22"),
            ("2026-12-22 16:05", "2026-12-22 16:05"),
            ("2026-12-22T16:05:01.250", "2026-12-22 16:05:01,250"),
            ("09:30", "2026-12-22 09:30"),
            ("15m", "2026-12-22 15:49:49,800"),
            ("2d", "2026-12-20 16:04:49,800"),
        ] {
            assert_eq!(moment(text, NOW).as_deref(), Some(expected));
        }
        for text in [
            "",
            "h",
            "yesterday",
            "2026-13-01",
            "2026-12-22 25:00",
            "2026-12",
            "9:30",
        ] {
            assert_eq!(moment(text, NOW), None, "{text}");
        }
    }
}
