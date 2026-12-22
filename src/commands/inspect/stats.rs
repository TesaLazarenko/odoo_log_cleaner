//! Statistics of a log.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::io::Write;

use memchr::memmem;
use serde_json::{Value, json};

use super::access::Request;
use crate::bytes::Bytes;
use crate::commands::grouped;
use crate::error::Result;
use crate::files::Source;
use crate::record::{Format, Header, Records};

/// How many different errors and routes are counted; the rest are only summed up.
const VARIETY: usize = 10_000;
/// How many of the slowest requests are kept.
const SLOWEST: usize = 100;

type Counts = BTreeMap<String, u64>;

/// The parts of a record that matter for statistics.
struct Entry<'a> {
    stamp: String,
    pid: String,
    level: String,
    database: String,
    logger: String,
    message: &'a [u8],
}

/// Requests to one route.
#[derive(Default)]
struct Route {
    count: u64,
    seconds: f64,
    longest: f64,
}

/// Statistics of a log or its part.
#[derive(Default)]
pub(super) struct Stats {
    records: u64,
    first: String,
    last: String,
    processes: Counts,
    databases: Counts,
    levels: Counts,
    loggers: Counts,
    topics: Counts,
    errors: Counts,
    statuses: Counts,
    routes: BTreeMap<String, Route>,
    slowest: Vec<(f64, String)>,
    logins: Counts,
    is_new_http: bool,
    is_old_http: bool,
}

impl Stats {
    /// Reads a block of masked records.
    pub(super) fn read(&mut self, text: &[u8], format: Format) {
        for (_, record) in Records::new(text, format) {
            if format == Format::Json {
                self.read_json(record);
            } else if let Some(header) = Header::parse(record) {
                let text = |part: &[u8]| String::from_utf8_lossy(part).into_owned();
                self.add(&Entry {
                    stamp: text(header.stamp),
                    pid: text(header.pid),
                    level: text(header.level),
                    database: text(header.database),
                    logger: text(header.logger),
                    message: record.tail(header.body),
                });
            }
        }
    }

    fn read_json(&mut self, record: &[u8]) {
        let Ok(value) = serde_json::from_slice::<Value>(record) else {
            return;
        };
        let text = |name: &str| match value.get(name) {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Number(number)) => number.to_string(),
            _ => String::new(),
        };
        let mut message = text("message");
        for name in ["exc_info", "exc_text"] {
            let trace = text(name);
            if !trace.is_empty() {
                message.push('\n');
                message.push_str(&trace);
            }
        }
        let seconds = value
            .get("created")
            .and_then(Value::as_f64)
            .unwrap_or_default();
        self.add(&Entry {
            stamp: stamp(seconds),
            pid: text("process"),
            level: text("levelname"),
            database: text("dbname"),
            logger: text("name"),
            message: message.as_bytes(),
        });
    }

    fn add(&mut self, entry: &Entry<'_>) {
        self.records += 1;
        if self.first.is_empty() || entry.stamp < self.first {
            self.first.clone_from(&entry.stamp);
        }
        if entry.stamp > self.last {
            self.last.clone_from(&entry.stamp);
        }
        count(&mut self.processes, &entry.pid);
        if entry.database != "?" {
            count(&mut self.databases, &entry.database);
        }
        count(&mut self.levels, &entry.level);
        count(&mut self.loggers, &entry.logger);
        self.is_old_http |= entry.logger == "werkzeug";
        self.is_new_http |= entry.logger == "odoo.http.server";
        let request = Request::parse(entry.message)
            // With the debug level Odoo 20 writes every request three times.
            .filter(|_| !entry.message.starts_with(b"[RE"));
        for topic in topics(entry, request.is_some()) {
            count(&mut self.topics, topic);
        }
        if let Some(request) = request {
            self.add_request(&request);
        }
        if matches!(entry.level.as_str(), "ERROR" | "CRITICAL") {
            count(&mut self.errors, &signature(entry.message));
        }
        if entry.message.starts_with(b"Login successful") {
            count(&mut self.logins, "successful");
        } else if entry.message.starts_with(b"Login failed") {
            count(&mut self.logins, "failed");
        }
    }

    fn add_request(&mut self, request: &Request) {
        count(&mut self.statuses, &request.status);
        let name = format!("{} {}", request.method, request.route);
        let seconds = request.seconds.unwrap_or_default();
        self.slowest.push((seconds, name.clone()));
        if self.slowest.len() > SLOWEST * 4 {
            self.trim_slowest();
        }
        let is_known = self.routes.contains_key(&name);
        if is_known || self.routes.len() < VARIETY {
            let route = self.routes.entry(name).or_default();
            route.count += 1;
            route.seconds += seconds;
            route.longest = route.longest.max(seconds);
        }
    }

    fn trim_slowest(&mut self) {
        self.slowest.sort_by(|one, two| two.0.total_cmp(&one.0));
        self.slowest.truncate(SLOWEST);
    }

    /// Adds the statistics of the next part of the log.
    pub(super) fn merge(&mut self, other: Self) {
        self.records += other.records;
        if self.first.is_empty() || (!other.first.is_empty() && other.first < self.first) {
            self.first = other.first;
        }
        self.last = self.last.clone().max(other.last);
        let pairs = [
            (&mut self.processes, other.processes),
            (&mut self.databases, other.databases),
            (&mut self.levels, other.levels),
            (&mut self.loggers, other.loggers),
            (&mut self.topics, other.topics),
            (&mut self.errors, other.errors),
            (&mut self.statuses, other.statuses),
            (&mut self.logins, other.logins),
        ];
        for (own, new) in pairs {
            for (name, number) in new {
                *own.entry(name).or_default() += number;
            }
        }
        for (name, new) in other.routes {
            let route = self.routes.entry(name).or_default();
            route.count += new.count;
            route.seconds += new.seconds;
            route.longest = route.longest.max(new.longest);
        }
        self.slowest.extend(other.slowest);
        self.trim_slowest();
        self.is_new_http |= other.is_new_http;
        self.is_old_http |= other.is_old_http;
    }

    fn version(&self, format: Format) -> &'static str {
        match (format, self.is_old_http, self.is_new_http) {
            (Format::Plain, ..) => "довільний текст, записів Odoo не знайдено",
            (Format::Json, ..) => "JSON-лог Odoo 20",
            (Format::Text, true, false) => "текстовий лог Odoo 17–19",
            (Format::Text, false, true) => "текстовий лог Odoo 20",
            (Format::Text, true, true) => "текстові логи різних версій Odoo",
            (Format::Text, false, false) => {
                "текстовий лог Odoo, версію не визначено: немає запитів"
            }
        }
    }

    /// Prints the statistics as tables.
    pub(super) fn print(&self, source: &Source, top: usize, output: &mut dyn Write) -> Result<()> {
        let megabytes = source.size.div_ceil(1 << 20);
        writeln!(output, "{}", source.path.display())?;
        writeln!(output, "  Формат:    {}", self.version(source.format))?;
        writeln!(
            output,
            "  Розмір:    {} МіБ, записів {}",
            grouped(megabytes),
            grouped(self.records)
        )?;
        if self.records == 0 {
            return Ok(());
        }
        writeln!(output, "  Період:    {} – {}", self.first, self.last)?;
        writeln!(output, "  Бази:      {}", names(&self.databases, top))?;
        writeln!(output, "  Процесів:  {}", self.processes.len())?;
        if !self.logins.is_empty() {
            let number = |name: &str| grouped(self.logins.get(name).copied().unwrap_or_default());
            let (good, bad) = (number("successful"), number("failed"));
            writeln!(output, "  Входи:     успішних {good}, невдалих {bad}")?;
        }
        table(output, "Рівні", &self.levels, usize::MAX)?;
        table(output, "Вміст", &self.topics, usize::MAX)?;
        table(output, "Логери", &self.loggers, top)?;
        table(output, "Помилки", &self.errors, top)?;
        table(output, "Коди відповіді", &self.statuses, usize::MAX)?;
        self.print_routes(top, output)
    }

    fn print_routes(&self, top: usize, output: &mut dyn Write) -> Result<()> {
        if self.routes.is_empty() {
            return Ok(());
        }
        writeln!(output, "\nНайчастіші звернення")?;
        writeln!(
            output,
            "  {:>12} {:>10} {:>10}",
            "кількість", "середнє, с", "найдовше"
        )?;
        for (name, route) in self.top_routes(top) {
            let (count, mean) = (grouped(route.count), mean(route));
            writeln!(
                output,
                "  {count:>12} {mean:>10.3} {:>10.3}  {name}",
                route.longest
            )?;
        }
        writeln!(output, "\nНайповільніші запити, с")?;
        for (seconds, name) in self.slowest.iter().take(top) {
            writeln!(output, "  {seconds:>12.3}  {name}")?;
        }
        Ok(())
    }

    fn top_routes(&self, top: usize) -> Vec<(&String, &Route)> {
        let mut routes: Vec<_> = self.routes.iter().collect();
        routes.sort_by_key(|(_, route)| Reverse(route.count));
        routes.truncate(top);
        routes
    }

    /// Returns the statistics as a JSON object.
    pub(super) fn to_json(&self, source: &Source, top: usize) -> Value {
        let routes: Vec<Value> = self
            .top_routes(top)
            .into_iter()
            .map(|(name, route)| {
                json!({
                    "route": name,
                    "count": route.count,
                    "mean_seconds": mean(route),
                    "max_seconds": route.longest,
                })
            })
            .collect();
        let slowest = self.slowest.iter().take(top);
        json!({
            "file": source.path.display().to_string(),
            "format": self.version(source.format),
            "bytes": source.size,
            "records": self.records,
            "first": self.first,
            "last": self.last,
            "databases": self.databases,
            "processes": self.processes.len(),
            "logins": self.logins,
            "levels": self.levels,
            "topics": self.topics,
            "loggers": largest(&self.loggers, top).into_iter().collect::<BTreeMap<_, _>>(),
            "errors": largest(&self.errors, top).into_iter().collect::<BTreeMap<_, _>>(),
            "statuses": self.statuses,
            "routes": routes,
            "slowest": slowest
                .map(|(seconds, name)| json!({"route": name, "seconds": seconds}))
                .collect::<Vec<_>>(),
        })
    }
}

/// Averages the duration; the number of requests is far below the precision of `f64`.
#[expect(
    clippy::cast_precision_loss,
    reason = "a mean for the report needs no exact count"
)]
fn mean(route: &Route) -> f64 {
    route.seconds / route.count.max(1) as f64
}

fn count(counts: &mut Counts, name: &str) {
    if let Some(number) = counts.get_mut(name) {
        *number += 1;
    } else if counts.len() < VARIETY {
        counts.insert(name.to_owned(), 1);
    }
}

fn largest(counts: &Counts, top: usize) -> Vec<(&String, u64)> {
    let mut rows: Vec<_> = counts
        .iter()
        .map(|(name, number)| (name, *number))
        .collect();
    rows.sort_by_key(|(_, number)| Reverse(*number));
    rows.truncate(top);
    rows
}

fn names(counts: &Counts, top: usize) -> String {
    let rows = largest(counts, top);
    let names: Vec<&str> = rows.iter().map(|(name, _)| name.as_str()).collect();
    if names.is_empty() {
        "не вказано".to_owned()
    } else {
        names.join(", ")
    }
}

fn table(output: &mut dyn Write, title: &str, counts: &Counts, top: usize) -> Result<()> {
    if counts.is_empty() {
        return Ok(());
    }
    writeln!(output, "\n{title}")?;
    for (name, number) in largest(counts, top) {
        writeln!(output, "  {:>12}  {name}", grouped(number))?;
    }
    if counts.len() > top {
        writeln!(
            output,
            "  {:>12}  ще {}",
            "…",
            grouped((counts.len() - top) as u64)
        )?;
    }
    Ok(())
}

/// Tells what the record is about.
fn topics(entry: &Entry<'_>, is_request: bool) -> Vec<&'static str> {
    let logger = entry.logger.as_str();
    let has = |parts: &[&str]| parts.iter().any(|part| logger.contains(part));
    let mentions = |text: &str| memmem::find(entry.message, text.as_bytes()).is_some();
    let checks = [
        ("HTTP", is_request),
        ("SQL", has(&["odoo.sql_db"])),
        ("RPC", has(&["odoo.api", "rpc", "service.model"])),
        ("пошта", has(&["mail"])),
        ("платежі", has(&["payment"])),
        ("OAuth", has(&["oauth", "google", "microsoft"])),
        (
            "вебхуки",
            mentions("/webhook") || mentions("/web/hook/") || mentions("Webhook"),
        ),
        ("cron", has(&["ir_cron", "WorkerCron"])),
        ("входи", entry.message.starts_with(b"Login ")),
        ("traceback", mentions("Traceback (most recent call last)")),
    ];
    checks
        .into_iter()
        .filter(|check| check.1)
        .map(|check| check.0)
        .collect()
}

/// Describes an error so that its repetitions look the same.
fn signature(message: &[u8]) -> String {
    let text = String::from_utf8_lossy(message);
    let first = text.lines().next().unwrap_or_default().trim();
    if !text.contains("Traceback (most recent call last)") {
        return shorten(first);
    }
    let is_exception = |line: &&str| {
        let name = line.split([':', ' ']).next().unwrap_or_default();
        let is_name = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_');
        line.starts_with(|first: char| first.is_ascii_alphabetic())
            && name.bytes().all(is_name)
            && name
                .rsplit('.')
                .next()
                .is_some_and(|last| last.starts_with(|first: char| first.is_ascii_uppercase()))
    };
    let exception = text
        .lines()
        .rev()
        .filter(|line| !line.trim().is_empty())
        .find(is_exception);
    let kind = exception
        .and_then(|line| line.split(':').next())
        .unwrap_or(first)
        .trim();
    let place = text
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("File \""));
    let place = place.map_or_else(String::new, |place| {
        let file = place.split('"').next().unwrap_or_default();
        let name: Vec<&str> = file.rsplit('/').take(3).collect();
        let function = place.rsplit(", in ").next().unwrap_or_default();
        let name: Vec<&str> = name.into_iter().rev().collect();
        format!(" у {} ({function})", name.join("/"))
    });
    shorten(&format!("{kind}{place}"))
}

/// Replaces numbers with `N` and cuts a long text.
fn shorten(text: &str) -> String {
    let mut result = String::new();
    let mut previous = ' ';
    for character in text.chars().take(120) {
        let is_number = character.is_ascii_digit() && !previous.is_alphanumeric();
        let is_inside = character.is_ascii_digit() && previous == 'N' && result.ends_with('N');
        if is_number {
            result.push('N');
            previous = 'N';
        } else if !is_inside {
            result.push(character);
            previous = character;
        }
    }
    result
}

/// Formats seconds since 1970 as the date of the text log, in UTC.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the time of a record is a positive number far below the limits"
)]
fn stamp(seconds: f64) -> String {
    let millis = (seconds.max(0.0) * 1000.0) as u64;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_match_the_calendar() {
        assert_eq!(stamp(0.0), "1970-01-01 00:00:00,000");
        assert_eq!(stamp(951_782_400.5), "2000-02-29 00:00:00,500");
        assert_eq!(stamp(1_797_955_489.8), "2026-12-22 16:04:49,800");
    }

    #[test]
    fn repeated_errors_have_one_signature() {
        let error = |number: u32| {
            format!(
                "Boom {number}\nTraceback (most recent call last):\n  File \"/a/b/sale/order.py\", \
                line {number}, in confirm\n    raise UserError(x)\nodoo.exceptions.UserError: No {number}\n"
            )
        };
        let expected = "odoo.exceptions.UserError у b/sale/order.py (confirm)";
        assert_eq!(signature(error(1).as_bytes()), expected);
        assert_eq!(signature(error(22).as_bytes()), expected);
        assert_eq!(shorten("Order 15 failed for v2"), "Order N failed for v2");
    }
}
