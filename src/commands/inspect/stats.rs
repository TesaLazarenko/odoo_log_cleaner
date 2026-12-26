//! Statistics of a log.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::io::Write;

use serde_json::{Value, json};

use crate::commands::grouped;
use crate::error::Result;
use crate::language::{Language, pick, tr};
use crate::log::access::Request;
use crate::log::entry::{Entry, Topic};
use crate::log::record::{Format, Layout, Records};
use crate::reading::source::Source;

const MOST_NAMES: usize = 100_000;

type Counts = BTreeMap<String, u64>;

#[derive(Default)]
struct Route {
    count: u64,
    timed: u64,
    seconds: f64,
    longest: Option<f64>,
}

impl Route {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a mean for the report needs no exact count"
    )]
    fn mean(&self) -> Option<f64> {
        (self.timed > 0).then(|| self.seconds / self.timed as f64)
    }
}

#[derive(Default)]
pub(super) struct Stats {
    language: Language,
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
    slowest_kept: usize,
    logins: Counts,
    has_requests_of_odoo_20: bool,
    has_requests_before_odoo_20: bool,
}

impl Stats {
    pub(super) fn new(slowest_kept: usize, language: Language) -> Self {
        Self {
            language,
            slowest_kept,
            ..Self::default()
        }
    }

    pub(super) fn read(&mut self, text: &[u8], layout: Layout) {
        for (_, record) in Records::new(text, layout) {
            if let Some(entry) = Entry::read(record, layout) {
                self.add(&entry);
            }
        }
    }

    fn add(&mut self, entry: &Entry<'_>) {
        self.records += 1;
        if self.first.is_empty() || *entry.stamp < *self.first {
            entry.stamp.as_ref().clone_into(&mut self.first);
        }
        if *entry.stamp > *self.last {
            entry.stamp.as_ref().clone_into(&mut self.last);
        }
        count(&mut self.processes, &entry.pid);
        if entry.database != "?" {
            count(&mut self.databases, &entry.database);
        }
        count(&mut self.levels, &entry.level);
        count(&mut self.loggers, &entry.logger);
        self.has_requests_before_odoo_20 |= entry.logger == "werkzeug";
        self.has_requests_of_odoo_20 |= entry.logger == "odoo.http.server";
        for topic in Topic::ALL {
            if topic.matches(entry) {
                count(&mut self.topics, topic.title(self.language));
            }
        }
        if let Some(request) = entry.request() {
            self.add_request(&request);
        }
        if matches!(entry.level.as_ref(), "ERROR" | "CRITICAL") {
            count(&mut self.errors, &signature(&entry.message, self.language));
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
        if let Some(seconds) = request.seconds {
            self.slowest.push((seconds, name.clone()));
            if self.slowest.len() > self.slowest_kept.saturating_mul(4) {
                self.trim_slowest();
            }
        }
        let route = Route {
            count: 1,
            timed: u64::from(request.seconds.is_some()),
            seconds: request.seconds.unwrap_or_default(),
            longest: request.seconds,
        };
        self.add_route(name, &route);
    }

    fn add_route(&mut self, name: String, new: &Route) {
        if !self.routes.contains_key(&name) && self.routes.len() >= MOST_NAMES {
            return;
        }
        let route = self.routes.entry(name).or_default();
        route.count += new.count;
        route.timed += new.timed;
        route.seconds += new.seconds;
        route.longest = [route.longest, new.longest]
            .into_iter()
            .flatten()
            .reduce(f64::max);
    }

    fn trim_slowest(&mut self) {
        self.slowest.sort_by(|one, two| two.0.total_cmp(&one.0));
        self.slowest.truncate(self.slowest_kept);
    }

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
                add(own, &name, number);
            }
        }
        for (name, new) in other.routes {
            self.add_route(name, &new);
        }
        self.slowest.extend(other.slowest);
        self.trim_slowest();
        self.has_requests_of_odoo_20 |= other.has_requests_of_odoo_20;
        self.has_requests_before_odoo_20 |= other.has_requests_before_odoo_20;
    }

    fn describe_format(&self, layout: Layout) -> String {
        let language = self.language;
        let name = match (
            layout.format,
            self.has_requests_before_odoo_20,
            self.has_requests_of_odoo_20,
        ) {
            (Format::Plain, ..) => language.pick(
                "довільний текст, записів Odoo не знайдено",
                "plain text, no records of Odoo are found",
            ),
            (Format::Json, ..) => language.pick("JSON-лог Odoo 20", "JSON log of Odoo 20"),
            (Format::Text, true, false) => {
                language.pick("текстовий лог Odoo 17–19", "text log of Odoo 17–19")
            }
            (Format::Text, false, true) => {
                language.pick("текстовий лог Odoo 20", "text log of Odoo 20")
            }
            (Format::Text, true, true) => language.pick(
                "текстові логи різних версій Odoo",
                "text logs of different versions of Odoo",
            ),
            (Format::Text, false, false) => language.pick(
                "текстовий лог Odoo, версію не визначено: немає запитів",
                "text log of Odoo, the version is unknown: there are no requests",
            ),
        };
        match layout.prefix.title(language) {
            Some(prefix) => format!("{name}, {prefix}"),
            None => name.to_owned(),
        }
    }

    pub(super) fn print(&self, source: &Source, top: usize, output: &mut dyn Write) -> Result<()> {
        let megabytes = source.size_at_opening().div_ceil(1 << 20);
        writeln!(output, "{}", source.path.display())?;
        writeln!(
            output,
            "{}",
            tr!(
                "  Формат:    {}",
                "  Format:    {}",
                self.describe_format(source.layout)
            )
        )?;
        writeln!(
            output,
            "{}",
            tr!(
                "  Розмір:    {} МіБ, записів {}",
                "  Size:      {} MiB, records: {}",
                grouped(megabytes),
                grouped(self.records)
            )
        )?;
        if self.records == 0 {
            return Ok(());
        }
        writeln!(
            output,
            "{}",
            tr!(
                "  Період:    {} – {}",
                "  Period:    {} – {}",
                self.first,
                self.last
            )
        )?;
        writeln!(
            output,
            "{}",
            tr!(
                "  Бази:      {}",
                "  Databases: {}",
                names(&self.databases, top)
            )
        )?;
        writeln!(
            output,
            "{}",
            tr!("  Процесів:  {}", "  Processes: {}", self.processes.len())
        )?;
        if !self.logins.is_empty() {
            let number = |name: &str| grouped(self.logins.get(name).copied().unwrap_or_default());
            let (good, bad) = (number("successful"), number("failed"));
            writeln!(
                output,
                "{}",
                tr!(
                    "  Входи:     успішних {good}, невдалих {bad}",
                    "  Logins:    successful {good}, failed {bad}"
                )
            )?;
        }
        table(output, pick("Рівні", "Levels"), &self.levels, usize::MAX)?;
        table(output, pick("Вміст", "Content"), &self.topics, usize::MAX)?;
        table(output, pick("Логери", "Loggers"), &self.loggers, top)?;
        table(output, pick("Помилки", "Errors"), &self.errors, top)?;
        table(
            output,
            pick("Коди відповіді", "Response codes"),
            &self.statuses,
            usize::MAX,
        )?;
        self.print_routes(top, output)
    }

    fn print_routes(&self, top: usize, output: &mut dyn Write) -> Result<()> {
        if self.routes.is_empty() {
            return Ok(());
        }
        writeln!(
            output,
            "{}",
            tr!("\nНайчастіші звернення", "\nMost frequent requests")
        )?;
        writeln!(
            output,
            "  {:>12} {:>10} {:>10}",
            pick("кількість", "count"),
            pick("середнє, с", "mean, s"),
            pick("найдовше", "longest")
        )?;
        for (name, route) in self.top_routes(top) {
            let shown = |seconds: Option<f64>| {
                seconds.map_or_else(|| "–".to_owned(), |seconds| format!("{seconds:.3}"))
            };
            let (count, mean) = (grouped(route.count), shown(route.mean()));
            let longest = shown(route.longest);
            let name = printable(name);
            writeln!(output, "  {count:>12} {mean:>10} {longest:>10}  {name}")?;
        }
        if self.slowest.is_empty() {
            return Ok(());
        }
        writeln!(
            output,
            "{}",
            tr!("\nНайповільніші запити, с", "\nSlowest requests, s")
        )?;
        for (seconds, name) in self.slowest.iter().take(top) {
            writeln!(output, "  {seconds:>12.3}  {}", printable(name))?;
        }
        Ok(())
    }

    fn top_routes(&self, top: usize) -> Vec<(&String, &Route)> {
        let mut routes: Vec<_> = self.routes.iter().collect();
        routes.sort_by_key(|(_, route)| Reverse(route.count));
        routes.truncate(top);
        routes
    }

    pub(super) fn to_json(&self, source: &Source, top: usize) -> Value {
        let routes: Vec<Value> = self
            .top_routes(top)
            .into_iter()
            .map(|(name, route)| {
                json!({
                    "route": name,
                    "count": route.count,
                    "mean_seconds": route.mean(),
                    "max_seconds": route.longest,
                })
            })
            .collect();
        let slowest = self.slowest.iter().take(top);
        json!({
            "file": source.path.display().to_string(),
            "format": self.describe_format(source.layout),
            "bytes": source.size_at_opening(),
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

fn count(counts: &mut Counts, name: &str) {
    add(counts, name, 1);
}

fn add(counts: &mut Counts, name: &str, number: u64) {
    if let Some(known) = counts.get_mut(name) {
        *known += number;
    } else if counts.len() < MOST_NAMES {
        counts.insert(name.to_owned(), number);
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
    let names: Vec<String> = rows.iter().map(|(name, _)| printable(name)).collect();
    if names.is_empty() {
        pick("не вказано", "not given").to_owned()
    } else {
        names.join(", ")
    }
}

/// Drops the codes with which a log could control the terminal.
fn printable(name: &str) -> String {
    name.chars().filter(|letter| !letter.is_control()).collect()
}

fn table(output: &mut dyn Write, title: &str, counts: &Counts, top: usize) -> Result<()> {
    if counts.is_empty() {
        return Ok(());
    }
    writeln!(output, "\n{title}")?;
    for (name, number) in largest(counts, top) {
        writeln!(output, "  {:>12}  {}", grouped(number), printable(name))?;
    }
    if counts.len() > top {
        writeln!(
            output,
            "{}",
            tr!(
                "  {:>12}  ще {}",
                "  {:>12}  {} more",
                "…",
                grouped((counts.len() - top) as u64)
            )
        )?;
    }
    Ok(())
}

/// Describes an error so that its repetitions look the same.
fn signature(message: &[u8], language: Language) -> String {
    let text = String::from_utf8_lossy(message);
    let first = text.lines().next().unwrap_or_default().trim();
    if !text.contains("Traceback (most recent call last)") {
        return without_numbers(first);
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
        let preposition = language.pick("у", "in");
        format!(" {preposition} {} ({function})", name.join("/"))
    });
    without_numbers(&format!("{kind}{place}"))
}

fn without_numbers(text: &str) -> String {
    let mut result = String::new();
    let mut previous = ' ';
    let mut is_in_number = false;
    for character in text.chars().take(120) {
        let is_digit = character.is_ascii_digit();
        if is_digit && is_in_number {
            continue;
        }
        is_in_number = is_digit && !previous.is_alphanumeric();
        result.push(if is_in_number { 'N' } else { character });
        previous = character;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::prefix::Prefix;

    #[test]
    fn repeated_errors_have_one_signature() {
        let error = |number: u32| {
            format!(
                "Boom {number}\nTraceback (most recent call last):\n  File \"/a/b/sale/order.py\", \
                line {number}, in confirm\n    raise UserError(x)\nodoo.exceptions.UserError: No {number}\n"
            )
        };
        let expected = "odoo.exceptions.UserError у b/sale/order.py (confirm)";
        assert_eq!(signature(error(1).as_bytes(), Language::Uk), expected);
        assert_eq!(signature(error(22).as_bytes(), Language::Uk), expected);
        for (text, expected) in [
            ("Order 15 failed for v25", "Order N failed for v25"),
            ("failed ORIGIN2 now", "failed ORIGIN2 now"),
        ] {
            assert_eq!(without_numbers(text), expected);
        }
    }

    #[test]
    fn names_over_the_limit_are_not_remembered() {
        let full = |first: usize| {
            let names = first..first + MOST_NAMES;
            names.map(|number| (number.to_string(), 1)).collect()
        };
        let mut stats = Stats::new(10, Language::En);
        stats.errors = full(0);
        let mut other = Stats::new(10, Language::En);
        other.errors = full(1);
        stats.merge(other);
        assert_eq!(stats.errors.len(), MOST_NAMES);
        assert_eq!((stats.errors["0"], stats.errors["1"]), (1, 2));
    }

    #[test]
    fn requests_without_duration_do_not_change_the_mean() {
        let request = |seconds| Request {
            method: "GET".into(),
            route: "/web".into(),
            status: "200".into(),
            seconds,
        };
        let mut stats = Stats::new(10, Language::En);
        stats.add_request(&request(Some(2.0)));
        stats.add_request(&request(None));
        let route = &stats.routes["GET /web"];
        assert_eq!((route.count, route.timed), (2, 1));
        assert_eq!(route.mean().map(f64::to_bits), Some(2.0_f64.to_bits()));
        assert_eq!(stats.slowest.len(), 1);
    }

    #[test]
    fn a_route_without_durations_has_no_mean() {
        let mut stats = Stats::new(10, Language::En);
        stats.add_request(&Request {
            method: "GET".into(),
            route: "/web".into(),
            status: "200".into(),
            seconds: None,
        });
        let mut shown = Vec::new();
        stats.print_routes(10, &mut shown).unwrap();
        let shown = String::from_utf8(shown).unwrap();
        let row = shown.lines().last().unwrap();
        let row: Vec<&str> = row.split_whitespace().collect();
        assert_eq!(row, ["1", "–", "–", "GET", "/web"]);
    }

    #[test]
    fn json_keeps_the_names_of_topics() {
        let topics = Topic::ALL.map(|topic| topic.title(Language::default()));
        let expected = "HTTP SQL RPC mail payments OAuth webhooks cron logins traceback";
        assert_eq!(topics.join(" "), expected);
    }

    #[test]
    fn json_keeps_the_names_of_formats() {
        let mut stats = Stats::new(1, Language::default());
        let text = Layout {
            format: Format::Text,
            prefix: Prefix::None,
        };
        for (before_odoo_20, odoo_20, expected) in [
            (true, false, "text log of Odoo 17–19"),
            (false, true, "text log of Odoo 20"),
            (true, true, "text logs of different versions of Odoo"),
            (
                false,
                false,
                "text log of Odoo, the version is unknown: there are no requests",
            ),
        ] {
            stats.has_requests_before_odoo_20 = before_odoo_20;
            stats.has_requests_of_odoo_20 = odoo_20;
            assert_eq!(stats.describe_format(text), expected);
        }
        for (format, prefix, expected) in [
            (
                Format::Plain,
                Prefix::None,
                "plain text, no records of Odoo are found",
            ),
            (Format::Json, Prefix::None, "JSON log of Odoo 20"),
            (
                Format::Json,
                Prefix::Compose,
                "JSON log of Odoo 20, output of docker compose",
            ),
            (
                Format::Json,
                Prefix::Time,
                "JSON log of Odoo 20, output of Docker with time",
            ),
            (
                Format::Json,
                Prefix::Journal,
                "JSON log of Odoo 20, output of journald",
            ),
            (
                Format::Json,
                Prefix::DockerJson,
                "JSON log of Odoo 20, Docker json-file",
            ),
        ] {
            assert_eq!(stats.describe_format(Layout { format, prefix }), expected);
        }
    }

    #[test]
    fn json_keeps_the_form_of_errors() {
        let error =
            b"Traceback (most recent call last):\n  File \"/a/b.py\", line 1, in run\nKeyError: 1";
        let found = signature(error, Language::default());
        assert_eq!(found, "KeyError in /a/b.py (run)");
    }
}
