//! The report for the terminal.

use std::io::Write;

use jiff::tz::TimeZone;

use super::Report;
use super::problems::ProblemType;
use super::stats::{Counts, Failures, Group, MOST_NAMES, Names, Order, Problem, Span, largest};
use super::table::{Table, number, printable, text};
use super::timing::{Lengths, Timing, percent};
use crate::commands::grouped;
use crate::error::Result;
use crate::language::tr;
use crate::log::period::{Calendar, Step};
use crate::log::time::timestamp;

const PERIOD_COLUMNS: usize = 5;
pub(super) const TIME: &str = "%Y-%m-%d %H:%M:%S";

impl Report<'_> {
    pub(super) fn print(&self, output: &mut dyn Write) -> Result<()> {
        self.print_header(output)?;
        if self.stats.records == 0 && !self.view.is_filtered() {
            return Ok(());
        }
        self.print_requests(output)?;
        self.print_endpoints(output)?;
        self.print_periods(output)?;
        self.print_periods_of_endpoints(output)?;
        self.print_databases(output)?;
        self.print_events(output)?;
        let errors = |count, types| tr!("Errors: {count}, types: {types}", count, types);
        self.print_problems(&["ERROR", "CRITICAL"], errors, output)?;
        let warnings = |count, types| tr!("Warnings: {count}, types: {types}", count, types);
        self.print_problems(&["WARNING"], warnings, output)?;
        if self.view.has_details {
            self.print_slowest(output)?;
            self.print_failures(output)?;
            self.print_starts(output)?;
            self.print_requests_over_limit(output)?;
            self.print_jobs(output)?;
            self.print_loggers(output)?;
        }
        self.print_accounts(output)
    }

    fn print_header(&self, output: &mut dyn Write) -> Result<()> {
        let stats = self.stats;
        for file in &self.files {
            writeln!(output, "{file}")?;
        }
        let mut row = |label: &str, value: &str| writeln!(output, "  {label:<10} {value}");
        row(tr!("Format:"), &self.format)?;
        let size = grouped(self.bytes.div_ceil(1 << 20));
        let count = grouped(stats.records);
        row(
            tr!("Size:"),
            &tr!("{size} MiB, records: {count}", size, count),
        )?;
        if stats.records == 0 {
            return Ok(());
        }
        let zone = &self.view.zone;
        let shown = |stamp| local(stamp, zone, TIME);
        let (first, last) = (shown(&stats.span.first), shown(&stats.span.last));
        let period = format!("{first} – {last}, {}", zone_name(zone));
        row(tr!("Period:"), &period)?;
        row(tr!("Databases:"), &self.names_of_databases())?;
        row(tr!("Processes:"), &amount(&stats.processes))?;
        if !stats.logins.known.is_empty() {
            let number = |name| grouped(stats.logins.known.get(name).copied().unwrap_or_default());
            let (good, bad) = (number("successful"), number("failed"));
            let text = tr!("successful {good}, failed {bad}", good, bad);
            row(tr!("Logins:"), &text)?;
        }
        row(tr!("Levels:"), &listed(&stats.levels, " "))?;
        if !stats.topics.known.is_empty() {
            row(tr!("Content:"), &listed(&stats.topics, " "))?;
        }
        Ok(())
    }

    fn names_of_databases(&self) -> String {
        let shown = self.stats.top_databases(self.view.top);
        let mut names: Vec<String> = shown.iter().map(|(name, _)| printable(name)).collect();
        if let Some(rest) = rest_of(&self.stats.databases, shown.len()) {
            names.push(tr!("… {rest} more", rest));
        }
        if names.is_empty() {
            tr!("not given").to_owned()
        } else {
            names.join(", ")
        }
    }

    fn print_requests(&self, output: &mut dyn Write) -> Result<()> {
        let stats = self.stats;
        let (requests, connections) = (&stats.requests, stats.connections);
        if requests.count + connections == 0 {
            let text = if self.view.is_filtered() {
                tr!("Requests: none are selected")
            } else {
                tr!("Requests: none; Odoo writes them at the level INFO")
            };
            writeln!(output, "\n{text}")?;
            return Ok(());
        }
        let mut title = tr!("Requests: {count}", count = grouped(requests.count));
        let without_time = requests.count - requests.lengths.timed();
        if without_time > 0 {
            let count = grouped(without_time);
            title.push_str(&tr!(", without time: {count}", count));
        }
        if connections > 0 {
            let count = grouped(connections);
            title.push_str(&tr!(", WebSocket connections: {count}", count));
        }
        writeln!(output, "\n{title}")?;
        let codes = listed(&stats.statuses, " – ");
        writeln!(output, "  {} {codes}", tr!("Response codes:"))?;
        if requests.lengths.timed() == 0 {
            return Ok(());
        }
        let mut table = Table::new(vec![
            text(tr!("time, s"), 14),
            number(tr!("total"), 9),
            number(tr!("share"), 6),
            number(tr!("mean"), 6),
            number("P50", 6),
            number("P95", 6),
            number("P99", 6),
            number(tr!("longest"), 6),
        ]);
        let of_sql = requests.share_of_sql();
        let of_python = of_sql.map(|share| 100 - share);
        for (name, lengths, share) in [
            ("SQL", &stats.sql, of_sql),
            (tr!("Python and other"), &stats.python, of_python),
            (tr!("together"), &requests.lengths, of_sql.map(|_| 100)),
        ] {
            let mut cells = vec![name.to_owned(), seconds(lengths.total()), percents(share)];
            cells.push(seconds(lengths.mean()));
            cells.extend(percentiles(lengths));
            cells.push(seconds(lengths.longest()));
            table.row(cells, "");
        }
        table.print(output)
    }

    fn print_endpoints(&self, output: &mut dyn Write) -> Result<()> {
        let (stats, has_details) = (self.stats, self.view.has_details);
        if stats.requests.count == 0 {
            return Ok(());
        }
        let title = match self.order() {
            Order::Count => tr!("Endpoints by the number of requests, time in seconds"),
            Order::Total => tr!("Endpoints by total time, time in seconds"),
            Order::P95 => tr!("Endpoints by P95, time in seconds"),
            Order::Max => tr!("Endpoints by the longest request, time in seconds"),
        };
        writeln!(output, "\n{title}")?;
        let mut columns = vec![
            number("#", 3),
            number(tr!("requests"), 7),
            number(tr!("% time"), 6),
        ];
        if has_details {
            columns.extend([number(tr!("% SQL"), 5).close(), number(tr!("queries"), 7)]);
        }
        columns.push(number(tr!("mean"), 6));
        if has_details {
            columns.push(number("P50", 6));
        }
        columns.push(number("P95", 6));
        if has_details {
            columns.push(number("P99", 6));
        }
        columns.push(number(tr!("longest"), 6));
        let mut table = Table::new(columns);
        let whole = stats.requests.lengths.total().unwrap_or_default();
        let (mut count, mut time) = (stats.requests.count, whole);
        let shown = stats.top_endpoints(self.order(), self.view.top);
        for (index, (name, endpoint)) in shown.iter().enumerate() {
            let requests = &endpoint.requests;
            let total = requests.lengths.total();
            count -= requests.count;
            time -= total.unwrap_or_default();
            let share = total.and_then(|total| percent(total, whole));
            let mut cells = vec![
                (index + 1).to_string(),
                grouped(requests.count),
                percents(share),
            ];
            cells.extend(times(requests, has_details));
            table.row(cells, name);
        }
        if let Some(rest) = rest_of(&stats.endpoints, shown.len()) {
            let share = percents(percent(time, whole));
            let name = tr!("other endpoints: {count}", count = rest);
            table.row(vec!["…".to_owned(), grouped(count), share], &name);
        }
        table.print(output)
    }

    fn print_periods(&self, output: &mut dyn Write) -> Result<()> {
        let periods = self.stats.periods();
        let (Some(calendar), false) = (&self.stats.setup.calendar, periods.is_empty()) else {
            return Ok(());
        };
        let zone = zone_name(&calendar.zone);
        let title = match calendar.step {
            Step::Hour => tr!("By hour, {zone}, time in seconds", zone),
            Step::Day => tr!("By day, {zone}, time in seconds", zone),
            Step::Week => tr!("By week from Monday, {zone}, time in seconds", zone),
            Step::Month => tr!("By month, {zone}, time in seconds", zone),
        };
        writeln!(output, "\n{title}")?;
        let mut table = Table::new(vec![
            text(tr!("start"), 18),
            number(tr!("requests"), 7),
            number(tr!("mean"), 6),
            number("P95", 6),
            number(tr!("longest"), 6),
            number(tr!("% SQL"), 5),
            number(tr!("warnings"), 8),
            number(tr!("errors"), 6),
        ]);
        for period in &periods {
            self.add_gap(&mut table, period.missing_before);
            let Group {
                requests,
                warnings,
                errors,
                ..
            } = period.group;
            let lengths = &requests.lengths;
            let cells = vec![
                period_name(calendar, period.start, period.is_complete),
                grouped(requests.count),
                seconds(lengths.mean()),
                seconds(lengths.percentile(95)),
                seconds(lengths.longest()),
                percents(requests.share_of_sql()),
                grouped(*warnings),
                grouped(*errors),
            ];
            table.row(cells, "");
        }
        if periods.iter().any(|period| !period.is_complete) {
            let note = tr!("~ the records cover only a part of this period");
            table.row(Vec::new(), note);
        }
        table.print(output)
    }

    fn print_periods_of_endpoints(&self, output: &mut dyn Write) -> Result<()> {
        const NUMBERS: [&str; PERIOD_COLUMNS] = ["#1", "#2", "#3", "#4", "#5"];
        let top = self.view.top.min(PERIOD_COLUMNS);
        let shown = self.stats.top_endpoints(self.order(), top);
        let (Some(calendar), false) = (&self.stats.setup.calendar, shown.is_empty()) else {
            return Ok(());
        };
        let title = tr!("Number of requests; the numbers are from the table of endpoints");
        writeln!(output, "\n{title}")?;
        let mut columns = vec![text(tr!("start"), 18)];
        columns.extend(NUMBERS.iter().take(shown.len()).map(|name| number(name, 7)));
        let has_rest = rest_of(&self.stats.endpoints, shown.len()).is_some();
        if has_rest {
            columns.push(number(tr!("rest"), 7));
        }
        let mut table = Table::new(columns);
        for period in self.stats.periods() {
            self.add_gap(&mut table, period.missing_before);
            let counts = shown.iter().map(|(_, endpoint)| {
                let count = endpoint.by_period.get(&period.start);
                count.copied().unwrap_or_default()
            });
            let counts: Vec<u64> = counts.collect();
            let rest = period.group.requests.count - counts.iter().sum::<u64>();
            let mut cells = vec![period_name(calendar, period.start, period.is_complete)];
            cells.extend(counts.into_iter().map(grouped));
            if has_rest {
                cells.push(grouped(rest));
            }
            table.row(cells, "");
        }
        table.print(output)
    }

    fn add_gap(&self, table: &mut Table, missing: u64) {
        if missing == 0 {
            return;
        }
        let count = grouped(missing);
        let text = if self.view.is_filtered() {
            tr!("without selected records: {count}", count)
        } else {
            tr!("without records: {count}", count)
        };
        table.row(Vec::new(), &format!("… {text}"));
    }

    fn print_databases(&self, output: &mut dyn Write) -> Result<()> {
        let stats = self.stats;
        if stats.databases.known.len() < 2 {
            return Ok(());
        }
        writeln!(output, "\n{}", tr!("Databases, time in seconds"))?;
        let mut table = Table::new(vec![
            number(tr!("records"), 8),
            number(tr!("requests"), 7),
            number(tr!("together"), 9),
            number(tr!("% SQL"), 5),
            number("P95", 6),
            number(tr!("longest"), 6),
            number(tr!("warnings"), 8),
            number(tr!("errors"), 6),
        ]);
        let unnamed = &stats.without_database;
        let mut records = stats.records - unnamed.records;
        let mut requests = stats.requests.count - unnamed.requests.count;
        let shown = stats.top_databases(self.view.top);
        for (name, group) in &shown {
            records -= group.records;
            requests -= group.requests.count;
            table.row(cells_of_database(group), name);
        }
        if let Some(rest) = rest_of(&stats.databases, shown.len()) {
            let name = format!("… {}", tr!("other databases: {count}", count = rest));
            table.row(vec![grouped(records), grouped(requests)], &name);
        }
        if unnamed.records > 0 {
            table.row(cells_of_database(unnamed), tr!("(no database)"));
        }
        table.print(output)
    }

    fn print_problems(
        &self,
        levels: &[&str],
        title: impl Fn(String, String) -> String,
        output: &mut dyn Write,
    ) -> Result<()> {
        let problems = if levels.contains(&"WARNING") {
            &self.stats.warnings
        } else {
            &self.stats.errors
        };
        if problems.known.is_empty() {
            return Ok(());
        }
        let level = |name: &&str| self.stats.levels.known.get(*name).copied();
        let mut count = levels.iter().filter_map(level).sum::<u64>();
        writeln!(output, "\n{}", title(grouped(count), amount(problems)))?;
        let mut table = Table::new(vec![
            number(tr!("number"), 9),
            text(tr!("first"), 11),
            text(tr!("last"), 11),
        ]);
        let shown = largest(problems, self.view.top, |problem| problem.count);
        for (kind, Problem { count: own, span }) in &shown {
            count -= own;
            let [first, last] = self.dates(span);
            table.row(vec![grouped(*own), first, last], &name_of(kind));
        }
        if let Some(rest) = rest_of(problems, shown.len()) {
            let name = format!("… {}", tr!("other types: {count}", count = rest));
            table.row(vec![grouped(count)], &name);
        }
        table.print(output)
    }

    /// Shows when something happened first and last; the year is only where it matters.
    pub(super) fn dates(&self, span: &Span) -> [String; 2] {
        let zone = &self.view.zone;
        let year = |stamp| local(stamp, zone, "%Y");
        let format = if year(&self.stats.span.first) == year(&self.stats.span.last) {
            "%m-%d %H:%M"
        } else {
            "%Y-%m-%d %H:%M"
        };
        [&span.first, &span.last].map(|stamp| local(stamp, zone, format))
    }

    fn print_slowest(&self, output: &mut dyn Write) -> Result<()> {
        if self.stats.slowest.is_empty() {
            return Ok(());
        }
        writeln!(output, "\n{}", tr!("Slowest requests, time in seconds"))?;
        let mut table = Table::new(vec![
            number(tr!("together"), 8),
            number("SQL", 6),
            number("Python", 6),
            number(tr!("queries"), 7),
            text(tr!("finished"), 19),
        ]);
        for slow in &self.stats.slowest {
            let spent = slow.spent;
            let times = [spent.total(), spent.sql, spent.python];
            let mut cells = times.map(|time| seconds(Some(u64::from(time)))).to_vec();
            cells.push(grouped(u64::from(spent.queries)));
            cells.push(local(&slow.stamp, &self.view.zone, TIME));
            table.row(cells, &slow.endpoint);
        }
        table.print(output)
    }

    fn print_failures(&self, output: &mut dyn Write) -> Result<()> {
        let failed = self.stats.failed_endpoints();
        if failed.is_empty() {
            return Ok(());
        }
        writeln!(output, "\n{}", tr!("Endpoints that answered with errors"))?;
        let mut table = Table::new(vec![
            number(tr!("requests"), 9),
            number("5xx", 7),
            number("4xx", 7),
        ]);
        let cells = |requests, failures: Failures| {
            vec![
                grouped(requests),
                grouped(failures.of_server),
                grouped(failures.of_client),
            ]
        };
        for (name, endpoint) in failed.iter().take(self.view.top) {
            table.row(cells(endpoint.requests.count, endpoint.failures), name);
        }
        let rest = failed.iter().skip(self.view.top);
        let (mut requests, mut failures, mut count) = (0, Failures::default(), 0);
        for (_, endpoint) in rest {
            requests += endpoint.requests.count;
            failures.merge(endpoint.failures);
            count += 1;
        }
        if count > 0 {
            let name = tr!("other endpoints: {count}", count = grouped(count));
            table.row(cells(requests, failures), &format!("… {name}"));
        }
        table.print(output)
    }

    fn print_loggers(&self, output: &mut dyn Write) -> Result<()> {
        writeln!(output, "\n{}", tr!("Loggers"))?;
        let mut table = Table::new(vec![number("", 9)]);
        let mut count = self.stats.records;
        let shown = largest(&self.stats.loggers, self.view.top, |count| *count);
        for (name, own) in &shown {
            count -= **own;
            table.row(vec![grouped(**own)], name);
        }
        if let Some(rest) = rest_of(&self.stats.loggers, shown.len()) {
            let name = format!("… {}", tr!("other loggers: {count}", count = rest));
            table.row(vec![grouped(count)], &name);
        }
        table.print(output)
    }
}

fn name_of(kind: &ProblemType) -> String {
    let logger = kind.logger.strip_prefix("odoo.addons.");
    let logger = logger.unwrap_or(&kind.logger);
    let mark = if kind.level == "CRITICAL" {
        "CRITICAL "
    } else {
        ""
    };
    format!("{mark}{logger}: {}", kind.text)
}

fn cells_of_database(group: &Group) -> Vec<String> {
    let lengths = &group.requests.lengths;
    vec![
        grouped(group.records),
        grouped(group.requests.count),
        seconds(lengths.total()),
        percents(group.requests.share_of_sql()),
        seconds(lengths.percentile(95)),
        seconds(lengths.longest()),
        grouped(group.warnings),
        grouped(group.errors),
    ]
}

fn times(requests: &Timing, has_details: bool) -> Vec<String> {
    let lengths = &requests.lengths;
    let (mean, longest) = (seconds(lengths.mean()), seconds(lengths.longest()));
    let [middle, slow, slowest] = percentiles(lengths);
    if !has_details {
        return vec![mean, slow, longest];
    }
    let queries = requests.mean_queries();
    vec![
        percents(requests.share_of_sql()),
        queries.map_or_else(|| "–".to_owned(), grouped),
        mean,
        middle,
        slow,
        slowest,
        longest,
    ]
}

fn percentiles(lengths: &Lengths) -> [String; 3] {
    [50, 95, 99].map(|percent| seconds(lengths.percentile(percent)))
}

pub(super) fn seconds(length: Option<u64>) -> String {
    length.map_or_else(
        || "–".to_owned(),
        |length| format!("{}.{:03}", grouped(length / 1000), length % 1000),
    )
}

fn percents(share: Option<u64>) -> String {
    share.map_or_else(|| "–".to_owned(), |share| format!("{share}%"))
}

fn period_name(calendar: &Calendar, start: i64, is_complete: bool) -> String {
    let label = calendar.label(start);
    if is_complete {
        label
    } else {
        format!("{label} ~")
    }
}

fn zone_name(zone: &TimeZone) -> &str {
    zone.iana_name().unwrap_or("UTC")
}

/// Shows the date of a record in the time zone of the report.
pub(super) fn local(stamp: &str, zone: &TimeZone, format: &str) -> String {
    timestamp(stamp).map_or_else(
        || printable(stamp),
        |moment| {
            moment
                .to_zoned_datetime(zone.clone())
                .strftime(format)
                .to_string()
        },
    )
}

/// Writes all the names with their numbers in one line.
fn listed(counts: &Counts, between: &str) -> String {
    let rows = largest(counts, usize::MAX, |count| *count);
    let rows = rows
        .iter()
        .map(|(name, count)| format!("{}{between}{}", printable(name), grouped(**count)));
    rows.collect::<Vec<_>>().join(", ")
}

/// Tells how many names there are.
pub(super) fn amount<Name, Value>(names: &Names<Name, Value>) -> String {
    rest_of(names, 0).unwrap_or_else(|| "0".to_owned())
}

/// Tells how many names are left after the shown ones, or nothing if all are shown.
pub(super) fn rest_of<Name, Value>(names: &Names<Name, Value>, shown: usize) -> Option<String> {
    if names.is_full {
        let count = grouped((MOST_NAMES - shown.min(MOST_NAMES)) as u64);
        return Some(tr!("more than {count}", count));
    }
    let rest = names.known.len().saturating_sub(shown);
    (rest > 0).then(|| grouped(rest as u64))
}
