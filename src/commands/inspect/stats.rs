//! Statistics of a log.

use std::borrow::Borrow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, btree_map};

use clap::ValueEnum;

use super::accounts::Accounts;
use super::jobs::Runs;
use super::problems::{ProblemType, signature};
use super::server::{self, Kind, Part, Sign, Tallies};
use super::timing::{Lengths, Timing};
use crate::language::Language;
use crate::log::access::{Request, Spent};
use crate::log::entry::{Entry, Topic};
use crate::log::event::Event;
use crate::log::job::Job;
use crate::log::period::Calendar;
use crate::log::record::{Layout, Records};
use crate::log::time::timestamp;

pub(super) const MOST_NAMES: usize = 100_000;
const MINUTE: usize = "2026-12-22 16:05".len();

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum Order {
    Count,
    #[default]
    Total,
    P95,
    Max,
}

/// What to gather.
#[derive(Clone, Default)]
pub(super) struct Setup {
    pub(super) language: Language,
    pub(super) slowest: usize,
    pub(super) endpoint: Option<String>,
    pub(super) calendar: Option<Calendar>,
    /// Whether to gather the logins as they are, without masking.
    pub(super) has_accounts: bool,
}

/// Values by names; new names over the limit are not remembered.
pub(super) struct Names<Name, Value> {
    pub(super) known: BTreeMap<Name, Value>,
    pub(super) is_full: bool,
}

pub(super) type Counts = Names<String, u64>;

impl<Name, Value> Default for Names<Name, Value> {
    fn default() -> Self {
        Self {
            known: BTreeMap::new(),
            is_full: false,
        }
    }
}

impl<Name: Ord, Value: Default> Names<Name, Value> {
    pub(super) fn change<Key>(&mut self, name: &Key, change: impl FnOnce(&mut Value))
    where
        Name: Borrow<Key>,
        Key: Ord + ToOwned<Owned = Name> + ?Sized,
    {
        if let Some(value) = self.known.get_mut(name) {
            change(value);
        } else if self.known.len() < MOST_NAMES {
            change(self.known.entry(name.to_owned()).or_default());
        } else {
            self.is_full = true;
        }
    }

    pub(super) fn merge(&mut self, other: Self, combine: impl Fn(&mut Value, Value)) {
        self.is_full |= other.is_full;
        for (name, new) in other.known {
            if let Some(value) = self.known.get_mut(&name) {
                combine(value, new);
            } else if self.known.len() < MOST_NAMES {
                self.known.insert(name, new);
            } else {
                self.is_full = true;
            }
        }
    }
}

impl<Name: Ord, Value> Names<Name, Value> {
    /// Changes the names; the values whose names become equal are combined.
    pub(super) fn rename(
        &mut self,
        rename: impl Fn(Name) -> Name,
        combine: impl Fn(&mut Value, Value),
    ) {
        for (name, new) in std::mem::take(&mut self.known) {
            match self.known.entry(rename(name)) {
                btree_map::Entry::Vacant(place) => {
                    place.insert(new);
                }
                btree_map::Entry::Occupied(mut value) => combine(value.get_mut(), new),
            }
        }
    }
}

/// The first and the last date of the records.
#[derive(Default)]
pub(super) struct Span {
    pub(super) first: String,
    pub(super) last: String,
}

impl Span {
    pub(super) fn add(&mut self, stamp: &str) {
        if self.first.is_empty() || *stamp < *self.first {
            stamp.clone_into(&mut self.first);
        }
        if *stamp > *self.last {
            stamp.clone_into(&mut self.last);
        }
    }

    pub(super) fn merge(&mut self, other: &Self) {
        if !other.first.is_empty() {
            self.add(&other.first);
            self.add(&other.last);
        }
    }
}

/// The records of a database or of a period.
#[derive(Default)]
pub(super) struct Group {
    pub(super) records: u64,
    pub(super) requests: Timing,
    pub(super) warnings: u64,
    pub(super) errors: u64,
    pub(super) span: Span,
}

impl Group {
    fn add(&mut self, entry: &Entry<'_>, request: Option<&Request>) {
        self.records += 1;
        self.span.add(&entry.stamp);
        self.warnings += u64::from(is_warning(&entry.level));
        self.errors += u64::from(is_error(&entry.level));
        if let Some(request) = request {
            self.requests.add(request.spent);
        }
    }

    fn merge(&mut self, other: Self) {
        self.records += other.records;
        self.requests.merge(other.requests);
        self.warnings += other.warnings;
        self.errors += other.errors;
        self.span.merge(&other.span);
    }
}

#[derive(Default)]
pub(super) struct Endpoint {
    pub(super) requests: Timing,
    pub(super) by_period: BTreeMap<i64, u64>,
    pub(super) failures: Failures,
}

/// The numbers of responses with the codes 4xx and 5xx.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Failures {
    pub(super) of_server: u64,
    pub(super) of_client: u64,
}

impl Failures {
    fn add(&mut self, status: &str) {
        match status.as_bytes() {
            [b'4', _, _] => self.of_client += 1,
            [b'5', _, _] => self.of_server += 1,
            _ => {}
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.of_client += other.of_client;
        self.of_server += other.of_server;
    }

    fn is_empty(self) -> bool {
        self == Self::default()
    }
}

impl Endpoint {
    fn merge(&mut self, other: Self) {
        self.requests.merge(other.requests);
        for (period, count) in other.by_period {
            *self.by_period.entry(period).or_default() += count;
        }
        self.failures.merge(other.failures);
    }

    /// Returns what the endpoints are ordered by.
    fn weight(&self, order: Order) -> Option<u64> {
        match order {
            Order::Count => Some(self.requests.count),
            Order::Total => self.requests.lengths.total(),
            Order::P95 => self.requests.lengths.percentile(95),
            Order::Max => self.requests.lengths.longest(),
        }
    }
}

#[derive(Default)]
pub(super) struct Problem {
    pub(super) count: u64,
    pub(super) span: Span,
}

impl Problem {
    fn merge(&mut self, other: &Self) {
        self.count += other.count;
        self.span.merge(&other.span);
    }
}

pub(super) type Problems = Names<ProblemType, Problem>;

/// A slow request; the slowest and the earliest one is the least.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Slow {
    pub(super) total: Reverse<u32>,
    pub(super) stamp: String,
    pub(super) endpoint: String,
    pub(super) spent: Spent,
}

pub(super) struct Period<'a> {
    pub(super) start: i64,
    pub(super) group: &'a Group,
    pub(super) is_complete: bool,
    pub(super) missing_before: u64,
}

#[derive(Default)]
pub(super) struct Stats {
    pub(super) setup: Setup,
    pub(super) records: u64,
    pub(super) span: Span,
    pub(super) processes: Counts,
    pub(super) levels: Counts,
    pub(super) loggers: Counts,
    pub(super) topics: Counts,
    pub(super) logins: Counts,
    pub(super) statuses: Counts,
    pub(super) requests: Timing,
    pub(super) sql: Lengths,
    pub(super) python: Lengths,
    pub(super) connections: u64,
    pub(super) endpoints: Names<String, Endpoint>,
    pub(super) slowest: Vec<Slow>,
    pub(super) databases: Names<String, Group>,
    pub(super) without_database: Group,
    pub(super) errors: Problems,
    pub(super) warnings: Problems,
    pub(super) has_requests_of_odoo_20: bool,
    pub(super) has_requests_before_odoo_20: bool,
    /// The events that do not depend on the order of the records.
    pub(super) events: Tallies,
    /// The jobs by their database and name.
    pub(super) jobs: Names<(String, String), Runs>,
    pub(super) accounts: Option<Accounts>,
    /// The other events in the order of the records.
    signs: Vec<Sign>,
    /// The events of the logs that are merged already.
    parts: Vec<Part>,
    periods: BTreeMap<i64, Group>,
    last_minute: (String, Option<i64>),
}

impl Stats {
    pub(super) fn new(setup: &Setup) -> Self {
        Self {
            setup: setup.clone(),
            accounts: setup.has_accounts.then(|| Accounts::new(setup.slowest)),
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
        let request = entry.request();
        if let Some(wanted) = &self.setup.endpoint
            && request
                .as_ref()
                .is_none_or(|found| found.endpoint != *wanted)
        {
            return;
        }
        self.records += 1;
        self.span.add(&entry.stamp);
        for (counts, name) in [
            (&mut self.processes, &entry.pid),
            (&mut self.levels, &entry.level),
            (&mut self.loggers, &entry.logger),
        ] {
            count(counts, name);
        }
        self.has_requests_before_odoo_20 |= entry.logger == "werkzeug";
        self.has_requests_of_odoo_20 |= entry.logger == "odoo.http.server";
        for topic in Topic::ALL {
            let is_found = match topic {
                Topic::Http => request.is_some(),
                _ => topic.matches(entry),
            };
            if is_found {
                count(&mut self.topics, topic.title(self.setup.language));
            }
        }
        if entry.message.starts_with(b"Login successful") {
            count(&mut self.logins, "successful");
        } else if entry.message.starts_with(b"Login failed") {
            count(&mut self.logins, "failed");
        }
        self.add_problem(entry);
        self.add_event(entry);
        if let Some(request) = &request {
            if self.requests.count + self.connections == 0 {
                self.add_sign(entry, Event::Request);
            }
            count(&mut self.statuses, &request.status);
            self.connections += u64::from(request.is_connection());
        }
        let request = request.filter(|request| !request.is_connection());
        let period = self.period_of(&entry.stamp);
        if let Some(request) = &request {
            self.add_request(request, &entry.stamp, period);
        }
        if let Some(period) = period {
            let group = self.periods.entry(period).or_default();
            group.add(entry, request.as_ref());
        }
        match &*entry.database {
            "" | "?" | "None" => self.without_database.add(entry, request.as_ref()),
            name => self
                .databases
                .change(name, |group| group.add(entry, request.as_ref())),
        }
    }

    fn add_problem(&mut self, entry: &Entry<'_>) {
        let problems = if is_error(&entry.level) {
            &mut self.errors
        } else if is_warning(&entry.level) {
            &mut self.warnings
        } else {
            return;
        };
        let kind = ProblemType {
            logger: entry.logger.clone().into_owned(),
            text: signature(&entry.message, self.setup.language),
            level: entry.level.clone().into_owned(),
        };
        problems.change(&kind, |problem| {
            problem.count += 1;
            problem.span.add(&entry.stamp);
        });
    }

    fn add_event(&mut self, entry: &Entry<'_>) {
        if let Some(job) = Job::read(entry) {
            let name = (entry.database.clone().into_owned(), job.name);
            self.jobs.change(&name, |runs| runs.add(job.step));
        }
        let Some(event) = Event::read(entry) else {
            return;
        };
        let (kind, length) = match event {
            Event::Retry(length) => (Kind::TransactionRetry, Some(length)),
            Event::GaveUp => (Kind::TransactionFailure, None),
            Event::Registry(length) => (Kind::RegistryLoad, Some(length)),
            Event::Module(length) => (Kind::ModuleUpdate, Some(length)),
            _ => return self.add_sign(entry, event),
        };
        let tally = self.events.entry(kind).or_default();
        tally.add(&entry.stamp, length.map(u64::from));
    }

    fn add_sign(&mut self, entry: &Entry<'_>, event: Event) {
        self.signs.push(Sign {
            stamp: entry.stamp.clone().into_owned(),
            pid: entry.pid.clone().into_owned(),
            event,
        });
    }

    fn add_request(&mut self, request: &Request, stamp: &str, period: Option<i64>) {
        self.requests.add(request.spent);
        self.endpoints
            .change(request.endpoint.as_str(), |endpoint| {
                endpoint.requests.add(request.spent);
                endpoint.failures.add(&request.status);
                if let Some(period) = period {
                    *endpoint.by_period.entry(period).or_default() += 1;
                }
            });
        let Some(spent) = request.spent else {
            return;
        };
        self.sql.add(spent.sql);
        self.python.add(spent.python);
        self.slowest.push(Slow {
            total: Reverse(spent.total()),
            stamp: stamp.to_owned(),
            endpoint: request.endpoint.clone(),
            spent,
        });
        if self.slowest.len() > self.setup.slowest.saturating_mul(4) {
            self.trim_slowest();
        }
    }

    /// Finds the period; the borders of all periods are at the start of a minute.
    fn period_of(&mut self, stamp: &str) -> Option<i64> {
        let calendar = self.setup.calendar.as_ref()?;
        let minute = stamp.get(..MINUTE)?;
        if self.last_minute.0 != minute {
            let start = timestamp(stamp).and_then(|moment| calendar.start(moment));
            self.last_minute = (minute.to_owned(), start);
        }
        self.last_minute.1
    }

    fn trim_slowest(&mut self) {
        self.slowest.sort_unstable();
        self.slowest.truncate(self.setup.slowest);
    }

    /// Adds the statistics of another log.
    pub(super) fn merge_log(&mut self, mut other: Self) {
        let mut span = Span::default();
        span.merge(&other.span);
        let signs = std::mem::take(&mut other.signs);
        self.parts.push(Part { span, signs });
        self.merge(other);
    }

    /// Returns the events of every merged log, for the conclusions from their order.
    pub(super) fn take_parts(&mut self) -> Vec<Part> {
        std::mem::take(&mut self.parts)
    }

    /// Adds the statistics of the next part of the same log.
    pub(super) fn merge(&mut self, other: Self) {
        self.records += other.records;
        self.span.merge(&other.span);
        for (own, new) in [
            (&mut self.processes, other.processes),
            (&mut self.levels, other.levels),
            (&mut self.loggers, other.loggers),
            (&mut self.topics, other.topics),
            (&mut self.logins, other.logins),
            (&mut self.statuses, other.statuses),
        ] {
            own.merge(new, |count, new| *count += new);
        }
        self.requests.merge(other.requests);
        self.sql.merge(other.sql);
        self.python.merge(other.python);
        self.connections += other.connections;
        self.endpoints.merge(other.endpoints, Endpoint::merge);
        self.slowest.extend(other.slowest);
        self.trim_slowest();
        self.databases.merge(other.databases, Group::merge);
        self.without_database.merge(other.without_database);
        self.errors.merge(other.errors, |own, new| own.merge(&new));
        self.warnings
            .merge(other.warnings, |own, new| own.merge(&new));
        self.has_requests_of_odoo_20 |= other.has_requests_of_odoo_20;
        self.has_requests_before_odoo_20 |= other.has_requests_before_odoo_20;
        server::merge(&mut self.events, &other.events);
        self.jobs.merge(other.jobs, Runs::merge);
        self.signs.extend(other.signs);
        if let (Some(own), Some(new)) = (&mut self.accounts, other.accounts) {
            own.merge(new);
        }
        for (period, group) in other.periods {
            self.periods.entry(period).or_default().merge(group);
        }
    }

    pub(super) fn top_endpoints(&self, order: Order, top: usize) -> Vec<(&String, &Endpoint)> {
        let mut endpoints: Vec<_> = self.endpoints.known.iter().collect();
        endpoints.sort_by_cached_key(|(_, endpoint)| Reverse(endpoint.weight(order)));
        endpoints.truncate(top);
        endpoints
    }

    /// Returns the endpoints that answered with errors; most errors of the server come first.
    pub(super) fn failed_endpoints(&self) -> Vec<(&String, &Endpoint)> {
        let all = self.endpoints.known.iter();
        let mut failed: Vec<_> = all.filter(|(_, own)| !own.failures.is_empty()).collect();
        failed.sort_by_key(|(_, own)| Reverse(own.failures));
        failed
    }

    pub(super) fn top_databases(&self, top: usize) -> Vec<(&String, &Group)> {
        largest(&self.databases, top, |group| group.records)
    }

    /// Returns the periods with records and tells what the records do not cover.
    pub(super) fn periods(&self) -> Vec<Period<'_>> {
        let Some(calendar) = &self.setup.calendar else {
            return Vec::new();
        };
        let starts: Vec<i64> = self.periods.keys().copied().collect();
        let gap = |one: Option<&i64>, other: Option<&i64>| {
            one.zip(other)
                .map(|(one, other)| calendar.between(*one, *other))
        };
        let period = |(index, (start, group)): (usize, (&i64, _))| {
            let group: &Group = group;
            let previous = index.checked_sub(1).and_then(|index| starts.get(index));
            let before = gap(previous, Some(start));
            let after = gap(Some(start), starts.get(index + 1));
            let (first, last) = (timestamp(&group.span.first), timestamp(&group.span.last));
            let is_whole_before = before == Some(0)
                || first.is_none_or(|first| calendar.has_whole_start(*start, first));
            let is_whole_after =
                after == Some(0) || last.is_none_or(|last| calendar.has_whole_end(*start, last));
            Period {
                start: *start,
                group,
                is_complete: is_whole_before && is_whole_after,
                missing_before: before.unwrap_or_default(),
            }
        };
        self.periods.iter().enumerate().map(period).collect()
    }
}

/// Returns the names with the biggest numbers; equal ones are in the order of the names.
pub(super) fn largest<Name, Value>(
    names: &Names<Name, Value>,
    top: usize,
    number: impl Fn(&Value) -> u64,
) -> Vec<(&Name, &Value)> {
    let mut rows: Vec<_> = names.known.iter().collect();
    rows.sort_by_key(|(_, value)| Reverse(number(value)));
    rows.truncate(top);
    rows
}

fn is_error(level: &str) -> bool {
    matches!(level, "ERROR" | "CRITICAL")
}

fn is_warning(level: &str) -> bool {
    level == "WARNING"
}

fn count(counts: &mut Counts, name: &str) {
    counts.change(name, |count| *count += 1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::period::Step;
    use crate::log::time::zone;

    fn text(records: &[(&str, &str, &str)]) -> Vec<u8> {
        let line = |(time, level, message): &(&str, &str, &str)| {
            format!("2026-12-{time},000 1 {level} shop odoo.x: {message}\n")
        };
        records.iter().map(line).collect::<String>().into_bytes()
    }

    fn stats(setup: &Setup, text: &[u8]) -> Stats {
        let mut stats = Stats::new(setup);
        stats.read(text, Layout::detect(text));
        stats
    }

    #[test]
    fn json_keeps_the_names_of_topics() {
        let topics = Topic::ALL.map(|topic| topic.title(Language::default()));
        let expected = "HTTP SQL RPC mail payments OAuth webhooks cron logins traceback";
        assert_eq!(topics.join(" "), expected);
    }

    #[test]
    fn names_over_the_limit_are_not_remembered() {
        let full = |first: usize| {
            let names = first..first + MOST_NAMES;
            Counts {
                known: names.map(|number| (number.to_string(), 1)).collect(),
                is_full: false,
            }
        };
        let mut counts = full(0);
        counts.merge(full(0), |own, new| *own += new);
        assert_eq!((counts.known["0"], counts.is_full), (2, false));
        counts.merge(full(1), |own, new| *own += new);
        assert_eq!((counts.known.len(), counts.is_full), (MOST_NAMES, true));
        assert_eq!((counts.known["0"], counts.known["1"]), (2, 3));
    }

    #[test]
    fn periods_know_what_the_records_do_not_cover() {
        let setup = Setup {
            calendar: Some(Calendar {
                step: Step::Day,
                zone: zone("UTC").unwrap(),
            }),
            ..Setup::default()
        };
        let text = text(&[
            ("01 12:00:00", "ERROR", "a"),
            ("01 23:00:00", "INFO", "a"),
            ("02 12:00:00", "WARNING", "a"),
            ("06 00:30:00", "INFO", "a"),
            ("06 23:30:00", "INFO", "a"),
        ]);
        let stats = stats(&setup, &text);
        let found: Vec<_> = stats
            .periods()
            .iter()
            .map(|period| {
                let group = period.group;
                (
                    period.is_complete,
                    period.missing_before,
                    group.records,
                    group.errors,
                )
            })
            .collect();
        assert_eq!(found, [(false, 0, 2, 1), (false, 0, 1, 0), (true, 3, 2, 0)]);
    }

    #[test]
    fn the_order_of_parts_does_not_matter() {
        let setup = Setup {
            slowest: 2,
            ..Setup::default()
        };
        let request = |time: &str, spent: &str| {
            let message = format!("x - - [d] \"GET /a HTTP/1.1\" 200 - 1 {spent}");
            text(&[(time, "INFO", &message)])
        };
        let parts = [
            request("01 12:00:02", "0.100 0.200"),
            request("01 12:00:01", "0.200 0.100"),
            request("01 12:00:03", "0.200 0.100"),
        ];
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
            let mut merged = Stats::new(&setup);
            for index in order {
                merged.merge(stats(&setup, &parts[index]));
            }
            let slowest = merged.slowest.iter().map(|slow| slow.stamp.as_str());
            let slowest: Vec<_> = slowest.collect();
            let expected = ["2026-12-01 12:00:01,000", "2026-12-01 12:00:02,000"];
            assert_eq!(slowest, expected);
            assert_eq!(merged.span.last, "2026-12-01 12:00:03,000");
        }
    }
}
