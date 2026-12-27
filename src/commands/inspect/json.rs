//! The report as JSON; it is always whole and in English.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::Report;
use super::stats::{Counts, Endpoint, Group, Problems, Slow, largest};
use super::timing::{Lengths, Timing};
use crate::log::period::Calendar;

impl Report<'_> {
    pub(super) fn to_json(&self) -> Value {
        let (stats, top) = (self.stats, self.view.top);
        let endpoints = stats.top_endpoints(self.order(), top);
        let databases = stats.databases.known.iter();
        let databases: BTreeMap<_, _> = databases.map(|(name, own)| (name, own.records)).collect();
        let mut problems = described(&stats.errors, top);
        problems.extend(described(&stats.warnings, top));
        let requests = &stats.requests;
        let failed = stats.failed_endpoints();
        let mut report = json!({
            "format": self.format,
            "bytes": self.bytes,
            "records": stats.records,
            "first": stats.span.first,
            "last": stats.span.last,
            "databases": databases,
            "processes": stats.processes.known.len(),
            "logins": stats.logins.known,
            "levels": stats.levels.known,
            "topics": stats.topics.known,
            "loggers": top_counts(&stats.loggers, top),
            "errors": self.errors(),
            "statuses": stats.statuses.known,
            "routes": endpoints.iter().map(route).collect::<Vec<_>>(),
            "slowest": stats.slowest.iter().map(slow).collect::<Vec<_>>(),
            "failure_routes": failed.len(),
            "failures": failed.iter().take(top).map(failure).collect::<Vec<_>>(),
            "requests": {
                "count": requests.count,
                "timed": requests.lengths.timed(),
                "connections": stats.connections,
                "endpoints": stats.endpoints.known.len(),
                "mean_queries": requests.mean_queries(),
                "all": numbers(&requests.lengths),
                "sql": numbers(&stats.sql),
                "python": numbers(&stats.python),
            },
            "by_database": self.databases(),
            "error_types": stats.errors.known.len(),
            "warning_types": stats.warnings.known.len(),
            "problems": problems,
            "accounts": self.accounts(),
            "periods": stats.setup.calendar.as_ref().map(|own| self.periods(own, &endpoints)),
        });
        let (key, names) = match self.files.as_slice() {
            [file] if !self.view.is_merged => ("file", json!(file)),
            files => ("files", json!(files)),
        };
        if let Some(report) = report.as_object_mut() {
            report.insert(key.to_owned(), names);
            self.add_events(report);
        }
        report
    }

    /// Returns the most frequent errors; equal texts of different loggers are one error.
    fn errors(&self) -> BTreeMap<String, u64> {
        let mut errors: BTreeMap<&str, u64> = BTreeMap::new();
        for (kind, problem) in &self.stats.errors.known {
            *errors.entry(&kind.text).or_default() += problem.count;
        }
        let mut errors: Vec<_> = errors.into_iter().collect();
        errors.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        let errors = errors.into_iter().take(self.view.top);
        errors
            .map(|(text, count)| (text.to_owned(), count))
            .collect()
    }

    fn databases(&self) -> Vec<Value> {
        let describe = |name: Option<&String>, group: &Group| {
            let mut fields = Map::new();
            fields.insert("database".to_owned(), json!(name));
            fields.insert("records".to_owned(), json!(group.records));
            add_group(&mut fields, group);
            Value::Object(fields)
        };
        let shown = self.stats.top_databases(self.view.top);
        let mut rows: Vec<_> = shown
            .into_iter()
            .map(|(name, group)| describe(Some(name), group))
            .collect();
        let unnamed = &self.stats.without_database;
        if unnamed.records > 0 {
            rows.push(describe(None, unnamed));
        }
        rows
    }

    fn periods(&self, calendar: &Calendar, endpoints: &[(&String, &Endpoint)]) -> Value {
        let describe = |period: super::stats::Period<'_>| {
            let count = |endpoint: &Endpoint| {
                let count = endpoint.by_period.get(&period.start);
                count.copied().unwrap_or_default()
            };
            let routes = endpoints.iter();
            let routes: BTreeMap<_, _> = routes.map(|(name, own)| (name, count(own))).collect();
            let start = calendar.label_with_offset(period.start);
            let mut fields = Map::new();
            fields.insert("start".to_owned(), json!(start));
            fields.insert("is_complete".to_owned(), json!(period.is_complete));
            fields.insert("routes".to_owned(), json!(routes));
            let mean = seconds(period.group.requests.lengths.mean());
            fields.insert("mean_seconds".to_owned(), json!(mean));
            add_group(&mut fields, period.group);
            Value::Object(fields)
        };
        let periods = self.stats.periods().into_iter();
        json!({
            "per": calendar.step.name(),
            "zone": calendar.zone.iana_name().unwrap_or("UTC"),
            "list": periods.map(describe).collect::<Vec<_>>(),
        })
    }
}

fn add_group(fields: &mut Map<String, Value>, group: &Group) {
    fields.insert("requests".to_owned(), json!(group.requests.count));
    fields.insert("warnings".to_owned(), json!(group.warnings));
    fields.insert("errors".to_owned(), json!(group.errors));
    let lengths = &group.requests.lengths;
    for (name, length) in parts(&group.requests).into_iter().chain([
        ("p95_seconds", lengths.percentile(95)),
        ("max_seconds", lengths.longest()),
    ]) {
        fields.insert(name.to_owned(), json!(seconds(length)));
    }
}

fn parts(requests: &Timing) -> [(&'static str, Option<u64>); 3] {
    [
        ("total_seconds", requests.lengths.total()),
        ("sql_seconds", requests.sql()),
        ("python_seconds", requests.python()),
    ]
}

fn numbers(lengths: &Lengths) -> Value {
    json!({
        "total_seconds": seconds(lengths.total()),
        "mean_seconds": seconds(lengths.mean()),
        "p50_seconds": seconds(lengths.percentile(50)),
        "p95_seconds": seconds(lengths.percentile(95)),
        "p99_seconds": seconds(lengths.percentile(99)),
        "max_seconds": seconds(lengths.longest()),
    })
}

fn route((name, endpoint): &(&String, &Endpoint)) -> Value {
    let requests = &endpoint.requests;
    let mut fields = numbers(&requests.lengths);
    if let Some(fields) = fields.as_object_mut() {
        fields.insert("route".to_owned(), json!(name));
        fields.insert("count".to_owned(), json!(requests.count));
        fields.insert("timed".to_owned(), json!(requests.lengths.timed()));
        fields.insert("mean_queries".to_owned(), json!(requests.mean_queries()));
        for (name, length) in parts(requests) {
            fields.insert(name.to_owned(), json!(seconds(length)));
        }
    }
    fields
}

fn failure((name, endpoint): &(&String, &Endpoint)) -> Value {
    json!({
        "route": name,
        "count": endpoint.requests.count,
        "client_errors": endpoint.failures.of_client,
        "server_errors": endpoint.failures.of_server,
    })
}

fn slow(slow: &Slow) -> Value {
    let spent = slow.spent;
    let [total, sql, python] =
        [spent.total(), spent.sql, spent.python].map(|time| seconds(Some(u64::from(time))));
    json!({
        "route": slow.endpoint,
        "seconds": total,
        "sql_seconds": sql,
        "python_seconds": python,
        "queries": spent.queries,
        "time": slow.stamp,
    })
}

fn described(problems: &Problems, top: usize) -> Vec<Value> {
    let rows = largest(problems, top, |problem| problem.count).into_iter();
    rows.map(|(kind, problem)| {
        json!({
            "level": kind.level,
            "logger": kind.logger,
            "text": kind.text,
            "count": problem.count,
            "first": problem.span.first,
            "last": problem.span.last,
        })
    })
    .collect()
}

fn top_counts(counts: &Counts, top: usize) -> BTreeMap<&String, &u64> {
    largest(counts, top, |count| *count).into_iter().collect()
}

#[expect(
    clippy::cast_precision_loss,
    reason = "a sum of milliseconds is far below the limit of exact numbers"
)]
pub(super) fn seconds(length: Option<u64>) -> Option<f64> {
    length.map(|length| length as f64 / 1000.0)
}
