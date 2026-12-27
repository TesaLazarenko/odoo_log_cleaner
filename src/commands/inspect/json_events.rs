//! The server and its scheduled jobs in JSON.

use serde_json::{Map, Value, json};

use super::Report;
use super::json::seconds;
use super::server::{Kind, Reason, Start, Tally};

impl Kind {
    fn code(self) -> &'static str {
        match self {
            Self::ServerStart => "server_start",
            Self::ServerStop => "server_stop",
            Self::ServerMemoryLimit => "server_memory_limit",
            Self::ServerTimeLimit => "server_time_limit",
            Self::ServerCronTimeLimit => "server_cron_time_limit",
            Self::WorkerTimeLimit => "worker_time_limit",
            Self::CronWorkerTimeLimit => "cron_worker_time_limit",
            Self::WorkerCpuLimit => "worker_cpu_limit",
            Self::WorkerMemoryLimit => "worker_memory_limit",
            Self::WorkerLost => "worker_lost",
            Self::WorkerError => "worker_error",
            Self::RegistryLoad => "registry_load",
            Self::ModuleUpdate => "module_update",
            Self::TransactionRetry => "transaction_retry",
            Self::TransactionFailure => "transaction_failure",
        }
    }
}

impl Reason {
    fn code(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Command => "command",
            Self::Reload => "reload",
            Self::Limit(limit) => limit.parameter(),
            Self::Error => "error",
            Self::NoRecord => "no_record",
        }
    }
}

impl Report<'_> {
    /// Adds what is null where the options do not allow to find it out.
    pub(super) fn add_events(&self, fields: &mut Map<String, Value>) {
        let has_events = self.stats.setup.endpoint.is_none();
        let servers = self.servers.as_ref();
        for (name, value) in [
            ("events", has_events.then(|| self.tallies())),
            ("starts", servers.map(|_| self.starts())),
            ("stops", servers.map(|_| self.stops())),
            ("over_time_limit", servers.map(|_| self.over_limit())),
            (
                "over_time_limit_routes",
                servers.map(|own| json!(own.over_limit.known.len())),
            ),
            (
                "job_names",
                has_events.then(|| json!(self.stats.jobs.known.len())),
            ),
            ("jobs", has_events.then(|| self.jobs())),
        ] {
            fields.insert(name.to_owned(), json!(value));
        }
    }

    fn tallies(&self) -> Value {
        let row = |(kind, tally): (&Kind, &Tally)| {
            json!({
                "event": kind.code(),
                "count": tally.count,
                "first": tally.span.first,
                "last": tally.span.last,
                "seconds": seconds(tally.length),
            })
        };
        self.events.iter().map(row).collect()
    }

    fn starts(&self) -> Value {
        let starts = self.last_starts().iter();
        let row = |start: &Start| {
            json!({
                "time": start.stamp,
                "seconds_without_server": seconds(start.gap),
                "reason": start.reason.code(),
            })
        };
        starts.map(row).collect()
    }

    fn stops(&self) -> Value {
        let stops = self.servers.iter().flat_map(|servers| &servers.stops);
        stops
            .map(|stop| json!({"time": stop.stamp, "reason": stop.reason.code()}))
            .collect()
    }

    fn over_limit(&self) -> Value {
        let rows = self.top_over_limit().into_iter();
        rows.map(|(name, own)| {
            json!({
                "route": name,
                "count": own.requests.count,
                "first": own.requests.span.first,
                "last": own.requests.span.last,
                "max_seconds": seconds(Some(u64::from(own.longest))),
            })
        })
        .collect()
    }

    fn jobs(&self) -> Value {
        let rows = self.top_jobs().into_iter();
        rows.map(|((database, name), runs)| {
            json!({
                "database": database,
                "name": name,
                "runs": runs.count(),
                "failures": runs.failures(),
                "unfinished": runs.unfinished(),
                "timed": runs.lengths.timed(),
                "total_seconds": seconds(runs.lengths.total()),
                "mean_seconds": seconds(runs.lengths.mean()),
                "max_seconds": seconds(runs.lengths.longest()),
            })
        })
        .collect()
    }
}
