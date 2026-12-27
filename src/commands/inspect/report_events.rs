//! Tables about the server and its scheduled jobs.

use std::io::Write;

use super::Report;
use super::jobs::Runs;
use super::report::{TIME, local, rest_of, seconds};
use super::server::{Kind, Reason};
use super::table::{Table, number, text};
use crate::commands::grouped;
use crate::error::Result;
use crate::language::tr;
use crate::log::event::Limit;

const TIME_LIMIT: &str = Limit::Time.parameter();

impl Limit {
    /// Returns the name of the parameter in `odoo.conf`.
    pub(super) const fn parameter(self) -> &'static str {
        match self {
            Self::Memory => "limit_memory_soft",
            Self::Time => "limit_time_real",
            Self::CronTime => "limit_time_real_cron",
        }
    }
}

impl Kind {
    fn title(self) -> String {
        let restart = |limit: Limit| {
            tr!(
                "the server restarted because of {limit}",
                limit = limit.parameter()
            )
        };
        let text = match self {
            Self::ServerStart => tr!("server starts; time without the server"),
            Self::ServerStop => tr!("the server stopped with no later start"),
            Self::ServerMemoryLimit => return restart(Limit::Memory),
            Self::ServerTimeLimit => return restart(Limit::Time),
            Self::ServerCronTimeLimit => return restart(Limit::CronTime),
            Self::WorkerTimeLimit => {
                let limit = TIME_LIMIT;
                return tr!(
                    "a worker was killed with its request because of {limit}",
                    limit
                );
            }
            Self::CronWorkerTimeLimit => {
                let limit = Limit::CronTime.parameter();
                return tr!("a cron worker was killed because of {limit}", limit);
            }
            Self::WorkerCpuLimit => {
                let limit = "limit_time_cpu";
                return tr!("a worker was stopped because of {limit}", limit);
            }
            Self::WorkerMemoryLimit => {
                let limit = Limit::Memory.parameter();
                return tr!("a worker was replaced because of {limit}", limit);
            }
            Self::WorkerLost => {
                tr!("a worker disappeared without a record: probably out of memory")
            }
            Self::WorkerError => tr!("a worker stopped because of an error"),
            Self::RegistryLoad => tr!("loading of the model registry"),
            Self::ModuleUpdate => tr!("installed or updated modules"),
            Self::TransactionRetry => tr!("transactions retried after a conflict; waiting time"),
            Self::TransactionFailure => tr!("requests that failed after all retries"),
        };
        text.to_owned()
    }
}

impl Reason {
    fn title(self) -> &'static str {
        match self {
            Self::First => tr!("the first start in these records"),
            Self::Command => tr!("command"),
            Self::Reload => tr!("reload by a command"),
            Self::Limit(limit) => limit.parameter(),
            Self::Error => tr!("error"),
            Self::NoRecord => tr!("no record: killed, crashed or switched off"),
        }
    }
}

impl Report<'_> {
    pub(super) fn print_events(&self, output: &mut dyn Write) -> Result<()> {
        if self.events.is_empty() {
            return Ok(());
        }
        writeln!(output, "\n{}", tr!("Server events"))?;
        let mut table = Table::new(vec![
            number(tr!("number"), 9),
            text(tr!("first"), 11),
            text(tr!("last"), 11),
            number(tr!("time, s"), 9),
        ]);
        for (kind, tally) in &self.events {
            let [first, last] = self.dates(&tally.span);
            let cells = vec![grouped(tally.count), first, last, seconds(tally.length)];
            table.row(cells, &kind.title());
        }
        table.print(output)
    }

    pub(super) fn print_starts(&self, output: &mut dyn Write) -> Result<()> {
        let Some(servers) = &self.servers else {
            return Ok(());
        };
        if servers.starts.is_empty() && servers.stops.is_empty() {
            return Ok(());
        }
        writeln!(output, "\n{}", tr!("Server starts"))?;
        let mut table = Table::new(vec![
            text(tr!("started"), 19),
            number(tr!("without server, s"), 0),
            text(tr!("reason of the previous stop"), 0),
        ]);
        let shown = |stamp| local(stamp, &self.view.zone, TIME);
        let last = self.last_starts();
        let earlier = servers.starts.len() - last.len();
        if earlier > 0 {
            let count = grouped(earlier as u64);
            let name = format!("… {}", tr!("earlier: {count}", count));
            table.row(Vec::new(), &name);
        }
        for start in last {
            let reason = start.reason.title().to_owned();
            table.row(vec![shown(&start.stamp), seconds(start.gap), reason], "");
        }
        for stop in &servers.stops {
            let (time, reason) = (shown(&stop.stamp), stop.reason.title());
            table.row(
                Vec::new(),
                &tr!("Stop with no later start: {time}, {reason}", time, reason),
            );
        }
        table.print(output)
    }

    pub(super) fn print_requests_over_limit(&self, output: &mut dyn Write) -> Result<()> {
        let requests = self.top_over_limit();
        let (Some(servers), false) = (&self.servers, requests.is_empty()) else {
            return Ok(());
        };
        let title = tr!("Requests over {limit}, time in seconds", limit = TIME_LIMIT);
        writeln!(output, "\n{title}")?;
        let mut table = Table::new(vec![
            number(tr!("number"), 9),
            text(tr!("first"), 11),
            text(tr!("last"), 11),
            number(tr!("longest"), 6),
        ]);
        let all = &servers.over_limit;
        let mut rest: u64 = all.known.values().map(|own| own.requests.count).sum();
        for (name, own) in &requests {
            rest -= own.requests.count;
            let [first, last] = self.dates(&own.requests.span);
            let longest = seconds(Some(u64::from(own.longest)));
            table.row(
                vec![grouped(own.requests.count), first, last, longest],
                name,
            );
        }
        if let Some(count) = rest_of(all, requests.len()) {
            let name = format!("… {}", tr!("other addresses: {count}", count));
            table.row(vec![grouped(rest)], &name);
        }
        table.print(output)
    }

    pub(super) fn print_jobs(&self, output: &mut dyn Write) -> Result<()> {
        let all = &self.stats.jobs;
        if all.known.is_empty() {
            return Ok(());
        }
        writeln!(output, "\n{}", tr!("Scheduled jobs, time in seconds"))?;
        let mut table = Table::new(vec![
            number(tr!("runs"), 8),
            number(tr!("failures"), 6),
            number(tr!("unfinished"), 0),
            number(tr!("together"), 9),
            number(tr!("mean"), 7),
            number(tr!("longest"), 7),
        ]);
        let mut databases = all.known.keys().map(|(database, _)| database);
        let first = databases.next();
        let has_several_databases = databases.any(|database| Some(database) != first);
        let shown = self.top_jobs();
        let mut rest: u64 = all.known.values().map(Runs::count).sum();
        for ((database, name), runs) in &shown {
            rest -= runs.count();
            let lengths = &runs.lengths;
            let mut cells = [runs.count(), runs.failures(), runs.unfinished()]
                .map(grouped)
                .to_vec();
            cells.extend([lengths.total(), lengths.mean(), lengths.longest()].map(seconds));
            if has_several_databases {
                table.row(cells, &format!("{database}: {name}"));
            } else {
                table.row(cells, name);
            }
        }
        if let Some(count) = rest_of(all, shown.len()) {
            let name = format!("… {}", tr!("other jobs: {count}", count));
            table.row(vec![grouped(rest)], &name);
        }
        table.print(output)
    }
}
