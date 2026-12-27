//! What happened to the server: conclusions from the order of its records.

use std::collections::{BTreeMap, BTreeSet};

use super::stats::{Names, Span};
use crate::log::event::{Event, Limit, Stop, Worker};
use crate::log::time::timestamp;

/// In this time after the first worker the server creates the rest of them.
const STARTUP: i64 = 5000;
/// Logs that overlap by more belong to different servers.
const OVERLAP: i64 = 60_000;

/// Events of the report in the order of its table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    ServerStart,
    ServerStop,
    ServerMemoryLimit,
    ServerTimeLimit,
    ServerCronTimeLimit,
    WorkerTimeLimit,
    CronWorkerTimeLimit,
    WorkerCpuLimit,
    WorkerMemoryLimit,
    WorkerLost,
    WorkerError,
    RegistryLoad,
    ModuleUpdate,
    TransactionRetry,
    TransactionFailure,
}

/// Equal events together.
#[derive(Default)]
pub(super) struct Tally {
    pub(super) count: u64,
    pub(super) span: Span,
    /// The sum in milliseconds, if the events have a length.
    pub(super) length: Option<u64>,
}

impl Tally {
    pub(super) fn add(&mut self, stamp: &str, length: Option<u64>) {
        self.count += 1;
        self.span.add(stamp);
        self.add_length(length);
    }

    fn add_length(&mut self, length: Option<u64>) {
        if let Some(length) = length {
            *self.length.get_or_insert_default() += length;
        }
    }

    pub(super) fn merge(&mut self, other: &Self) {
        self.count += other.count;
        self.span.merge(&other.span);
        self.add_length(other.length);
    }
}

pub(super) type Tallies = BTreeMap<Kind, Tally>;

pub(super) fn merge(tallies: &mut Tallies, other: &Tallies) {
    for (kind, tally) in other {
        tallies.entry(*kind).or_default().merge(tally);
    }
}

/// Why the server stopped before a start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reason {
    First,
    Command,
    Reload,
    Limit(Limit),
    Error,
    NoRecord,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Start {
    pub(super) stamp: String,
    /// How many milliseconds there was no server.
    pub(super) gap: Option<u64>,
    pub(super) reason: Reason,
}

/// A stop without a later start.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct LastStop {
    pub(super) stamp: String,
    pub(super) reason: Reason,
}

#[derive(Default)]
pub(super) struct OverLimit {
    pub(super) requests: Tally,
    pub(super) longest: u32,
}

impl OverLimit {
    fn merge(&mut self, other: &Self) {
        self.requests.merge(&other.requests);
        self.longest = self.longest.max(other.longest);
    }
}

pub(super) struct Sign {
    pub(super) stamp: String,
    pub(super) pid: String,
    pub(super) event: Event,
}

/// The signs of one file and the time of all its records.
pub(super) struct Part {
    pub(super) span: Span,
    pub(super) signs: Vec<Sign>,
}

/// What is known about the servers of all the logs.
#[derive(Default)]
pub(super) struct Servers {
    pub(super) events: Tallies,
    pub(super) starts: Vec<Start>,
    pub(super) stops: Vec<LastStop>,
    pub(super) over_limit: Names<String, OverLimit>,
}

impl Servers {
    /// Reads the logs of one server as one log, and those of several servers separately.
    pub(super) fn new(mut parts: Vec<Part>) -> Self {
        parts.sort_by(|one, other| one.span.first.cmp(&other.span.first));
        let mut servers = Self::default();
        if have_overlaps(&parts) {
            for part in parts {
                servers.merge(Self::of_one(&part.signs));
            }
        } else {
            let signs: Vec<Sign> = parts.into_iter().flat_map(|part| part.signs).collect();
            servers = Self::of_one(&signs);
        }
        servers
    }

    fn of_one(signs: &[Sign]) -> Self {
        let mut reader = Reader::default();
        let mut rest = signs.iter();
        while let Some(sign) = rest.next() {
            reader.read(sign, rest.as_slice());
        }
        reader.finish()
    }

    fn merge(&mut self, other: Self) {
        merge(&mut self.events, &other.events);
        self.starts.extend(other.starts);
        self.starts
            .sort_by(|one, other| one.stamp.cmp(&other.stamp));
        self.stops.extend(other.stops);
        self.stops.sort_by(|one, other| one.stamp.cmp(&other.stamp));
        self.over_limit
            .merge(other.over_limit, |own, new| own.merge(&new));
    }

    fn count(&mut self, kind: Kind, stamp: &str) {
        self.events.entry(kind).or_default().add(stamp, None);
    }
}

/// Tells whether some of the logs, which are in the order of time, overlap.
fn have_overlaps(parts: &[Part]) -> bool {
    let mut latest = i64::MIN;
    parts.iter().any(|part| {
        let moments = [&part.span.first, &part.span.last].map(|stamp| millis(stamp));
        let [Some(first), Some(last)] = moments else {
            return false;
        };
        let overlap = latest.min(last).saturating_sub(first);
        latest = latest.max(last);
        overlap > OVERLAP
    })
}

fn millis(stamp: &str) -> Option<i64> {
    timestamp(stamp).map(jiff::Timestamp::as_millisecond)
}

/// The first record about a stop.
struct Halt {
    stamp: String,
    reason: Reason,
    has_gap: bool,
}

/// What is known about the server at some place of the log.
#[derive(Default)]
struct State {
    has_start: bool,
    halt: Option<Halt>,
    /// The processes whose stop is not a stop of the server.
    others: BTreeSet<String>,
    limit: Option<Limit>,
    /// The limit because of which the server restarts.
    exceeded: Option<Limit>,
    was_active: bool,
    workers: Workers,
}

/// The workers of the current server.
#[derive(Default)]
struct Workers {
    running: BTreeMap<String, Worker>,
    /// The workers that ended with an event, and whether it was the limit of time.
    ended: BTreeMap<String, bool>,
    /// The kinds of the workers that ended and are not replaced yet.
    vacant: Vec<Worker>,
    /// The moment of the first new worker.
    first: Option<i64>,
}

impl Workers {
    /// Remembers a new worker; returns whether it replaces one that has disappeared.
    fn add(&mut self, sign: &Sign, worker: Worker) -> bool {
        self.ended.remove(&sign.pid);
        self.running.insert(sign.pid.clone(), worker);
        let moment = millis(&sign.stamp).unwrap_or_default();
        let first = *self.first.get_or_insert(moment);
        if let Some(place) = self.vacant.iter().position(|kind| *kind == worker) {
            self.vacant.swap_remove(place);
            return false;
        }
        moment - first > STARTUP
    }

    fn remove(&mut self, pid: &str) {
        if let Some(worker) = self.running.remove(pid) {
            self.vacant.push(worker);
        }
    }

    /// Remembers why the worker ended; returns whether this is its first event.
    fn end(&mut self, pid: &str, is_timeout: bool) -> bool {
        self.remove(pid);
        let is_first = !self.ended.contains_key(pid);
        *self.ended.entry(pid.to_owned()).or_default() |= is_timeout;
        is_first
    }

    fn is_timed_out(&self, pid: &str) -> bool {
        self.ended.get(pid).copied().unwrap_or_default()
    }
}

#[derive(Default)]
struct Reader {
    found: Servers,
    state: State,
}

impl Reader {
    fn read(&mut self, sign: &Sign, rest: &[Sign]) {
        match &sign.event {
            Event::Launch | Event::Replaced => {
                self.state.others.insert(sign.pid.clone());
            }
            Event::Listen if self.is_command(&sign.pid, rest) => {
                self.state.others.insert(sign.pid.clone());
            }
            Event::Listen => self.start(sign),
            Event::Stop(stop) => self.stop(sign, *stop),
            Event::ServerLimit(limit) => self.state.limit = Some(*limit),
            Event::LimitRestart => self.restart_because_of_limit(&sign.stamp),
            Event::Alive(worker) => {
                self.state.was_active = true;
                let is_replacement_of_lost = self.state.workers.add(sign, *worker);
                if is_replacement_of_lost && self.state.has_start {
                    self.found.count(Kind::WorkerLost, &sign.stamp);
                }
            }
            Event::Exit => self.state.workers.remove(&sign.pid),
            Event::Orphan => {
                self.state.workers.running.remove(&sign.pid);
            }
            Event::Running(requests) => {
                if self.state.is_over_time(&sign.pid) {
                    self.add_requests(requests, &sign.stamp);
                }
            }
            Event::Request => self.state.was_active = true,
            Event::Timeout(..) | Event::CpuLimit | Event::MemoryLimit | Event::Crash => {
                self.end_worker(sign);
            }
            Event::Retry(_) | Event::GaveUp | Event::Registry(_) | Event::Module(_) => {}
        }
    }

    /// Tells whether this is not the server but a command with its settings, such as `odoo -u sale`,
    /// or a start that failed because the server is running.
    fn is_command(&self, pid: &str, rest: &[Sign]) -> bool {
        let next = rest.iter().position(|sign| sign.event == Event::Listen);
        let own = rest.get(..next.unwrap_or(rest.len())).unwrap_or_default();
        let is_worker = |sign: &Sign| matches!(sign.event, Event::Alive(_));
        let is_stop = |sign: &Sign| sign.pid == pid && matches!(sign.event, Event::Stop(_));
        let first = own.iter().find(|sign| is_worker(sign) || is_stop(sign));
        if first.is_some_and(|sign| sign.event == Event::Stop(Stop::Graceful)) {
            return true;
        }
        let workers = &self.state.workers;
        self.state.halt.is_none()
            && workers.first.is_some()
            && !has_new_workers(own, workers.vacant.len())
    }

    fn start(&mut self, sign: &Sign) {
        let reason = match &self.state.halt {
            Some(halt) => halt.reason,
            None if self.state.was_active => Reason::NoRecord,
            None => Reason::First,
        };
        let halt = self.state.halt.as_ref().filter(|halt| halt.has_gap);
        let gap = halt.and_then(|halt| millis(&sign.stamp)?.checked_sub(millis(&halt.stamp)?));
        self.found.starts.push(Start {
            stamp: sign.stamp.clone(),
            gap: gap.and_then(|gap| u64::try_from(gap).ok()),
            reason,
        });
        let mut others = std::mem::take(&mut self.state.others);
        others.remove(&sign.pid);
        self.state = State {
            has_start: true,
            was_active: true,
            others,
            ..State::default()
        };
    }

    fn stop(&mut self, sign: &Sign, stop: Stop) {
        let state = &mut self.state;
        if state.others.remove(&sign.pid) {
            return;
        }
        let reason = match stop {
            Stop::Shutdown | Stop::Graceful => Reason::Command,
            Stop::Reload => state.exceeded.map_or(Reason::Reload, Reason::Limit),
            Stop::Replacement => Reason::Reload,
            Stop::Failure => Reason::Error,
        };
        state.halt.get_or_insert_with(|| Halt {
            stamp: sign.stamp.clone(),
            reason,
            has_gap: stop != Stop::Replacement,
        });
    }

    fn restart_because_of_limit(&mut self, stamp: &str) {
        let Some(limit) = self.state.limit else {
            return;
        };
        self.state.exceeded = Some(limit);
        let kind = match limit {
            Limit::Memory => Kind::ServerMemoryLimit,
            Limit::Time => Kind::ServerTimeLimit,
            Limit::CronTime => Kind::ServerCronTimeLimit,
        };
        self.found.count(kind, stamp);
    }

    fn end_worker(&mut self, sign: &Sign) {
        let (kind, pid) = match &sign.event {
            Event::Timeout(Worker::Http, pid) => (Kind::WorkerTimeLimit, pid),
            Event::Timeout(Worker::Cron, pid) => (Kind::CronWorkerTimeLimit, pid),
            Event::CpuLimit => (Kind::WorkerCpuLimit, &sign.pid),
            Event::MemoryLimit => (Kind::WorkerMemoryLimit, &sign.pid),
            _ => (Kind::WorkerError, &sign.pid),
        };
        let is_timeout = matches!(sign.event, Event::Timeout(..));
        if self.state.workers.end(pid, is_timeout) {
            self.found.count(kind, &sign.stamp);
        }
    }

    fn add_requests(&mut self, requests: &[(String, u32)], stamp: &str) {
        for (name, length) in requests {
            self.found.over_limit.change(name, |own| {
                own.requests.add(stamp, None);
                own.longest = own.longest.max(*length);
            });
        }
    }

    fn finish(mut self) -> Servers {
        if let Some(halt) = self.state.halt {
            self.found.count(Kind::ServerStop, &halt.stamp);
            self.found.stops.push(LastStop {
                stamp: halt.stamp,
                reason: halt.reason,
            });
        }
        for start in &self.found.starts {
            let starts = self.found.events.entry(Kind::ServerStart).or_default();
            starts.add(&start.stamp, start.gap);
        }
        self.found
    }
}

/// Tells whether a server has created its workers here, not only replaced those that ended.
fn has_new_workers(signs: &[Sign], mut vacancies: usize) -> bool {
    let mut ended = BTreeSet::new();
    let mut latest = None;
    for sign in signs {
        match &sign.event {
            Event::Orphan => {
                ended.insert(&sign.pid);
            }
            Event::Timeout(_, pid) => vacancies += usize::from(ended.insert(pid)),
            Event::CpuLimit | Event::MemoryLimit | Event::Crash | Event::Exit => {
                vacancies += usize::from(ended.insert(&sign.pid));
            }
            Event::Alive(_) => {
                ended.remove(&sign.pid);
                if vacancies > 0 {
                    vacancies -= 1;
                    continue;
                }
                let moment = millis(&sign.stamp).unwrap_or_default();
                if latest.is_some_and(|latest| moment - latest <= STARTUP) {
                    return true;
                }
                latest = Some(moment);
            }
            _ => {}
        }
    }
    false
}

impl State {
    /// Tells whether the requests of the process are written because it is over the limit of time.
    fn is_over_time(&self, pid: &str) -> bool {
        let is_restarted = matches!(self.exceeded, Some(Limit::Time | Limit::CronTime));
        is_restarted || self.workers.is_timed_out(pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTEN: Event = Event::Listen;
    const HTTP: Event = Event::Alive(Worker::Http);
    const CRON: Event = Event::Alive(Worker::Cron);

    const NO_NAMES: [&str; 0] = [];

    /// The second of the day, the number of the process and the event.
    type Row<'a> = (u32, &'a str, Event);

    fn stop(stop: Stop) -> Event {
        Event::Stop(stop)
    }

    fn timeout(worker: Worker, pid: &str) -> Event {
        Event::Timeout(worker, pid.to_owned())
    }

    fn running(name: &str) -> Event {
        Event::Running(vec![(name.to_owned(), 500)])
    }

    fn stamp(second: u32) -> String {
        let (hours, minutes) = (second / 3600, second / 60 % 60);
        format!("2026-12-01 {hours:02}:{minutes:02}:{:02},000", second % 60)
    }

    fn part(rows: &[Row<'_>]) -> Part {
        let mut span = Span::default();
        let signs = rows.iter().map(|(second, pid, event)| {
            span.add(&stamp(*second));
            Sign {
                stamp: stamp(*second),
                pid: (*pid).to_owned(),
                event: event.clone(),
            }
        });
        let signs = signs.collect();
        Part { span, signs }
    }

    fn servers(rows: &[Row<'_>]) -> Servers {
        Servers::new(vec![part(rows)])
    }

    fn starts(servers: &Servers) -> Vec<(Reason, Option<u64>)> {
        let starts = servers.starts.iter();
        starts.map(|start| (start.reason, start.gap)).collect()
    }

    fn reasons(rows: &[Row<'_>]) -> Vec<(Reason, Option<u64>)> {
        starts(&servers(rows))
    }

    fn stops(servers: &Servers) -> Vec<Reason> {
        servers.stops.iter().map(|stop| stop.reason).collect()
    }

    /// Returns the events of workers.
    fn events(rows: &[Row<'_>]) -> Vec<(Kind, u64)> {
        let events = servers(rows).events.into_iter();
        events
            .filter(|(kind, _)| !matches!(kind, Kind::ServerStart | Kind::ServerStop))
            .map(|(kind, tally)| (kind, tally.count))
            .collect()
    }

    #[test]
    fn a_start_has_the_reason_of_the_previous_stop() {
        for (event, expected) in [
            (stop(Stop::Shutdown), (Reason::Command, Some(3000))),
            (stop(Stop::Reload), (Reason::Reload, Some(3000))),
            (stop(Stop::Replacement), (Reason::Reload, None)),
            (stop(Stop::Failure), (Reason::Error, Some(3000))),
            (Event::Request, (Reason::NoRecord, None)),
        ] {
            let rows = [(0, "1", LISTEN), (10, "1", event), (13, "1", LISTEN)];
            let expected = [(Reason::First, None), expected];
            assert_eq!(reasons(&rows), expected, "{rows:?}");
        }
    }

    #[test]
    fn a_log_may_begin_in_the_middle_of_work() {
        for (event, expected) in [
            (stop(Stop::Shutdown), (Reason::Command, Some(3000))),
            (Event::Request, (Reason::NoRecord, None)),
            (Event::Launch, (Reason::First, None)),
        ] {
            let rows = [(10, "1", event), (13, "1", LISTEN)];
            assert_eq!(reasons(&rows), [expected], "{rows:?}");
        }
        let found = servers(&[(1, "1", stop(Stop::Shutdown))]);
        assert_eq!(stops(&found), [Reason::Command]);
    }

    #[test]
    fn a_command_beside_the_server_of_a_rotated_log_is_not_a_start() {
        let mut rows = vec![(10, "9", HTTP), (100, "50", LISTEN)];
        rows.extend([(109, "8", Event::Exit), (110, "10", HTTP)]);
        assert_eq!(reasons(&rows), []);
        rows.extend([(111, "11", CRON), (111, "12", CRON)]);
        assert_eq!(reasons(&rows), [(Reason::NoRecord, None)]);
    }

    #[test]
    fn a_limit_is_the_reason_only_when_the_server_restarts() {
        for limit in [Limit::Memory, Limit::Time, Limit::CronTime] {
            let restart = [
                (0, "1", LISTEN),
                (5, "1", Event::ServerLimit(limit)),
                (6, "1", Event::ServerLimit(limit)),
                (7, "1", Event::LimitRestart),
                (7, "1", stop(Stop::Reload)),
                (8, "1", LISTEN),
                (20, "1", stop(Stop::Shutdown)),
                (21, "1", LISTEN),
            ];
            let expected = [
                (Reason::First, None),
                (Reason::Limit(limit), Some(1000)),
                (Reason::Command, Some(1000)),
            ];
            assert_eq!(reasons(&restart), expected);
            assert_eq!(events(&restart).len(), 1);
            let mut endured = restart;
            endured[3] = (7, "1", Event::Request);
            assert_eq!(reasons(&endured)[1], (Reason::Reload, Some(1000)));
            assert_eq!(events(&endured), []);
        }
    }

    #[test]
    fn the_old_server_ends_after_a_replacement() {
        let found = servers(&[
            (0, "1", LISTEN),
            (1, "7", HTTP),
            (10, "1", stop(Stop::Replacement)),
            (12, "20", LISTEN),
            (12, "21", HTTP),
            (13, "1", Event::Replaced),
            (13, "1", stop(Stop::Graceful)),
            (14, "7", Event::Exit),
            (30, "20", stop(Stop::Shutdown)),
        ]);
        let expected = [(Reason::First, None), (Reason::Reload, None)];
        assert_eq!(starts(&found), expected);
        assert_eq!(stops(&found), [Reason::Command]);
        assert!(!found.events.contains_key(&Kind::WorkerLost));
    }

    #[test]
    fn commands_without_a_server_are_not_starts() {
        let update = |second, stop| {
            [
                (second, "1", Event::Launch),
                (second + 1, "1", Event::Registry(100)),
                (second + 2, "1", stop),
            ]
        };
        let with_workers = |second| {
            [
                (second, "1", Event::Launch),
                (second + 1, "1", LISTEN),
                (second + 2, "1", stop(Stop::Graceful)),
            ]
        };
        for (last, expected) in [
            (stop(Stop::Shutdown), (Reason::Command, Some(50_000))),
            (Event::Request, (Reason::NoRecord, None)),
        ] {
            let mut rows = vec![(0, "1", LISTEN), (1, "7", HTTP), (10, "1", last)];
            rows.extend(update(20, stop(Stop::Shutdown)));
            rows.extend(with_workers(30));
            rows.extend(with_workers(40));
            let expected_stop = usize::from(expected.0 == Reason::Command);
            assert_eq!(stops(&servers(&rows)).len(), expected_stop);
            rows.extend([(60, "1", LISTEN), (61, "9", HTTP), (61, "10", CRON)]);
            assert_eq!(reasons(&rows), [(Reason::First, None), expected]);
        }
    }

    #[test]
    fn a_command_beside_the_server_is_not_a_start() {
        let server = [(0, "1", LISTEN), (1, "7", HTTP), (1, "8", CRON)];
        let command = [(100, "50", Event::Launch), (100, "50", LISTEN)];
        let recycled = [(110, "7", Event::Exit), (111, "9", HTTP)];
        let ends = [
            (120, "50", stop(Stop::Graceful)),
            (120, "50", stop(Stop::Shutdown)),
        ];
        let after = [(130, "9", Event::Exit), (131, "10", HTTP)];
        let restart = [(200, "1", stop(Stop::Shutdown)), (203, "60", LISTEN)];
        let two_starts = [(Reason::First, None), (Reason::Command, Some(3000))];
        for (rows, expected) in [
            (
                &[&command[..], &recycled, &after, &restart][..],
                &two_starts[..],
            ),
            (&[&command, &recycled, &after], &two_starts[..1]),
            (&[&command, &command, &command, &restart], &two_starts),
            (&[&command, &recycled, &ends[..1], &restart], &two_starts),
            (&[&command, &recycled, &ends[1..], &restart], &two_starts),
            (&[&command, &recycled, &ends[..1], &after], &two_starts[..1]),
            (&[&command, &ends[..1], &recycled, &restart], &two_starts),
        ] {
            let rows = [&server[..], &rows.concat()].concat();
            let found = servers(&rows);
            assert_eq!(starts(&found), expected, "{rows:?}");
            assert_eq!(stops(&found), [], "{rows:?}");
            assert_eq!(events(&rows), [], "{rows:?}");
        }
    }

    /// In containers the server and the command have the same number.
    #[test]
    fn a_command_with_the_number_of_the_server_does_not_hide_it() {
        let recycled = [(110, "7", Event::Exit), (111, "9", HTTP)];
        for command in [
            &[(100, "1", Event::Launch), (120, "1", stop(Stop::Shutdown))][..],
            &[(100, "1", Event::Launch), (120, "1", stop(Stop::Graceful))],
            &[
                (100, "1", Event::Launch),
                (100, "1", LISTEN),
                (120, "1", stop(Stop::Graceful)),
            ],
        ] {
            let (begin, end) = command.split_at(command.len() - 1);
            for rows in [
                [begin, &recycled, end].concat(),
                [begin, end, &recycled].concat(),
            ] {
                let mut rows = [
                    &[(0, "1", LISTEN), (1, "7", HTTP), (1, "8", CRON)],
                    &rows[..],
                ]
                .concat();
                assert_eq!(reasons(&rows), [(Reason::First, None)], "{rows:?}");
                assert_eq!(events(&rows), [], "{rows:?}");
                rows.push((200, "1", stop(Stop::Graceful)));
                assert_eq!(stops(&servers(&rows)), [Reason::Command], "{rows:?}");
            }
        }
    }

    #[test]
    fn a_server_with_new_workers_is_a_start() {
        let mut rows = vec![
            (0, "1", LISTEN),
            (1, "7", HTTP),
            (1, "8", HTTP),
            (1, "9", CRON),
        ];
        rows.extend([(100, "60", Event::Launch), (100, "60", LISTEN)]);
        rows.extend([
            (103, "61", HTTP),
            (103, "62", CRON),
            (104, "9", Event::Exit),
        ]);
        assert_eq!(reasons(&rows)[1], (Reason::NoRecord, None));
        assert_eq!(events(&rows), []);
    }

    #[test]
    fn a_start_is_seen_after_the_server_was_killed() {
        let server = [(0, "1", LISTEN), (1, "7", HTTP), (1, "8", CRON)];
        let failures = |second| {
            [
                (second, "8", Event::Crash),
                (second, "8", Event::Exit),
                (second + 1, "8", CRON),
            ]
        };
        let failures = [failures(2), failures(4), failures(40)].concat();
        let orphans = [
            (50, "7", Event::Orphan),
            (50, "7", Event::Exit),
            (50, "8", Event::Orphan),
            (50, "8", Event::Exit),
        ];
        let start = [(60, "20", LISTEN), (61, "21", HTTP), (61, "22", CRON)];
        for rows in [
            [&server[..], &failures, &start].concat(),
            [&server[..], &orphans, &start].concat(),
            [&server[..], &start[..1], &orphans, &start[1..]].concat(),
            [&server[..], &start[..1], &orphans, &start].concat(),
        ] {
            let expected = [(Reason::First, None), (Reason::NoRecord, None)];
            assert_eq!(reasons(&rows), expected, "{rows:?}");
        }
    }

    /// The second start fails while the server loads its database.
    #[test]
    fn a_failed_start_does_not_hide_the_later_ones() {
        let restart = |second, old, new, [http, cron]: [&'static str; 2]| {
            [
                (second, old, stop(Stop::Graceful)),
                (second + 3, new, LISTEN),
                (second + 4, http, HTTP),
                (second + 4, cron, CRON),
            ]
        };
        let ends = |second, pids: [&'static str; 2]| pids.map(|pid| (second, pid, Event::Exit));
        let mut rows = vec![
            (0, "1", LISTEN),
            (3, "2", LISTEN),
            (9, "7", HTTP),
            (9, "8", CRON),
        ];
        rows.extend(restart(100, "1", "3", ["17", "18"]));
        rows.extend(ends(200, ["17", "18"]));
        rows.extend(restart(200, "3", "4", ["27", "28"]));
        let command = (Reason::Command, Some(3000));
        assert_eq!(reasons(&rows)[2..], [command, command]);
    }

    #[test]
    fn a_command_may_end_after_a_restart_of_the_server() {
        for end in [Stop::Shutdown, Stop::Graceful] {
            let rows = [
                (0, "1", LISTEN),
                (100, "50", Event::Launch),
                (200, "1", stop(Stop::Shutdown)),
                (203, "1", Event::Launch),
                (203, "1", LISTEN),
                (300, "50", stop(end)),
                (400, "1", stop(Stop::Shutdown)),
                (403, "1", LISTEN),
            ];
            let command = (Reason::Command, Some(3000));
            assert_eq!(reasons(&rows)[1..], [command, command]);
            assert_eq!(stops(&servers(&rows)), []);
        }
    }

    #[test]
    fn commands_may_run_together() {
        let mut rows = vec![(0, "1", LISTEN), (1, "7", HTTP), (1, "8", CRON)];
        rows.extend([(10, "50", Event::Launch), (11, "51", Event::Launch)]);
        rows.extend([
            (20, "50", stop(Stop::Shutdown)),
            (21, "51", stop(Stop::Shutdown)),
        ]);
        assert_eq!(stops(&servers(&rows)), []);
    }

    #[test]
    fn a_log_may_begin_during_a_replacement() {
        let found = servers(&[
            (1, "21", HTTP),
            (2, "20", Event::Replaced),
            (2, "20", stop(Stop::Graceful)),
            (30, "1", stop(Stop::Graceful)),
        ]);
        assert_eq!(found.stops.len(), 1);
        assert_eq!(found.stops[0].stamp, stamp(30));
    }

    #[test]
    fn workers_that_end_at_once_are_not_lost() {
        let mut rows = vec![(0, "1", LISTEN)];
        for (pid, worker) in [("7", HTTP), ("8", HTTP), ("9", CRON), ("10", CRON)] {
            rows.extend([(1, pid, worker), (1, pid, Event::MemoryLimit)]);
        }
        rows.extend([(2, "11", HTTP), (2, "12", CRON)]);
        assert_eq!(events(&rows), [(Kind::WorkerMemoryLimit, 4)]);
    }

    #[test]
    fn a_worker_ends_once() {
        let two = [(0, "1", LISTEN), (1, "7", HTTP), (1, "8", CRON)];
        let after = |rows: &[Row<'_>]| events(&[&two, rows].concat());
        for (rows, expected) in [
            (
                &[
                    (10, "1", timeout(Worker::Http, "7")),
                    (10, "1", timeout(Worker::Http, "7")),
                    (11, "9", HTTP),
                ][..],
                &[(Kind::WorkerTimeLimit, 1)][..],
            ),
            (
                &[
                    (10, "7", Event::CpuLimit),
                    (10, "7", Event::Crash),
                    (11, "9", HTTP),
                ],
                &[(Kind::WorkerCpuLimit, 1)],
            ),
            (
                &[
                    (10, "7", Event::MemoryLimit),
                    (10, "7", Event::Exit),
                    (11, "9", HTTP),
                ],
                &[(Kind::WorkerMemoryLimit, 1)],
            ),
            (
                &[
                    (10, "8", Event::Crash),
                    (11, "8", CRON),
                    (12, "8", Event::Crash),
                    (13, "8", CRON),
                ],
                &[(Kind::WorkerError, 2)],
            ),
            (&[(10, "7", Event::Exit), (11, "9", HTTP)], &[]),
        ] {
            assert_eq!(after(rows), expected, "{rows:?}");
        }
    }

    #[test]
    fn a_new_worker_without_a_vacancy_replaces_a_lost_one() {
        let two = [(0, "1", LISTEN), (1, "7", HTTP), (1, "8", CRON)];
        let lost = |rows: &[Row<'_>]| events(&[&two, rows].concat());
        assert_eq!(lost(&[(6, "9", HTTP)]), []);
        assert_eq!(lost(&[(7, "9", HTTP)]), [(Kind::WorkerLost, 1)]);
        assert_eq!(
            lost(&[(20, "9", HTTP), (20, "10", CRON)]),
            [(Kind::WorkerLost, 2)]
        );
        let other_kind = [(10, "7", Event::Exit), (11, "9", CRON)];
        assert_eq!(lost(&other_kind), [(Kind::WorkerLost, 1)]);
        let without_start = [(1, "7", HTTP), (20, "9", HTTP)];
        assert_eq!(events(&without_start), []);
    }

    #[test]
    fn requests_are_named_only_after_the_limit_of_time() {
        let names = |rows: &[Row<'_>]| -> Vec<String> {
            servers(rows).over_limit.known.into_keys().collect()
        };
        let server = |limit, event| {
            [
                (0, "1", LISTEN),
                (5, "1", Event::ServerLimit(limit)),
                (6, "1", event),
                (6, "1", running("/a")),
            ]
        };
        assert_eq!(names(&server(Limit::Time, Event::LimitRestart)), ["/a"]);
        assert_eq!(names(&server(Limit::Time, Event::Request)), NO_NAMES);
        assert_eq!(names(&server(Limit::Memory, Event::LimitRestart)), NO_NAMES);
        let mut worker = vec![
            (0, "1", LISTEN),
            (1, "7", HTTP),
            (9, "1", timeout(Worker::Http, "7")),
            (9, "7", running("/a")),
        ];
        assert_eq!(names(&worker), ["/a"]);
        worker.insert(3, (9, "7", HTTP));
        assert_eq!(names(&worker), NO_NAMES);
    }

    #[test]
    fn logs_of_one_server_are_read_as_one() {
        let first = [(0, "1", LISTEN), (100, "1", stop(Stop::Shutdown))];
        let second = [(103, "1", LISTEN), (200, "1", Event::Request)];
        let parts = || [part(&first), part(&second)];
        let mut reversed = parts();
        reversed.reverse();
        for parts in [parts(), reversed] {
            let found = Servers::new(parts.into());
            let expected = [(Reason::First, None), (Reason::Command, Some(3000))];
            assert_eq!(starts(&found), expected);
            assert_eq!(stops(&found), []);
        }
    }

    #[test]
    fn logs_that_overlap_belong_to_different_servers() {
        for (begin, expected) in [(100, 1), (99, 1), (39, 2)] {
            let first = [(0, "1", LISTEN), (100, "1", stop(Stop::Shutdown))];
            let second = [(begin, "1", LISTEN), (200, "1", stop(Stop::Shutdown))];
            let found = Servers::new(vec![part(&first), part(&second)]);
            assert_eq!(found.starts.len(), 2);
            assert_eq!(stops(&found).len(), expected, "{begin}");
        }
    }
}
