//! What the records say about the work of the server.

use super::access::milliseconds;
use super::route;
use crate::bytes::Bytes;
use crate::log::entry::Entry;

/// A limit for which a server without workers restarts as a whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limit {
    Memory,
    Time,
    CronTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Worker {
    Http,
    Cron,
}

/// How a server says that it stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    Shutdown,
    /// Only a server with workers writes it.
    Graceful,
    Reload,
    /// The old server works until the new one is ready.
    Replacement,
    Failure,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// The command `odoo` was launched.
    Launch,
    /// The old server is about to stop because the new one works.
    Replaced,
    /// The server accepts requests.
    Listen,
    Stop(Stop),
    ServerLimit(Limit),
    /// The server restarts because of the limit named before.
    LimitRestart,
    Alive(Worker),
    /// The worker with this number was killed because of its time.
    Timeout(Worker, String),
    CpuLimit,
    MemoryLimit,
    Crash,
    Exit,
    /// The worker ends because its server has disappeared.
    Orphan,
    /// The addresses of the running requests and their time in milliseconds.
    Running(Vec<(String, u32)>),
    Request,
    /// A transaction will be repeated after this number of milliseconds.
    Retry(u32),
    GaveUp,
    Registry(u32),
    Module(u32),
}

impl Event {
    pub(crate) fn read(entry: &Entry<'_>) -> Option<Self> {
        let logger = &*entry.logger;
        let text = || String::from_utf8_lossy(first_line(&entry.message));
        match logger {
            "odoo" => text().starts_with("Odoo version ").then_some(Self::Launch),
            "odoo.service.model" | "odoo.http" => Self::of_transaction(&text()),
            "odoo.modules.registry" | "odoo.registry" => {
                let length = length_after(&text(), "Registry loaded in ")?;
                Some(Self::Registry(length))
            }
            "odoo.modules.loading" if entry.level == "INFO" => {
                let text = text();
                let (_, rest) = text.strip_prefix("Module ")?.split_once(' ')?;
                Some(Self::Module(length_after(rest, "loaded in ")?))
            }
            "odoo.tools.misc" => Self::of_stacks(&String::from_utf8_lossy(&entry.message)),
            _ => {
                let part = logger.strip_prefix("odoo.service.server")?;
                Self::of_server(part, &text())
            }
        }
    }

    /// Reads `SERIALIZATION_FAILURE, 4 tries left, try again in 0.5948 sec...`.
    fn of_transaction(text: &str) -> Option<Self> {
        if text.ends_with(", maximum number of tries reached!") {
            return Some(Self::GaveUp);
        }
        let (_, rest) = text.split_once(" tries left, ")?;
        Some(Self::Retry(length_after(rest, "try again in ")?))
    }

    /// Reads `(url:http://localhost/shop) (qc:3 qt:0.002 pt:59.552)` of every thread.
    fn of_stacks(text: &str) -> Option<Self> {
        let running: Vec<_> = text.split("(url:").skip(1).filter_map(running).collect();
        (!running.is_empty()).then_some(Self::Running(running))
    }

    fn of_server(part: &str, text: &str) -> Option<Self> {
        if part.starts_with(".ThreadedServer.") {
            return None;
        }
        let event = match text {
            "Initiating shutdown" => Self::Stop(Stop::Shutdown),
            "Stopping gracefully" | "Stopping workers gracefully" => Self::Stop(Stop::Graceful),
            "Initiating server reload" => Self::Stop(Stop::Reload),
            "Reloading server" => Self::Stop(Stop::Replacement),
            "New server has started" | "Server reload timed out (check the updated code)" => {
                Self::Replaced
            }
            "Stopping forcefully" => Self::Stop(Stop::Failure),
            "Dumping stacktrace of limit exceeding threads before reloading" => Self::LimitRestart,
            "Alive" => Self::Alive(worker(part.strip_prefix('.')?)?),
            _ if text.starts_with("HTTP service ") && text.contains("running on ") => Self::Listen,
            _ if text.starts_with("Server memory limit (") => Self::ServerLimit(Limit::Memory),
            _ if text.contains("virtual real time limit (") => {
                let is_cron = text.contains("odoo.service.cron.");
                Self::ServerLimit(if is_cron {
                    Limit::CronTime
                } else {
                    Limit::Time
                })
            }
            _ => return Self::of_worker(text),
        };
        Some(event)
    }

    fn of_worker(text: &str) -> Option<Self> {
        const CRASHES: [&str; 2] = [
            "Exception occurred, exiting...",
            "uncaught error in main loop, exiting...",
        ];
        if CRASHES.iter().any(|end| text.ends_with(end)) {
            return Some(Self::Crash);
        }
        let named = text.strip_prefix("Worker ").unwrap_or(text);
        if let Some((name, rest)) = named.split_once(" (")
            && let Some((pid, state)) = rest.split_once(") ")
            && let Some(worker) = worker(name)
        {
            return match state {
                "alive" => Some(Self::Alive(worker)),
                _ if state.starts_with("timeout after ") => {
                    Some(Self::Timeout(worker, pid.to_owned()))
                }
                _ => None,
            };
        }
        let state = named
            .strip_prefix('(')
            .and_then(|rest| rest.split_once(") "));
        let state = state.map_or(text, |(_, state)| state);
        let starts = [
            ("Parent changed", Self::Orphan),
            ("CPU time limit (", Self::CpuLimit),
            ("virtual memory limit (", Self::MemoryLimit),
            ("Virtual memory limit (", Self::MemoryLimit),
            ("exiting. ", Self::Exit),
            ("Exiting cleanly. ", Self::Exit),
        ];
        let found = starts
            .into_iter()
            .find(|(start, _)| state.starts_with(start));
        found.map(|(_, event)| event)
    }
}

pub(super) fn first_line(message: &[u8]) -> &[u8] {
    message.cut(0, message.line_end(0)).trim_ascii()
}

/// Reads the seconds that stand after the mark.
pub(super) fn length_after(text: &str, mark: &str) -> Option<u32> {
    let (_, rest) = text.split_once(mark)?;
    let is_end = |sign: char| !sign.is_ascii_digit() && sign != '.';
    milliseconds(rest.split(is_end).next()?)
}

fn worker(name: &str) -> Option<Worker> {
    match name {
        "WorkerHTTP" => Some(Worker::Http),
        "WorkerCron" => Some(Worker::Cron),
        _ => None,
    }
}

fn running(text: &str) -> Option<(String, u32)> {
    let (address, rest) = text.split_once(") (qc:")?;
    let (_, address) = address.split_once("://")?;
    let target = address.find('/').and_then(|start| address.get(start..));
    let length = length_after(rest, " qt:")?.saturating_add(length_after(rest, " pt:")?);
    Some((route::name(target.unwrap_or("/")), length))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(logger: &str, level: &str, message: &str) -> Option<Event> {
        Event::read(&Entry {
            stamp: "".into(),
            pid: "1".into(),
            level: level.into(),
            database: "shop".into(),
            logger: logger.into(),
            message: message.as_bytes().into(),
        })
    }

    fn check(logger: &str, messages: &[(&str, Option<Event>)]) {
        let logger = format!("odoo.{logger}");
        for (message, expected) in messages {
            for end in ["", " ", "\nTraceback"] {
                let message = format!("{message}{end}");
                assert_eq!(found(&logger, "INFO", &message), *expected, "{message}");
            }
        }
    }

    #[test]
    fn the_server_starts_and_stops() {
        for (logger, message) in [
            (
                "server",
                "HTTP service (werkzeug) running on 1fe7a6748f5c:8069",
            ),
            ("server", "HTTP service running on 0.0.0.0:8069"),
        ] {
            check(
                &format!("service.{logger}"),
                &[(message, Some(Event::Listen))],
            );
        }
        for logger in ["", ".ThreadedServer", ".PreforkServer"] {
            check(
                &format!("service.server{logger}"),
                &[
                    ("Initiating shutdown", Some(Event::Stop(Stop::Shutdown))),
                    ("Stopping gracefully", Some(Event::Stop(Stop::Graceful))),
                    (
                        "Stopping workers gracefully",
                        Some(Event::Stop(Stop::Graceful)),
                    ),
                    ("Initiating server reload", Some(Event::Stop(Stop::Reload))),
                    ("Reloading server", Some(Event::Stop(Stop::Replacement))),
                    ("Stopping forcefully", Some(Event::Stop(Stop::Failure))),
                    (
                        "Hit CTRL-C again or send a second signal to force the shutdown.",
                        None,
                    ),
                    (
                        "Evented Service (longpolling) running on 0.0.0.0:8072",
                        None,
                    ),
                    ("New server has started", Some(Event::Replaced)),
                    (
                        "Server reload timed out (check the updated code)",
                        Some(Event::Replaced),
                    ),
                    ("Waiting for new server to start ...", None),
                    ("Old server stopped", None),
                ],
            );
        }
        let version = "Odoo version 18.0-20261201";
        assert_eq!(found("odoo", "INFO", version), Some(Event::Launch));
        assert_eq!(found("odoo", "INFO", "addons paths: []"), None);
    }

    #[test]
    fn limits_of_a_server_without_workers_are_recognised() {
        let limit = |limit| Some(Event::ServerLimit(limit));
        let dump = "Dumping stacktrace of limit exceeding threads before reloading";
        for logger in ["service.server", "service.server.ThreadedServer"] {
            check(
                logger,
                &[
                    (
                        "Server memory limit (1217150976) reached.",
                        limit(Limit::Memory),
                    ),
                    (
                        "Thread <Thread(odoo.service.http.request.12, started 12)> virtual real \
                        time limit (59/15s) reached.",
                        limit(Limit::Time),
                    ),
                    (
                        "Thread <Thread(odoo.service.cron.cron0, started daemon 12)> virtual real \
                        time limit (56/30s) reached.",
                        limit(Limit::CronTime),
                    ),
                    (dump, Some(Event::LimitRestart)),
                ],
            );
        }
    }

    #[test]
    fn workers_of_odoo_17_to_19_are_recognised() {
        check(
            "service.server",
            &[
                (
                    "Worker WorkerHTTP (27) alive",
                    Some(Event::Alive(Worker::Http)),
                ),
                (
                    "Worker WorkerCron (28) alive",
                    Some(Event::Alive(Worker::Cron)),
                ),
                (
                    "WorkerHTTP (27) timeout after 12s",
                    Some(Event::Timeout(Worker::Http, "27".to_owned())),
                ),
                (
                    "WorkerCron (28) timeout after 20s",
                    Some(Event::Timeout(Worker::Cron, "28".to_owned())),
                ),
                (
                    "Worker (27) CPU time limit (4) reached.",
                    Some(Event::CpuLimit),
                ),
                (
                    "Worker (27) virtual memory limit (1040187392) reached.",
                    Some(Event::MemoryLimit),
                ),
                (
                    "Worker (27) Exception occurred, exiting...",
                    Some(Event::Crash),
                ),
                (
                    "Worker WorkerCron (28) Exception occurred, exiting...",
                    Some(Event::Crash),
                ),
                (
                    "Worker (27) exiting. request_count: 25, registry count: 1.",
                    Some(Event::Exit),
                ),
                ("Worker (27) Parent changed", Some(Event::Orphan)),
                ("Worker (27) max request (25) reached.", None),
            ],
        );
    }

    #[test]
    fn workers_of_odoo_20_are_recognised() {
        let own = [
            ("Parent changed", Some(Event::Orphan)),
            ("CPU time limit (4) reached.", Some(Event::CpuLimit)),
            (
                "Virtual memory limit (1040187392) reached.",
                Some(Event::MemoryLimit),
            ),
            ("Exception occurred, exiting...", Some(Event::Crash)),
            (
                "Exiting cleanly. request_count: 25, registry count: 1.",
                Some(Event::Exit),
            ),
            ("Max request (25) reached.", None),
        ];
        for (logger, worker) in [("WorkerHTTP", Worker::Http), ("WorkerCron", Worker::Cron)] {
            let logger = format!("service.server.{logger}");
            check(&logger, &own);
            check(&logger, &[("Alive", Some(Event::Alive(worker)))]);
        }
        check(
            "service.server.PreforkServer",
            &[
                (
                    "WorkerCron (28) timeout after 20s",
                    Some(Event::Timeout(Worker::Cron, "28".to_owned())),
                ),
                (
                    "Worker WorkerHTTP (27): uncaught error in main loop, exiting...",
                    Some(Event::Crash),
                ),
            ],
        );
        check("service.server.ThreadedServer.cron0", &[("Alive", None)]);
        check("service.server.GeventServer", &[("Stopped", None)]);
    }

    #[test]
    fn running_requests_are_named_like_endpoints() {
        let running = |requests: &[(&str, u32)]| {
            let own = requests.iter();
            Some(Event::Running(
                own.map(|(name, length)| ((*name).to_owned(), *length))
                    .collect(),
            ))
        };
        for (addresses, expected) in [
            (
                &["(url:http://a.b:8069/my/orders/11?token=[TOKEN]) (qc:3 qt:0.002 pt:59.552)"][..],
                running(&[("/my/orders/{id}", 59_554)]),
            ),
            (&["(url:n/a) (qc:n/a qt:n/a pt:n/a)"], None),
            (
                &[
                    "(url:https://a.b) (qc:1 qt:1.0 pt:2.0)",
                    "(url:n/a) (qc:n/a qt:n/a pt:n/a)",
                    "(url:http://a.b/web) (qc:1 qt:1.0 pt:1.0)",
                ],
                running(&[("/", 3000), ("/web", 2000)]),
            ),
        ] {
            let threads = addresses.iter().map(|address| {
                format!("\n# Thread: <Thread(x (3) y)> (db:shop) (uid:4) {address}\nFile: \"a.py\"")
            });
            let text = threads.collect::<String>();
            assert_eq!(found("odoo.tools.misc", "INFO", &text), expected, "{text}");
        }
    }

    #[test]
    fn transactions_registries_and_modules_are_recognised() {
        let retry = "SERIALIZATION_FAILURE, 4 tries left, try again in 0.5948 sec...";
        let failure = "SERIALIZATION_FAILURE, maximum number of tries reached!";
        for logger in ["service.model", "http"] {
            check(
                logger,
                &[
                    (retry, Some(Event::Retry(595))),
                    (failure, Some(Event::GaveUp)),
                ],
            );
        }
        for logger in ["modules.registry", "registry"] {
            check(
                logger,
                &[
                    ("Registry loaded in 1.234s", Some(Event::Registry(1234))),
                    (
                        "Caches invalidated, signaling through the database: ['default']",
                        None,
                    ),
                ],
            );
        }
        let logger = "odoo.modules.loading";
        let module = "Module sale loaded in 0.12s, 45 queries (+45 other)";
        assert_eq!(found(logger, "INFO", module), Some(Event::Module(120)));
        assert_eq!(found(logger, "DEBUG", module), None);
        let all = "13 modules loaded in 0.12s, 0 queries (+0 extra)";
        assert_eq!(found(logger, "INFO", all), None);
        assert_eq!(found("odoo.sql_db", "INFO", retry), None);
    }
}
