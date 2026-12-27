//! Records about scheduled jobs.

use super::event::{first_line, length_after};
use super::quoted;
use crate::log::entry::Entry;

/// What happens to a job; the lengths are in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Start,
    End(u32),
    /// The last record about a run in Odoo 19 and 20, which also tells whether it failed.
    Summary {
        length: u32,
        is_failed: bool,
    },
    ActionFailure,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Job {
    pub(crate) name: String,
    pub(crate) step: Step,
}

impl Job {
    pub(crate) fn read(entry: &Entry<'_>) -> Option<Self> {
        if entry.logger != "odoo.addons.base.models.ir_cron" {
            return None;
        }
        let text = String::from_utf8_lossy(first_line(&entry.message));
        let (name, step) = match text.strip_prefix("Job ") {
            Some(rest) if !rest.starts_with("done: ") => of_newer(rest)?,
            _ => of_odoo_17(&text)?,
        };
        Some(Self { name, step })
    }
}

/// Reads `'Mail: Email Queue Manager' (6) starting`.
fn of_newer(text: &str) -> Option<(String, Step)> {
    let (name, rest) = quoted::string(text)?;
    let (_, state) = rest.strip_prefix(" (")?.split_once(") ")?;
    let step = if state == "starting" {
        Step::Start
    } else if state.starts_with("done in ") {
        Step::End(length_after(state, "done in ")?)
    } else if state.contains(" (#loop ") {
        Step::Summary {
            length: length_after(state, "; duration ")?,
            is_failed: state.starts_with("failed "),
        }
    } else if state.starts_with("server action #") && state.ends_with(" failed") {
        Step::ActionFailure
    } else {
        return None;
    };
    Some((name, step))
}

fn of_odoo_17(text: &str) -> Option<(String, Step)> {
    let (name, step) = if let Some(rest) = text.strip_prefix("Starting job `") {
        (rest.strip_suffix("`.")?, Step::Start)
    } else if let Some(rest) = text.strip_prefix("Job done: `") {
        let (name, length) = rest.rsplit_once("` ")?;
        (name, Step::End(length_after(length, "(")?))
    } else {
        let rest = text.strip_prefix("Call from cron ")?;
        let (name, end) = rest.rsplit_once(" for server action #")?;
        (end.contains(" failed in Job #")).then_some((name, Step::ActionFailure))?
    };
    Some((name.to_owned(), step))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(messages: &[(&str, Option<(&str, Step)>)]) {
        for (message, expected) in messages {
            for end in ["", " ", "\nTraceback"] {
                let message = format!("{message}{end}");
                let found = Job::read(&Entry {
                    stamp: "".into(),
                    pid: "1".into(),
                    level: "INFO".into(),
                    database: "shop".into(),
                    logger: "odoo.addons.base.models.ir_cron".into(),
                    message: message.as_bytes().into(),
                });
                let expected = expected.map(|(name, step)| Job {
                    name: name.to_owned(),
                    step,
                });
                assert_eq!(found, expected, "{message}");
            }
        }
    }

    #[test]
    fn jobs_of_odoo_17_are_read() {
        check(&[
            (
                "Starting job `Base: it's (1) job`.",
                Some(("Base: it's (1) job", Step::Start)),
            ),
            (
                "Job done: `Base: a (2) b` (1.234s).",
                Some(("Base: a (2) b", Step::End(1234))),
            ),
            (
                "Call from cron Ask for server action #1 for server action #5 failed in Job #6",
                Some(("Ask for server action #1", Step::ActionFailure)),
            ),
            ("Job `Base: a` done.", None),
            ("Manually starting job `Base: a`.", None),
        ]);
    }

    #[test]
    fn jobs_of_odoo_18_to_20_are_read() {
        let summary = |length, is_failed| Step::Summary { length, is_failed };
        check(&[
            (
                "Job 'Mail: queue' (6) starting",
                Some(("Mail: queue", Step::Start)),
            ),
            (
                "Job \"It's (1) job\" (6) starting",
                Some(("It's (1) job", Step::Start)),
            ),
            (
                r#"Job 'It\'s "one" (7) done in 5s' (6) done in 0.120s"#,
                Some(("It's \"one\" (7) done in 5s", Step::End(120))),
            ),
            (
                "Job 'A' (6) fully done (#loop 1; done 0; remaining 0; duration 0.01s)",
                Some(("A", summary(10, false))),
            ),
            (
                "Job 'A' (6) partially done (#loop 1; done 5; remaining 2; duration 1.50s)",
                Some(("A", summary(1500, false))),
            ),
            (
                "Job 'A' (6) failed (#loop 1; done 0; remaining 0; duration 0.01s)",
                Some(("A", summary(10, true))),
            ),
            (
                "Job 'A' (6) server action #90 failed",
                Some(("A", Step::ActionFailure)),
            ),
            ("Job 'A' (6) processed 0 records, 0 records remaining", None),
            ("Job 'A' (6) completed", None),
            ("Job 'A' (6) done", None),
            ("Job 'A' (6) timed out", None),
            ("Job 'A' (6) started manually", None),
        ]);
    }
}
