//! Choosing records by their fields and text.

use clap::{Args, ValueEnum};
use jiff::tz::TimeZone;
use regex::bytes::Regex;

use crate::entry::{Entry, Topic};
use crate::error::{Error, Result};
use crate::record::Layout;
use crate::time::{self, Edge};

/// Options that choose records.
#[derive(Debug, Default, Args)]
#[command(next_help_heading = "Відбір записів")]
pub(crate) struct FilterOptions {
    /// Від цього часу: "2026-12-22 16:05", "16:05" сьогодні або 15m, 2h, 3d тому; без --tz – в UTC
    #[arg(long, value_name = "ЧАС")]
    since: Option<String>,
    /// До цього часу включно; "2026-12-22" – до кінця дня
    #[arg(long, value_name = "ЧАС")]
    until: Option<String>,
    /// Часова зона для --since і --until, наприклад Europe/Kyiv; типово UTC або tz з olc.toml
    #[arg(long, value_name = "ЗОНА")]
    tz: Option<String>,
    /// Цей рівень і серйозніші
    #[arg(long, value_enum, value_name = "РІВЕНЬ", ignore_case = true)]
    level: Option<Level>,
    /// Лише ці бази, через кому
    #[arg(long, value_name = "БАЗА", value_delimiter = ',')]
    db: Vec<String>,
    /// Лише ці логери та їхні частини, через кому: odoo.addons.sale
    #[arg(long, value_name = "ЛОГЕР", value_delimiter = ',')]
    logger: Vec<String>,
    /// Лише ці процеси, через кому
    #[arg(long, value_name = "PID", value_delimiter = ',')]
    pid: Vec<String>,
    /// Лише записи, у замаскованому тексті яких є збіг із цим регулярним виразом
    #[arg(long, value_name = "ВИРАЗ")]
    grep: Option<String>,
    /// Лише записи про це, через кому
    #[arg(long, value_enum, value_name = "ТЕМА", value_delimiter = ',')]
    only: Vec<TopicName>,
}

/// Levels from the least serious one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum Level {
    Debug,
    Info,
    Warning,
    Error,
    Critical,
}

/// Topics for the command line.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum TopicName {
    /// HTTP-запити
    Http,
    /// SQL
    Sql,
    /// Виклики методів
    Rpc,
    /// Пошта
    Mail,
    /// Платежі
    Payment,
}

impl From<TopicName> for Topic {
    fn from(name: TopicName) -> Self {
        match name {
            TopicName::Http => Self::Http,
            TopicName::Sql => Self::Sql,
            TopicName::Rpc => Self::Rpc,
            TopicName::Mail => Self::Mail,
            TopicName::Payment => Self::Payment,
        }
    }
}

/// Decides which records are shown.
#[derive(Debug, Default)]
pub(crate) struct Filter {
    /// The earliest date of a record, in UTC.
    pub(crate) since: Option<String>,
    /// The latest date of a record, in UTC.
    pub(crate) until: Option<String>,
    level: Option<Level>,
    databases: Vec<String>,
    loggers: Vec<String>,
    pids: Vec<String>,
    grep: Option<Regex>,
    topics: Vec<Topic>,
}

impl Filter {
    /// Checks the options. The time zone comes from the settings.
    pub(crate) fn new(options: &FilterOptions, zone: Option<&TimeZone>) -> Result<Self> {
        if options.tz.is_some() && options.since.is_none() && options.until.is_none() {
            let text = "--tz пояснює час у --since і --until, а їх не вказано";
            return Err(Error::Invalid(text.to_owned()));
        }
        let zone = match &options.tz {
            Some(name) => time::zone(name)?,
            None => zone.cloned().unwrap_or(TimeZone::UTC),
        };
        let now = time::now();
        let moment = |text: &Option<String>, edge| {
            let Some(text) = text else {
                return Ok(None);
            };
            let found = time::moment(text, now, &zone, edge);
            found.map(Some).ok_or_else(|| {
                Error::Invalid(format!(
                    "незрозумілий час \"{text}\"; приклади: \"2026-12-22 16:05\", 16:05, 15m, 2h, 3d"
                ))
            })
        };
        let grep = options.grep.as_deref().map(Regex::new).transpose();
        Ok(Self {
            since: moment(&options.since, Edge::First)?,
            until: moment(&options.until, Edge::Last)?,
            level: options.level,
            databases: options.db.clone(),
            loggers: options.logger.clone(),
            pids: options.pid.clone(),
            grep: grep.map_err(|error| Error::Invalid(error.to_string()))?,
            topics: options.only.iter().map(|&name| name.into()).collect(),
        })
    }

    /// Describes the chosen time the way the log shows it.
    pub(crate) fn period(&self) -> Option<String> {
        match (&self.since, &self.until) {
            (None, None) => None,
            (Some(since), None) => Some(format!("від {since}")),
            (None, Some(until)) => Some(format!("до {until}")),
            (Some(since), Some(until)) => Some(format!("{since} – {until}")),
        }
    }

    /// Tells whether every record is accepted.
    pub(crate) fn is_empty(&self) -> bool {
        self.grep.is_none() && !self.needs_fields()
    }

    fn needs_fields(&self) -> bool {
        self.since.is_some()
            || self.until.is_some()
            || self.level.is_some()
            || !self.databases.is_empty()
            || !self.loggers.is_empty()
            || !self.pids.is_empty()
            || !self.topics.is_empty()
    }

    /// Checks the fields of the record; `None` means that the record has no fields to check.
    pub(crate) fn accepts(&self, record: &[u8], layout: Layout) -> Option<bool> {
        if !self.needs_fields() {
            return Some(true);
        }
        let entry = Entry::read(record, layout)?;
        let is_listed = |list: &[String], value: &str| {
            list.is_empty() || list.iter().any(|listed| listed == value)
        };
        Some(
            is_after(&entry.stamp, self.since.as_deref())
                && is_before(&entry.stamp, self.until.as_deref())
                && self.level.is_none_or(|least| level(&entry.level) >= least)
                && is_listed(&self.databases, &entry.database)
                && is_listed(&self.pids, &entry.pid)
                && self.is_chosen_logger(&entry.logger)
                && (self.topics.is_empty()
                    || self.topics.iter().any(|topic| topic.matches(&entry))),
        )
    }

    fn is_chosen_logger(&self, logger: &str) -> bool {
        let is_inside = |name: &String| {
            let rest = logger.strip_prefix(name.as_str());
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        };
        self.loggers.is_empty() || self.loggers.iter().any(is_inside)
    }

    /// Looks for the expression in a masked record.
    pub(crate) fn finds(&self, masked: &[u8]) -> bool {
        self.grep
            .as_ref()
            .is_none_or(|pattern| pattern.is_match(masked))
    }

    /// Tells whether [`Filter::finds`] needs the masked text.
    pub(crate) fn has_expression(&self) -> bool {
        self.grep.is_some()
    }
}

/// Tells whether the date is not earlier than the moment.
pub(crate) fn is_after(stamp: &str, since: Option<&str>) -> bool {
    since.is_none_or(|since| stamp >= since)
}

/// Tells whether the date is not later than the moment.
pub(crate) fn is_before(stamp: &str, until: Option<&str>) -> bool {
    until.is_none_or(|until| stamp <= until)
}

/// Odoo has its own levels, for example `RUNBOT`: they are as important as `INFO`.
fn level(name: &str) -> Level {
    match name {
        "DEBUG" => Level::Debug,
        "WARNING" => Level::Warning,
        "ERROR" => Level::Error,
        "CRITICAL" => Level::Critical,
        _ => Level::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &str = "2026-12-22 16:26:04,108 34 WARNING odoo18 odoo.addons.sale.models.x: Hi";

    fn accepts(change: impl FnOnce(&mut FilterOptions)) -> bool {
        let mut options = FilterOptions::default();
        change(&mut options);
        let filter = Filter::new(&options, None).unwrap();
        let record = RECORD.as_bytes();
        filter.accepts(record, Layout::detect(record)).unwrap()
    }

    #[test]
    fn time_is_compared_to_its_precision() {
        for (since, until, expected) in [
            ("2026-12-22", "2026-12-22", true),
            ("2026-12-22 16:26", "2026-12-22 16:26", true),
            ("2026-12-22 16:26:05", "2026-12-23", false),
            ("2026-12-01", "2026-12-22 16:25", false),
            ("2026-12-22 16:26:04,108", "2026-12-22 16:26:04,108", true),
            ("2026-12-22 16:26:04,109", "2026-12-22 16:27", false),
        ] {
            let found = accepts(|options| {
                options.since = Some(since.to_owned());
                options.until = Some(until.to_owned());
            });
            assert_eq!(found, expected, "{since} – {until}");
        }
    }

    #[test]
    fn fields_are_compared() {
        assert!(accepts(|options| options.level = Some(Level::Warning)));
        assert!(!accepts(|options| options.level = Some(Level::Error)));
        assert!(accepts(
            |options| options.logger = vec!["odoo.addons.sale".to_owned()]
        ));
        assert!(!accepts(
            |options| options.logger = vec!["odoo.addons.sal".to_owned()]
        ));
        assert!(accepts(
            |options| options.db = vec!["x".to_owned(), "odoo18".to_owned()]
        ));
        assert!(!accepts(|options| options.pid = vec!["3".to_owned()]));
        assert!(!accepts(|options| options.only = vec![TopicName::Mail]));
    }

    #[test]
    fn mistakes_are_reported() {
        for (since, grep) in [(Some("soon"), None), (None, Some("("))] {
            let options = FilterOptions {
                since: since.map(str::to_owned),
                grep: grep.map(str::to_owned),
                ..FilterOptions::default()
            };
            assert!(Filter::new(&options, None).is_err());
        }
        let options = FilterOptions {
            tz: Some("Europe/Kyiv".to_owned()),
            ..FilterOptions::default()
        };
        assert!(Filter::new(&options, None).is_err());
    }
}
