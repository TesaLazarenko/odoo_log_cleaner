//! Choosing records by their fields and text.

use clap::{Args, ValueEnum};
use jiff::tz::TimeZone;
use regex::bytes::Regex;

use crate::error::{Error, Result};
use crate::language::{pick, tr};
use crate::log::entry::{Entry, Topic};
use crate::log::time::{self, Rounding};

#[derive(Debug, Default, Args)]
#[command(next_help_heading = pick("Відбір записів", "Selection of records"))]
pub(crate) struct FilterOptions {
    #[arg(
        long,
        value_name = pick("ЧАС", "TIME"),
        help = pick(
            "Від цього часу: \"2026-12-22 16:05\", \"16:05\" сьогодні або 15m, 2h, 3d тому; без \
            --tz – в UTC",
            "From this time: \"2026-12-22 16:05\", \"16:05\" today, or 15m, 2h, 3d ago; in UTC \
            without --tz"
        )
    )]
    since: Option<String>,
    #[arg(
        long,
        value_name = pick("ЧАС", "TIME"),
        help = pick(
            "До цього часу включно; \"2026-12-22\" – до кінця дня",
            "Until this time inclusive; \"2026-12-22\" means until the end of the day"
        )
    )]
    until: Option<String>,
    #[arg(
        long,
        value_name = pick("ЗОНА", "ZONE"),
        help = pick(
            "Часова зона для --since і --until, наприклад Europe/Kyiv; типово UTC або tz з \
            olc.toml",
            "Time zone for --since and --until, such as Europe/Kyiv; by default UTC or tz from \
            olc.toml"
        )
    )]
    tz: Option<String>,
    #[arg(
        long,
        value_enum,
        value_name = pick("РІВЕНЬ", "LEVEL"),
        ignore_case = true,
        help = pick("Цей рівень і серйозніші", "This level and more serious ones")
    )]
    level: Option<Level>,
    #[arg(
        long,
        value_name = pick("БАЗА", "DATABASE"),
        value_delimiter = ',',
        help = pick(
            "Лише ці бази, через кому",
            "Only these databases, separated by commas"
        )
    )]
    db: Vec<String>,
    #[arg(
        long,
        value_name = pick("ЛОГЕР", "LOGGER"),
        value_delimiter = ',',
        help = pick(
            "Лише ці логери та їхні частини, через кому: odoo.addons.sale",
            "Only these loggers and their parts, separated by commas: odoo.addons.sale"
        )
    )]
    logger: Vec<String>,
    #[arg(
        long,
        value_name = "PID",
        value_delimiter = ',',
        help = pick(
            "Лише ці процеси, через кому",
            "Only these processes, separated by commas"
        )
    )]
    pid: Vec<String>,
    #[arg(
        long,
        value_name = pick("ВИРАЗ", "EXPRESSION"),
        help = pick(
            "Лише записи, у замаскованому тексті яких є збіг із цим регулярним виразом",
            "Only records whose masked text matches this regular expression"
        )
    )]
    grep: Option<String>,
    #[arg(
        long,
        value_enum,
        value_name = pick("ТЕМА", "TOPIC"),
        value_delimiter = ',',
        help = pick(
            "Лише записи про це, через кому",
            "Only records about this, separated by commas"
        )
    )]
    only: Vec<TopicName>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum Level {
    Debug,
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TopicName {
    #[value(help = pick("HTTP-запити", "HTTP requests"))]
    Http,
    #[value(help = pick("SQL", "SQL"))]
    Sql,
    #[value(help = pick("Виклики методів", "Calls of methods"))]
    Rpc,
    #[value(help = pick("Пошта", "Mail"))]
    Mail,
    #[value(help = pick("Платежі", "Payments"))]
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

#[derive(Debug, Default)]
pub(crate) struct Filter {
    pub(crate) since: Option<String>,
    pub(crate) until: Option<String>,
    level: Option<Level>,
    databases: Vec<String>,
    loggers: Vec<String>,
    pids: Vec<String>,
    grep: Option<Regex>,
    topics: Vec<Topic>,
}

impl Filter {
    pub(crate) fn new(options: &FilterOptions, zone: Option<&TimeZone>) -> Result<Self> {
        if options.tz.is_some() && options.since.is_none() && options.until.is_none() {
            let text = pick(
                "--tz пояснює час у --since і --until, а їх не вказано",
                "--tz explains the time in --since and --until, but they are not given",
            );
            return Err(Error::Invalid(text.to_owned()));
        }
        let zone = match &options.tz {
            Some(name) => time::zone(name)?,
            None => zone.cloned().unwrap_or(TimeZone::UTC),
        };
        let now = time::now();
        let moment = |text: &Option<String>, rounding| {
            let Some(text) = text else {
                return Ok(None);
            };
            let found = time::moment(text, now, &zone, rounding);
            found.map(Some).ok_or_else(|| {
                Error::Invalid(tr!(
                    "незрозумілий час \"{text}\"; приклади: \"2026-12-22 16:05\", 16:05, \
                        15m, 2h, 3d",
                    "unclear time \"{text}\"; examples: \"2026-12-22 16:05\", 16:05, 15m, \
                        2h, 3d"
                ))
            })
        };
        let grep = options.grep.as_deref().map(Regex::new).transpose();
        Ok(Self {
            since: moment(&options.since, Rounding::Down)?,
            until: moment(&options.until, Rounding::Up)?,
            level: options.level,
            databases: options.db.clone(),
            loggers: options.logger.clone(),
            pids: options.pid.clone(),
            grep: grep.map_err(|error| Error::Invalid(error.to_string()))?,
            topics: options.only.iter().map(|&name| name.into()).collect(),
        })
    }

    pub(crate) fn period(&self) -> Option<String> {
        match (&self.since, &self.until) {
            (None, None) => None,
            (Some(since), None) => Some(tr!("від {since}", "from {since}")),
            (None, Some(until)) => Some(tr!("до {until}", "until {until}")),
            (Some(since), Some(until)) => Some(format!("{since} – {until}")),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.needs_text() && !self.needs_fields()
    }

    pub(crate) fn has_time(&self) -> bool {
        self.since.is_some() || self.until.is_some()
    }

    pub(crate) fn needs_fields(&self) -> bool {
        self.has_time()
            || self.level.is_some()
            || !self.databases.is_empty()
            || !self.loggers.is_empty()
            || !self.pids.is_empty()
            || !self.topics.is_empty()
    }

    pub(crate) fn accepts(&self, entry: &Entry<'_>) -> bool {
        let is_listed = |list: &[String], value: &str| {
            list.is_empty() || list.iter().any(|listed| listed == value)
        };
        is_after(&entry.stamp, self.since.as_deref())
            && is_before(&entry.stamp, self.until.as_deref())
            && self.level.is_none_or(|least| level(&entry.level) >= least)
            && is_listed(&self.databases, &entry.database)
            && is_listed(&self.pids, &entry.pid)
            && self.is_chosen_logger(&entry.logger)
            && (self.topics.is_empty() || self.topics.iter().any(|topic| topic.matches(entry)))
    }

    fn is_chosen_logger(&self, logger: &str) -> bool {
        let is_inside = |name: &String| {
            let rest = logger.strip_prefix(name.as_str());
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        };
        self.loggers.is_empty() || self.loggers.iter().any(is_inside)
    }

    pub(crate) fn matches_text(&self, masked: &[u8]) -> bool {
        self.grep
            .as_ref()
            .is_none_or(|pattern| pattern.is_match(masked))
    }

    pub(crate) fn needs_text(&self) -> bool {
        self.grep.is_some()
    }
}

pub(crate) fn is_after(stamp: &str, since: Option<&str>) -> bool {
    since.is_none_or(|since| stamp >= since)
}

pub(crate) fn is_before(stamp: &str, until: Option<&str>) -> bool {
    until.is_none_or(|until| stamp <= until)
}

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
    use crate::log::record::Layout;

    const RECORD: &str = "2026-12-22 16:26:04,108 34 WARNING odoo18 odoo.addons.sale.models.x: Hi";

    fn accepts(change: impl FnOnce(&mut FilterOptions)) -> bool {
        let mut options = FilterOptions::default();
        change(&mut options);
        let filter = Filter::new(&options, None).unwrap();
        let record = RECORD.as_bytes();
        let entry = Entry::read(record, Layout::detect(record)).unwrap();
        filter.accepts(&entry)
    }

    #[test]
    fn own_levels_of_odoo_are_as_important_as_info() {
        assert_eq!(level("RUNBOT"), Level::Info);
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
