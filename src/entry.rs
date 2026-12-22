//! The parts of a record and what the record is about.

use std::borrow::Cow;

use memchr::memmem;
use serde_json::Value;

use crate::access::Request;
use crate::bytes::Bytes;
use crate::record::{Format, Header, Layout};
use crate::time::stamp_of_seconds;
use crate::view::without_prefixes;

/// A record split into fields.
pub(crate) struct Entry<'a> {
    /// Date and time, as in a text log.
    pub(crate) stamp: Cow<'a, str>,
    /// Process number.
    pub(crate) pid: Cow<'a, str>,
    /// Level: `INFO`, `ERROR` and so on.
    pub(crate) level: Cow<'a, str>,
    /// Database name or `?`.
    pub(crate) database: Cow<'a, str>,
    /// Logger name.
    pub(crate) logger: Cow<'a, str>,
    /// The message with the traceback, without the prefixes of the lines.
    pub(crate) message: Cow<'a, [u8]>,
}

impl<'a> Entry<'a> {
    /// Reads a record; returns `None` if it has no fields.
    pub(crate) fn read(record: &'a [u8], layout: Layout) -> Option<Self> {
        let record = record.tail(layout.prefix.length(record));
        if layout.format == Format::Json {
            return Self::read_json(&without_prefixes(record, layout.prefix));
        }
        let header = Header::parse(record)?;
        Some(Self {
            stamp: String::from_utf8_lossy(header.stamp),
            pid: String::from_utf8_lossy(header.pid),
            level: String::from_utf8_lossy(header.level),
            database: String::from_utf8_lossy(header.database),
            logger: String::from_utf8_lossy(header.logger),
            message: without_prefixes(record.tail(header.body), layout.prefix),
        })
    }

    fn read_json(record: &[u8]) -> Option<Self> {
        let value = serde_json::from_slice::<Value>(record).ok()?;
        let text = |name: &str| match value.get(name) {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Number(number)) => number.to_string(),
            _ => String::new(),
        };
        let mut message = text("message");
        for name in ["exc_info", "exc_text"] {
            let trace = text(name);
            if !trace.is_empty() {
                message.push('\n');
                message.push_str(&trace);
            }
        }
        let created = value.get("created").and_then(Value::as_f64)?;
        Some(Self {
            stamp: stamp_of_seconds(created).into(),
            pid: text("process").into(),
            level: text("levelname").into(),
            database: text("dbname").into(),
            logger: text("name").into(),
            message: message.into_bytes().into(),
        })
    }

    /// Returns the request if this is a line of the access log.
    pub(crate) fn request(&self) -> Option<Request> {
        // With the debug level Odoo 20 writes every request three times.
        let is_repeated = self.message.starts_with(b"[RE");
        (!is_repeated).then(|| Request::parse(&self.message))?
    }
}

/// What a record is about; one record may have several topics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Topic {
    /// Lines of the access log.
    Http,
    /// Queries.
    Sql,
    /// Calls of methods.
    Rpc,
    /// Letters, incoming and outgoing.
    Mail,
    /// Payment providers.
    Payment,
    /// Authorisation in other services.
    Oauth,
    /// Notifications from other services and to them.
    Webhook,
    /// Scheduled actions.
    Cron,
    /// Successful and failed logins.
    Login,
    /// Errors with a traceback.
    Traceback,
}

impl Topic {
    /// All topics.
    pub(crate) const ALL: [Self; 10] = [
        Self::Http,
        Self::Sql,
        Self::Rpc,
        Self::Mail,
        Self::Payment,
        Self::Oauth,
        Self::Webhook,
        Self::Cron,
        Self::Login,
        Self::Traceback,
    ];

    /// Name for reports.
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Sql => "SQL",
            Self::Rpc => "RPC",
            Self::Mail => "пошта",
            Self::Payment => "платежі",
            Self::Oauth => "OAuth",
            Self::Webhook => "вебхуки",
            Self::Cron => "cron",
            Self::Login => "входи",
            Self::Traceback => "traceback",
        }
    }

    /// Tells whether the record is about this topic.
    pub(crate) fn matches(self, entry: &Entry<'_>) -> bool {
        let has = |parts: &[&str]| parts.iter().any(|part| entry.logger.contains(part));
        let mentions = |text: &str| memmem::find(&entry.message, text.as_bytes()).is_some();
        match self {
            Self::Http => entry.request().is_some(),
            Self::Sql => has(&["odoo.sql_db"]),
            Self::Rpc => has(&["odoo.api", "rpc", "service.model"]),
            Self::Mail => has(&["mail"]),
            Self::Payment => has(&["payment"]),
            Self::Oauth => has(&["oauth", "google", "microsoft"]),
            Self::Webhook => mentions("/webhook") || mentions("/web/hook/") || mentions("Webhook"),
            Self::Cron => has(&["ir_cron", "WorkerCron"]),
            Self::Login => entry.message.starts_with(b"Login "),
            Self::Traceback => mentions("Traceback (most recent call last)"),
        }
    }
}
