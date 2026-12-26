//! The parts of a record and what the record is about.

use std::borrow::Cow;

use memchr::memmem;
use serde_json::Value;

use crate::bytes::Bytes;
use crate::language::{Language, tr};
use crate::log::access::Request;
use crate::log::json;
use crate::log::record::{Format, Header, Layout};
use crate::log::time::stamp_of_seconds;
use crate::masking::view::{without_json_escapes, without_prefixes};

pub(crate) struct Entry<'a> {
    pub(crate) stamp: Cow<'a, str>,
    pub(crate) pid: Cow<'a, str>,
    pub(crate) level: Cow<'a, str>,
    pub(crate) database: Cow<'a, str>,
    pub(crate) logger: Cow<'a, str>,
    pub(crate) message: Cow<'a, [u8]>,
}

impl<'a> Entry<'a> {
    pub(crate) fn read(record: &'a [u8], layout: Layout) -> Option<Self> {
        let lines = layout.prefix.lines_of(record);
        let record = record.tail(layout.prefix.length(record));
        if layout.format == Format::Json {
            return Self::read_json(&without_prefixes(record, lines));
        }
        let header = Header::parse(record)?;
        Some(Self {
            stamp: String::from_utf8_lossy(header.stamp),
            pid: String::from_utf8_lossy(header.pid),
            level: String::from_utf8_lossy(header.level),
            database: String::from_utf8_lossy(header.database),
            logger: String::from_utf8_lossy(header.logger),
            message: without_prefixes(record.tail(header.message_start), lines),
        })
    }

    fn read_json(record: &[u8]) -> Option<Self> {
        let value = serde_json::from_slice::<Value>(record)
            .ok()
            .or_else(|| damaged_fields(record))?;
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

    pub(crate) fn request(&self) -> Option<Request> {
        let repetitions: [&[u8]; 3] = [b"[REQ] ", b"[RES] ", b"[100] "];
        let is_repeated = repetitions
            .iter()
            .any(|mark| self.message.starts_with(mark));
        if is_repeated {
            return None;
        }
        Request::parse(&self.message)
    }
}

/// Reads the fields of a record with `NaN` or broken UTF-8, except the nested ones.
fn damaged_fields(record: &[u8]) -> Option<Value> {
    let values = json::contents(record, |_| None)?.values;
    let decoded = |raw: &[u8]| String::from_utf8_lossy(&without_json_escapes(raw)).into_owned();
    let fields = values.iter().filter(|value| value.is_top_level);
    let fields = fields.map(|value| {
        let raw = record.cut(value.content.start, value.content.end);
        let content = if value.is_quoted {
            Value::String(decoded(raw))
        } else {
            serde_json::from_slice(raw).unwrap_or(Value::Null)
        };
        (
            decoded(record.cut(value.name.start, value.name.end)),
            content,
        )
    });
    Some(Value::Object(fields.collect()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Topic {
    Http,
    Sql,
    Rpc,
    Mail,
    Payment,
    Oauth,
    Webhook,
    Cron,
    Login,
    Traceback,
}

impl Topic {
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

    pub(crate) fn title(self, language: Language) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Sql => "SQL",
            Self::Rpc => "RPC",
            Self::Mail => tr!(for language, "mail"),
            Self::Payment => tr!(for language, "payments"),
            Self::Oauth => "OAuth",
            Self::Webhook => tr!(for language, "webhooks"),
            Self::Cron => "cron",
            Self::Login => tr!(for language, "logins"),
            Self::Traceback => "traceback",
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    fn entry<'a>(logger: &'a str, message: &'a str) -> Entry<'a> {
        Entry {
            stamp: "".into(),
            pid: "".into(),
            level: "".into(),
            database: "".into(),
            logger: logger.into(),
            message: message.as_bytes().into(),
        }
    }

    const REQUEST: &str = "[IP] - - [22/Dec/2026 16:05:04] \"GET /web HTTP/1.1\" 200 - 1 0.1 0.2";

    #[test]
    fn a_request_written_several_times_is_counted_once() {
        let messages = [
            format!("[100] {REQUEST}"),
            format!("[REQ] {REQUEST}"),
            format!("[RES] {REQUEST}"),
            REQUEST.to_owned(),
        ];
        let is_counted = |message: &String| entry("odoo.http.server", message).request().is_some();
        assert_eq!(
            messages.each_ref().map(is_counted),
            [false, false, false, true]
        );
    }

    #[test]
    fn the_traceback_of_a_json_record_is_part_of_its_message() {
        let record = br#"{"created": 1797955502.1, "levelname": "ERROR", "message": "Failed",
            "exc_info": "Traceback", "exc_text": "KeyError"}"#;
        let layout = Layout::detect(&record.map(|byte| if byte == b'\n' { b' ' } else { byte }));
        let entry = Entry::read(record, layout).unwrap();
        assert_eq!(entry.message.as_ref(), b"Failed\nTraceback\nKeyError");
    }

    #[test]
    fn damaged_json_records_have_their_fields() {
        let layout = Layout {
            format: Format::Json,
            prefix: crate::log::prefix::Prefix::None,
        };
        for damage in [&b"NaN"[..], b"\"\xff\""] {
            let record = [
                &br#"{"created": 1797955502.1, "levelname": "ERROR", "process": 27, "exc_text": null,
                "extra": {"message": "no"}, "message": "a\n%40", "rate": "#[..],
                damage,
                b"}",
            ]
            .concat();
            let entry = Entry::read(&record, layout).unwrap();
            assert_eq!((&*entry.level, &*entry.pid), ("ERROR", "27"));
            assert_eq!(entry.message.as_ref(), b"a\n%40");
        }
    }

    #[test]
    fn topics_are_recognised() {
        for (topic, logger, message) in [
            (Topic::Http, "werkzeug", REQUEST),
            (Topic::Sql, "odoo.sql_db", "bad query"),
            (Topic::Rpc, "odoo.api", "call res.users().read()"),
            (Topic::Mail, "odoo.addons.mail.models.x", "sent"),
            (Topic::Payment, "odoo.addons.payment_stripe", "paid"),
            (Topic::Oauth, "odoo.addons.auth_oauth", "token"),
            (Topic::Webhook, "odoo.x", "POST /web/hook/1"),
            (Topic::Cron, "odoo.addons.base.models.ir_cron", "Job done"),
            (Topic::Login, "odoo.x", "Login failed for db:x"),
            (
                Topic::Traceback,
                "odoo.http",
                "Failed\nTraceback (most recent call last):",
            ),
        ] {
            assert!(topic.matches(&entry(logger, message)), "{topic:?}");
            assert!(!topic.matches(&entry("odoo.x", "text")), "{topic:?}");
        }
    }
}
