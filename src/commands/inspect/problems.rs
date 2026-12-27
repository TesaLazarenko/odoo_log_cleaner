//! Types of warnings and errors: their repetitions look the same.

use crate::language::{Language, tr};

const LONGEST: usize = 120;
const TRACEBACK: &str = "Traceback (most recent call last)";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ProblemType {
    pub(super) logger: String,
    pub(super) text: String,
    pub(super) level: String,
}

/// Describes a problem without the parts that change from one repetition to another.
pub(super) fn signature(message: &[u8], language: Language) -> String {
    let text = String::from_utf8_lossy(message);
    let first = text.lines().next().unwrap_or_default().trim();
    if let Some(reason) = reason_of_bad_query(&text) {
        shortened(&reason)
    } else if text.contains(TRACEBACK) {
        let kind = shortened(exception(&text).unwrap_or(first));
        with_place(kind, &text, language)
    } else {
        shortened(first)
    }
}

fn shortened(text: &str) -> String {
    let text = without_sets(&without_paths(text));
    let end = text.char_indices().nth(LONGEST);
    let end = end.map_or(text.len(), |(at, _)| at);
    without_numbers(text.get(..end).unwrap_or_default())
}

/// Returns what `PostgreSQL` has answered, without the values that it quotes.
fn reason_of_bad_query(text: &str) -> Option<String> {
    if !text.starts_with("bad query") {
        return None;
    }
    let reason = text
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("ERROR: "))?;
    let quote = [": \"", " at or near \""]
        .into_iter()
        .filter_map(|mark| reason.find(mark).map(|at| at + mark.len() - 1))
        .min();
    Some(match quote.and_then(|at| reason.get(..at)) {
        Some(before) => format!("{before}…"),
        None => reason.trim().to_owned(),
    })
}

/// Adds the place of the exception; for one inside Odoo also the module that has led to it.
fn with_place(kind: String, text: &str, language: Language) -> String {
    let frames = || text.lines().rev().filter_map(Frame::read);
    let last = frames().find(|frame| !frame.is_in_library());
    let Some(last) = last.or_else(|| frames().next()) else {
        return kind;
    };
    let last_traceback = text.rsplit(TRACEBACK).next().unwrap_or_default();
    let mut callers = last_traceback.lines().rev().filter_map(Frame::read);
    let module = callers.find(Frame::is_in_module);
    if let (true, Some(module)) = (last.is_in_core(), module) {
        let (module, place) = (module.name(), last.name());
        return tr!(for language, "{kind} in {module}, raised in {place}", kind, module, place);
    }
    tr!(for language, "{kind} in {place}", kind, place = last.name())
}

/// Returns the name in the first line after the frames of the last traceback.
fn exception(text: &str) -> Option<&str> {
    let (_, last) = text.rsplit_once(TRACEBACK)?;
    let is_after_frames = |line: &&str| !line.is_empty() && !line.starts_with(char::is_whitespace);
    let name = last
        .lines()
        .skip(1)
        .find(is_after_frames)?
        .split(':')
        .next()?;
    let is_name = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_');
    name.bytes().all(is_name).then_some(name)
}

/// A line of a traceback that names a file and a function.
struct Frame<'a> {
    path: &'a str,
    function: &'a str,
}

impl<'a> Frame<'a> {
    fn read(line: &'a str) -> Option<Self> {
        let (path, rest) = line.trim().strip_prefix("File \"")?.split_once('"')?;
        let (_, function) = rest.split_once(", in ")?;
        Some(Self { path, function })
    }

    fn name(&self) -> String {
        let mut names: Vec<&str> = self.path.rsplit('/').take(3).collect();
        names.reverse();
        without_numbers(&format!("{} ({})", names.join("/"), self.function))
    }

    fn is_in_library(&self) -> bool {
        let is_cython = [".pyx", ".pxi"].iter().any(|end| self.path.ends_with(end));
        if is_cython {
            return true;
        }
        match self.path.rsplit_once("-packages/") {
            Some((_, inside)) => !inside.starts_with("odoo/"),
            None => self.path.contains("/lib/python"),
        }
    }

    /// Tells whether this is Odoo itself: `odoo/http.py`, `odoo/service/model.py` and all of
    /// `odoo/tools`, the only part with code in deeper folders.
    fn is_in_core(&self) -> bool {
        let Some((_, inside)) = self.path.rsplit_once("/odoo/") else {
            return false;
        };
        let is_near = !inside.starts_with("addons/") && inside.matches('/').count() < 2;
        is_near || inside.starts_with("tools/")
    }

    /// Tells whether this is a module, except the parts through which every request goes.
    fn is_in_module(&self) -> bool {
        let is_code = self.path.starts_with('/');
        let is_common =
            self.path.contains("/addons/base/") || self.path.ends_with("/models/ir_http.py");
        is_code && !is_common && !self.is_in_library() && !self.is_in_core()
    }
}

/// Leaves only the scheme and the host of every address.
fn without_paths(text: &str) -> String {
    const REQUESTS: &str = "with url: /";
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (before, address) = rest.split_at(at + 3);
        result.push_str(before);
        let is_end = |sign: char| sign.is_whitespace() || matches!(sign, '"' | '\'' | '<' | '>');
        let (address, after) = address.split_at(address.find(is_end).unwrap_or(address.len()));
        let host_end = address.find(['/', '?', '#']);
        let (host, path) = address.split_at(host_end.unwrap_or(address.len()));
        result.push_str(host.rsplit('@').next().unwrap_or_default());
        result.push_str(if path.is_empty() { "" } else { "/…" });
        rest = after;
    }
    result.push_str(rest);
    let Some(start) = result.find(REQUESTS).map(|at| at + REQUESTS.len()) else {
        return result;
    };
    let (before, path) = result.split_at(start);
    let after = path.find(char::is_whitespace).unwrap_or(path.len());
    format!("{before}…{}", path.get(after..).unwrap_or_default())
}

/// Replaces the braces with their content: the order of a set changes after every restart.
fn without_sets(text: &str) -> String {
    match (text.find('{'), text.rfind('}')) {
        (Some(start), Some(end)) if start < end => {
            let before = text.get(..start).unwrap_or_default();
            let after = text.get(end + 1..).unwrap_or_default();
            format!("{before}{{…}}{after}")
        }
        _ => text.to_owned(),
    }
}

/// Replaces the separate numbers, and those of three digits or more also after letters.
fn without_numbers(text: &str) -> String {
    let mut rest = text;
    let mut result = String::with_capacity(rest.len());
    while let Some(start) = rest.find(|sign: char| sign.is_ascii_digit()) {
        let (before, digits) = rest.split_at(start);
        result.push_str(before);
        let is_other = |sign: char| !sign.is_ascii_digit();
        let (number, after) = digits.split_at(digits.find(is_other).unwrap_or(digits.len()));
        let is_separate = !result.ends_with(char::is_alphanumeric);
        let is_replaced = is_separate || number.len() >= 3;
        result.push_str(if is_replaced { "N" } else { number });
        rest = after;
    }
    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(message: &str) -> String {
        signature(message.as_bytes(), Language::ENGLISH)
    }

    fn traceback(frames: &[&str]) -> String {
        let mut text = "Failed\nTraceback (most recent call last):\n".to_owned();
        for frame in frames {
            text.extend([
                "  File \"",
                frame,
                "
    some_code()
",
            ]);
        }
        text + "requests.exceptions.ConnectionError: no\n"
    }

    #[test]
    fn repeated_errors_have_one_signature() {
        let error = |number: u32| {
            format!(
                "Boom {number}\nTraceback (most recent call last):\n  File \"/a/b/sale/order.py\", \
                line {number}, in confirm\n    raise UserError(x)\nodoo.exceptions.UserError: No {number}\n"
            )
        };
        let expected = "odoo.exceptions.UserError in b/sale/order.py (confirm)";
        assert_eq!(found(&error(1)), expected);
        assert_eq!(found(&error(22)), expected);
        let short =
            "Traceback (most recent call last):\n  File \"/a/b.py\", line 1, in run\nKeyError: 1";
        assert_eq!(found(short), "KeyError in /a/b.py (run)");
    }

    #[test]
    fn an_exception_is_named_by_the_line_after_the_frames() {
        let frame =
            "Traceback (most recent call last):\n  File \"/a/b.py\", line 1, in run\n    x()\n";
        for (exception, kind) in [
            (
                "psycopg2.errors.UniqueViolation: duplicate key\nDETAIL:  Key (login)=(x) exists.",
                "psycopg2.errors.UniqueViolation",
            ),
            (
                "odoo.exceptions.ValidationError: No name\n\nModel: Contact\nField: Name (name)",
                "odoo.exceptions.ValidationError",
            ),
            (
                "socket.gaierror: [Errno -2] Name or service not known\nDetails here",
                "socket.gaierror",
            ),
            ("KeyboardInterrupt", "KeyboardInterrupt"),
            ("Some text without a name", "Failed"),
        ] {
            let expected = format!("{kind} in /a/b.py (run)");
            assert_eq!(found(&format!("Failed\n{frame}{exception}\n")), expected);
            let chained =
                format!("Failed\n{frame}KeyError: 1\n\nDuring this:\n\n{frame}{exception}");
            assert_eq!(found(&chained), expected);
        }
    }

    #[test]
    fn numbers_are_replaced() {
        for (text, expected) in [
            ("Order 15 failed for v25", "Order N failed for v25"),
            ("failed ORIGIN2 now", "failed ORIGIN2 now"),
            ("Order S00042 of oauth2", "Order SN of oauth2"),
            ("id 'http_routing.404'", "id 'http_routing.N'"),
        ] {
            assert_eq!(found(text), expected);
        }
        assert_eq!(found(&"é".repeat(200)), "é".repeat(LONGEST));
    }

    #[test]
    fn sets_and_addresses_are_shortened() {
        for (text, expected) in [
            ("ignoring args {'b', 'a'}", "ignoring args {…}"),
            ("ignoring args {'a', 'b'}", "ignoring args {…}"),
            (
                "401 for url: http://mock:8080/hooks/T9CQ/BDLP?token=x yes",
                "N for url: http://mock:N/… yes",
            ),
            (
                "see https://user:x@host and http://b.c",
                "see https://host and http://b.c",
            ),
            (
                "Max retries exceeded with url: /hooks/T9CQ (Caused by x)",
                "Max retries exceeded with url: /… (Caused by x)",
            ),
        ] {
            assert_eq!(found(text), expected);
        }
    }

    #[test]
    fn a_bad_query_is_known_by_its_reason() {
        for (reason, expected) in [
            (
                "\nERROR: duplicate key value violates unique constraint \"a_name\"\nDETAIL:  Key (a)=(x)",
                "duplicate key value violates unique constraint \"a_name\"",
            ),
            (
                "\nERROR: invalid input syntax for type integer: \"Anna\"\nLINE 1: x",
                "invalid input syntax for type integer: …",
            ),
            (
                "\nERROR: syntax error at or near \"Anna\"",
                "syntax error at or near …",
            ),
            ("", "bad query: SELECT N"),
        ] {
            assert_eq!(found(&format!("bad query: SELECT 1{reason}")), expected);
        }
    }

    #[test]
    fn the_place_is_outside_the_libraries() {
        let own = "/opt/custom/shop/models/a.py\", line 5, in send";
        for (frames, expected) in [
            (
                [
                    own,
                    "/usr/lib/python3/dist-packages/requests/adapters.py\", line 9, in send",
                ],
                "shop/models/a.py (send)",
            ),
            (
                [
                    own,
                    "/usr/lib/python3/dist-packages/odoo/http.py\", line 9, in route",
                ],
                "shop/models/a.py (send), raised in dist-packages/odoo/http.py (route)",
            ),
            (
                [
                    "/opt/odoo/odoo/addons/base/models/ir_cron.py\", line 9, in _run",
                    "/opt/odoo/odoo/service/model.py\", line 9, in retrying",
                ],
                "odoo/service/model.py (retrying)",
            ),
            (
                [
                    "/opt/odoo/own/shop/models/a.py\", line 9, in send",
                    "/opt/odoo/odoo/sql_db.py\", line 9, in execute",
                ],
                "shop/models/a.py (send), raised in odoo/odoo/sql_db.py (execute)",
            ),
            (
                [
                    "/opt/odoo/addons/website/models/ir_http.py\", line 9, in _dispatch",
                    "/opt/odoo/odoo/http.py\", line 9, in route_wrapper",
                ],
                "odoo/odoo/http.py (route_wrapper)",
            ),
            (
                [
                    "<decorator-gen-12>\", line 9, in borrow",
                    "/opt/odoo/odoo/sql_db.py\", line 9, in borrow",
                ],
                "odoo/odoo/sql_db.py (borrow)",
            ),
            (
                [
                    own,
                    "/opt/odoo/odoo/tools/safe_eval/evaluation.py\", line 9, in safe_eval",
                ],
                "shop/models/a.py (send), raised in tools/safe_eval/evaluation.py (safe_eval)",
            ),
            (
                [
                    "/opt/odoo/odoo/tools/safe_eval/evaluation.py\", line 9, in safe_eval",
                    "/opt/odoo/odoo/orm/models.py\", line 9, in write",
                ],
                "odoo/orm/models.py (write)",
            ),
            (
                [
                    own,
                    "/venv/lib/python3.12/site-packages/odoo/addons/a/b.py\", line 9, in run",
                ],
                "addons/a/b.py (run)",
            ),
            (
                [
                    own,
                    "/usr/lib/python3.12/json/decoder.py\", line 9, in decode",
                ],
                "shop/models/a.py (send)",
            ),
            (
                [own, "src/lxml/parser.pxi\", line 9, in lxml.etree._parse"],
                "shop/models/a.py (send)",
            ),
            ([own, "<string>\", line 1"], "shop/models/a.py (send)"),
            (
                [
                    "/usr/lib/python3.12/a.py\", line 1, in x",
                    "/usr/lib/python3.12/json/b.py\", line 1, in y",
                ],
                "python3.N/json/b.py (y)",
            ),
        ] {
            let expected = format!("requests.exceptions.ConnectionError in {expected}");
            assert_eq!(found(&traceback(&frames)), expected);
        }
    }

    #[test]
    fn the_module_is_from_the_last_traceback() {
        let earlier = traceback(&["/opt/custom/shop/models/a.py\", line 5, in send"]);
        let last = traceback(&["/opt/odoo/odoo/sql_db.py\", line 9, in borrow"]);
        assert_eq!(
            found(&(earlier + &last)),
            "requests.exceptions.ConnectionError in odoo/odoo/sql_db.py (borrow)"
        );
    }
}
