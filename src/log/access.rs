//! Lines of the access log.

use memchr::memmem;

use crate::bytes::Bytes;

/// Parts of the paths after which Odoo puts the name of a record or of a file.
const FILES: [&str; 5] = [
    "/web/image/",
    "/website/image/",
    "/web/content/",
    "/web/assets/",
    "/report/barcode/",
];

/// The time of a request in milliseconds, the precision of the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Spent {
    pub(crate) sql: u32,
    pub(crate) python: u32,
    pub(crate) queries: u32,
}

impl Spent {
    pub(crate) fn total(self) -> u32 {
        self.sql.saturating_add(self.python)
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct Request {
    /// The method and the path without its variable parts.
    pub(crate) endpoint: String,
    pub(crate) status: String,
    pub(crate) spent: Option<Spent>,
}

impl Request {
    /// Parses `ip - - [date] "GET /path HTTP/1.1" 200 - 96 0.049 0.223`, with terminal colours
    /// or without, and the similar lines of Odoo 20.
    pub(crate) fn parse(message: &[u8]) -> Option<Self> {
        let start = memmem::find(message, b"] \"")? + 3;
        let length = memmem::rfind(message.tail(start), b"\" ")?;
        let line = without_colours(message.cut(start, start + length));
        let rest = without_colours(message.tail(start + length + 2));
        let mut words = line.split(' ');
        let (method, target) = (words.next()?, words.next()?);
        if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_uppercase()) {
            return None;
        }
        let mut columns = rest.split_ascii_whitespace();
        Some(Self {
            endpoint: format!("{method} {}", route(target)),
            status: columns.next()?.to_owned(),
            spent: spent(columns.skip(1)),
        })
    }

    /// Tells whether this is an open connection of WebSocket, whose time is that of the tab.
    pub(crate) fn is_connection(&self) -> bool {
        self.status == "101"
    }
}

fn spent<'a>(mut columns: impl Iterator<Item = &'a str>) -> Option<Spent> {
    let queries = columns.next()?.parse().ok()?;
    let mut next = || milliseconds(columns.next()?);
    let (sql, python) = (next()?, next()?);
    Some(Spent {
        sql,
        python,
        queries,
    })
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the conversion of a float keeps it within the limits of the type"
)]
fn milliseconds(text: &str) -> Option<u32> {
    let seconds: f64 = text.parse().ok()?;
    seconds
        .is_finite()
        .then(|| (seconds * 1000.0).round() as u32)
}

fn without_colours(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let mut parts = text.split('\u{1b}');
    let mut clean = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        clean.push_str(part.split_once('m').map_or("", |pair| pair.1));
    }
    clean
}

fn route(target: &str) -> String {
    let path = target.split(['?', '#']).next().unwrap_or_default();
    let (path, is_file) = match files(path) {
        Some(folder) => (folder, true),
        None => (path, false),
    };
    let mut route = String::with_capacity(path.len());
    let mut previous = "";
    for (index, part) in path.split('/').enumerate() {
        if index > 0 {
            route.push('/');
        }
        let is_version = index == 2 && ["xmlrpc", "json"].contains(&previous) && is_number(part);
        let is_kept = is_version || !is_variable(part);
        route.push_str(if is_kept { part } else { "{…}" });
        previous = part;
    }
    if is_file {
        route.push_str("{…}");
    }
    if let Some((_, call)) = target.split_once('#') {
        add_call(&mut route, call);
    }
    route
}

/// Returns the beginning of a path to a file, up to the name of the file.
fn files(path: &str) -> Option<&str> {
    let end_of = |folder: &str| path.find(folder).map(|at| at + folder.len());
    let is_static = path.split('/').nth(2) == Some("static");
    let of_module = is_static.then(|| end_of("/static/")).flatten();
    let end = of_module.or_else(|| FILES.into_iter().find_map(end_of))?;
    path.get(..end)
}

/// Adds `#model.method` of Odoo 19 and 20, unless the path ends with the same.
fn add_call(route: &mut String, call: &str) {
    let is_name = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.');
    let Some((model, method)) = call.rsplit_once('.') else {
        return;
    };
    if call.bytes().all(is_name) && !route.ends_with(&format!("/{model}/{method}")) {
        route.push('#');
        route.push_str(call);
    }
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_variable(part: &str) -> bool {
    let is_hash = part.len() >= 7
        && part.bytes().all(|byte| byte.is_ascii_hexdigit())
        && part.bytes().any(|byte| byte.is_ascii_digit());
    let has_mask = part.contains('[');
    let is_slug = part.rsplit_once('-').is_some_and(|(_, id)| is_number(id));
    has_mask || is_number(part) || is_hash || is_slug
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Request {
        Request::parse(line.as_bytes()).unwrap()
    }

    fn numbers(line: &str) -> Option<(u32, u32, u32)> {
        let spent = parsed(line).spent?;
        Some((spent.queries, spent.sql, spent.python))
    }

    #[test]
    fn requests_of_all_versions_are_parsed() {
        for (line, endpoint, expected) in [
            (
                "[IP] - - [22/Dec/2026 16:26:12] \"GET /my/orders/11?a=[TOKEN] HTTP/1.1\" 200 - 96 \
                0.049 0.766",
                "GET /my/orders/{…}",
                (96, 49, 766),
            ),
            (
                "[IP] - - [d] \"POST /web/dataset/call_kw/res.users/read HTTP/1.1\" 200 - 6 0.007 \
                0.017 ro->rw",
                "POST /web/dataset/call_kw/res.users/read",
                (6, 7, 17),
            ),
            (
                "[IP] - - [d] \"POST /web/dataset/call_kw#sms.sms.send HTTP/1.1\" 200 - 6 0.007 0.017",
                "POST /web/dataset/call_kw#sms.sms.send",
                (6, 7, 17),
            ),
            (
                "[IP] S/[SESSION] - [d] \"GET /my/orders/11 HTTP/1.1\" 200 stream 0 0.0 0.14 rw",
                "GET /my/orders/{…}",
                (0, 0, 140),
            ),
        ] {
            let request = parsed(line);
            assert_eq!((&*request.endpoint, &*request.status), (endpoint, "200"));
            assert_eq!(numbers(line), Some(expected));
        }
    }

    #[test]
    fn requests_may_have_no_time() {
        for line in [
            "[IP] - - [d] \"GET /web/login HTTP/1.1\" 200 - - - -",
            "[IP] - - [d] \"POST /longpolling/poll HTTP/1.1\" 200 1234 50.012345",
            "[IP] - - [d] \"GET /web HTTP/1.1\" 200",
        ] {
            assert_eq!(numbers(line), None, "{line}");
        }
    }

    #[test]
    fn a_connection_is_not_a_request() {
        let line = "[IP] - - [d] \"GET /websocket HTTP/1.1\" 101 - 5 0.010 3599.806";
        assert!(parsed(line).is_connection());
    }

    #[test]
    fn colours_are_dropped() {
        let line = "x - - [d] \"\x1b[33mGET /a HTTP/1.1\x1b[0m\" 404 - 2 \x1b[1;32m0.1\x1b[0m 0.2";
        let request = parsed(line);
        assert_eq!((&*request.endpoint, &*request.status), ("GET /a", "404"));
        assert_eq!(numbers(line), Some((2, 100, 200)));
    }

    #[test]
    fn variable_parts_of_a_path_are_replaced() {
        for (path, expected) in [
            ("/my/orders/11?a=1", "/my/orders/{…}"),
            ("/web/content/[TOKEN]", "/web/content/{…}"),
            ("/a/9c1f03a", "/a/{…}"),
            ("/shop/desk-lamp-42", "/shop/{…}"),
            ("/a/deadbeef", "/a/deadbeef"),
            ("/a/9c1f03", "/a/9c1f03"),
            ("/shop/desk-lamp", "/shop/desk-lamp"),
            (
                "/web/dataset/call_kw/res.users/create#res.users.create",
                "/web/dataset/call_kw/res.users/create",
            ),
            ("/jsonrpc?a=1#res.partner.read", "/jsonrpc#res.partner.read"),
            ("/web/login#[TOKEN].x", "/web/login"),
            ("/xmlrpc/2/common", "/xmlrpc/2/common"),
            (
                "/json/2/res.partner/search_read",
                "/json/2/res.partner/search_read",
            ),
            (
                "/web/image/res.partner/7/avatar_128/Some%20Client",
                "/web/image/{…}",
            ),
            ("/web/image?model=x&id=7", "/web/image"),
            ("/report/barcode/QR/Some%20Client", "/report/barcode/{…}"),
            ("/web/static/src/a.js", "/web/static/{…}"),
        ] {
            assert_eq!(route(path), expected);
        }
    }

    #[test]
    fn other_messages_are_not_requests() {
        assert_eq!(Request::parse(b"Loading module sale (95/389)"), None);
    }
}
