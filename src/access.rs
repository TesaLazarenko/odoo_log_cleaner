//! Lines of the access log.

use memchr::memmem;

use crate::bytes::Bytes;

#[derive(Debug, PartialEq)]
pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) route: String,
    pub(crate) status: String,
    pub(crate) seconds: Option<f64>,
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
        let status = columns.next()?.to_owned();
        let (_size, _query_count) = (columns.next(), columns.next());
        let mut next_seconds = || columns.next()?.parse::<f64>().ok();
        let (in_queries, in_python) = (next_seconds(), next_seconds());
        let seconds = in_queries
            .zip(in_python)
            .map(|(queries, python)| queries + python);
        Some(Self {
            method: method.to_owned(),
            route: route(target),
            status,
            seconds,
        })
    }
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
    let mut route = String::with_capacity(path.len());
    for (index, part) in path.split('/').enumerate() {
        if index > 0 {
            route.push('/');
        }
        route.push_str(if is_variable(part) { "{…}" } else { part });
    }
    route
}

fn is_variable(part: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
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

    #[test]
    fn requests_of_all_versions_are_parsed() {
        let old = b"[IP] - - [22/Dec/2026 16:26:12] \"GET /my/orders/11?a=[TOKEN] HTTP/1.1\" \
            200 - 96 0.049 0.223";
        let new = b"[IP] S/[SESSION] - [22/Dec/2026 16:05:44] \"GET /my/orders/11 HTTP/1.1\" \
            200 28063 138 0.049 0.223 rw";
        for line in [&old[..], &new[..]] {
            let request = Request::parse(line).unwrap();
            assert_eq!(
                (request.method.as_str(), request.route.as_str()),
                ("GET", "/my/orders/{…}")
            );
            assert_eq!(request.status, "200");
            assert!((request.seconds.unwrap() - 0.272).abs() < 1e-9);
        }
    }

    #[test]
    fn colours_are_dropped() {
        let line = b"x - - [d] \"\x1b[33mGET /a HTTP/1.1\x1b[0m\" 404 - 2 \x1b[1;32m0.1\x1b[0m 0.2";
        let request = Request::parse(line).unwrap();
        assert_eq!(
            (request.route.as_str(), request.status.as_str()),
            ("/a", "404")
        );
        assert!((request.seconds.unwrap() - 0.3).abs() < 1e-9);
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
        ] {
            assert_eq!(route(path), expected);
        }
    }

    #[test]
    fn other_messages_are_not_requests() {
        assert_eq!(Request::parse(b"Loading module sale (95/389)"), None);
    }
}
