//! Lines of the access log.

use memchr::memmem;

use crate::bytes::Bytes;

/// One request.
#[derive(Debug, PartialEq)]
pub(crate) struct Request {
    /// `GET`, `POST` and so on.
    pub(crate) method: String,
    /// Path without parameters; numbers and masks are replaced with `{…}`.
    pub(crate) route: String,
    /// Status code.
    pub(crate) status: String,
    /// Duration in seconds, if the line has it.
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
        let numbers: Vec<&str> = rest.split_ascii_whitespace().collect();
        let status = (*numbers.first()?).to_owned();
        // Status, size, number of queries, time of the queries, remaining time.
        let time = |index: usize| numbers.get(index)?.parse::<f64>().ok();
        let seconds = time(3).zip(time(4)).map(|(queries, rest)| queries + rest);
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

/// Numbers, masks and hashes of assets differ from request to request.
fn is_variable(part: &str) -> bool {
    let bytes = part.as_bytes();
    let is_hash = part.len() >= 7 && bytes.iter().all(u8::is_ascii_hexdigit);
    let has_digits = bytes.iter().any(u8::is_ascii_digit);
    part.contains('[')
        || (is_hash && has_digits)
        || (!part.is_empty() && bytes.iter().all(u8::is_ascii_digit))
        // `product-name-42` of website pages.
        || part.rsplit_once('-').is_some_and(|(_, end)| !end.is_empty() && end.bytes().all(|byte| byte.is_ascii_digit()))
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
        assert!(request.seconds.is_some());
    }

    #[test]
    fn other_messages_are_not_requests() {
        assert_eq!(Request::parse(b"Loading module sale (95/389)"), None);
    }
}
