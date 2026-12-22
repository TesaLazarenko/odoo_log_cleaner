//! Values of named fields.

use std::ops::Range;

use memchr::memmem;

use super::keys::Field;
use super::shapes::{is_email, scheme_length};
use super::values::{self, Link};
use super::{Method, Page, Rule, Span};
use crate::bytes::{Bytes, is_blank, is_token, is_word, skip_escape};
use crate::kind::Kind;

/// Longest value of a name, a login or an address.
const TEXT_LIMIT: usize = 200;
/// Longest line of source code and of a message about a login.
const LINE_LIMIT: usize = 4096;

const fn rule(name: &'static str) -> Rule {
    Rule::new(Method::Field, name)
}

/// Returns the whole field name around its known part.
pub(super) fn name_around(text: &[u8], stem: &Range<usize>) -> Range<usize> {
    let is_name = |byte: u8| is_word(byte) || byte == b'-';
    let start = skip_escape(text, text.skip_back(stem.start, is_name));
    let start = text.skip(start, |byte| byte == b'-').min(stem.start);
    start..text.skip(stem.end, is_name)
}

/// Reads the value of the field and records the secrets it holds.
pub(super) fn read(
    page: &mut Page<'_>,
    field: Field,
    name: &Range<usize>,
    link: Link,
    start: usize,
) {
    let text = page.text;
    if matches!(field, Field::Email | Field::Phone | Field::Login) {
        page.person = true;
    }
    if field == Field::Login && link == Link::Colon {
        return login_line(page, name, start);
    }
    let start = skip_call(text, start);
    if let Some(quoted) = values::string(text, start) {
        let is_column = text.at(quoted.start - 1) == b'"' && text.at(quoted.after) == b'.';
        if !is_column {
            value(page, field, quoted.range());
        }
    } else if matches!(text.at(start), b'[' | b'(') && !matches!(link, Link::Tight | Link::Colon) {
        let mut items = Vec::new();
        values::list(text, start, |item| items.push(item.range()));
        for item in items {
            value(page, field, item);
        }
    } else if text.at(start) != b'{' && values::mask_length(text.tail(start)).is_none() {
        bare(page, field, link, start);
    }
}

/// Treats the whole text as the value of the field.
pub(super) fn whole(page: &mut Page<'_>, field: Field) {
    value(page, field, 0..page.text.len());
}

/// Steps over `lower(` and similar SQL functions.
fn skip_call(text: &[u8], start: usize) -> usize {
    let calls: [&[u8]; 4] = [b"lower(", b"upper(", b"unaccent(", b"lower(unaccent("];
    let call = calls
        .iter()
        .rev()
        .find(|call| text.tail(start).starts_with(call));
    start + call.map_or(0, |call| call.len())
}

/// Reads a value without quotes.
fn bare(page: &mut Page<'_>, field: Field, link: Link, start: usize) {
    let text = page.text;
    let is_header = matches!(field, Field::Cookie | Field::Authorization);
    if is_header && link == Link::Colon {
        let end = text.line_end(start);
        let escape = memmem::find(text.cut(start, end), b"\\r\\n");
        return value(
            page,
            field,
            start..escape.map_or(end, |found| start + found),
        );
    }
    let end = values::bare(page.view, start, link, field == Field::Password);
    let found = text.cut(start, end);
    // The punctuation may belong to a password, but not to `password=None,`.
    let word = found.skip_back(found.len(), |byte| b",;)]}".contains(&byte));
    if values::is_empty(found.cut(0, word)) {
        return;
    }
    if is_code(text, start, link) || found.iter().rposition(|&byte| byte == b'.') == Some(0) {
        return;
    }
    // A word after a colon is more likely to be prose: "invalid token: expected string".
    let is_prose = link == Link::Colon
        && field == Field::Token
        && found.len() < 16
        && !found.iter().any(u8::is_ascii_digit);
    if !is_prose {
        value(page, field, start..end);
    }
}

/// Tells whether the assignment is a line of source code quoted by a traceback.
fn is_code(text: &[u8], start: usize, link: Link) -> bool {
    let first = text.at(start);
    if !matches!(link, Link::Tight | Link::Loose | Link::Entry)
        || !(first.is_ascii_alphabetic() || first == b'_')
    {
        return false;
    }
    let Some(row) = near_line_start(text, start) else {
        return false;
    };
    if text.cut(row, row + 4) != b"    " {
        // `"password" = "__tmp"."password"` and `login = other.login` are SQL.
        let end = text.skip(start, is_word);
        return link == Link::Loose && text.at(end) == b'.' && is_word(text.at(end + 1));
    }
    near_line_start(text, row.saturating_sub(1))
        .is_some_and(|previous| text.tail(previous).starts_with(b"  File \""))
}

/// Returns the start of the line unless it is far away: lines of code and messages are short.
fn near_line_start(text: &[u8], index: usize) -> Option<usize> {
    let window = index.saturating_sub(LINE_LIMIT);
    let start = window + text.cut(window, index).line_start(index - window);
    (start > window || window == 0).then_some(start)
}

/// Records the secrets in the value of the field.
pub(super) fn value(page: &mut Page<'_>, field: Field, range: Range<usize>) {
    let found = page.text.cut(range.start, range.end);
    if values::is_empty(found) {
        return;
    }
    match field {
        Field::Password => page.add(range, Kind::Password, rule("password")),
        Field::Token => token(page, range),
        Field::Session if found.len() >= 8 && found.iter().all(|&byte| is_token(byte)) => {
            page.add(range, Kind::Session, rule("session"));
        }
        Field::Cookie => cookies(page, &range),
        Field::Authorization => {
            let start = range.start + scheme_length(found);
            page.add(start..range.end, Kind::Token, rule("authorization"));
        }
        Field::Card if is_number(found, 3) => page.add(range, Kind::Card, rule("card")),
        Field::Iban if is_account(found) => page.add(range, Kind::Iban, rule("iban")),
        Field::Phone if is_number(found, 5) => page.add(range, Kind::Phone, rule("phone")),
        Field::Login if is_line(found) => login(page, range, false),
        Field::Name if is_line(found) => page.add(range, Kind::Name, rule("name")),
        Field::Address if is_line(found) => page.add(range, Kind::Address, rule("address")),
        Field::WeakName if is_line(found) => weak(page, range, Kind::Name, "name"),
        Field::WeakAddress if is_line(found) => weak(page, range, Kind::Address, "address"),
        Field::Code if is_code_value(found) => page.add(range, Kind::Token, rule("code")),
        Field::Custom(kind) => page.add(range, kind, Rule::new(Method::Custom, "field")),
        _ => {}
    }
}

fn weak(page: &mut Page<'_>, range: Range<usize>, kind: Kind, name: &'static str) {
    page.weak.push(Span {
        range,
        kind,
        rule: rule(name),
        plain: false,
    });
}

fn token(page: &mut Page<'_>, range: Range<usize>) {
    let found = page.slice(&range);
    let is_short = found.len() < 4 || (found.len() < 6 && found.iter().all(u8::is_ascii_digit));
    if !is_short {
        let start = range.start + scheme_length(found);
        page.add(start..range.end, Kind::Token, rule("token"));
    }
}

/// Records a login; one that looks like an email address is an email address.
pub(super) fn login(page: &mut Page<'_>, range: Range<usize>, failed: bool) {
    let is_email = is_email(page.slice(&range));
    let kind = if is_email { Kind::Email } else { Kind::Login };
    page.push(Span {
        range,
        kind,
        rule: rule("login"),
        plain: failed && !is_email,
    });
}

/// Reads `Login failed for db:x login:y from 10.0.0.1`; the login may contain spaces.
///
/// People sometimes type the password instead of the login, so an unknown login gets no label.
fn login_line(page: &mut Page<'_>, name: &Range<usize>, start: usize) {
    let text = page.text;
    let line = text.cut(start, start + LINE_LIMIT);
    let line = line.cut(0, line.line_end(0));
    let end = memmem::rfind(line, b" from ")
        .unwrap_or_else(|| values::bare(page.view, start, Link::Colon, false) - start);
    let range = start..start + end;
    let line = near_line_start(text, start).unwrap_or(start);
    let head = text.cut(line, name.start);
    let failed = memmem::find(head, b"failed").is_some();
    if !values::is_empty(page.slice(&range)) {
        login(page, range, failed);
    }
}

/// Splits a cookie header and records the values that are not mere settings.
fn cookies(page: &mut Page<'_>, range: &Range<usize>) {
    let mut start = range.start;
    while start < range.end {
        let rest = page.text.cut(start, range.end);
        let end = start
            + rest
                .iter()
                .position(|&byte| byte == b';')
                .unwrap_or(rest.len());
        let name = text_until_equals(page.text, start, end);
        let value = name.end + 1..end;
        if name.end < end && !values::is_empty(page.slice(&value)) {
            cookie(page, &name, value);
        }
        start = end + 1;
    }
}

fn text_until_equals(text: &[u8], start: usize, end: usize) -> Range<usize> {
    let start = text.skip(start, is_blank);
    let length = text.cut(start, end).iter().position(|&byte| byte == b'=');
    start..length.map_or(end, |length| start + length)
}

fn cookie(page: &mut Page<'_>, name: &Range<usize>, value: Range<usize>) {
    const HARMLESS: [&[u8]; 14] = [
        b"expires",
        b"max-age",
        b"path",
        b"domain",
        b"samesite",
        b"frontend_lang",
        b"lang",
        b"tz",
        b"cids",
        b"color_scheme",
        b"configured_color_scheme",
        b"website_cookies_bar",
        b"priority",
        b"version",
    ];
    let name = page.slice(name);
    if HARMLESS
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
    {
        return;
    }
    let kind = if name == b"session_id" {
        Kind::Session
    } else {
        Kind::Token
    };
    page.add(value, kind, rule("cookie"));
}

/// Digits, at least `least` of them, with the usual separators.
fn is_number(text: &[u8], least: usize) -> bool {
    let digits = text.iter().filter(|byte| byte.is_ascii_digit()).count();
    let clean = |&byte: &u8| byte.is_ascii_digit() || b" +-().x/".contains(&byte);
    digits >= least && text.len() <= 40 && text.iter().all(clean)
}

fn is_account(text: &[u8]) -> bool {
    let digits = text.iter().filter(|byte| byte.is_ascii_digit()).count();
    let clean = |&byte: &u8| byte.is_ascii_alphanumeric() || b" -./".contains(&byte);
    digits >= 4 && text.len() <= 48 && text.iter().all(clean)
}

/// A short single line with at least one letter or digit.
fn is_line(text: &[u8]) -> bool {
    text.len() <= TEXT_LIMIT && !text.contains(&b'\n') && text.iter().any(|&byte| is_word(byte))
}

/// An `OAuth` code, unlike a product or a country code, is long and has digits.
fn is_code_value(text: &[u8]) -> bool {
    text.len() >= 16
        && text.iter().any(u8::is_ascii_digit)
        && text
            .iter()
            .all(|&byte| is_token(byte) || matches!(byte, b'/' | b'.' | b'~' | b'+' | b'='))
}
