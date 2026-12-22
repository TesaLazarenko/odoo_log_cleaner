//! Places where Odoo writes a secret without a field name next to it.

use std::ops::Range;

use memchr::{memchr_iter, memmem};

use super::fields::{login, value};
use super::keys::{Field, classify};
use super::shapes::uuid_length;
use super::triggers::Place;
use super::{Method, Page, Rule, Span, sql, values};
use crate::bytes::{Bytes, is_base64, is_blank, is_quote, is_token};
use crate::kind::Kind;

const fn rule(name: &'static str) -> Rule {
    Rule::new(Method::Place, name)
}

/// Examines the place found at `found`.
pub(super) fn run(page: &mut Page<'_>, place: Place, found: &Range<usize>) {
    let end = found.end;
    match place {
        Place::PasswordArguments => password_arguments(page, end),
        Place::LoginArguments => login_arguments(page, found),
        Place::Parameter => parameter(page, end),
        Place::SmtpAuth => smtp_auth(page, end),
        Place::SmtpSend => smtp_send(page, end),
        Place::SessionRotated => session_rotated(page, end),
        Place::DeviceLog => {
            session(page, end, "device-log");
        }
        Place::SessionPrefix => session_prefix(page, found),
        Place::SessionFile => session_file(page, end),
        Place::ResetEmail => reset_email(page, end),
        Place::PasswordChange => password_change(page, end),
        Place::PathToken => path_tokens(page, end),
        Place::SlackHook => slack_hook(page, end),
        Place::TelegramBot => telegram_bot(page, end),
        Place::UniqueKey => sql::unique_key(page, end),
        Place::SqlInsert => sql::insert(page, end),
        Place::SqlBatch => sql::batch(page, found),
        Place::Base64Body => base64_body(page, end),
    }
}

/// Returns the string arguments of a call with their positions.
fn arguments(text: &[u8], start: usize) -> Vec<(usize, Range<usize>)> {
    let mut found = Vec::new();
    let mut next = start;
    for position in 0..8 {
        next = text.skip(next, |byte| is_blank(byte) || byte == b'\n');
        if let Some(item) = values::string(text, next) {
            found.push((position, item.range()));
            next = item.after;
        } else {
            next = text.skip(next, |byte| {
                !matches!(byte, b',' | b')' | b'{' | b'[' | b'\n')
            });
        }
        if text.at(next) != b',' {
            break;
        }
        next += 1;
    }
    found
}

fn password_arguments(page: &mut Page<'_>, start: usize) {
    for (_, argument) in arguments(page.text, start) {
        if !values::is_empty(page.slice(&argument)) {
            page.add(argument, Kind::Password, rule("password-call"));
        }
    }
}

/// `authenticate('db', 'login', 'password')` and `execute_kw('db', 2, 'password', ...)`.
fn login_arguments(page: &mut Page<'_>, found: &Range<usize>) {
    for (position, argument) in arguments(page.text, found.end) {
        if values::is_empty(page.slice(&argument)) {
            continue;
        }
        match position {
            1 => login(page, argument, false),
            2 => page.add(argument, Kind::Password, rule("login-call")),
            _ => {}
        }
    }
}

/// `set_param('database.secret', '...')`.
fn parameter(page: &mut Page<'_>, start: usize) {
    let mut arguments = arguments(page.text, start).into_iter();
    let (Some((0, key)), Some((1, argument))) = (arguments.next(), arguments.next()) else {
        return;
    };
    if let Some(field) = parameter_field(page.slice(&key)) {
        value(page, field, argument);
    }
}

/// Tells what the system parameter holds by the last part of its name.
pub(super) fn parameter_field(name: &[u8]) -> Option<Field> {
    let last = name.skip_back(name.len(), |byte| byte != b'.');
    classify(name.tail(last)).filter(|field| matches!(field, Field::Password | Field::Token))
}

fn smtp_auth(page: &mut Page<'_>, start: usize) {
    let end = page.text.skip(start, is_base64);
    if end - start >= 8 && (end - start).is_multiple_of(4) {
        page.add(start..end, Kind::Password, rule("smtp-auth"));
    }
}

/// The whole command is base64: the login or the password of `AUTH LOGIN`.
fn smtp_send(page: &mut Page<'_>, start: usize) {
    const COMMANDS: [&[u8]; 6] = [b"data", b"quit", b"rset", b"noop", b"starttls", b"help"];
    let text = page.text;
    let end = text.skip(start, is_base64);
    let command = text.cut(start, end);
    let is_whole = text.tail(end).starts_with(b"\\r\\n'");
    let is_command = COMMANDS
        .iter()
        .any(|known| command.eq_ignore_ascii_case(known));
    if is_whole && !is_command && command.len() >= 4 && command.len().is_multiple_of(4) {
        page.add(start..end, Kind::Password, rule("smtp-auth"));
    }
}

fn session_rotated(page: &mut Page<'_>, start: usize) {
    let end = session(page, start, "session-rotated");
    if page.text.tail(end).starts_with(b" -> ") {
        session(page, end + 4, "session-rotated");
    }
}

fn session(page: &mut Page<'_>, start: usize, name: &'static str) -> usize {
    let end = page.text.skip(start, is_token);
    if end - start >= 8 {
        page.add(start..end, Kind::Session, rule(name));
    }
    end
}

/// `10.0.0.1 S/aaaaaaaa - [22/Dec/2026` of the access log of Odoo 20.
fn session_prefix(page: &mut Page<'_>, found: &Range<usize>) {
    let text = page.text;
    let end = text.skip(found.end, is_token);
    if text.at(found.start + 1) == b'S' && end - found.end == 8 && text.at(end) == b' ' {
        page.add(found.end..end, Kind::Session, rule("access-log"));
    }
}

/// The `ident` field of a JSON record: `S/aaaaaaaa`.
pub(super) fn session_ident(page: &mut Page<'_>) {
    if page.text.len() == 10 && page.text.starts_with(b"S/") {
        page.add(2..10, Kind::Session, rule("access-log"));
    }
}

/// `/var/lib/odoo/sessions/aB/aBcD...`: the file is named after the session.
fn session_file(page: &mut Page<'_>, start: usize) {
    let text = page.text;
    let folder = text.skip(start, is_token);
    if text.at(folder) != b'/' {
        return;
    }
    let end = text.skip(folder + 1, is_token);
    let is_same = text.cut(start, folder) == text.cut(folder + 1, folder + 1 + folder - start);
    if is_same && end - folder > 20 {
        page.add(start..folder, Kind::Session, rule("session-file"));
        page.add(folder + 1..end, Kind::Session, rule("session-file"));
    }
}

/// `Password reset email sent for user <login> to <email>`.
fn reset_email(page: &mut Page<'_>, start: usize) {
    let end = page.text.skip(start, |byte| !matches!(byte, b'>' | b'\n'));
    if page.text.at(end) == b'>' {
        login(page, start..end, true);
    }
}

/// `Password change for 'login' (#5) by 'login' (#5) from 10.0.0.1`.
fn password_change(page: &mut Page<'_>, start: usize) {
    let end = page
        .text
        .skip(start, |byte| !is_quote(byte) && byte != b'\n');
    if page.text.tail(end).starts_with(b"' (#") {
        login(page, start..end, false);
    }
}

/// Every long part of the path after a known prefix is a token.
fn path_tokens(page: &mut Page<'_>, start: usize) {
    let mut next = start;
    loop {
        let end = page.text.skip(next, is_token);
        let part = page.text.cut(next, end);
        if part.len() >= 8 && part.iter().any(u8::is_ascii_digit) {
            page.add(next..end, Kind::Token, rule("link-token"));
        }
        if page.text.at(end) != b'/' {
            break;
        }
        next = end + 1;
    }
}

/// `/services/T000/B000/token`.
fn slack_hook(page: &mut Page<'_>, start: usize) {
    let text = page.text;
    let path = text.skip(start, |byte| is_token(byte) || byte == b'/');
    let token = text.skip_back(path, is_token);
    let slashes = memchr_iter(b'/', text.cut(start, token)).count();
    if slashes >= 2 && path - token >= 16 {
        page.add(token..path, Kind::Token, rule("webhook"));
    }
}

fn telegram_bot(page: &mut Page<'_>, start: usize) {
    let end = page.text.skip(start, |byte| is_token(byte) || byte == b':');
    if page.text.cut(start, end).contains(&b':') {
        page.add(start..end, Kind::Token, rule("webhook"));
    }
}

/// Hides the body of a letter: it is unreadable anyway and may hold a link with a token.
fn base64_body(page: &mut Page<'_>, start: usize) {
    let text = page.text;
    let gaps: [&[u8]; 2] = [b"\\r\\n\\r\\n", b"\n\n"];
    let found = gaps.iter().filter_map(|gap| {
        memmem::find(text.cut(start, start + 1024), gap).map(|at| start + at + gap.len())
    });
    let Some(body) = found.min() else {
        return;
    };
    let mut end = body;
    loop {
        let line = text.skip(end, is_base64);
        if line == end {
            break;
        }
        page.push(Span {
            range: end..line,
            kind: Kind::Token,
            rule: rule("letter-body"),
            plain: true,
        });
        let is_escape = text.tail(line).starts_with(b"\\r\\n");
        end = if is_escape {
            line + 4
        } else {
            text.skip(line, |byte| byte == b'\n')
        };
        if text.tail(end).starts_with(b"--") {
            break;
        }
    }
}

/// Finds a UUID that is a part of a path: Odoo uses them as access tokens.
pub(super) fn path_uuid(page: &mut Page<'_>, start: usize) {
    if page.text.before(start) == b'/'
        && let Some(length) = uuid_length(page.text.tail(start))
    {
        page.add(start..start + length, Kind::Token, rule("link-token"));
    }
}
