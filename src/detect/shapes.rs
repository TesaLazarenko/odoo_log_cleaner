//! Values that are recognised by their look: addresses, cards, accounts, tokens.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use memchr::{memchr, memchr_iter, memmem};

use super::fields::login_kind;
use super::random;
use super::runs::Run;
use super::triggers::SecretPrefix;
use super::values::is_placeholder;
use super::{Method, Page, Rule};
use crate::bytes::{Bytes, is_base64, is_quote, is_token, is_word, skip_escape, starts_word};
use crate::masking::kind::Kind;
use crate::masking::mask::{is_fake_ip, mask_length};

const LINK_LIMIT: usize = 4096;
const EXAMINED_KEY: usize = 256;

const fn rule(name: &'static str) -> Rule {
    Rule::new(Method::Shape, name)
}

/// Reads the whole text; `field` is the name of the JSON field that holds it.
pub(super) fn scan(page: &mut Page<'_>, field: Option<&[u8]>) {
    let text = page.text;
    let is_interesting =
        |byte: &u8| byte.is_ascii_digit() || matches!(byte, b'@' | b'+' | b':' | b'-');
    let mut next = 0;
    let mut read_words = 0;
    while let Some(found) = text.tail(next).iter().position(is_interesting) {
        let at = next + found;
        next = match text.at(at) {
            b'@' => email(page, at),
            b'+' => phone(page, at),
            b':' => ipv6(page, at),
            b'-' => link_uuid(page, at),
            _ => number(page, at),
        };
        if read_words < next {
            read_words = random::scan(page, field, read_words.max(at)..next);
        }
    }
}

fn is_local(byte: u8) -> bool {
    is_word(byte) || matches!(byte, b'.' | b'+' | b'-' | b'%')
}

fn is_host(byte: u8) -> bool {
    is_word(byte) || matches!(byte, b'.' | b'-')
}

fn email(page: &mut Page<'_>, at: usize) -> usize {
    let text = page.text;
    if text.before(at) == b'@' {
        return at + 1;
    }
    if let Some(end) = credentials(page, at) {
        return end;
    }
    let start = skip_escape(text, text.skip_back(at, is_local));
    let start = text.skip(start, |byte| matches!(byte, b'.' | b'-' | b'+' | b'%'));
    let end = text.skip(at + 1, is_host);
    let end = text
        .cut(0, end)
        .skip_back(end, |byte| matches!(byte, b'.' | b'-' | b'_'));
    let address = text.cut(start, end.max(start));
    if start < at && is_email(address) && !is_message_id(address) {
        display_name(page, start);
        page.add(start..end, Kind::Email, rule("email"));
        return end;
    }
    at + 1
}

fn is_message_id(address: &[u8]) -> bool {
    memmem::find(address, b"-openerp-").is_some()
}

pub(super) fn is_email(text: &[u8]) -> bool {
    const FILES: [&[u8]; 8] = [
        b"png", b"jpg", b"jpeg", b"svg", b"gif", b"css", b"js", b"webp",
    ];
    let Some(at) = text.iter().position(|&byte| byte == b'@') else {
        return false;
    };
    let (local, host) = (text.cut(0, at), text.tail(at + 1));
    let zone = host.tail(host.skip_back(host.len(), |byte| byte != b'.'));
    !local.is_empty()
        && zone.len() + 1 < host.len()
        && zone.len() >= 2
        && local
            .iter()
            .all(|&byte| is_local(byte) || matches!(byte, b'\'' | b'&' | b'='))
        && host.iter().all(|&byte| is_host(byte))
        && zone
            .iter()
            .all(|&byte| byte.is_ascii_alphabetic() || byte >= 0x80)
        && !FILES.iter().any(|file| zone.eq_ignore_ascii_case(file))
}

/// Records the name in `"Olena Kovalenko" <olena@acme.example>`.
fn display_name(page: &mut Page<'_>, address: usize) {
    let text = page.text;
    let head = text.cut(address.saturating_sub(200), address);
    let Some(head) = head.strip_suffix(b" <") else {
        return;
    };
    let slashes = usize::from(head.ends_with(b"\\\""));
    let Some(end) = address.checked_sub(3 + slashes) else {
        return;
    };
    if !is_quote(text.at(end + slashes)) {
        return;
    }
    let start = text.skip_back(end, |byte| !is_quote(byte) && byte != b'\n');
    let name = text.cut(start, end);
    let has_letters = name
        .iter()
        .any(|&byte| byte.is_ascii_alphabetic() || byte >= 0x80);
    let is_name = has_letters && !is_placeholder(name) && name.len() < 200;
    if text.before(start) == text.at(end + slashes) && is_name {
        page.add(
            start..end,
            Kind::Name,
            Rule::new(Method::Place, "display-name"),
        );
    }
}

/// Records the login and the password of `https://login:password@host`.
///
/// Returns `None` if the sign at `found` may still belong to an address.
fn credentials(page: &mut Page<'_>, found: usize) -> Option<usize> {
    let text = page.text;
    let at = found;
    let is_part = |byte: u8| byte > b' ' && !is_quote(byte) && !matches!(byte, b'/' | b'<' | b'>');
    let window = at.saturating_sub(LINK_LIMIT);
    let start = window + text.cut(window, at).skip_back(at - window, is_part);
    if start < 3 || text.cut(start - 3, start) != b"://" {
        return None;
    }
    let near = text.cut(0, at + LINK_LIMIT);
    let end = near.skip(at, |byte| is_part(byte) && !matches!(byte, b'?' | b'#'));
    let at = text.cut(0, end).skip_back(end, |byte| byte != b'@') - 1;
    let after_mask = start + mask_length(text.cut(start, at)).unwrap_or(0);
    let colon = memchr(b':', text.cut(after_mask, at)).map_or(at, |found| after_mask + found);
    let place = Rule::new(Method::Place, "link-credentials");
    let mut add = |range: Range<usize>, kind: Kind| {
        if !is_placeholder(page.slice(&range)) {
            page.add(range, kind, place);
        }
    };
    if colon == at {
        add(start..at, Kind::Token);
    } else {
        let login = text.cut(start, colon);
        add(start..colon, login_kind(login));
        add(colon + 1..at, Kind::Password);
    }
    let is_shown = |kind: Kind| page.disabled.contains(&kind);
    let is_part_shown = is_shown(Kind::Token) || is_shown(Kind::Password);
    (found == at || !is_part_shown).then_some(at + 1)
}

fn phone(page: &mut Page<'_>, at: usize) -> usize {
    let text = page.text;
    if !starts_word(text, at) || !matches!(text.at(at + 1), b'1'..=b'9') {
        return at + 1;
    }
    let mut digits = 0;
    let mut gap = 0;
    let mut end = at + 1;
    let mut next = at + 1;
    while digits < 16 {
        let byte = text.at(next);
        if byte.is_ascii_digit() {
            digits += 1;
            gap = 0;
            end = next + 1;
        } else if gap < 2 && matches!(byte, b' ' | b'-' | b'(' | b')' | b'.') {
            gap += 1;
        } else {
            break;
        }
        next += 1;
    }
    if (8..=15).contains(&digits) && !is_word(text.at(end)) {
        page.add(at..end, Kind::Phone, rule("phone"));
        return end;
    }
    at + 1
}

fn ipv6(page: &mut Page<'_>, colon: usize) -> usize {
    let text = page.text;
    let is_part = |byte: u8| byte.is_ascii_hexdigit() || byte == b':';
    let mut start = text.skip_back(colon, is_part);
    let mut end = text.skip(colon, |byte| {
        byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.')
    });
    let resume = end;
    let run = text.cut(start, end);
    if run.len() < 6 || memchr_iter(b':', run).count() < 2 {
        return resume;
    }
    end = text.cut(0, end).skip_back(end, |byte| byte == b'.');
    if text.at(start) == b':' && text.at(start + 1) != b':' {
        start += 1;
    }
    if text.before(end) == b':' && text.before(end - 1) != b':' {
        end -= 1;
    }
    let has_borders = starts_word(text, start) && !is_word(text.at(end));
    let groups = text
        .cut(start, end)
        .split(|&byte| byte == b':')
        .filter(|part| !part.is_empty());
    if has_borders
        && groups.count() >= 2
        && let Some(address) = parse::<Ipv6Addr>(text.cut(start, end))
        && !is_fake_ip(address.into())
        && !address.is_loopback()
    {
        page.add(start..end, Kind::Ip, rule("ipv6"));
    }
    resume
}

fn parse<T: std::str::FromStr>(text: &[u8]) -> Option<T> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

fn number(page: &mut Page<'_>, at: usize) -> usize {
    let text = page.text;
    let end = text.skip(at, |byte| byte.is_ascii_digit());
    if let Some(end) = iban(page, at) {
        return end;
    }
    let previous = text.before(at);
    if !starts_word(text, at) || (previous == b'.' && text.before(at - 1).is_ascii_digit()) {
        return end;
    }
    let may_be_ip = end - at <= 3 && text.at(end) == b'.';
    if may_be_ip {
        ipv4(page, at)
    } else {
        card(page, at)
    }
    .unwrap_or(end)
}

fn ipv4(page: &mut Page<'_>, start: usize) -> Option<usize> {
    let text = page.text;
    let end = text.skip(start, |byte| byte.is_ascii_digit() || byte == b'.');
    let end = text.cut(0, end).skip_back(end, |byte| byte == b'.');
    let address = parse::<Ipv4Addr>(text.cut(start, end))?;
    let is_harmless =
        is_fake_ip(address.into()) || address.is_loopback() || address.is_unspecified();
    if is_harmless || is_word(text.at(end)) || is_version(text, start, end) {
        return Some(end);
    }
    page.add(start..end, Kind::Ip, rule("ipv4"));
    Some(end)
}

/// Tells apart `Chrome/142.0.0.0` and `[17.0.1.2>]` from addresses.
fn is_version(text: &[u8], start: usize, end: usize) -> bool {
    match text.before(start) {
        b'/' => {
            let name = text.skip_back(start - 1, is_token);
            name < start - 1 && !matches!(text.before(name), b'/' | b'.' | b':')
        }
        b'>' => text.at(end) != b'<',
        b'=' => text.before(start - 1) == b'=',
        b' ' => text
            .cut(start.saturating_sub(8), start - 1)
            .eq_ignore_ascii_case(b"version"),
        previous => text.at(end) == b'>' && previous != b'<',
    }
}

fn card(page: &mut Page<'_>, start: usize) -> Option<usize> {
    let text = page.text;
    let is_mime_boundary = text.cut(start.saturating_sub(4), start) == b"====";
    if !matches!(text.at(start), b'2'..=b'6') || is_mime_boundary {
        return None;
    }
    let mut digits = Vec::with_capacity(19);
    let mut group = 0;
    let mut next = start;
    while digits.len() < 20 {
        let byte = text.at(next);
        if byte.is_ascii_digit() {
            digits.push(byte - b'0');
            group += 1;
        } else if matches!(byte, b' ' | b'-') && group >= 4 && text.at(next + 1).is_ascii_digit() {
            group = 0;
        } else {
            break;
        }
        next += 1;
    }
    let is_apart =
        !(is_word(text.at(next)) || text.at(next) == b'.' && text.at(next + 1).is_ascii_digit());
    if (13..=19).contains(&digits.len()) && is_apart && luhn(&digits) {
        page.add(start..next, Kind::Card, rule("card"));
        return Some(next);
    }
    None
}

fn luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(index, &digit)| {
            let value = u32::from(digit) << (index % 2);
            if value > 9 { value - 9 } else { value }
        })
        .sum();
    sum.is_multiple_of(10)
}

const IBAN_LENGTHS: &[(&[u8; 2], usize)] = &[
    (b"AD", 24),
    (b"AE", 23),
    (b"AL", 28),
    (b"AT", 20),
    (b"AZ", 28),
    (b"BA", 20),
    (b"BE", 16),
    (b"BG", 22),
    (b"BH", 22),
    (b"BR", 29),
    (b"BY", 28),
    (b"CH", 21),
    (b"CR", 22),
    (b"CY", 28),
    (b"CZ", 24),
    (b"DE", 22),
    (b"DK", 18),
    (b"DO", 28),
    (b"EE", 20),
    (b"EG", 29),
    (b"ES", 24),
    (b"FI", 18),
    (b"FO", 18),
    (b"FR", 27),
    (b"GB", 22),
    (b"GE", 22),
    (b"GI", 23),
    (b"GL", 18),
    (b"GR", 27),
    (b"GT", 28),
    (b"HR", 21),
    (b"HU", 28),
    (b"IE", 22),
    (b"IL", 23),
    (b"IQ", 23),
    (b"IS", 26),
    (b"IT", 27),
    (b"JO", 30),
    (b"KW", 30),
    (b"KZ", 20),
    (b"LB", 28),
    (b"LI", 21),
    (b"LT", 20),
    (b"LU", 20),
    (b"LV", 21),
    (b"LY", 25),
    (b"MC", 27),
    (b"MD", 24),
    (b"ME", 22),
    (b"MK", 19),
    (b"MR", 27),
    (b"MT", 31),
    (b"MU", 30),
    (b"NL", 18),
    (b"NO", 15),
    (b"PK", 24),
    (b"PL", 28),
    (b"PS", 29),
    (b"PT", 25),
    (b"QA", 29),
    (b"RO", 24),
    (b"RS", 22),
    (b"SA", 24),
    (b"SE", 24),
    (b"SI", 19),
    (b"SK", 24),
    (b"SM", 27),
    (b"TN", 24),
    (b"TR", 26),
    (b"UA", 29),
    (b"VA", 22),
    (b"VG", 24),
    (b"XK", 20),
];

fn iban(page: &mut Page<'_>, check_digits: usize) -> Option<usize> {
    let text = page.text;
    let start = check_digits.checked_sub(2)?;
    let country = text.cut(start, check_digits);
    if !country.iter().all(u8::is_ascii_uppercase) || !starts_word(text, start) {
        return None;
    }
    let (_, length) = IBAN_LENGTHS
        .iter()
        .find(|item| item.0.as_slice() == country)?;
    let mut account = Vec::with_capacity(*length);
    let mut next = start;
    while account.len() < *length {
        let byte = text.at(next);
        if byte.is_ascii_uppercase() || byte.is_ascii_digit() {
            account.push(byte);
        } else if byte != b' ' || text.at(next + 1) == b' ' {
            return None;
        }
        next += 1;
    }
    let is_valid = !is_word(text.at(next)) && control_sum(&account) == 1;
    is_valid.then(|| {
        page.add(start..next, Kind::Iban, rule("iban"));
        next
    })
}

fn control_sum(account: &[u8]) -> u32 {
    let (head, rest) = account.split_at(4.min(account.len()));
    rest.iter().chain(head).fold(0, |sum, &byte| {
        let value = char::from(byte).to_digit(36).unwrap_or(0);
        let shift = if value > 9 { 100 } else { 10 };
        (sum * shift + value) % 97
    })
}

/// Records a random UUID in a path: Odoo uses them as access tokens.
fn link_uuid(page: &mut Page<'_>, hyphen: usize) -> usize {
    const VERSION: u8 = b'4';
    const HYPHEN_BEFORE_VERSION: usize = 13;
    let text = page.text;
    if text.at(hyphen + 1) == VERSION
        && let Some(start) = hyphen.checked_sub(HYPHEN_BEFORE_VERSION)
        && text.before(start) == b'/'
        && let Some(length) = uuid_length(text.tail(start))
    {
        page.add(
            start..start + length,
            Kind::Token,
            Rule::new(Method::Place, "link-token"),
        );
    }
    hyphen + 1
}

fn uuid_length(text: &[u8]) -> Option<usize> {
    const SHAPE: &[u8; 36] = b"xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx";
    let is_uuid = text.len() >= SHAPE.len()
        && text.iter().zip(SHAPE).all(|(&byte, &shape)| {
            if shape == b'x' {
                byte.is_ascii_hexdigit()
            } else {
                byte == b'-'
            }
        });
    (is_uuid && !is_token(text.at(SHAPE.len()))).then_some(SHAPE.len())
}

pub(super) fn scheme_length(text: &[u8]) -> usize {
    const SCHEMES: [&[u8]; 5] = [b"bearer ", b"basic ", b"token ", b"digest ", b"apikey "];
    let known = SCHEMES
        .iter()
        .find(|name| text.cut(0, name.len()).eq_ignore_ascii_case(name));
    known.map_or(0, |name| name.len())
}

pub(super) fn prefixed(page: &mut Page<'_>, prefix: SecretPrefix, found: &Range<usize>) {
    let text = page.text;
    let start = found.start;
    if !starts_word(text, start) {
        return;
    }
    match prefix {
        SecretPrefix::Jwt => jwt(page, start),
        SecretPrefix::AuthScheme => {
            let end = text.skip(found.end, |byte| {
                is_base64(byte) || matches!(byte, b'.' | b'~')
            });
            let value = text.cut(found.end, end);
            if value.len() >= 16 || (value.len() >= 8 && value.iter().any(u8::is_ascii_digit)) {
                page.add(found.end..end, Kind::Token, rule("authorization"));
            }
        }
        SecretPrefix::Service { least_rest } => {
            let end = page.end_of_run(Run::ServiceKey, start, || {
                let is_sign = |byte: u8| matches!(byte, b'.' | b'/' | b'$');
                let end = text.skip(start, |byte| is_token(byte) || is_sign(byte));
                text.skip_back(end, is_sign)
            });
            if end >= found.end + usize::from(least_rest) {
                page.add(start..end, Kind::Token, rule("service-key"));
            }
        }
        SecretPrefix::Random {
            beginning,
            least_run,
        } => {
            let end = page.end_of_run(Run::RandomKey, start, || text.skip(start, is_token));
            let rest = text.cut(found.end, end.min(found.end + EXAMINED_KEY));
            let mut runs = rest.split(|byte| !byte.is_ascii_alphanumeric());
            let is_random = runs.any(|run| run.len() >= usize::from(least_run));
            if text.cut(start, found.end) == beginning && is_random {
                page.add(start..end, Kind::Token, rule("service-key"));
            }
        }
        SecretPrefix::Hash {
            least_length,
            has_colons,
        } => {
            let end = page.end_of_run(Run::Hash { has_colons }, start, || {
                let end = text.skip(found.end, |byte| {
                    let is_sign = matches!(byte, b'.' | b'$' | b',');
                    is_base64(byte) || is_sign || has_colons && byte == b':'
                });
                text.skip_back(end, |byte| matches!(byte, b',' | b':'))
            });
            if end >= start + usize::from(least_length) {
                page.add(start..end, Kind::Password, rule("password-hash"));
            }
        }
        SecretPrefix::PrivateKey => private_key(page, found),
    }
}

fn jwt(page: &mut Page<'_>, start: usize) {
    let text = page.text;
    let is_inside = page.spans.last().is_some_and(|last| last.range.end > start);
    let first = page.end_of_run(Run::Jwt, start, || text.skip(start, is_token));
    if is_inside || first - start <= 8 || text.at(first) != b'.' {
        return;
    }
    let end = text.skip(first, |byte| is_token(byte) || byte == b'.');
    let mut rest = text.cut(first, end).split(|&byte| byte == b'.');
    if text.cut(start, start + 3) == b"eyJ" && rest.any(|part| part.len() > 8) {
        page.add(start..end, Kind::Token, rule("jwt"));
    }
}

fn private_key(page: &mut Page<'_>, found: &Range<usize>) {
    let text = page.text;
    let title = text.cut(found.end, found.end + 40);
    if memmem::find(title, b"PRIVATE KEY").is_none() {
        return;
    }
    let end = page.end_of_run(Run::PrivateKey, found.start, || {
        let rest = text.tail(found.end);
        let end = memmem::find(rest, b"-----END ").and_then(|end| {
            let line = memmem::find(rest.tail(end + 9), b"-----")?;
            Some(found.end + end + 9 + line + 5)
        });
        end.unwrap_or(text.len())
    });
    page.add(found.start..end, Kind::Password, rule("private-key"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_sums_are_checked() {
        assert!(luhn(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]));
        assert!(!luhn(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2]));
        assert_eq!(control_sum(b"DE89370400440532013000"), 1);
        assert_ne!(control_sum(b"DE88370400440532013000"), 1);
    }

    #[test]
    fn emails_are_told_from_file_names() {
        assert!(is_email(b"olena@acme.example"));
        for text in [
            &b"icon@2x.png"[..],
            b"@api.model",
            b"a@b",
            b"python@3.12",
            b"olena",
        ] {
            assert!(!is_email(text), "{}", String::from_utf8_lossy(text));
        }
    }
}
