//! Words that look random: tokens without the name of a field next to them.

use std::ops::Range;

use super::{Method, Page, Rule};
use crate::bytes::{Bytes, is_blank, is_quote, is_token, skip_escape};
use crate::masking::kind::Kind;

const LEAST_RUN: usize = 20;
const LEAST_WITH_SIGNS: usize = 32;
const LONGEST_NAME: usize = 48;

pub(super) const RULE: Rule = Rule::new(Method::Shape, "random");

#[derive(PartialEq, Eq)]
enum Class {
    Digit,
    Upper,
    Lower,
}

/// Hides the random words that have digits in `part`; returns the end of the last word read.
pub(super) fn scan(page: &mut Page<'_>, field: Option<&[u8]>, part: Range<usize>) -> usize {
    let text = page.text.cut(0, part.end);
    let mut next = part.start;
    loop {
        let digit = text.skip(next, |byte| !byte.is_ascii_digit());
        if digit >= part.end {
            return next.max(part.end);
        }
        next = run(page, field, digit);
    }
}

/// Reads the words around `index` that `/` and `+` join; returns their end.
fn run(page: &mut Page<'_>, field: Option<&[u8]>, index: usize) -> usize {
    let text = page.text;
    let is_part = |byte: u8| is_token(byte) || is_joint(byte);
    let start = after_escape(text, text.skip_back(index, is_part));
    let end = text.skip(index, is_part);
    if end - start < LEAST_RUN {
        return end;
    }
    if is_base64_secret(text.cut(start, end)) {
        let padding = text.cut(end, end + 2);
        let end = end + padding.skip(0, |byte| byte == b'=');
        add(page, field, start..end);
        return end;
    }
    let mut next = start;
    while next < end {
        let word = next..text.cut(0, end).skip(next, is_token);
        next = word.end + 1;
        if looks_random(text.cut(word.start, word.end)) {
            add(page, field, word);
        }
    }
    end
}

fn add(page: &mut Page<'_>, field: Option<&[u8]>, word: Range<usize>) {
    if !is_identifier(page.text, field, &word) {
        page.add(word, Kind::Token, RULE);
    }
}

fn is_joint(byte: u8) -> bool {
    matches!(byte, b'/' | b'+')
}

/// Moves `start` past the letters of `\n`, `\x1b` and `\u0027`.
fn after_escape(text: &[u8], start: usize) -> usize {
    let digits = match text.at(start) {
        b'x' => 2,
        b'u' => 4,
        _ => 0,
    };
    let code = text.cut(start + 1, start + 1 + digits);
    let is_code = digits > 0 && code.len() == digits && code.iter().all(u8::is_ascii_hexdigit);
    if text.before(start) == b'\\' && is_code {
        start + 1 + digits
    } else {
        skip_escape(text, start)
    }
}

/// Tells `q8ZrT4mX1vLs9/dYw2Bn7+c5PjE3u…` from the path `web/content/12`.
fn is_base64_secret(run: &[u8]) -> bool {
    let first = run.cut(0, run.skip(0, |byte| !is_joint(byte)));
    let is_path = first.iter().all(u8::is_ascii_lowercase) || first.iter().all(u8::is_ascii_digit);
    let has_joints = run.len() > first.len();
    has_joints && (!is_path || run.at(0) == b'+') && is_long_mixture(run)
}

fn looks_random(word: &[u8]) -> bool {
    if word.len() < LEAST_RUN {
        return false;
    }
    let mut runs = word.split(|byte| !byte.is_ascii_alphanumeric());
    has_random_uuid(word)
        || runs.any(|run| run.len() >= LEAST_RUN && is_mixed(run))
        || is_long_mixture(word)
}

fn is_long_mixture(word: &[u8]) -> bool {
    word.len() >= LEAST_WITH_SIGNS
        && count(word, &Class::Digit) > 0
        && has_random_letters(word)
        && count_changes(word) * 5 >= word.len() * 2
}

/// Tells `a81f0c…` and `Zk3fQ9…` from `TestL10nArWebsiteSaleUi`.
fn is_mixed(run: &[u8]) -> bool {
    changes_to_digits_and_back(run) >= 4
        || count(run, &Class::Digit) > 0
            && has_random_letters(run)
            && count_changes(run) * 3 >= run.len()
}

/// Tells whether capital letters are as frequent as in a random word: names have fewer of them.
fn has_random_letters(word: &[u8]) -> bool {
    let upper = count(word, &Class::Upper);
    let lower = count(word, &Class::Lower);
    lower > 0 && upper * 2 >= lower
}

/// Recognises a short secret such as `x7k2m9qa` where a name of a secret stands before it.
pub(super) fn is_short_secret(word: &[u8]) -> bool {
    const LEAST: usize = 8;
    let has_signs = !word.iter().all(u8::is_ascii_alphanumeric);
    word.len() >= LEAST
        && changes_to_digits_and_back(word) >= 2 + usize::from(has_signs)
        && !names_algorithm(word)
        && !is_time(word)
}

/// Recognises `sha256WithRSAEncryption` and `rsa2048sha256`.
fn names_algorithm(word: &[u8]) -> bool {
    const BEGINNINGS: [&[u8]; 14] = [
        b"sha1", b"sha2", b"sha3", b"sha5", b"md5", b"rsa1", b"rsa2", b"rsa3", b"rsa4", b"aes1",
        b"aes2", b"ecdsa", b"hmac", b"pbkdf2",
    ];
    let starts_with = |known: &&[u8]| word.cut(0, known.len()).eq_ignore_ascii_case(known);
    BEGINNINGS.iter().any(starts_with)
}

/// Recognises `20261222T160502`.
fn is_time(word: &[u8]) -> bool {
    let (date, time) = (word.cut(0, 8), word.tail(9));
    let is_date = date.iter().all(u8::is_ascii_digit);
    let time = time.strip_suffix(b"Z").unwrap_or(time);
    is_date && word.at(8) == b'T' && time.iter().all(u8::is_ascii_digit)
}

fn changes_to_digits_and_back(word: &[u8]) -> usize {
    let is_change = |pair: &&[u8]| pair.at(0).is_ascii_digit() != pair.at(1).is_ascii_digit();
    let pairs = word.windows(2);
    let letters = |pair: &&[u8]| pair.iter().all(u8::is_ascii_alphanumeric);
    pairs.filter(letters).filter(is_change).count()
}

fn count_changes(word: &[u8]) -> usize {
    let classes = || word.iter().filter_map(|&byte| class(byte));
    classes()
        .zip(classes().skip(1))
        .filter(|(this, next)| this != next)
        .count()
}

fn count(word: &[u8], wanted: &Class) -> usize {
    let classes = word.iter().filter_map(|&byte| class(byte));
    classes.filter(|class| class == wanted).count()
}

fn class(byte: u8) -> Option<Class> {
    match byte {
        b'0'..=b'9' => Some(Class::Digit),
        b'A'..=b'Z' => Some(Class::Upper),
        b'a'..=b'z' => Some(Class::Lower),
        _ => None,
    }
}

/// Finds a UUID of version 4, also in `cart-945ee317-…`: Odoo makes access tokens of them.
fn has_random_uuid(word: &[u8]) -> bool {
    const SHAPE: &[u8; 36] = b"xxxxxxxx-xxxx-4xxx-xxxx-xxxxxxxxxxxx";
    let is_edge = |index: usize| !word.at(index).is_ascii_alphanumeric();
    let has_shape = |(start, part): (usize, &[u8])| {
        let mut bytes = part.iter().zip(SHAPE);
        (start == 0 || is_edge(start - 1))
            && is_edge(start + SHAPE.len())
            && bytes.all(|(&byte, &shape)| match shape {
                b'x' => byte.is_ascii_hexdigit(),
                _ => byte == shape,
            })
    };
    word.windows(SHAPE.len()).enumerate().any(has_shape)
}

/// Tells the number of an object and the checksum of a file from a secret.
fn is_identifier(text: &[u8], field: Option<&[u8]>, word: &Range<usize>) -> bool {
    let name = if word.start == 0 {
        field.unwrap_or_default()
    } else {
        text_to_name(text, word.start)
    };
    names_identifier(name)
        || is_public_number(text.cut(word.start, word.end))
        || is_stored_file(text, word)
}

/// Returns the text that ends with `id` of `id=…`, `'id': '…'`, `Id: …` and `id …`.
fn text_to_name(text: &[u8], start: usize) -> &[u8] {
    let window = start.saturating_sub(LONGEST_NAME);
    let near = text.cut(window, start);
    let is_edge = |byte: u8| is_blank(byte) || is_quote(byte) || byte == b'\\';
    let sign = near.skip_back(near.len(), is_edge);
    let has_sign = matches!(near.before(sign), b'=' | b':');
    let end = if has_sign {
        near.skip_back(sign - 1, is_edge)
    } else {
        sign
    };
    near.cut(0, end)
}

/// Recognises `uuid` and `request_id`, but not `session id` and `token_id`.
fn names_identifier(name: &[u8]) -> bool {
    const ENDINGS: [&[u8]; 14] = [
        b"id",
        b"uuid",
        b"guid",
        b"ref",
        b"reference",
        b"checksum",
        b"etag",
        b"sha",
        b"sha1",
        b"sha256",
        b"md5",
        b"commit",
        b"revision",
        b"unique",
    ];
    let start = name.skip_back(name.len(), |byte| byte.is_ascii_alphanumeric());
    let last = name.tail(start);
    let is_camel = last.ends_with(b"Id") || last.ends_with(b"Reference");
    let is_identifier = is_camel || ENDINGS.iter().any(|known| last.eq_ignore_ascii_case(known));
    let gap = usize::from(matches!(name.before(start), b' ' | b'_' | b'-'));
    let owner_end = start - gap;
    let owner = name.skip_back(owner_end, |byte| byte.is_ascii_alphanumeric());
    is_identifier && !speaks_of_secret(last) && !speaks_of_secret(name.cut(owner, owner_end))
}

fn speaks_of_secret(word: &[u8]) -> bool {
    const PARTS: [&[u8]; 5] = [b"sess", b"token", b"secret", b"credential", b"password"];
    let has = |part: &&[u8]| {
        let mut places = word.windows(part.len());
        places.any(|place| place.eq_ignore_ascii_case(part))
    };
    PARTS.iter().any(has) || word.eq_ignore_ascii_case(b"auth")
}

/// Recognises the numbers of events and payments, such as `evt_…`, but not `pi_…_secret_…`.
fn is_public_number(word: &[u8]) -> bool {
    const BEGINNINGS: [&[u8]; 6] = [b"evt_", b"pi_", b"ch_", b"cus_", b"req_", b"txn_"];
    BEGINNINGS.iter().any(|known| {
        let rest = word.strip_prefix(*known);
        rest.is_some_and(|rest| rest.iter().all(u8::is_ascii_alphanumeric))
    })
}

/// Recognises `filestore/db/a8/a81f0c…`: the file is named after its checksum.
///
/// Files of sessions lie in the same way, but their names have other letters too.
fn is_stored_file(text: &[u8], word: &Range<usize>) -> bool {
    let folder = text.cut(word.start.saturating_sub(4), word.start);
    let name = text.cut(word.start, word.end);
    folder.len() == 4
        && folder.at(0) == b'/'
        && folder.at(3) == b'/'
        && folder.cut(1, 3) == name.cut(0, 2)
        && name
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
