//! Finding where the value of a named field starts.

use std::ops::Range;

use memchr::{memchr, memmem, memrchr};

use super::keys::{Field, Secrecy, classify, classify_title};
use super::random::is_short_secret;
use super::shapes::scheme_length;
use super::values::{innermost_argument, string};
use crate::bytes::{Bytes, is_blank, is_quote, is_token, is_word};

const SPACE_IN_LINK: u8 = b'+';
const TAG_LIMIT: usize = 1024;
const FORM_HEADERS_LIMIT: usize = 256;
const ELEMENT_LIMIT: usize = 8192;
const NAME_ATTRIBUTE_LIMIT: usize = 256;
const SHORTEST_RANDOM_WORD: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Link {
    Assignment,
    Operator,
    Entry,
    Colon,
    HeaderPair,
    Pair,
    Argument,
    Tag,
    FormPart,
}

pub(crate) fn link(text: &[u8], name: &Range<usize>) -> Option<(Link, usize)> {
    if let Some(end) = tag_end(text, name) {
        return Some((Link::Tag, end));
    }
    let closed = text.skip(name.end, |byte| {
        matches!(byte, b'\\' | b'\'' | b'"' | b']' | b')')
    });
    let in_quotes = text
        .cut(name.end, closed)
        .iter()
        .any(|&byte| is_quote(byte));
    if in_quotes && let Some(start) = form_part(text, name) {
        return Some((Link::FormPart, start));
    }
    let next = text.skip(closed, is_blank);
    let spaced = next > closed;
    let after_gap = |from: usize| text.skip(from, is_gap);
    if let Some(start) = value_without_sign(text, name, closed, in_quotes) {
        let link = if in_quotes {
            Link::Entry
        } else {
            Link::Operator
        };
        return Some((link, start));
    }
    match text.at(next) {
        b'=' if text.at(next + 1) == b'>' => None,
        b'=' => {
            let after = text.skip(next, |byte| byte == b'=');
            let loose = spaced || closed > name.end;
            Some(if loose {
                (Link::Operator, text.skip(after, is_blank))
            } else {
                (Link::Assignment, after)
            })
        }
        b':' if text.at(next + 1) == b':' || text.at(next + 1) == b'/' => None,
        b':' if in_quotes => Some((Link::Entry, after_gap(next + 1))),
        b':' => Some((Link::Colon, text.skip(next + 1, is_blank))),
        b',' => {
            let second = after_gap(next + 1);
            let pair = in_quotes.then(|| pair(text, name, second)).flatten();
            pair.or_else(|| described_value(text, second))
        }
        b'<' if text.before(name.start) == b'>' => value_element(text, name),
        b'>' if text.before(name.start) == b':' => Some((Link::Tag, next + 1)),
        b'>' if in_quotes => element_of_field(text, name, closed),
        _ if in_quotes && spaced => attribute(text, next)
            .or_else(|| element_of_field(text, name, closed))
            .or_else(|| operator(text, next)),
        _ if spaced => argument(text, name, next).or_else(|| operator(text, next)),
        _ => None,
    }
}

/// Reads `password => 'x'`, `password -> x`, `Password is x1y2`, `PASSWORD 'x'` and `Token x1y2z3w4`.
fn value_without_sign(
    text: &[u8],
    name: &Range<usize>,
    name_end: usize,
    in_quotes: bool,
) -> Option<usize> {
    let sign = text.skip(name_end, is_blank);
    let is_spaced = sign > name_end;
    let rest = text.tail(sign);
    let is_arrow = rest.starts_with(b"=>") || is_spaced && rest.starts_with(b"-> ");
    let is_verb = is_spaced && rest.cut(0, 3).eq_ignore_ascii_case(b"is ");
    let start = if is_arrow || is_verb {
        text.skip(sign + 2, is_blank)
    } else {
        sign
    };
    let quoted = string(text, start);
    let may_have_value = is_arrow
        || !in_quotes
            && is_spaced
            && (is_verb
                || quoted.is_some()
                || is_short_secret(text.cut(start, text.skip(start, is_token))));
    if !may_have_value {
        return None;
    }
    let name = text.cut(name.start, name.end);
    let field = classify_title(name)?;
    let is_session = field == Field::Session && !is_arrow && !is_verb && quoted.is_none();
    if !field.is_password_or_token() && !is_session {
        return None;
    }
    let is_secret = if let Some(quoted) = quoted {
        let is_keyword = name.iter().all(u8::is_ascii_uppercase);
        is_arrow
            || is_keyword
            || !text
                .cut(quoted.start, quoted.end)
                .iter()
                .any(|&byte| is_blank(byte))
    } else {
        is_arrow && field.is_password() || is_random_word(text, start)
    };
    let is_header = field == Field::Authorization;
    (is_secret && !is_header && !is_name_with_value(text, start, false)).then_some(start)
}

fn is_random_word(text: &[u8], start: usize) -> bool {
    let word = text.cut(start, text.skip(start, |byte| byte > b' '));
    word.len() >= SHORTEST_RANDOM_WORD && word.iter().any(u8::is_ascii_digit)
}

fn is_gap(byte: u8) -> bool {
    is_blank(byte) || matches!(byte, b'\r' | b'\n' | SPACE_IN_LINK)
}

/// Skips spaces and line breaks, also those written as `\r\n`.
pub(super) fn skip_space(text: &[u8], start: usize) -> usize {
    let mut next = start;
    loop {
        next = text.skip(next, |byte| byte.is_ascii_whitespace());
        if text.at(next) != b'\\' || !matches!(text.at(next + 1), b'n' | b'r' | b't') {
            return next;
        }
        next += 2;
    }
}

/// Returns the offset after `<password type="x">` if the name belongs to such a tag.
fn tag_end(text: &[u8], name: &Range<usize>) -> Option<usize> {
    let open = match text.before(name.start) {
        b'<' => name.start,
        b':' => text.skip_back(name.start - 1, |byte| is_token(byte) || byte == b'.'),
        _ => return None,
    };
    let is_tag = text.before(open) == b'<';
    is_tag.then(|| after_attributes(text, name.end)).flatten()
}

/// Reads `<field name="password" type="char">x</field>`.
fn element_of_field(text: &[u8], name: &Range<usize>, closed: usize) -> Option<(Link, usize)> {
    const ELEMENTS: [&[u8]; 12] = [
        b"field",
        b"param",
        b"parameter",
        b"property",
        b"entry",
        b"data",
        b"setting",
        b"var",
        b"arg",
        b"string",
        b"item",
        b"attribute",
    ];
    let window = name.start.saturating_sub(NAME_ATTRIBUTE_LIMIT);
    let head = text.cut(window, name.start);
    let tag = head.tail(memrchr(b'<', head)? + 1);
    let element = tag.cut(0, tag.skip(0, is_token));
    let attribute = tag.cut(
        0,
        tag.skip_back(tag.len(), |byte| is_quote(byte) || byte == b'\\'),
    );
    let names: [&[u8]; 2] = [b"name=", b"key="];
    let mut heads = names
        .iter()
        .filter_map(|name| attribute.strip_suffix(*name));
    let is_name = heads.any(|head| head.last().is_some_and(u8::is_ascii_whitespace));
    let is_field = ELEMENTS.contains(&element) && is_name;
    let start = is_field.then(|| after_attributes(text, closed)).flatten()?;
    Some((Link::Tag, start))
}

fn after_attributes(text: &[u8], start: usize) -> Option<usize> {
    if text.at(start) == b'>' {
        return Some(start + 1);
    }
    let mut next = skip_space(text, start);
    if next == start {
        return None;
    }
    let limit = start + TAG_LIMIT;
    while next < limit {
        if text.at(next) == b'>' {
            return Some(next + 1);
        }
        let end = text.skip(next, |byte| is_token(byte) || matches!(byte, b':' | b'.'));
        if end == next || text.at(end) != b'=' {
            return None;
        }
        next = skip_space(text, string(text, end + 1)?.after);
    }
    None
}

/// Reads `<name>password</name><value><string>…` and `<key>password</key>⏎<string>…`.
fn value_element(text: &[u8], name: &Range<usize>) -> Option<(Link, usize)> {
    const NAMES: [&[u8]; 3] = [b"name", b"key", b"field"];
    let open = text.skip_back(name.start - 1, is_token);
    let element = text.cut(open, name.start - 1);
    let is_name = NAMES
        .iter()
        .any(|known| element.eq_ignore_ascii_case(known));
    let closing = text.tail(name.end).strip_prefix(b"</")?;
    if !is_name || !closing.starts_with(element) {
        return None;
    }
    let after = skip_space(text, name.end + element.len() + 3);
    let start = skip_type_tags(text, after);
    (start > after).then_some((Link::Tag, start))
}

/// Skips the tags that tell the type of a value: `<value><string>`.
pub(super) fn skip_type_tags(text: &[u8], start: usize) -> usize {
    const TYPES: [&[u8]; 6] = [b"value", b"string", b"int", b"i4", b"integer", b"base64"];
    let mut next = start;
    while text.at(next) == b'<' {
        let end = text.skip(next + 1, is_word);
        let is_type = TYPES.contains(&text.cut(next + 1, end));
        match after_attributes(text, end) {
            Some(after) if is_type => next = skip_space(text, after),
            _ => break,
        }
    }
    next
}

/// Reads a field of a form: `form-data; name="password"⏎⏎value`.
fn form_part(text: &[u8], name: &Range<usize>) -> Option<usize> {
    const GAPS: [&[u8]; 4] = [b"\r\n\r\n", b"\n\n", b"\\r\\n\\r\\n", b"\\n\\n"];
    let quote = name.start.checked_sub(1)?;
    let open = text.skip_back(quote, |byte| byte == b'\\');
    if text.before(open) != b'=' {
        return None;
    }
    let head = text.cut(open.saturating_sub(64), open);
    memmem::find(head, b"form-data")?;
    let headers = text.cut(name.end, name.end + FORM_HEADERS_LIMIT);
    let gaps = GAPS.iter();
    let ends = gaps.filter_map(|gap| Some(memmem::find(headers, gap)? + gap.len()));
    Some(name.end + ends.min()?)
}

/// Reads `(b'key', b'value')` of header lists, `('key', '=', 'value')` of search domains and
/// `('key', 'value')` of forms.
fn pair(text: &[u8], name: &Range<usize>, start: usize) -> Option<(Link, usize)> {
    let Some(second) = string(text, start) else {
        let end = end_of_number_or_call(text, start)?;
        return closes_pair(text, name, end).then_some((Link::Pair, start));
    };
    let word = text.cut(second.start, second.end);
    let next = text.skip(second.after, is_blank);
    if is_operator(word) && text.at(next) == b',' {
        return Some((Link::Operator, text.skip(next + 1, is_blank)));
    }
    if is_option(text, name) && !word.starts_with(b"-") {
        return Some((Link::Argument, start));
    }
    let key = text.cut(name.start, name.end);
    let is_bytes = text.at(name.start.saturating_sub(2)) == b'b';
    let is_header = key.contains(&b'-')
        || [&b"cookie"[..], b"authorization"]
            .iter()
            .any(|known| key.eq_ignore_ascii_case(known));
    if is_bytes || is_header {
        return Some((Link::HeaderPair, start));
    }
    let is_name = (classify(word).is_some() && word != key) || is_name_of_column(word);
    let is_token = matches!(classify_title(key), Some(Field::Token | Field::Tokens));
    let is_text =
        scheme_length(word) == 0 && word.contains(&b' ') && !word.iter().any(u8::is_ascii_digit);
    let is_title = is_title_of(word, key) || (is_token && is_text);
    let is_value = !is_name && !is_title;
    (is_value && closes_pair(text, name, second.after)).then_some((Link::Pair, start))
}

/// Returns the end of `4821` or `Markup('…')`.
fn end_of_number_or_call(text: &[u8], start: usize) -> Option<usize> {
    let (argument, depth) = innermost_argument(text, start);
    if depth == 0 {
        let end = text.skip(start, |byte| byte.is_ascii_digit());
        return (end > start).then_some(end);
    }
    let end = string(text, argument)?.after;
    let brackets = text.cut(end, end + depth);
    (brackets.len() == depth && brackets.iter().all(|&byte| byte == b')')).then_some(end + depth)
}

/// Recognises ordinary fields of Odoo in lists of names and the direction of sorting.
fn is_name_of_column(word: &[u8]) -> bool {
    const NAMES: [&[u8]; 14] = [
        b"id",
        b"active",
        b"lang",
        b"tz",
        b"state",
        b"type",
        b"sequence",
        b"company",
        b"create_date",
        b"write_date",
        b"create_uid",
        b"write_uid",
        b"asc",
        b"desc",
    ];
    let is_relation = word.ends_with(b"_id") || word.ends_with(b"_ids");
    is_relation || NAMES.iter().any(|name| word.eq_ignore_ascii_case(name))
}

/// Recognises `API Key` and `Your API Key`, the titles of the field `api_key`.
fn is_title_of(word: &[u8], name: &[u8]) -> bool {
    let is_same = |(&shown, &expected): (&u8, &u8)| {
        let are_spaces = matches!(shown, b' ' | b'-') && matches!(expected, b'_' | b'-');
        are_spaces || shown.eq_ignore_ascii_case(&expected)
    };
    let Some(first) = word.len().checked_sub(name.len()) else {
        return false;
    };
    let is_end = first == 0 || word.before(first) == b' ';
    let is_text = |&byte: &u8| byte.is_ascii_alphabetic() || matches!(byte, b' ' | b'-');
    let is_title = first == 0 || word.iter().all(is_text);
    word != name && is_end && is_title && word.tail(first).iter().zip(name).all(is_same)
}

/// An argument with a name: `Credentials(login='bob')`.
pub(super) struct NamedArgument {
    /// The value, unless the name itself tells that it is a secret.
    pub(super) secret: Option<Range<usize>>,
}

/// Reads the first argument of `Credentials(login='bob')` or `(login='bob')`.
pub(super) fn named_argument(text: &[u8], start: usize) -> Option<NamedArgument> {
    let bracket = text.skip(start, |byte| is_word(byte) || byte == b'.');
    let name = text.skip(bracket + 1, is_blank);
    let end = text.skip(name, is_word);
    if text.at(bracket) != b'(' || end == name || text.at(end) != b'=' {
        return None;
    }
    let value = string(text, end + 1)?.range();
    let is_known = classify(text.cut(name, end)).is_some();
    Some(NamedArgument {
        secret: (!is_known).then_some(value),
    })
}

/// What a call is cut at: `Credentials(uid=2, login=` before `'bob')`.
pub(super) enum LastArgument {
    /// A known field that is read by itself.
    Field,
    Value(Range<usize>),
}

/// Finds the quoted argument right after a beginning of a call that has no quotes.
///
/// The whole beginning is a name, as in `credentials: login='bob'`, only if `may_be_field` is true.
pub(super) fn last_argument(
    text: &[u8],
    beginning: Range<usize>,
    may_be_field: bool,
) -> Option<LastArgument> {
    let value = string(text, beginning.end)?.range();
    let found = text.cut(beginning.start, beginning.end);
    if let Some(head) = found.strip_suffix(b"=") {
        let name = head.skip_back(head.len(), is_word);
        let is_after_border = name > 0 && b"([{, ".contains(&head.before(name));
        let is_whole = is_after_border || (name == 0 && may_be_field);
        let name = head.tail(name);
        if is_whole && is_written_as_field(name) && classify(name).is_some() {
            return Some(LastArgument::Field);
        }
    }
    let is_call = found.contains(&b'(') && matches!(found.last(), Some(b'(' | b'=' | b','));
    is_call.then_some(LastArgument::Value(value))
}

/// Recognises the next field in `Invalid credentials: 'login': 'bob'`.
///
/// `may_be_title` tells that the name may be written as a title: `Login: bob`.
pub(super) fn is_name_with_value(text: &[u8], start: usize, may_be_title: bool) -> bool {
    let is_part_of_quote = |byte: u8| is_quote(byte) || byte == b'\\';
    let first = text.skip(start, is_part_of_quote);
    let end = text.skip(first, is_token);
    let quote = text.cut(start, first);
    let name = text.cut(first, end);
    let is_closed = text.tail(end).starts_with(quote);
    let sign = text.skip(end + quote.len(), is_blank);
    let next = text.at(sign + 1);
    let is_key = !quote.is_empty() && text.at(sign) == b':';
    let is_title = may_be_title && !name.iter().any(u8::is_ascii_digit);
    let is_secret = |field: Field| {
        let secrecy = field.secrecy();
        field == Field::Login || secrecy.hides_any_value() || secrecy == Secrecy::LongValues
    };
    is_closed
        && matches!(text.at(sign), b':' | b'=')
        && (is_blank(next) || is_quote(next))
        && (is_key || is_title || is_written_as_field(name))
        && classify(name).is_some_and(is_secret)
}

/// Tells `db_password` from a value that ends like a name: `Xk7Password`.
fn is_written_as_field(name: &[u8]) -> bool {
    let is_part = |byte: &u8| byte.is_ascii_lowercase() || matches!(byte, b'_' | b'-');
    name.iter().all(is_part)
}

/// Tells whether the brackets hold nothing but the name and the value that ends at `end`.
///
/// `("login", "id")` is a list of columns in SQL.
fn closes_pair(text: &[u8], name: &Range<usize>, end: usize) -> bool {
    let quote = name.start.saturating_sub(1);
    let open = text.skip_back(quote, |byte| byte == b'\\' || byte == b'u');
    let close = text.at(text.skip(end, is_blank));
    let is_column = text.at(quote) == b'"';
    match text.before(open) {
        b'(' => close == b')' && !is_column && !follows_in(text, open - 1),
        b'[' => close == b']' && is_in_list_of_pairs(text, open - 1),
        _ => false,
    }
}

/// Tells whether the brackets hold the values of `x in (…)` or `('x', 'in', (…))`.
fn follows_in(text: &[u8], bracket: usize) -> bool {
    let is_between = |byte: u8| is_blank(byte) || is_quote(byte) || matches!(byte, b',' | b'\\');
    let end = text.skip_back(bracket, is_between);
    let word = text.skip_back(end, is_word);
    text.cut(word, end).eq_ignore_ascii_case(b"in")
}

/// Tells `[["login", "bob"], ["password", "x"]]` from a list of names.
fn is_in_list_of_pairs(text: &[u8], bracket: usize) -> bool {
    let before = text.skip_back(bracket, is_blank);
    if text.before(before) != b',' {
        return text.before(before) == b'[';
    }
    let previous = text.cut(0, text.skip_back(before - 1, is_blank));
    previous.ends_with(b"]") && !previous.ends_with(b"[]")
}

fn is_operator(word: &[u8]) -> bool {
    const OPERATORS: [&[u8]; 11] = [
        b"=",
        b"!=",
        b"<>",
        b"in",
        b"not in",
        b"like",
        b"ilike",
        b"=like",
        b"=ilike",
        b"not like",
        b"not ilike",
    ];
    OPERATORS
        .iter()
        .any(|known| word.eq_ignore_ascii_case(known))
}

/// Reads `name='password', value='…'` and `{"key": "password", "value": "…"}`.
fn described_value(text: &[u8], start: usize) -> Option<(Link, usize)> {
    let is_quote_or_slash = |byte: u8| is_quote(byte) || byte == b'\\';
    let word = text.skip(start, is_quote_or_slash);
    let end = text.skip(word, is_word);
    if !text.cut(word, end).eq_ignore_ascii_case(b"value") {
        return None;
    }
    let sign = text.skip(text.skip(end, is_quote_or_slash), is_blank);
    let has_sign = matches!(text.at(sign), b'=' | b':');
    has_sign.then(|| (Link::Entry, text.skip(sign + 1, is_gap)))
}

/// Reads the value of an HTML field: `name="csrf_token" type="hidden" value="..."`.
fn attribute(text: &[u8], start: usize) -> Option<(Link, usize)> {
    let limit = start + TAG_LIMIT;
    let mut next = start;
    while next < limit {
        let end = text.skip(next, is_token);
        if end == next || text.at(end) != b'=' {
            return None;
        }
        if matches!(text.cut(next, end), b"value" | b"content") {
            return Some((Link::Entry, end + 1));
        }
        next = text.skip(string(text, end + 1)?.after, is_blank);
    }
    None
}

/// Tells whether the name is an option of a command: `--db_password`.
fn is_option(text: &[u8], name: &Range<usize>) -> bool {
    let start = text.skip_back(name.start, |byte| byte == b'-');
    name.start - start == 2 && !is_word(text.before(start))
}

fn argument(text: &[u8], name: &Range<usize>, start: usize) -> Option<(Link, usize)> {
    let has_value = !matches!(
        text.at(start),
        0 | b'\r' | b'\n' | b'-' | b'|' | b']' | b'\\'
    );
    (is_option(text, name) && has_value).then_some((Link::Argument, start))
}

/// Reads SQL conditions: `login IN (...)`, `email ILIKE '...'`.
fn operator(text: &[u8], start: usize) -> Option<(Link, usize)> {
    let mut next = start;
    let words: [&[u8]; 7] = [
        b"not ", b"in ", b"like ", b"ilike ", b"!= ", b"<> ", b"=ilike ",
    ];
    for word in words {
        if text.cut(next, next + word.len()).eq_ignore_ascii_case(word) {
            next += word.len();
        }
    }
    let first = text.at(next);
    let is_escape_string =
        first == b'E' && is_quote(text.at(text.skip(next + 1, |byte| byte == b'\\')));
    (next > start && (is_quote(first) || first == b'(' || is_escape_string))
        .then_some((Link::Operator, next))
}

/// Returns the text of an element up to its closing tag.
pub(super) fn element(text: &[u8], start: usize) -> Option<Range<usize>> {
    const CDATA: &[u8] = b"<![CDATA[";
    let start = skip_type_tags(text, skip_space(text, start));
    let rest = text.cut(start, start + ELEMENT_LIMIT);
    if let Some(data) = rest.strip_prefix(CDATA) {
        let from = start + CDATA.len();
        return Some(from..from + memmem::find(data, b"]]>")?);
    }
    let end = start + memchr(b'<', rest)?;
    let slash = text.skip(end + 1, |byte| byte == b'\\');
    (text.at(slash) == b'/').then(|| start..trim_space(text, start, end))
}

/// Returns the value of a field of a form: it ends before the border of the next one.
pub(super) fn form_value(text: &[u8], start: usize) -> Range<usize> {
    const BORDERS: [&[u8]; 4] = [b"\r\n--", b"\n--", b"\\r\\n--", b"\\n--"];
    const BREAKS: [&[u8]; 2] = [b"\\r\\n", b"\\n"];
    let first_of = |text: &[u8], known: &[&[u8]]| {
        let found = known.iter().filter_map(|known| memmem::find(text, known));
        found.min()
    };
    let rest = text.cut(start, start + ELEMENT_LIMIT);
    let end = first_of(rest, &BORDERS).unwrap_or_else(|| {
        let line = rest.cut(0, rest.line_end(0));
        first_of(line, &BREAKS).unwrap_or(line.len())
    });
    start..trim_space(text, start, start + end)
}

/// Returns `end` without the spaces and line breaks before it.
fn trim_space(text: &[u8], start: usize, end: usize) -> usize {
    let mut end = end;
    loop {
        let value = text.cut(start, end);
        let length = value.skip_back(value.len(), |byte| byte.is_ascii_whitespace());
        let is_escape =
            value.cut(0, length).ends_with(b"\\n") || value.cut(0, length).ends_with(b"\\r");
        if !is_escape {
            return start + length;
        }
        end = start + length - 2;
    }
}

#[cfg(test)]
mod tests {
    use super::super::values::{Ending, Quoted};
    use super::*;
    use crate::log::prefix::Prefix;
    use crate::masking::view::View;

    fn place(text: &[u8], name: &[u8]) -> Range<usize> {
        let start = memmem::find(text, name).unwrap();
        start..start + name.len()
    }

    #[test]
    fn every_way_to_attach_a_value_is_read() {
        let cases: [(&[u8], Link, &[u8]); 30] = [
            (b"GET /x?key=abc&y=1 HTTP", Link::Assignment, b"abc"),
            (b"{'key': 'a b', 'c': 1}", Link::Entry, b"a b"),
            (b"{'key': \"it's\"}", Link::Entry, b"it's"),
            (br"{'key': 'it\'s'}", Link::Entry, br"it\'s"),
            (
                br#"{\"key\": \"a\\\"b\", \"c\": 1}"#,
                Link::Entry,
                br#"a\\\"b"#,
            ),
            (br#"{"key": "end\\", "c": 1}"#, Link::Entry, br"end\\"),
            (
                br#"{\\\"key\\\": \\\"a b\\\", \\\"c\\\": 1}"#,
                Link::Entry,
                b"a b",
            ),
            (b"(b'key',\n  b'v=1; x')", Link::HeaderPair, b"v=1; x"),
            (b"[('key', '=', 'olena')]", Link::Operator, b"olena"),
            (b"key = v5", Link::Operator, b"v5"),
            (b"\"t\".\"key\" = 'O''Brien'", Link::Operator, b"O''Brien"),
            (b"lower(key)='x y'", Link::Operator, b"x y"),
            (b"key ILIKE '%ol%'", Link::Operator, b"%ol%"),
            (b"key IN 'v6'", Link::Operator, b"v6"),
            (b"<ns:key>v1</ns:key>", Link::Tag, b"v1"),
            (b"name=\"key\" value=\"v2\"", Link::Entry, b"v2"),
            (b"key: v3 next", Link::Colon, b"v3"),
            (b"{'key': 123}", Link::Entry, b"123"),
            (b"<key type=\"a>b\" x:y='z'>v7</key>", Link::Tag, b"v7"),
            (b"<ns:key\n a=\"b\">v8</ns:key>", Link::Tag, b"v8"),
            (
                b"<name>key</name>\n<value><string>v9</string>",
                Link::Tag,
                b"v9",
            ),
            (
                br"<name>key</name>\n  <string>v10</string>",
                Link::Tag,
                b"v10",
            ),
            (b"('key', 'v11')", Link::Pair, b"v11"),
            (br#"[[\"key\", \"v12\"]]"#, Link::Pair, b"v12"),
            (b"('key', 4821)", Link::Pair, b"4821"),
            (b"x --key v13 --y", Link::Argument, b"v13"),
            (b"['x', '--key', 'v14']", Link::Argument, b"v14"),
            (b"name='key', value='v15'", Link::Entry, b"v15"),
            (b"{\"x\": \"key\", \"value\": \"v16\"}", Link::Entry, b"v16"),
            (
                b"name=\"key\" type=\"x\" value=\"v17\"",
                Link::Entry,
                b"v17",
            ),
        ];
        for (text, expected_link, expected) in cases {
            let (link, start) = link(text, &place(text, b"key")).unwrap();
            let view = View::new(text, 0, Prefix::None.lines_of(b""));
            let end_of_bare = || {
                let ending = Ending::new(&view, start, link, false);
                start..ending.find(&view, start)
            };
            let value = string(text, start).map_or_else(end_of_bare, Quoted::range);
            let shown = String::from_utf8_lossy(text);
            assert_eq!((link, &text[value]), (expected_link, expected), "{shown}");
        }
    }

    #[test]
    fn names_without_values_are_skipped() {
        for text in [
            &b"['key', 'name']"[..],
            b"key::text",
            b"\"key\", \"b\"",
            b"key => 1",
            b"('key', 'name', 'x')",
            b"('key', 'login')",
            b"['key', 'v']",
            b"[], ['key', 'v']",
            b"('key', 'KEY')",
            b"('key', 'write_date')",
            b"<key/>v",
            b"<key type=\"x\"/>v",
            b"<key reset>v",
            b"<td>key</td><value>v</value>",
            b"--key --other",
            b"--key",
            b"- key v",
            b"name=\"key\"\n\nv",
        ] {
            let shown = String::from_utf8_lossy(text);
            assert_eq!(link(text, &place(text, b"key")), None, "{shown}");
        }
    }

    #[test]
    fn words_after_operators_are_not_values() {
        for (text, is_value) in [
            (&b"key in Edge"[..], false),
            (b"key like Every", false),
            (b"key LIKE E'a'", true),
            (br"key LIKE E\'a\'", true),
            (b"key IN ('a')", true),
        ] {
            let shown = String::from_utf8_lossy(text);
            assert_eq!(
                link(text, &place(text, b"key")).is_some(),
                is_value,
                "{shown}"
            );
        }
    }

    #[test]
    fn elements_are_read_to_the_closing_tag() {
        for (text, expected) in [
            (&b"my long pass</password>"[..], Some(&b"my long pass"[..])),
            (b"\r\n  abc\n</password>", Some(b"abc")),
            (br"\n  abc\n</password>", Some(b"abc")),
            (b"<string>abc</string>", Some(b"abc")),
            (b"<![CDATA[a<b]]></password>", Some(b"a<b")),
            (b"</password>", Some(b"")),
            (b"abc <password>", None),
            (b"abc", None),
        ] {
            let found = element(text, 0).map(|range| &text[range]);
            assert_eq!(found, expected, "{}", String::from_utf8_lossy(text));
        }
    }

    #[test]
    fn a_field_of_a_form_ends_before_the_border() {
        for line_break in ["\r\n", "\n", "\\r\\n", "\\n"] {
            let text = "form-data; name=\"key\"|Content-Type: text/plain||a b|c|--x|";
            let text = text.replace('|', line_break);
            let (link, start) = link(text.as_bytes(), &place(text.as_bytes(), b"key")).unwrap();
            assert_eq!(link, Link::FormPart);
            let value = &text[form_value(text.as_bytes(), start)];
            assert_eq!(value, format!("a b{line_break}c"));
        }
        assert_eq!(form_value(b"abc\\r\\n", 0), 0..3);
        assert_eq!(form_value(b"abc\r\nd", 0), 0..3);
    }
}
