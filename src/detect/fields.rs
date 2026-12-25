//! Values of named fields.

use std::ops::Range;

use memchr::{memchr_iter, memchr2_iter, memmem};

use super::keys::{Field, Secrecy, classify, classify_title};
use super::links::{self, LastArgument, Link};
use super::runs::Run;
use super::shapes::{is_email, scheme_length};
use super::values::{self, Ending};
use super::{Method, Page, Rule, Span, Surroundings};
use crate::bytes::{Bytes, is_blank, is_quote, is_token, is_word, skip_escape};
use crate::masking::kind::Kind;
use crate::masking::mask::mask_length;

const TEXT_LIMIT: usize = 200;
const LINE_LIMIT: usize = 4096;
const NESTED_LIST_LIMIT: usize = 2048;
pub(crate) const SHORTEST_PIN: usize = 4;

const fn rule(name: &'static str) -> Rule {
    Rule::new(Method::Field, name)
}

pub(super) fn name_around(text: &[u8], stem: &Range<usize>) -> Range<usize> {
    let is_name = |byte: u8| is_word(byte) || byte == b'-';
    let start = skip_escape(text, text.skip_back(stem.start, is_name));
    let start = text.skip(start, |byte| byte == b'-').min(stem.start);
    start..text.skip(stem.end, is_name)
}

/// Returns the name `key` together with `API` before it if this is a name of a secret.
pub(super) fn title_around(text: &[u8], name: &Range<usize>) -> Option<Range<usize>> {
    let word = text.cut(name.start, name.end);
    let is_key = [&b"key"[..], b"keys"]
        .iter()
        .any(|known| word.eq_ignore_ascii_case(known));
    if !is_key || text.before(name.start) != b' ' {
        return None;
    }
    let first = text.skip_back(name.start - 1, |byte| byte.is_ascii_alphanumeric());
    let title = skip_escape(text, first)..name.end;
    classify_title(text.cut(title.start, title.end)).map(|_| title)
}

pub(super) fn read(
    page: &mut Page<'_>,
    field: Field,
    name: &Range<usize>,
    link: Link,
    start: usize,
) {
    let text = page.text;
    page.mentions_person |= field.is_contact();
    if field == Field::Login && link == Link::Colon {
        return login_line(page, name, start);
    }
    if link == Link::FormPart {
        return value(page, field, links::form_value(text, start));
    }
    let mut start = start;
    if link == Link::Tag
        && let Some(content) = links::element(text, start)
    {
        if !is_wrapped(text, field, content.start) {
            return text_of_element(page, field, name, content);
        }
        start = content.start;
    }
    if is_followed_by_field(text, field, link, start) {
        return;
    }
    if field.is_password_or_token()
        && let Some(argument) = argument_of_random_word(text, start)
    {
        value(page, field, argument);
    }
    if field == Field::Credentials && arguments_of_credentials(page, start) {
        return;
    }
    if field.may_hold_fields() && link == Link::Operator {
        let pairs = values::pairs(text, start);
        if !pairs.is_empty() {
            let names = pairs.iter().map(|pair| pair.name.clone());
            for name in names.filter(|name| is_random_word(text, name.start)) {
                value(page, field, name);
            }
            return parts(page, field, pairs);
        }
    }
    let start = match argument_of_calls(text, link, field, start) {
        Argument::Start(start) => start,
        Argument::Whole(range) => return value(page, field, range),
        Argument::Named(range) => {
            if let Some(range) = range {
                value(page, field, range);
            }
            return;
        }
    };
    value_at(page, field, name, link, start);
}

/// Reads the value of any form that starts at `start`.
fn value_at(page: &mut Page<'_>, field: Field, name: &Range<usize>, link: Link, start: usize) {
    let text = page.text;
    if let Some(range) = values::triple_quoted(text, start) {
        value(page, field, range);
    } else if let Some(quoted) = values::string(text, start) {
        if !is_table_of_column(text, quoted) {
            value(page, field, quoted.range());
        }
    } else if field.is_password_or_token() && starts_structure(text, field, link, start) {
        let (items, _) = items(page, field, start);
        if field.may_hold_fields() || !is_description_of_field(text, &items) {
            parts(page, field, items);
        }
    } else if starts_list(text, link, start) {
        list(page, field, start);
    } else if may_start_value(text, field, start) {
        bare(page, field, name, link, start);
    }
}

/// Recognises `{'type': 'char', 'string': 'New Password'}` of `fields_get`.
fn is_description_of_field(text: &[u8], items: &[values::Item]) -> bool {
    const TYPES: [&[u8]; 6] = [b"char", b"text", b"html", b"binary", b"json", b"boolean"];
    let part = |range: &Range<usize>| text.cut(range.start, range.end);
    let mut items = items.iter();
    items.any(|item| part(&item.name) == b"type" && TYPES.contains(&part(&item.content)))
}

/// Tells a password that begins with a bracket and a mask from other brackets.
fn may_start_value(text: &[u8], field: Field, start: usize) -> bool {
    let is_structure = text.at(start) == b'{' && !field.is_password();
    !is_structure && mask_length(text.tail(start)).is_none()
}

pub(super) fn whole(page: &mut Page<'_>, field: Field, around: &Surroundings<'_>) {
    page.mentions_person |= field.is_contact();
    let field = match field {
        _ if around.is_in_credentials && !hides(field, page.text) => Field::Credentials,
        Field::Passwords if !around.may_be_count => Field::Password,
        _ => field,
    };
    value(page, field, 0..page.text.len());
}

enum Argument {
    Start(usize),
    Whole(Range<usize>),
    /// The arguments have names; the first one is here unless its name tells that it is a secret.
    Named(Option<Range<usize>>),
}

/// Tells whether the text of an element is a list or has quotes that do not belong to a secret.
fn is_wrapped(text: &[u8], field: Field, start: usize) -> bool {
    !field.secrecy().hides_any_value() && (is_quote(text.at(start)) || text.at(start) == b'[')
}

/// Recognises `Invalid credentials: login: bob` and `credentials = login: bob`.
fn is_followed_by_field(text: &[u8], field: Field, link: Link, start: usize) -> bool {
    let may_be_title = match link {
        Link::Colon => field.is_password_or_token() && field != Field::Authorization,
        Link::Assignment | Link::Operator => field.may_hold_fields(),
        _ => false,
    };
    may_be_title && links::is_name_with_value(text, start, field.may_hold_fields())
}

fn text_of_element(page: &mut Page<'_>, field: Field, name: &Range<usize>, content: Range<usize>) {
    if field.secrecy() == Secrecy::ValuesOfKnownShape {
        parts_of_element(page, field, name, content);
    } else {
        value(page, field, content);
    }
}

/// Reads `0671234567, 0501234567` and `0671234567 (mobile)`.
fn parts_of_element(page: &mut Page<'_>, field: Field, name: &Range<usize>, text: Range<usize>) {
    let before = page.spans.len();
    value(page, field, text.clone());
    if page.spans.len() > before {
        return;
    }
    let mut start = text.start;
    while start < text.end {
        let is_border = |byte: u8| matches!(byte, b',' | b';');
        let first = page.text.skip(start, is_blank);
        let end = page
            .text
            .cut(0, text.end)
            .skip(first, |byte| !is_border(byte));
        let before = page.spans.len();
        value(page, field, first..end);
        if page.spans.len() == before && first < end {
            bare(page, field, name, Link::Tag, first);
        }
        start = end + 1;
    }
}

/// Goes inside the calls around a value: `Markup('…')`, `lower(unaccent('…'))` and
/// `datetime.date(1990, 5, 6)`.
fn argument_of_calls(text: &[u8], link: Link, field: Field, start: usize) -> Argument {
    let (inner, depth) = values::innermost_argument(text, start);
    let is_password = field.is_password_or_token() && is_random_word(text, start);
    let named = links::named_argument(text, start).filter(|_| field.is_password_or_token());
    if depth == 0 && named.is_none() || is_password || is_source_of_traceback(text, start) {
        return Argument::Start(start);
    }
    if depth > 0 && (values::string(text, inner).is_some() || text.at(inner) == b'[') {
        return Argument::Start(inner);
    }
    if field == Field::Credentials && is_recordset(text, inner) {
        return Argument::Named(None);
    }
    let is_shown_object = link == Link::Entry && field.secrecy().hides_any_value();
    let is_shown_object = is_shown_object || named.is_some();
    let first = inner + usize::from(depth == 0);
    let arguments = (is_shown_object || field == Field::Identity)
        .then(|| values::arguments(text, first))
        .flatten()
        .filter(|range| ends_value(text.at(range.end + depth.max(1))))
        .filter(|range| {
            field == Field::Identity || has_quoted_text(text.cut(range.start, range.end))
        });
    match (arguments, named) {
        (Some(arguments), _) => Argument::Whole(arguments),
        (None, Some(named)) => Argument::Named(named.secret),
        (None, None) => Argument::Start(start),
    }
}

/// Tells `Secret(value='x')` from the password `aBc(dEf)`.
fn has_quoted_text(arguments: &[u8]) -> bool {
    let first = arguments.cut(0, arguments.skip(0, |byte| !matches!(byte, b',' | b'=')));
    let is_random = first.iter().all(|&byte| !is_quote(byte) && byte != b' ')
        && first.iter().any(u8::is_ascii_digit)
        && first.iter().any(u8::is_ascii_alphabetic);
    !is_random && arguments.iter().any(|&byte| is_quote(byte))
}

/// Recognises the arguments of `res.users(5, 7)`.
fn is_recordset(text: &[u8], arguments: usize) -> bool {
    let end = text.skip(arguments, |byte| {
        byte.is_ascii_digit() || is_blank(byte) || byte == b','
    });
    let model = text.skip_back(arguments.saturating_sub(1), |byte| {
        byte.is_ascii_lowercase() || matches!(byte, b'_' | b'.')
    });
    text.at(end) == b')' && text.cut(model, arguments).contains(&b'.')
}

/// Returns `a` of the password `Xk7Lm("a")`: it only looks like a call.
fn argument_of_random_word(text: &[u8], start: usize) -> Option<Range<usize>> {
    let (inner, depth) = values::innermost_argument(text, start);
    let quoted = (depth > 0 && is_random_word(text, start)).then(|| values::string(text, inner))?;
    quoted.map(values::Quoted::range)
}

fn is_random_word(text: &[u8], start: usize) -> bool {
    let word = text.cut(start, text.skip(start, is_word));
    word.iter().any(u8::is_ascii_digit)
}

pub(super) fn ends_value(byte: u8) -> bool {
    byte <= b' ' || is_quote(byte) || b",;}])<>\\".contains(&byte)
}

fn list(page: &mut Page<'_>, field: Field, start: usize) {
    let run = Run::List(field);
    let items = if page.runs.covers(run, start) {
        values::list(page.text.cut(0, start + NESTED_LIST_LIMIT), start).0
    } else {
        let (items, end) = values::list(page.text, start);
        page.runs.remember(run, start..end);
        items
    };
    for item in items {
        value(page, field, item);
    }
}

/// Hides the arguments of `Credentials(5, 'x', token='y')`; returns false if this is not a whole
/// call.
fn arguments_of_credentials(page: &mut Page<'_>, start: usize) -> bool {
    let text = page.text;
    let bracket = values::word(text, start).end;
    let is_named = links::named_argument(text, start).is_some();
    let is_call = is_named || bracket > start && !is_random_word(text, start);
    if text.at(bracket) != b'('
        || !is_call
        || is_recordset(text, bracket + 1)
        || is_source_of_traceback(text, start)
    {
        return false;
    }
    let (items, end) = items(page, Field::Credentials, bracket);
    let is_closed = text.before(end) == b')';
    if items.iter().any(|item| item.is_quoted) {
        parts(page, Field::Credentials, items);
        return is_closed;
    }
    let is_whole = items.len() > 1 && is_closed && ends_value(text.at(end));
    if is_whole {
        credential(page, start..end);
    }
    is_whole
}

/// Returns the values of `{'bob': 'x', 'eve': ['y']}` and the offset where they end.
fn items(page: &mut Page<'_>, field: Field, start: usize) -> (Vec<values::Item>, usize) {
    let run = Run::List(field);
    if page.runs.covers(run, start) {
        return values::items(page.text.cut(0, start + NESTED_LIST_LIMIT), start);
    }
    let (items, end) = values::items(page.text, start);
    page.runs.remember(run, start..end);
    (items, end)
}

/// Hides parts of a secret, except those with their own field, which is read by itself.
fn parts(page: &mut Page<'_>, outer: Field, items: Vec<values::Item>) {
    for item in items {
        let found = page.slice(&item.content);
        let own = classify(page.slice(&item.name));
        let own = own.filter(|own| own.secrecy().replaces(outer.secrecy()));
        if own.is_some_and(|own| outer != Field::Credentials || hides(own, found)) {
            continue;
        }
        if !(item.is_quoted || is_bare_part(page.text, outer, &item.content)) {
            continue;
        }
        let field = match outer {
            Field::Passwords => Field::Password,
            Field::Tokens => Field::Token,
            _ => outer,
        };
        value(page, field, item.content);
    }
}

/// Tells a secret without quotes from a small number, an option and a name in a line of code.
fn is_bare_part(text: &[u8], outer: Field, part: &Range<usize>) -> bool {
    let found = text.cut(part.start, part.end);
    if outer == Field::Credentials {
        return true;
    }
    let is_word = found.iter().any(u8::is_ascii_alphanumeric) && !found.starts_with(b"-");
    if !is_word || is_quote(text.at(part.end)) {
        return false;
    }
    let is_number = found.iter().all(u8::is_ascii_digit);
    let has_digit = found.iter().any(u8::is_ascii_digit);
    if !outer.is_password() {
        has_digit && !is_count(found)
    } else if is_number {
        found.len() >= SHORTEST_PIN
    } else {
        !is_source_of_traceback(text, part.start)
    }
}

/// Tells whether the field takes such a value for a secret whatever is around it.
fn hides(field: Field, found: &[u8]) -> bool {
    match field {
        Field::Password | Field::Authorization | Field::Custom(_) => true,
        Field::Passwords => !is_count(found),
        Field::Pin => found.iter().any(u8::is_ascii_digit),
        Field::Token => !is_short_token(found),
        Field::Tokens => !is_count(found) && !is_short_token(found),
        Field::Login | Field::Name | Field::Address => is_line(found),
        Field::Identity => is_identity(found),
        _ => false,
    }
}

/// Recognises the first name of `"res_users"."login"`.
fn is_table_of_column(text: &[u8], quoted: values::Quoted) -> bool {
    let column = quoted.after + 1;
    let quote = text.skip(column, |byte| byte == b'\\');
    text.at(quoted.start - 1) == b'"'
        && text.at(quoted.after) == b'.'
        && (is_word(text.at(column)) || text.at(quote) == b'"')
}

/// Tells a list from a password that begins with a bracket.
fn starts_list(text: &[u8], link: Link, start: usize) -> bool {
    let may_be_password = matches!(link, Link::Assignment | Link::Colon);
    matches!(text.at(start), b'[' | b'(')
        && (!may_be_password || values::string(text, start + 1).is_some())
}

/// Tells a list or a dictionary of secrets from a password that begins with a bracket.
fn starts_structure(text: &[u8], field: Field, link: Link, start: usize) -> bool {
    if !field.may_hold_fields() {
        let first = text.skip(start + 1, |byte| byte.is_ascii_whitespace());
        let is_dictionary = text.at(start) == b'{' && values::string(text, first).is_some();
        return is_dictionary || starts_list(text, link, start);
    }
    let may_be_password = matches!(link, Link::Assignment | Link::Colon);
    let is_open = |byte: u8| matches!(byte, b'[' | b'(');
    let is_close = |byte: u8| matches!(byte, b']' | b')');
    let first = text.skip(start, |byte| is_open(byte) || byte.is_ascii_whitespace());
    let end = text.skip(first, |byte| byte.is_ascii_digit());
    let after = text.skip(end, is_close);
    let is_code =
        end > first && (text.at(end) == b',' || after > end && ends_value(text.at(after)));
    text.at(start) == b'{'
        || is_open(text.at(start))
            && (!may_be_password || is_code || values::string(text, first).is_some())
}

fn bare(page: &mut Page<'_>, field: Field, name: &Range<usize>, link: Link, start: usize) {
    let text = page.text;
    let is_header = matches!(field, Field::Cookie | Field::Authorization);
    if is_header && link == Link::Colon {
        let run = Run::HeaderLine(field);
        let end = if let Some(end) = page.runs.end(run, start) {
            let near = text.cut(0, end.min(start + LINE_LIMIT));
            near.skip(start, |byte| byte != b';')
        } else {
            let end = values::header_end(text, start);
            page.runs.remember(run, start..end);
            end
        };
        return value(page, field, start..end);
    }
    let may_have_punctuation = field.is_password();
    let mut end = bare_end(page, start, link, may_have_punctuation);
    if link == Link::Operator && !may_have_punctuation {
        end = without_punctuation(text, start, end);
    }
    let found = text.cut(start, end);
    let unpunctuated = found.skip_back(found.len(), |byte| b",;)]}".contains(&byte));
    let unpunctuated = found.cut(0, unpunctuated);
    let is_empty_list = found.iter().all(|byte| b"[](){},;".contains(byte));
    if is_empty_list || values::is_placeholder(unpunctuated) {
        return;
    }
    if is_expression(text, name, link, start) {
        return;
    }
    let is_prose = link == Link::Colon
        && matches!(field, Field::Token | Field::Tokens | Field::Credentials)
        && found.len() < 16
        && !found.iter().any(u8::is_ascii_digit);
    if is_prose {
        return;
    }
    let may_be_field = link != Link::Assignment || field.may_hold_fields();
    let argument = links::last_argument(text, start..end, may_be_field)
        .filter(|_| field.is_password_or_token());
    match argument {
        Some(LastArgument::Field) => {}
        Some(LastArgument::Value(argument)) => {
            value(page, field, start..end);
            value(page, field, argument);
        }
        None => value(page, field, start..end),
    }
}

/// Drops the end of a sentence from `Token x7k2m9qa4b: expired`.
fn without_punctuation(text: &[u8], start: usize, end: usize) -> usize {
    let is_punctuation = |byte: u8| matches!(byte, b'.' | b':' | b'!' | b'?');
    let last = text.skip_back(end, is_punctuation);
    if last > start { last } else { end }
}

fn bare_end(page: &mut Page<'_>, start: usize, link: Link, may_have_punctuation: bool) -> usize {
    let ending = Ending::new(page.view, start, link, may_have_punctuation);
    let view = page.view;
    page.end_of_run(Run::Bare(ending), start, || ending.find(view, start))
}

fn is_expression(text: &[u8], name: &Range<usize>, link: Link, start: usize) -> bool {
    let first = text.at(start);
    if !matches!(link, Link::Assignment | Link::Operator | Link::Entry)
        || !(first.is_ascii_alphabetic() || first == b'_')
    {
        return false;
    }
    let Some(row) = near_line_start(text, start) else {
        return false;
    };
    if text.cut(row, row + 4) == b"    " {
        is_source_of_traceback(text, start)
    } else {
        link == Link::Operator && is_column(text, name, start)
    }
}

/// Tells whether the offset is in a line of code below `File "…", line 7, in check`.
fn is_source_of_traceback(text: &[u8], index: usize) -> bool {
    let row = near_line_start(text, index).filter(|&row| text.tail(row).starts_with(b"    "));
    row.and_then(|row| near_line_start(text, row.saturating_sub(1)))
        .is_some_and(|previous| text.tail(previous).starts_with(b"  File \""))
}

/// Compares `service_key` with the name `service_key` or `service key`.
fn is_same_name(column: &[u8], name: &[u8]) -> bool {
    let is_same =
        |(one, two): (&u8, &u8)| one.eq_ignore_ascii_case(two) || (*one == b'_' && *two == b' ');
    column.len() == name.len() && column.iter().zip(name).all(is_same)
}

/// Tells `u.login = p.email` and `password = self.password` from a password with a dot.
fn is_column(text: &[u8], name: &Range<usize>, start: usize) -> bool {
    let dot = text.skip(start, is_word);
    let column = text.cut(dot + 1, text.skip(dot + 1, is_word));
    let is_same_name = is_same_name(column, text.cut(name.start, name.end));
    let is_name_of_column = matches!(text.before(name.start), b'.' | b'"');
    text.at(dot) == b'.' && !column.is_empty() && (is_same_name || is_name_of_column)
}

/// Returns the start of the line unless it is far away: lines of code and messages are short.
pub(super) fn near_line_start(text: &[u8], index: usize) -> Option<usize> {
    let window = index.saturating_sub(LINE_LIMIT);
    let start = window + text.cut(window, index).line_start(index - window);
    (start > window || window == 0).then_some(start)
}

pub(super) fn value(page: &mut Page<'_>, field: Field, range: Range<usize>) {
    let found = page.text.cut(range.start, range.end);
    if values::is_placeholder(found) {
        return;
    }
    match field {
        Field::Password | Field::Passwords | Field::Pin => password(page, field, range),
        Field::Credentials => credential(page, range),
        Field::Token => token(page, range),
        Field::Tokens if !is_count(found) => token(page, range),
        Field::Session if is_session(found) => {
            page.add(range, Kind::Session, rule("session"));
        }
        Field::Cookie => cookies(page, &range),
        Field::Authorization => {
            let start = range.start + scheme_length(found);
            page.add(start..range.end, Kind::Token, rule("authorization"));
        }
        Field::Identity | Field::Card | Field::Cards | Field::Iban | Field::Phone => {
            number(page, field, range);
        }
        Field::Login if is_line(found) => login(page, range, false),
        Field::Name if is_line(found) => page.add(range, Kind::Name, rule("name")),
        Field::Address if is_line(found) => page.add(range, Kind::Address, rule("address")),
        Field::NameNearPerson if classify(found).is_some() => {}
        Field::NameNearPerson if is_line(found) => add_if_person(page, range, Kind::Name, "name"),
        Field::AddressNearPerson if is_line(found) => {
            add_if_person(page, range, Kind::Address, "address");
        }
        Field::Code if is_authorization_code(found) => page.add(range, Kind::Token, rule("code")),
        Field::Custom(kind) => page.add(range, kind, Rule::new(Method::Custom, "field")),
        _ => {}
    }
}

fn number(page: &mut Page<'_>, field: Field, range: Range<usize>) {
    let found = page.slice(&range);
    let (is_secret, kind, name) = match field {
        Field::Card => (is_number(found, 3), Kind::Card, "card"),
        Field::Cards => (is_number(found, 13), Kind::Card, "card"),
        Field::Iban => (is_account(found), Kind::Iban, "iban"),
        Field::Phone => (is_number(found, 5), Kind::Phone, "phone"),
        _ => (is_identity(found), Kind::Identity, "identity"),
    };
    if is_secret {
        page.add(range, kind, rule(name));
    }
}

fn password(page: &mut Page<'_>, field: Field, range: Range<usize>) {
    let found = page.slice(&range);
    let is_quoted = is_quote(page.text.before(range.start));
    let (is_secret, name) = match field {
        Field::Passwords => (is_quoted || !is_count(found), "password"),
        Field::Pin => (
            found.len() > LINE_LIMIT || found.iter().any(u8::is_ascii_digit),
            "pin",
        ),
        _ => (true, "password"),
    };
    if is_secret {
        page.add(range, Kind::Password, rule(name));
    }
}

/// Hides a part of credentials; an ordinary word there is not looked for in other places.
fn credential(page: &mut Page<'_>, range: Range<usize>) {
    let found = page.slice(&range);
    if is_email(found) {
        return login(page, range, false);
    }
    if !is_fetch_option(found) {
        let is_unlabelled =
            !found.iter().any(u8::is_ascii_digit) && found.iter().all(|&byte| is_token(byte));
        page.push(Span {
            range,
            kind: Kind::Password,
            rule: rule("credentials"),
            is_unlabelled,
        });
    }
}

fn add_if_person(page: &mut Page<'_>, range: Range<usize>, kind: Kind, name: &'static str) {
    if page.disabled.contains(&kind) {
        return;
    }
    page.spans_if_person.push(Span {
        range,
        kind,
        rule: rule(name),
        is_unlabelled: false,
    });
}

fn token(page: &mut Page<'_>, range: Range<usize>) {
    let found = page.slice(&range);
    if !is_short_token(found) {
        let start = range.start + scheme_length(found);
        page.add(start..range.end, Kind::Token, rule("token"));
    }
}

fn is_short_token(found: &[u8]) -> bool {
    found.len() < 4 || (found.len() < 6 && found.iter().all(u8::is_ascii_digit))
}

pub(super) fn login(page: &mut Page<'_>, range: Range<usize>, may_be_password: bool) {
    let kind = login_kind(page.slice(&range));
    page.push(Span {
        range,
        kind,
        rule: rule("login"),
        is_unlabelled: may_be_password && kind == Kind::Login,
    });
}

pub(crate) fn login_kind(value: &[u8]) -> Kind {
    if is_email(value) {
        Kind::Email
    } else {
        Kind::Login
    }
}

/// Reads `Login failed for db:x login:y from 10.0.0.1`; the login may contain spaces.
fn login_line(page: &mut Page<'_>, name: &Range<usize>, start: usize) {
    let text = page.text;
    let rest = text.cut(start, start + LINE_LIMIT);
    let rest = rest.cut(0, values::line_text_end(rest, 0));
    let range = if let Some(length) = memmem::rfind(rest, b" from ") {
        start..start + length
    } else if let Some(quoted) = values::string(text, start) {
        quoted.range()
    } else {
        start..bare_end(page, start, Link::Colon, false)
    };
    let line_start = near_line_start(text, start).unwrap_or(start);
    let head = text.cut(line_start, name.start);
    let may_be_password = memmem::find(head, b"failed").is_some();
    if !values::is_placeholder(page.slice(&range)) {
        login(page, range, may_be_password);
    }
}

fn cookies(page: &mut Page<'_>, range: &Range<usize>) {
    let mut start = range.start;
    while start < range.end {
        let rest = page.text.cut(start, range.end);
        let end = start + cookie_length(rest);
        let name = text_until_equals(page.text, start, end);
        let value = name.end + 1..end;
        if name.end < end && !values::is_placeholder(page.slice(&value)) {
            cookie(page, &name, value);
        }
        start = end + 1;
    }
}

/// Returns the length up to `;` or up to the next cookie in `lang=en; Path=/, im_x=abc`.
fn cookie_length(text: &[u8]) -> usize {
    let starts_cookie = |start: usize| {
        let name = text.skip(start, is_blank);
        let end = text.skip(name, is_token);
        end > name && text.at(end) == b'='
    };
    let mut ends = memchr2_iter(b';', b',', text);
    ends.find(|&end| text.at(end) == b';' || starts_cookie(end + 1))
        .unwrap_or(text.len())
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

fn is_number(text: &[u8], least: usize) -> bool {
    const LONGEST: usize = 40;
    let clean = |&byte: &u8| byte.is_ascii_digit() || b" +-().x/".contains(&byte);
    text.len() <= LONGEST && count_digits(text) >= least && text.iter().all(clean)
}

fn is_account(text: &[u8]) -> bool {
    const LONGEST: usize = 48;
    let clean = |&byte: &u8| byte.is_ascii_alphanumeric() || b" -./".contains(&byte);
    text.len() <= LONGEST && count_digits(text) >= 4 && text.iter().all(clean)
}

fn count_digits(text: &[u8]) -> usize {
    text.iter().filter(|byte| byte.is_ascii_digit()).count()
}

fn is_session(text: &[u8]) -> bool {
    const LENGTHS: Range<usize> = 8..1024;
    LENGTHS.contains(&text.len()) && text.iter().all(|&byte| is_token(byte))
}

/// Recognises the value of `tokens: 152340`, which is not a secret.
fn is_count(text: &[u8]) -> bool {
    let digits = text.cut(
        0,
        text.skip_back(text.len(), |byte| b"kKmM".contains(&byte)),
    );
    let clean = |byte: &u8| byte.is_ascii_digit() || b"-,.".contains(byte);
    count_digits(digits) > 0 && digits.iter().all(clean)
}

/// Recognises the values of `credentials` in the options of a browser request.
fn is_fetch_option(text: &[u8]) -> bool {
    [&b"omit"[..], b"same-origin", b"include"].contains(&text)
}

/// Tells the number of a document or a date from a word and from a sum such as `1250.00`.
fn is_identity(text: &[u8]) -> bool {
    const FEWEST_DIGITS: usize = 6;
    is_line(text) && !is_sum(text) && count_digits(text) >= FEWEST_DIGITS
}

/// Recognises `-1250.00`, `1,250.00`, `1.250,00` and `262.49999999999994`, but not `06.05.1990`.
fn is_sum(text: &[u8]) -> bool {
    let is_digit = |byte: u8| byte.is_ascii_digit();
    let text = text.strip_prefix(b"-").unwrap_or(text);
    let unit = text.skip_back(text.len(), |byte| !is_digit(byte));
    let text = text.cut(0, unit);
    let dots = memchr_iter(b'.', text).count();
    let has_fraction = dots == 1 || text.contains(&b',');
    let is_plain = text
        .iter()
        .all(|&byte| is_digit(byte) || matches!(byte, b'.' | b','));
    let is_float = || std::str::from_utf8(text).is_ok_and(|text| text.parse::<f64>().is_ok());
    has_fraction && (is_plain || is_float())
}

fn is_line(text: &[u8]) -> bool {
    text.len() <= TEXT_LIMIT && !text.contains(&b'\n') && text.iter().any(|&byte| is_word(byte))
}

fn is_authorization_code(text: &[u8]) -> bool {
    const LENGTHS: Range<usize> = 16..4096;
    LENGTHS.contains(&text.len())
        && text.iter().any(u8::is_ascii_digit)
        && text
            .iter()
            .all(|&byte| is_token(byte) || matches!(byte, b'/' | b'.' | b'~' | b'+' | b'='))
}
