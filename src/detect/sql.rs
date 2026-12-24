//! Values in SQL queries, where the column names stand apart from the values.

use std::ops::Range;

use memchr::memmem;

use super::fields::value;
use super::keys::{Field, classify};
use super::places::parameter_field;
use super::runs::Run;
use super::shapes::is_email;
use super::values;
use super::{Method, Page, Rule, Span};
use crate::bytes::{Bytes, has_shape, is_blank, is_quote, is_word};
use crate::masking::kind::Kind;

const UNIQUE_KEY_LIMIT: usize = 8192;
const FAILING_ROW_LIMIT: usize = 65_536;
const EXPRESSION_DEPTH_LIMIT: usize = 64;

fn is_space(byte: u8) -> bool {
    is_blank(byte) || byte == b'\n'
}

/// Reads `(name, "name", ...)`; returns the names and the offset after the bracket.
fn columns(text: &[u8], start: usize) -> Option<(Vec<Range<usize>>, usize)> {
    if text.at(start) != b'(' {
        return None;
    }
    let mut names = Vec::new();
    let mut next = start + 1;
    loop {
        next = text.skip(next, |byte| is_space(byte) || matches!(byte, b'"' | b','));
        let end = text.skip(next, is_word);
        if end == next {
            break;
        }
        names.push(next..end);
        next = end;
    }
    (text.at(next) == b')').then_some((names, next + 1))
}

/// Reads `(value, ...)`; returns the strings, `None` for other values, and the offset after the
/// bracket.
fn row(text: &[u8], start: usize) -> Option<(Vec<Option<Range<usize>>>, usize)> {
    if text.at(start) != b'(' {
        return None;
    }
    let mut strings = Vec::new();
    let mut next = start + 1;
    loop {
        next = text.skip(next, is_space);
        let string = values::string(text, next);
        strings.push(string.map(values::Quoted::range));
        next = skip_item(text, string.map_or(next, |item| item.after));
        match text.at(next) {
            b',' => next += 1,
            b')' => return Some((strings, next + 1)),
            _ => return None,
        }
    }
}

/// Skips the rest of a value: a cast, a number or an expression; a very deep one is not SQL.
fn skip_item(text: &[u8], start: usize) -> usize {
    let mut next = start;
    let mut depth = 0_usize;
    while next < text.len() {
        match text.at(next) {
            b'(' | b'[' if depth == EXPRESSION_DEPTH_LIMIT => return text.len(),
            b'(' | b'[' => depth += 1,
            b',' | b')' if depth == 0 => break,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'\'' => {
                next = values::string(text, next).map_or(next + 1, |item| item.after);
                continue;
            }
            _ => {}
        }
        next += 1;
    }
    next
}

/// `INSERT INTO table (columns) VALUES (values), ...`.
pub(super) fn insert(page: &mut Page<'_>, start: usize) {
    let text = page.text;
    let table = table_name(text, start);
    let open = text.skip(table.end, |byte| is_space(byte) || byte == b'"');
    let Some((names, next)) = columns(text, open) else {
        return;
    };
    let next = text.skip(next, is_space);
    if !text.cut(next, next + 6).eq_ignore_ascii_case(b"values") {
        return;
    }
    let is_person = is_person_table(page.slice(&table));
    rows(page, &names, text.skip(next + 6, is_space), is_person);
}

/// `UPDATE ... FROM (VALUES (values), ...) AS "__tmp"("columns")`.
pub(super) fn batch(page: &mut Page<'_>, found: &Range<usize>) {
    let text = page.text;
    let first = found.end - 1;
    let mut next = first;
    while let Some((_, after)) = row(text, next) {
        next = text.skip(after, |byte| is_space(byte) || byte == b',');
    }
    let rest = text.cut(next, next + 128);
    let Some(open) = rest.iter().skip(1).position(|&byte| byte == b'(') else {
        return;
    };
    let Some((names, _)) = columns(text, next + 1 + open) else {
        return;
    };
    let head = text.cut(found.start.saturating_sub(4096), found.start);
    let update = memmem::rfind(head, b"UPDATE ").map(|at| head.tail(at + 7));
    let is_person = update.is_some_and(|rest| {
        let table = table_name(rest, 0);
        is_person_table(rest.cut(table.start, table.end))
    });
    rows(page, &names, first, is_person);
}

fn rows(page: &mut Page<'_>, names: &[Range<usize>], start: usize, is_person: bool) {
    let text = page.text;
    let fields: Vec<Option<Field>> = names
        .iter()
        .map(|name| classify(page.slice(name)))
        .collect();
    let column = |wanted: &[u8]| {
        let is_wanted = |name: &Range<usize>| text.cut(name.start, name.end) == wanted;
        names.iter().position(is_wanted)
    };
    let parameter = column(b"key").zip(column(b"value"));
    let mut next = start;
    while let Some((strings, after)) = row(text, next) {
        for (field, string) in fields.iter().zip(&strings) {
            if let (Some(field), Some(range)) = (field, string) {
                cell(page, *field, range.clone(), is_person);
            }
        }
        if let Some((key, secret)) = parameter
            && let (Some(Some(key)), Some(Some(secret))) = (strings.get(key), strings.get(secret))
        {
            system_parameter(page, key, secret.clone());
        }
        next = text.skip(after, is_space);
        if text.at(next) != b',' {
            break;
        }
        next = text.skip(next + 1, is_space);
    }
}

fn cell(page: &mut Page<'_>, field: Field, range: Range<usize>, is_person: bool) {
    let before = page.spans_if_person.len();
    value(page, field, range);
    let found: Vec<Span> = page.spans_if_person.split_off(before);
    if is_person {
        page.spans.extend(found);
    }
}

/// A row of `ir_config_parameter`: the name of the parameter tells whether its value is secret.
fn system_parameter(page: &mut Page<'_>, key: &Range<usize>, secret: Range<usize>) {
    if let Some(field) = parameter_field(page.slice(key)) {
        value(page, field, secret);
    }
}

/// Returns the last name of `"public"."res_users"`.
fn table_name(text: &[u8], start: usize) -> Range<usize> {
    let end = text.skip(start, |byte| is_word(byte) || matches!(byte, b'"' | b'.'));
    let end = text.skip_back(end, |byte| byte == b'"').max(start);
    text.skip_back(end, is_word).max(start)..end
}

fn is_person_table(name: &[u8]) -> bool {
    matches!(
        name,
        b"res_partner" | b"res_users" | b"hr_employee" | b"crm_lead" | b"hr_applicant"
    )
}

/// Reads `login, lower(email::text))`; returns the fields and the offset after the bracket.
fn key_fields(text: &[u8], start: usize) -> Option<(Vec<Option<Field>>, usize)> {
    let mut fields = Vec::new();
    let mut next = start;
    loop {
        let end = skip_item(text, next);
        let mark = text.at(end);
        if !matches!(mark, b',' | b')') {
            return None;
        }
        let mut words = text.cut(next, end).split(|&byte| !is_word(byte));
        fields.push(words.find_map(classify));
        next = end + 1;
        if mark == b')' {
            return Some((fields, next));
        }
    }
}

/// `Key (login, company_id)=(olena, 1) already exists.`
pub(super) fn unique_key(page: &mut Page<'_>, start: usize) {
    let text = page.text;
    let line = start + text.cut(start, start + UNIQUE_KEY_LIMIT).line_end(0);
    let Some((fields, next)) = key_fields(text.cut(0, line), start) else {
        return;
    };
    if !text.tail(next).starts_with(b"=(") {
        return;
    }
    let end = memmem::rfind(text.cut(next, line), b") ").map_or(line, |found| next + found);
    let mut item = next + 2;
    for (index, field) in fields.iter().enumerate() {
        let rest = text.cut(item, end);
        let is_last = index + 1 == fields.len();
        let length = if is_last {
            None
        } else {
            memmem::find(rest, b", ")
        }
        .unwrap_or(rest.len());
        if let Some(field) = field {
            value(page, *field, item..item + length);
        }
        item += length + 2;
    }
}

/// `Failing row contains (5, null, Olena, 2026-12-22 10:00:00).`: a row without column names.
pub(super) fn failing_row(page: &mut Page<'_>, start: usize) {
    let text = page.text;
    if page.runs.covers(Run::FailingRow, start) {
        return;
    }
    let end = failing_row_end(text, start);
    page.runs.remember(Run::FailingRow, start..end);
    let mut next = start;
    while next < end {
        let rest = text.cut(next, end);
        let length = memmem::find(rest, b", ").unwrap_or(rest.len());
        let found = rest.cut(0, length);
        if !values::is_placeholder(found)
            && let Some(kind) = kind_in_row(found)
        {
            page.push(Span {
                range: next..next + length,
                kind,
                rule: Rule::new(Method::Place, "failing-row"),
                is_unlabelled: kind != Kind::Email,
            });
        }
        next += length + 2;
    }
}

/// Returns the offset of the bracket that closes the row; its values may have brackets too.
fn failing_row_end(text: &[u8], start: usize) -> usize {
    let near = text.cut(0, start + FAILING_ROW_LIMIT);
    let mut brackets = memmem::find_iter(near.tail(start), b").").map(|found| start + found);
    let is_last = |bracket: &usize| {
        let next = near.at(bracket + 2);
        next <= b' ' || is_quote(next) || next == b'\\'
    };
    let is_line_end = |bracket: &usize| is_last(bracket) && near.at(bracket + 2) != b' ';
    let end = brackets.find(is_line_end);
    end.unwrap_or_else(|| near.line_end(start))
}

/// Tells what a value may be; the numbers of records, sums, moments and flags are not secrets.
fn kind_in_row(value: &[u8]) -> Option<Kind> {
    const LONGEST_RECORD_NUMBER: usize = 7;
    let digits = value.iter().filter(|byte| byte.is_ascii_digit()).count();
    let is_made_of = |signs: &[u8]| {
        let mut bytes = value.iter();
        bytes.all(|byte| byte.is_ascii_digit() || signs.contains(byte))
    };
    let is_moment = has_shape(value.cut(0, 19), b"0000-00-00 00:00:00") && is_made_of(b"-:. +");
    if is_moment || value == b"t" || value == b"f" {
        None
    } else if has_shape(value, b"0000-00-00") {
        Some(Kind::Identity)
    } else if is_made_of(b"-.") {
        let is_sum = value.contains(&b'.');
        (digits > LONGEST_RECORD_NUMBER && !is_sum).then_some(Kind::Phone)
    } else if is_made_of(b" +-()") {
        Some(Kind::Phone)
    } else if is_email(value) {
        Some(Kind::Email)
    } else if value.starts_with(b"$") {
        Some(Kind::Password)
    } else {
        Some(Kind::Name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn very_deep_expressions_are_not_read() {
        let skipped = |depth: usize| {
            let text = format!("{}1{}, 2", "(".repeat(depth), ")".repeat(depth));
            (skip_item(text.as_bytes(), 0), text.len())
        };
        let (end, length) = skipped(EXPRESSION_DEPTH_LIMIT);
        assert_eq!(end, length - ", 2".len());
        let (end, length) = skipped(EXPRESSION_DEPTH_LIMIT + 1);
        assert_eq!(end, length);
    }
}
