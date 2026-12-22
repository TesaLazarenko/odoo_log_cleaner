//! Values in SQL queries, where the column names stand apart from the values.

use std::ops::Range;

use memchr::memmem;

use super::fields::value;
use super::keys::{Field, classify};
use super::places::parameter_field;
use super::values;
use super::{Page, Span};
use crate::bytes::{Bytes, is_blank, is_word};

/// Longest description of a repeated key: `PostgreSQL` does not index longer values.
const KEY_LIMIT: usize = 8192;

/// Most brackets inside one another in a value.
const DEPTH_LIMIT: usize = 64;

/// One value of a row; `None` in place of a string is a number, `NULL` or an expression.
type Item = Option<Range<usize>>;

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

/// Reads one row of values; returns them and the offset after the closing bracket.
fn row(text: &[u8], start: usize) -> Option<(Vec<Item>, usize)> {
    if text.at(start) != b'(' {
        return None;
    }
    let mut items = Vec::new();
    let mut next = start + 1;
    loop {
        next = text.skip(next, is_space);
        let string = values::string(text, next);
        items.push(string.map(values::Quoted::range));
        next = skip_item(text, string.map_or(next, |item| item.after));
        match text.at(next) {
            b',' => next += 1,
            b')' => return Some((items, next + 1)),
            _ => return None,
        }
    }
}

/// Skips the rest of a value: a type cast, a number or an expression with brackets.
fn skip_item(text: &[u8], start: usize) -> usize {
    let mut next = start;
    let mut depth = 0_usize;
    while next < text.len() {
        match text.at(next) {
            // Real expressions are not so deep: this is not SQL.
            b'(' | b'[' if depth == DEPTH_LIMIT => return text.len(),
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
    let table = text.skip(start, |byte| byte == b'"');
    let table_end = text.skip(table, |byte| is_word(byte) || byte == b'.');
    let open = text.skip(table_end, |byte| is_space(byte) || byte == b'"');
    let Some((names, next)) = columns(text, open) else {
        return;
    };
    let next = text.skip(next, is_space);
    if !text.cut(next, next + 6).eq_ignore_ascii_case(b"values") {
        return;
    }
    let is_person = is_person_table(text.cut(table, table_end));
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
        let start = rest.skip(0, |byte| byte == b'"');
        is_person_table(rest.cut(start, rest.skip(start, is_word)))
    });
    rows(page, &names, first, is_person);
}

fn rows(page: &mut Page<'_>, names: &[Range<usize>], start: usize, is_person: bool) {
    let text = page.text;
    let fields: Vec<Option<Field>> = names
        .iter()
        .map(|name| classify(page.slice(name)))
        .collect();
    let is_parameters = names
        .iter()
        .map(|name| page.slice(name))
        .any(|name| name == b"key");
    let mut next = start;
    while let Some((items, after)) = row(text, next) {
        for (field, item) in fields.iter().zip(&items) {
            if let (Some(field), Some(range)) = (field, item) {
                cell(page, *field, range.clone(), is_person);
            }
        }
        if is_parameters {
            system_parameter(page, names, &items);
        }
        next = text.skip(after, is_space);
        if text.at(next) != b',' {
            break;
        }
        next = text.skip(next + 1, is_space);
    }
}

/// Records one value; names and cities matter only in the tables about people.
fn cell(page: &mut Page<'_>, field: Field, range: Range<usize>, is_person: bool) {
    let weak = page.weak.len();
    value(page, field, range);
    let found: Vec<Span> = page.weak.split_off(weak);
    if is_person {
        page.spans.extend(found);
    }
}

/// A row of `ir_config_parameter`: the name of the parameter tells whether its value is secret.
fn system_parameter(page: &mut Page<'_>, names: &[Range<usize>], items: &[Item]) {
    let item = |wanted: &[u8]| {
        let index = names.iter().position(|name| page.slice(name) == wanted)?;
        items.get(index).cloned().flatten()
    };
    if let (Some(key), Some(range)) = (item(b"key"), item(b"value"))
        && let Some(field) = parameter_field(page.slice(&key))
    {
        value(page, field, range);
    }
}

fn is_person_table(name: &[u8]) -> bool {
    matches!(
        name,
        b"res_partner" | b"res_users" | b"hr_employee" | b"crm_lead" | b"hr_applicant"
    )
}

/// `Key (login, company_id)=(olena, 1) already exists.`
pub(super) fn unique_key(page: &mut Page<'_>, start: usize) {
    let text = page.text;
    let Some((names, next)) = columns(text, start - 1) else {
        return;
    };
    if !text.tail(next).starts_with(b"=(") {
        return;
    }
    let line = next + text.cut(next, next + KEY_LIMIT).line_end(0);
    let end = memmem::rfind(text.cut(next, line), b") ").map_or(line, |found| next + found);
    let mut item = next + 2;
    for (index, name) in names.iter().enumerate() {
        let rest = text.cut(item, end);
        let is_last = index + 1 == names.len();
        let length = if is_last {
            None
        } else {
            memmem::find(rest, b", ")
        }
        .unwrap_or(rest.len());
        if let Some(field) = classify(page.slice(name)) {
            value(page, field, item..item + length);
        }
        item += length + 2;
    }
}
