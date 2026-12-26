//! Reads the part of the gettext format that the translations use; anything else is an error.

use std::collections::{BTreeMap, BTreeSet};
use std::iter::{Enumerate, Peekable};
use std::str::Lines;

type Rows<'a> = Peekable<Enumerate<Lines<'a>>>;

/// Returns the finished translations by their English texts.
pub(crate) fn parse(source: &str) -> Result<BTreeMap<String, String>, String> {
    let mut texts = BTreeMap::new();
    let mut rows: Rows<'_> = source.lines().enumerate().peekable();
    let mut is_fuzzy = false;
    while let Some(&(at, line)) = rows.peek() {
        if line.trim().is_empty() || line.starts_with('#') {
            is_fuzzy |= line.starts_with("#,") && line.contains("fuzzy");
            rows.next();
            continue;
        }
        let wrong = |what: &str| format!("line {}: {what}", at + 1);
        let english = field(&mut rows, "msgid ").ok_or_else(|| wrong("msgid \"…\" is expected"))?;
        let own =
            field(&mut rows, "msgstr ").ok_or_else(|| wrong("no msgstr \"…\" after this msgid"))?;
        let is_ready = !std::mem::take(&mut is_fuzzy) && !own.is_empty() && !english.is_empty();
        if is_ready && names(&english)? != names(&own)? {
            return Err(wrong("the parameters differ"));
        }
        let own = if is_ready { own } else { String::new() };
        if texts.insert(english, own).is_some() {
            return Err(wrong("this text is translated twice"));
        }
    }
    texts.retain(|_, own| !own.is_empty());
    Ok(texts)
}

/// Reads the text of a field together with its next lines in quotes.
fn field(rows: &mut Rows<'_>, name: &str) -> Option<String> {
    let (_, line) = rows.next()?;
    let mut text = unquoted(line.strip_prefix(name)?)?;
    while let Some((_, next)) = rows.next_if(|(_, next)| next.starts_with('"')) {
        text.push_str(&unquoted(next)?);
    }
    Some(text)
}

fn unquoted(line: &str) -> Option<String> {
    let mut text = String::new();
    let mut signs = line
        .trim_end()
        .strip_prefix('"')?
        .strip_suffix('"')?
        .chars();
    while let Some(sign) = signs.next() {
        text.push(match sign {
            '"' => return None,
            '\\' => match signs.next()? {
                'n' => '\n',
                't' => '\t',
                same @ ('"' | '\\') => same,
                _ => return None,
            },
            _ => sign,
        });
    }
    Some(text)
}

/// Returns the names of the parameters.
fn names(text: &str) -> Result<BTreeSet<&str>, String> {
    let odd = || format!("odd brace: {text:?}");
    let is_name = |name: &str| {
        let is_sign = |byte: u8| byte.is_ascii_lowercase() || byte == b'_';
        !name.is_empty() && name.bytes().all(is_sign)
    };
    let mut parts = text.split('{');
    if parts.next().unwrap_or_default().contains('}') {
        return Err(odd());
    }
    let name = |part| match str::split_once(part, '}') {
        Some((name, rest)) if is_name(name) && !rest.contains('}') => Ok(name),
        _ => Err(odd()),
    };
    parts.map(name).collect()
}
