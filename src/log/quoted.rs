//! Strings that Odoo writes as Python does, in quotes.

/// Reads the string at the beginning and returns it with the rest of the text.
pub(super) fn string(text: &str) -> Option<(String, &str)> {
    let mut signs = text.char_indices();
    let (_, quote) = signs
        .next()
        .filter(|(_, sign)| matches!(sign, '\'' | '"'))?;
    let mut found = String::new();
    while let Some((at, sign)) = signs.next() {
        if sign == quote {
            return Some((found, text.get(at + 1..)?));
        }
        if sign != '\\' {
            found.push(sign);
            continue;
        }
        let (_, next) = signs.next()?;
        if !matches!(next, '\\' | '\'' | '"') {
            found.push('\\');
        }
        found.push(next);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_of_python_are_read() {
        for (text, expected) in [
            ("'admin' (#2)", Some(("admin", " (#2)"))),
            (r#""kate o'neil""#, Some(("kate o'neil", ""))),
            (r#"'it\'s "one"' x"#, Some(("it's \"one\"", " x"))),
            (r"'ACME\\ivan'", Some((r"ACME\ivan", ""))),
            (r"'a\n' x", Some((r"a\n", " x"))),
            ("'open", None),
            (r"'open\'", None),
            ("admin", None),
            ("", None),
        ] {
            let expected = expected.map(|(found, rest)| (found.to_owned(), rest));
            assert_eq!(string(text), expected, "{text}");
        }
    }
}
