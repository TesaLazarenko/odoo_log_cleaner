//! Finding the values of a JSON record without rebuilding it.

use std::ops::Range;

use memchr::memchr2;

use crate::bytes::Bytes;

const DEPTH_LIMIT: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Value {
    pub(crate) name: Range<usize>,
    pub(crate) header: Option<Range<usize>>,
    pub(crate) secret_name: Option<Range<usize>>,
    pub(crate) content: Range<usize>,
    pub(crate) is_quoted: bool,
}

impl Value {
    pub(crate) fn shifted(&self, offset: usize) -> Self {
        let shift = |range: &Range<usize>| range.start + offset..range.end + offset;
        Self {
            name: shift(&self.name),
            header: self.header.as_ref().map(shift),
            secret_name: self.secret_name.as_ref().map(shift),
            content: shift(&self.content),
            is_quoted: self.is_quoted,
        }
    }
}

struct Reader<'a, F> {
    text: &'a [u8],
    position: usize,
    is_secret: F,
    found: Vec<Value>,
}

impl<F: Fn(&[u8]) -> bool> Reader<'_, F> {
    /// Returns the first byte after the filler.
    fn skip_filler(&mut self) -> u8 {
        let is_filler = |byte: u8| byte.is_ascii_whitespace() || matches!(byte, b',' | b':');
        self.position = self.text.skip(self.position, is_filler);
        self.text.at(self.position)
    }

    fn string(&mut self) -> Option<Range<usize>> {
        let start = self.position + 1;
        let mut end = start;
        loop {
            end += memchr2(b'"', b'\\', self.text.tail(end))?;
            if self.text.at(end) == b'"' {
                self.position = end + 1;
                return Some(start..end);
            }
            end += 2;
        }
    }

    fn scalar(&mut self) -> Option<Range<usize>> {
        let start = self.position;
        self.position = self.text.skip(start, |byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'+' | b'.')
        });
        (self.position > start).then_some(start..self.position)
    }

    fn is_secret(&self, name: &Range<usize>) -> bool {
        (self.is_secret)(self.text.cut(name.start, name.end))
    }

    fn value(
        &mut self,
        name: &Range<usize>,
        header: Option<&Range<usize>>,
        secret_name: Option<&Range<usize>>,
        depth: usize,
    ) -> Option<()> {
        let first = self.skip_filler();
        match first {
            b'{' => return self.object(secret_name, depth.checked_sub(1)?),
            b'[' => return self.list(name, header, secret_name, depth.checked_sub(1)?),
            _ => {}
        }
        let is_quoted = first == b'"';
        let content = if is_quoted {
            self.string()?
        } else {
            self.scalar()?
        };
        self.found.push(Value {
            name: name.clone(),
            header: header.cloned(),
            secret_name: secret_name.cloned(),
            content,
            is_quoted,
        });
        Some(())
    }

    fn object(&mut self, secret_name: Option<&Range<usize>>, depth: usize) -> Option<()> {
        self.position += 1;
        while self.skip_filler() == b'"' {
            let name = self.string()?;
            let colon = self
                .text
                .skip(self.position, |byte| byte.is_ascii_whitespace());
            if self.text.at(colon) != b':' {
                return None;
            }
            let own = self.is_secret(&name).then_some(&name);
            self.value(&name, None, own.or(secret_name), depth)?;
        }
        self.close(b'}')
    }

    fn list(
        &mut self,
        name: &Range<usize>,
        header: Option<&Range<usize>>,
        secret_name: Option<&Range<usize>>,
        depth: usize,
    ) -> Option<()> {
        self.position += 1;
        let mut own_header = None;
        if self.skip_filler() == b'"' {
            let start = self.position;
            own_header = Some(self.string()?);
            self.position = start;
            self.value(name, header, secret_name, depth)?;
        }
        let own_secret = own_header.as_ref().filter(|header| self.is_secret(header));
        let header = own_header.as_ref().or(header);
        let secret_name = own_secret.or(secret_name);
        while !matches!(self.skip_filler(), b']' | b'}') {
            self.value(name, header, secret_name, depth)?;
        }
        self.close(b']')
    }

    fn close(&mut self, bracket: u8) -> Option<()> {
        let is_closed = self.skip_filler() == bracket;
        self.position += 1;
        is_closed.then_some(())
    }
}

/// Returns `None` if the text is not a complete JSON object.
///
/// It is not `serde_json`, because Python writes `NaN` and logs have broken UTF-8: secrets of such
/// records must be found too.
pub(crate) fn values(text: &[u8], is_secret: impl Fn(&[u8]) -> bool) -> Option<Vec<Value>> {
    let mut reader = Reader {
        text,
        position: 0,
        is_secret,
        found: Vec::new(),
    };
    if reader.skip_filler() != b'{' {
        return None;
    }
    reader.object(None, DEPTH_LIMIT)?;
    let end = text.skip(reader.position, |byte| byte.is_ascii_whitespace());
    (end == text.len()).then_some(reader.found)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Described<'a> = (&'a str, Option<&'a str>, &'a str, Option<&'a str>);

    fn described(text: &str) -> Vec<Described<'_>> {
        let is_secret = |name: &[u8]| matches!(name, b"password" | b"cookie");
        let found = values(text.as_bytes(), is_secret).unwrap().into_iter();
        found
            .map(|value| {
                let header = value.header.map(|name| &text[name]);
                let secret_name = value.secret_name.map(|name| &text[name]);
                (&text[value.name], header, &text[value.content], secret_name)
            })
            .collect()
    }

    #[test]
    fn values_are_found_with_their_names_and_headers() {
        assert_eq!(
            described(
                r#"{"a": "x\"y", "b": {"c": 12}, "d": [["cookie", "k=v"], ["n", "w"]], "e": null}"#
            ),
            [
                ("a", None, r#"x\"y"#, None),
                ("c", None, "12", None),
                ("d", None, "cookie", None),
                ("d", Some("cookie"), "k=v", Some("cookie")),
                ("d", None, "n", None),
                ("d", Some("n"), "w", None),
                ("e", None, "null", None),
            ]
        );
        let spaced = "{\"h\": [ [ \"cookie\" , \"k=v\" ] ] }\n";
        assert_eq!(
            described(spaced)[1],
            ("h", Some("cookie"), "k=v", Some("cookie"))
        );
    }

    #[test]
    fn a_header_reaches_the_nested_lists_but_not_the_fields() {
        assert_eq!(
            described(r#"{"tags": ["sale", "crm", ["b", "c"], [[1]], {"x": 2}]}"#),
            [
                ("tags", None, "sale", None),
                ("tags", Some("sale"), "crm", None),
                ("tags", Some("sale"), "b", None),
                ("tags", Some("b"), "c", None),
                ("tags", Some("sale"), "1", None),
                ("x", None, "2", None),
            ]
        );
    }

    #[test]
    fn everything_inside_a_secret_is_secret() {
        let text =
            r#"{"password": ["A", "B", [3], {"old": "C", "x": {"y": ["D"]}}, "E"], "z": "F"}"#;
        let found = described(text);
        let password = Some("password");
        assert_eq!(
            found,
            [
                ("password", None, "A", password),
                ("password", Some("A"), "B", password),
                ("password", Some("A"), "3", password),
                ("old", None, "C", password),
                ("y", None, "D", password),
                ("password", Some("A"), "E", password),
                ("z", None, "F", None),
            ]
        );
        let inner = described(r#"{"password": {"cookie": "A", "old": "B"}}"#);
        assert_eq!(
            inner,
            [
                ("cookie", None, "A", Some("cookie")),
                ("old", None, "B", password)
            ]
        );
    }

    #[test]
    fn unusual_values_are_read() {
        assert_eq!(described(r#"{"a": {}, "b": []}"#), []);
        assert_eq!(
            described(r#"{"шлях": "C:\\", "a": -1.5e+10, "": "Олена", "b": true}"#),
            [
                ("шлях", None, r"C:\\", None),
                ("a", None, "-1.5e+10", None),
                ("", None, "Олена", None),
                ("b", None, "true", None),
            ]
        );
    }

    #[test]
    fn places_are_shifted_to_the_whole_record() {
        let text = br#"odoo-1  | {"x": ["login", "olena"]}"#;
        let value = values(&text[10..], |_| true).unwrap()[1].shifted(10);
        assert_eq!(&text[value.name], b"x");
        assert_eq!(&text[value.header.clone().unwrap()], b"login");
        assert_eq!(value.secret_name, value.header);
        assert_eq!(&text[value.content], b"olena");
        assert!(value.is_quoted);
    }

    #[test]
    fn broken_objects_are_rejected() {
        for text in [
            "",
            "{\"a\": \"x",
            "{\"a\": \"x\\",
            "{\"a\": \"x\\\"",
            "[1]",
            "{\"a\": 1} tail",
            "{\"a\" 1}",
            "{\"a\": 'b'}",
            "{\"a\": }",
            "{\"a\": [']}",
            "[\"a\": 1}",
            "{\"a\": 1]",
            "{\"a\": [1}}",
            "{\"a\": [1]",
        ] {
            assert_eq!(values(text.as_bytes(), |_| false), None, "{text}");
        }
    }

    #[test]
    fn records_without_commas_are_read() {
        let found = described(r#"{"a": 1 "password": "A",, "b": ["x" "y"]}"#);
        let contents: Vec<&str> = found.iter().map(|item| item.2).collect();
        assert_eq!(contents, ["1", "A", "x", "y"]);
        assert_eq!(found[1], ("password", None, "A", Some("password")));
    }

    #[test]
    fn the_nearest_secret_name_wins_in_a_list() {
        let found = described(r#"{"password": ["cookie", "A", {"old": "B"}]}"#);
        assert_eq!(
            found,
            [
                ("password", None, "cookie", Some("password")),
                ("password", Some("cookie"), "A", Some("cookie")),
                ("old", None, "B", Some("cookie")),
            ]
        );
    }

    #[test]
    fn only_strings_are_quoted() {
        let text = br#"{"a": "1", "b": 1, "c": null, "d": ["", true]}"#;
        let found = values(text, |_| false).unwrap();
        let quoted: Vec<bool> = found.iter().map(|value| value.is_quoted).collect();
        assert_eq!(quoted, [true, false, false, true, false]);
        assert!(!found[1].shifted(5).is_quoted);
        assert!(found[3].content.is_empty());
    }

    #[test]
    fn deep_records_do_not_exhaust_the_stack() {
        for (open, close) in [("[", "]"), ("{\"b\":", "}")] {
            let is_read = |count: usize| {
                let text = format!("{{\"a\": {}1{}}}", open.repeat(count), close.repeat(count));
                values(text.as_bytes(), |_| false).is_some()
            };
            assert!(is_read(DEPTH_LIMIT));
            assert!(!is_read(DEPTH_LIMIT + 1));
            assert!(!is_read(100_000));
        }
    }

    #[test]
    fn records_of_python_with_broken_text_are_read() {
        let text =
            b"{\"n\": NaN, \"m\": -Infinity, \"t\": \"\xff\t\", \"password\": {\"old\": \"A\"}}";
        let found = values(text, |name| name == b"password").unwrap();
        assert_eq!(found.len(), 4);
        assert!(found[3].secret_name.is_some());
    }
}
