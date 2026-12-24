//! Finding the values of a JSON record without rebuilding it.

use std::ops::Range;

use memchr::memchr2;

use crate::bytes::Bytes;
use crate::detect::Secrecy;

const DEPTH_LIMIT: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Value {
    pub(crate) name: Range<usize>,
    pub(crate) header: Option<Range<usize>>,
    pub(crate) secret_name: Option<Range<usize>>,
    pub(crate) content: Range<usize>,
    pub(crate) is_quoted: bool,
    pub(crate) is_top_level: bool,
    pub(crate) is_in_credentials: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Contents {
    pub(crate) names: Vec<Range<usize>>,
    pub(crate) values: Vec<Value>,
}

#[derive(Clone)]
struct Secret {
    name: Range<usize>,
    secrecy: Secrecy,
    is_in_credentials: bool,
}

impl Secret {
    fn holds_credentials(&self) -> bool {
        self.is_in_credentials || self.secrecy == Secrecy::AnyValueExceptFields
    }
}

struct Reader<'a, F> {
    text: &'a [u8],
    position: usize,
    secrecy: F,
    found: Contents,
}

impl<F: Fn(&[u8]) -> Option<Secrecy>> Reader<'_, F> {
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

    /// Returns the secret with this name, unless it hides fewer values than the outer one.
    fn secret_inside(&self, name: &Range<usize>, outer: Option<&Secret>) -> Option<Secret> {
        let secrecy = (self.secrecy)(self.text.cut(name.start, name.end));
        let own = secrecy.map(|secrecy| Secret {
            name: name.clone(),
            secrecy,
            is_in_credentials: outer.is_some_and(Secret::holds_credentials),
        });
        let is_enough =
            |own: &Secret| outer.is_none_or(|outer| own.secrecy.replaces(outer.secrecy));
        own.filter(is_enough).or_else(|| outer.cloned())
    }

    fn value(
        &mut self,
        name: &Range<usize>,
        header: Option<&Range<usize>>,
        secret: Option<&Secret>,
        depth: usize,
    ) -> Option<()> {
        let first = self.skip_filler();
        match first {
            b'{' => return self.object(secret, depth.checked_sub(1)?),
            b'[' => return self.list(name, header, secret, depth.checked_sub(1)?),
            _ => {}
        }
        let is_quoted = first == b'"';
        let content = if is_quoted {
            self.string()?
        } else {
            self.scalar()?
        };
        self.found.values.push(Value {
            name: name.clone(),
            header: header.cloned(),
            secret_name: secret.map(|secret| secret.name.clone()),
            content,
            is_quoted,
            is_top_level: depth == DEPTH_LIMIT,
            is_in_credentials: secret.is_some_and(|secret| secret.is_in_credentials),
        });
        Some(())
    }

    fn object(&mut self, outer: Option<&Secret>, depth: usize) -> Option<()> {
        self.position += 1;
        while self.skip_filler() == b'"' {
            let name = self.string()?;
            let colon = self
                .text
                .skip(self.position, |byte| byte.is_ascii_whitespace());
            if self.text.at(colon) != b':' {
                return None;
            }
            self.found.names.push(name.clone());
            let secret = self.secret_inside(&name, outer);
            self.value(&name, None, secret.as_ref(), depth)?;
        }
        self.close(b'}')
    }

    fn list(
        &mut self,
        name: &Range<usize>,
        header: Option<&Range<usize>>,
        outer: Option<&Secret>,
        depth: usize,
    ) -> Option<()> {
        self.position += 1;
        let mut own_header = None;
        let mut secret = outer.cloned();
        if self.skip_filler() == b'"' {
            let start = self.position;
            let string = self.string()?;
            self.position = start;
            self.value(name, header, outer, depth)?;
            secret = self.secret_inside(&string, outer);
            own_header = Some(string);
        }
        let header = own_header.as_ref().or(header);
        while !matches!(self.skip_filler(), b']' | b'}') {
            self.value(name, header, secret.as_ref(), depth)?;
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
pub(crate) fn contents(
    text: &[u8],
    secrecy: impl Fn(&[u8]) -> Option<Secrecy>,
) -> Option<Contents> {
    let mut reader = Reader {
        text,
        position: 0,
        secrecy,
        found: Contents::default(),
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

    fn values(text: &[u8], secrecy: impl Fn(&[u8]) -> Option<Secrecy>) -> Vec<Value> {
        contents(text, secrecy).unwrap().values
    }

    fn described(text: &str) -> Vec<Described<'_>> {
        let secrecy = |name: &[u8]| match name {
            b"password" | b"cookie" => Some(Secrecy::AnyValue),
            b"email" => Some(Secrecy::ValuesOfKnownShape),
            _ => None,
        };
        let found = values(text.as_bytes(), secrecy).into_iter();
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
    fn names_of_all_fields_are_returned() {
        let text = br#"{"a": 1, "b@c.example": {"d": []}, "e": [{"f": {}}, ["g", 2]]}"#;
        let names = contents(text, |_| None).unwrap().names;
        let names: Vec<&[u8]> = names.into_iter().map(|name| &text[name]).collect();
        assert_eq!(names, [&b"a"[..], b"b@c.example", b"d", b"e", b"f"]);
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
            assert_eq!(contents(text.as_bytes(), |_| None), None, "{text}");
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
    fn a_name_that_hides_fewer_values_does_not_replace_the_secret() {
        let password = Some("password");
        assert_eq!(
            described(r#"{"password": {"email": "A", "x": ["email", "B"]}, "email": "C"}"#),
            [
                ("email", None, "A", password),
                ("x", None, "email", password),
                ("x", Some("email"), "B", password),
                ("email", None, "C", Some("email")),
            ]
        );
        assert_eq!(
            described(r#"{"email": {"password": "A"}}"#),
            [("password", None, "A", password)]
        );
    }

    #[test]
    fn only_fields_of_the_record_are_on_the_top_level() {
        let text = br#"{"a": 1, "b": {"c": 2}, "d": [3], "e": "4"}"#;
        let found = values(text, |_| None);
        let is_top_level: Vec<bool> = found.iter().map(|value| value.is_top_level).collect();
        assert_eq!(is_top_level, [true, false, false, true]);
    }

    #[test]
    fn only_strings_are_quoted() {
        let text = br#"{"a": "1", "b": 1, "c": null, "d": ["", true]}"#;
        let found = values(text, |_| None);
        let quoted: Vec<bool> = found.iter().map(|value| value.is_quoted).collect();
        assert_eq!(quoted, [true, false, false, true, false]);
        assert!(found[3].content.is_empty());
    }

    #[test]
    fn deep_records_do_not_exhaust_the_stack() {
        for (open, close) in [("[", "]"), ("{\"b\":", "}")] {
            let is_read = |count: usize| {
                let text = format!("{{\"a\": {}1{}}}", open.repeat(count), close.repeat(count));
                contents(text.as_bytes(), |_| None).is_some()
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
        let secrecy = |name: &[u8]| (name == b"password").then_some(Secrecy::AnyValue);
        let found = values(text, secrecy);
        assert_eq!(found.len(), 4);
        assert!(found[3].secret_name.is_some());
    }
}
