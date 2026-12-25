//! Examples of what the rules hide and what they leave alone. All values are made up.

mod fields;
mod harmless;
mod markup;
mod places;
mod random;
mod shapes;
mod spans;
mod sql;
mod structures;

use crate::config::Settings;
use crate::masking::mask::{Key, Mode};

fn masked(mode: Mode, text: &str) -> String {
    let key = Key::random().unwrap();
    let engine = Settings::default().engine(mode, &key).unwrap();
    String::from_utf8(engine.clean_text(text.as_bytes()).0).unwrap()
}

fn redacted(text: &str) -> String {
    masked(Mode::Redact, text)
}

fn assert_redacted(cases: &[(&str, &str)]) {
    for (text, expected) in cases {
        assert_eq!(redacted(text), *expected, "для {text}");
    }
}

fn assert_unchanged(texts: &[&str]) {
    for text in texts {
        assert_eq!(redacted(text), *text);
    }
}
