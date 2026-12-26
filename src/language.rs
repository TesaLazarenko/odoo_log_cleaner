//! Texts for the user: English ones stand in the code, the others come from `locales`.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::{self, Display, Write as _};
use std::sync::OnceLock;

use clap::ValueEnum;
use clap::builder::PossibleValue;

use crate::error::{Error, Result};

pub(crate) const VARIABLE: &str = "OLC_LANG";

struct Catalogue {
    code: &'static str,
    title: &'static str,
    texts: &'static [(&'static str, &'static str)],
}

static CHOSEN: OnceLock<Language> = OnceLock::new();

include!(concat!(env!("OUT_DIR"), "/catalogues.rs"));

/// A language of the program; English has no catalogue.
#[derive(Clone, Copy, Default)]
pub(crate) struct Language(Option<&'static Catalogue>);

impl fmt::Debug for Language {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.code())
    }
}

impl Language {
    pub(crate) const ENGLISH: Self = Self(None);

    pub(crate) fn current() -> Self {
        CHOSEN.get().copied().unwrap_or_default()
    }

    pub(crate) fn all() -> impl Iterator<Item = Self> {
        let others = CATALOGUES.iter().map(|catalogue| Self(Some(catalogue)));
        [Self::ENGLISH].into_iter().chain(others)
    }

    pub(crate) fn code(self) -> &'static str {
        self.0.map_or("en", |catalogue| catalogue.code)
    }

    pub(crate) fn codes() -> String {
        let codes: Vec<_> = Self::all().map(Self::code).collect();
        codes.join(", ")
    }

    fn title(self) -> &'static str {
        self.0.map_or("English", |catalogue| catalogue.title)
    }

    pub(crate) fn text(self, english: &'static str) -> &'static str {
        let texts = self.0.map_or(&[][..], |catalogue| catalogue.texts);
        let found = texts.binary_search_by_key(&english, |pair| pair.0).ok();
        found
            .and_then(|at| texts.get(at))
            .map_or(english, |pair| pair.1)
    }

    /// Puts the values into the text in place of their names in braces.
    pub(crate) fn fill(self, english: &'static str, values: &[(&str, &dyn Display)]) -> String {
        let mut parts = self.text(english).split('{');
        let mut filled = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            let (name, rest) = part.split_once('}').unwrap_or_default();
            for (_, value) in values.iter().filter(|pair| pair.0 == name) {
                let _ = write!(filled, "{value}");
            }
            filled.push_str(rest);
        }
        filled
    }

    fn named(name: &OsStr) -> Option<Self> {
        Self::all().find(|language| *language.code() == *name)
    }
}

impl ValueEnum for Language {
    fn value_variants<'a>() -> &'a [Self] {
        static ALL: OnceLock<Vec<Language>> = OnceLock::new();
        ALL.get_or_init(|| Language::all().collect())
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(PossibleValue::new(self.code()).help(self.title()))
    }
}

/// Chooses the language before the arguments are read, as their errors and help depend on it.
///
/// The parser itself refuses a wrong value of `--lang`.
pub(crate) fn choose(arguments: &[OsString]) -> Result<()> {
    let variable = env::var_os(VARIABLE).filter(|name| !name.is_empty());
    let chosen = match (from_arguments(arguments), variable) {
        (Some(language), _) => language,
        (None, None) => Language::default(),
        (None, Some(name)) => Language::named(&name).ok_or_else(|| {
            let (name, known) = (name.display(), Language::codes());
            Error::Invalid(format!(
                "{VARIABLE}={name}: unknown language; possible: {known}"
            ))
        })?,
    };
    CHOSEN.get_or_init(|| chosen);
    Ok(())
}

fn from_arguments(arguments: &[OsString]) -> Option<Language> {
    let mut arguments = arguments.iter().take_while(|argument| *argument != "--");
    while let Some(argument) = arguments.next() {
        if argument == "--lang" {
            return Language::named(arguments.next()?);
        }
        let value = argument
            .to_str()
            .and_then(|text| text.strip_prefix("--lang="));
        if let Some(value) = value {
            return Language::named(value.as_ref());
        }
    }
    None
}

/// Tells whether the text has no parameters.
pub(crate) const fn is_plain(text: &str) -> bool {
    let mut rest = text.as_bytes();
    while let [first, others @ ..] = rest {
        if *first == b'{' {
            return false;
        }
        rest = others;
    }
    true
}

/// Translates the text; with values, puts them in place of their names in braces.
///
/// `tr!("lines: {count}", count = lines.len())`, or `tr!(for language, "mail")` for another language.
macro_rules! tr {
    (for $language:expr, $english:literal $(,)?) => {{
        const _: () = assert!($crate::language::is_plain($english), "a parameter has no value");
        $language.text($english)
    }};
    (for $language:expr, $english:literal $(, $name:ident $(= $value:expr)?)+ $(,)?) => {{
        $($(let $name = &$value;)?)+
        let _ = |$($name: &str),+| format!(concat!($english), $($name = $name),+);
        $language.fill($english, &[$((stringify!($name), &$name)),+])
    }};
    ($english:literal $($rest:tt)*) => {
        $crate::language::tr!(for $crate::language::Language::current(), $english $($rest)*)
    };
}

/// Marks a text of a constant table; it is translated where it is shown.
macro_rules! mark {
    ($english:literal) => {
        $english
    };
}
pub(crate) use {mark, tr};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_language_is_found_among_the_arguments() {
        let found = |line: &str| {
            let arguments: Vec<OsString> = line.split(' ').map(OsString::from).collect();
            from_arguments(&arguments).map(Language::code)
        };
        assert_eq!(found("olc --lang en scan a.log"), Some("en"));
        assert_eq!(found("olc scan a.log --lang=uk"), Some("uk"));
        assert_eq!(found("olc scan -- --lang en"), None);
        assert_eq!(found("olc scan --lang xx"), None);
        assert_eq!(found("olc scan --lang"), None);
    }
}
