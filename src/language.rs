//! The language of the texts for the user: both variants of a text stand side by side.

use std::env;
use std::ffi::{OsStr, OsString};
use std::sync::OnceLock;

use clap::ValueEnum;

use crate::error::{Error, Result};

pub(crate) const VARIABLE: &str = "OLC_LANG";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum Language {
    #[value(help = "Українська")]
    Uk,
    #[default]
    #[value(help = "English")]
    En,
}

static CHOSEN: OnceLock<Language> = OnceLock::new();

impl Language {
    pub(crate) fn current() -> Self {
        CHOSEN.get().copied().unwrap_or_default()
    }

    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Uk => "uk",
            Self::En => "en",
        }
    }

    pub(crate) const fn pick(self, ukrainian: &'static str, english: &'static str) -> &'static str {
        match self {
            Self::Uk => ukrainian,
            Self::En => english,
        }
    }

    fn named(name: &OsStr) -> Option<Self> {
        Self::from_str(name.to_str()?, false).ok()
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
            let name = name.display();
            Error::Invalid(format!(
                "{VARIABLE}={name}: unknown language, use uk or en (невідома мова, є uk та en)"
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

pub(crate) fn pick(ukrainian: &'static str, english: &'static str) -> &'static str {
    Language::current().pick(ukrainian, english)
}

/// Formats the text in the chosen language: `tr!("рядків {}", "{} lines", count)`.
macro_rules! tr {
    ($ukrainian:literal, $english:literal $(, $value:expr)* $(,)?) => {
        match $crate::language::Language::current() {
            $crate::language::Language::Uk => format!($ukrainian $(, $value)*),
            $crate::language::Language::En => format!($english $(, $value)*),
        }
    };
}
pub(crate) use tr;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_language_is_found_among_the_arguments() {
        let found = |line: &str| {
            let arguments: Vec<OsString> = line.split(' ').map(OsString::from).collect();
            from_arguments(&arguments)
        };
        assert_eq!(found("olc --lang en scan a.log"), Some(Language::En));
        assert_eq!(found("olc scan a.log --lang=uk"), Some(Language::Uk));
        assert_eq!(found("olc scan -- --lang en"), None);
        assert_eq!(found("olc scan --lang de"), None);
        assert_eq!(found("olc scan --lang"), None);
    }
}
