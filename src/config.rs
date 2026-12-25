//! Settings from `olc.toml` and the options that affect the rules.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use jiff::tz::TimeZone;
use regex::bytes::Regex;
use serde::Deserialize;

use crate::detect::{CustomRule, Detector};
use crate::error::{Action, Error, Result};
use crate::language::{pick, tr};
use crate::log::time;
use crate::masking::engine::Engine;
use crate::masking::kind::{Kind, KindNames};
use crate::masking::mask::{Key, Masker, Mode};

const DEFAULT_PATH: &str = "olc.toml";

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    mode: Option<Mode>,
    tz: Option<String>,
    #[serde(default)]
    disable: Vec<String>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    rule: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    kind: String,
    field: Option<String>,
    pattern: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct Settings {
    pub(crate) path: Option<PathBuf>,
    pub(crate) mode: Option<Mode>,
    pub(crate) zone: Option<TimeZone>,
    pub(crate) disabled: Vec<Kind>,
    pub(crate) allowed: Vec<Vec<u8>>,
    pub(crate) rules: Vec<CustomRule>,
    pub(crate) names: KindNames,
    pub(crate) known_values: Vec<Vec<u8>>,
}

impl Settings {
    pub(crate) fn load(
        config_path: Option<&Path>,
        known_values_path: Option<&Path>,
    ) -> Result<Self> {
        let path = config_path.or_else(default_path);
        let mut settings = match path {
            Some(path) => {
                let text = fs::read_to_string(path).map_err(Error::file(Action::Read, path))?;
                let mut settings = Self::parse(&text)
                    .map_err(|error| Error::Invalid(format!("{}: {error}", path.display())))?;
                settings.path = Some(path.to_owned());
                settings
            }
            None => Self::default(),
        };
        if let Some(path) = known_values_path {
            settings.known_values = known_values(path)?;
        }
        Ok(settings)
    }

    fn parse(text: &str) -> Result<Self> {
        let file: File = toml::from_str(text).map_err(|error| Error::Invalid(error.to_string()))?;
        let mut settings = Self {
            mode: file.mode,
            zone: file.tz.as_deref().map(time::zone).transpose()?,
            ..Self::default()
        };
        for entry in file.rule {
            let kind = settings.names.add(&entry.kind).ok_or_else(|| {
                let kind = &entry.kind;
                Error::Invalid(tr!(
                    "тип \"{kind}\" має починатися з малої латинської літери й далі містити \
                        лише малі латинські літери, цифри та підкреслення",
                    "the kind \"{kind}\" must begin with a small Latin letter and have only \
                        small Latin letters, digits and underscores"
                ))
            })?;
            settings.rules.push(rule(entry, kind)?);
        }
        for name in file.disable {
            let kind = settings.names.find(&name);
            settings.disabled.push(kind.ok_or_else(|| {
                Error::Invalid(tr!(
                    "невідомий тип \"{name}\" у disable",
                    "unknown kind \"{name}\" in disable"
                ))
            })?);
        }
        settings.allowed = file.allow.into_iter().map(String::into_bytes).collect();
        Ok(settings)
    }

    pub(crate) fn engine(self, mode: Mode, key: &Key) -> Result<Engine> {
        let detector = Detector::new(self.rules, &self.known_values, self.disabled.clone())
            .ok_or_else(|| {
                Error::Invalid(
                    pick(
                        "завеликий список відомих значень",
                        "the list of known values is too big",
                    )
                    .to_owned(),
                )
            })?;
        let masker = Masker::new(mode, key, self.names)?;
        Ok(Engine::new(detector, masker, self.allowed, self.disabled))
    }
}

/// Returns the settings of the current folder and tells the user about them.
fn default_path<'a>() -> Option<&'a Path> {
    let path = Path::new(DEFAULT_PATH);
    let is_missing = path
        .symlink_metadata()
        .is_err_and(|error| error.kind() == ErrorKind::NotFound);
    if is_missing {
        return None;
    }
    eprintln!(
        "{}",
        tr!(
            "Налаштування: {DEFAULT_PATH} з поточної папки.",
            "Settings: {DEFAULT_PATH} of the current folder."
        )
    );
    Some(path)
}

fn known_values(path: &Path) -> Result<Vec<Vec<u8>>> {
    let data = fs::read(path).map_err(Error::file(Action::Read, path))?;
    let text = str::from_utf8(&data)
        .ok()
        .filter(|text| !text.contains('\0'));
    let text = text.ok_or_else(|| {
        let path = path.display();
        Error::Invalid(tr!(
            "{path}: список значень має бути текстом у UTF-8",
            "{path}: the list of values must be a text in UTF-8"
        ))
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let values = text.lines().map(|line| line.trim_ascii().as_bytes());
    Ok(values
        .filter(|value| !value.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

fn rule(entry: Entry, kind: Kind) -> Result<CustomRule> {
    match (entry.field, entry.pattern) {
        (Some(field), None) if !field.is_empty() => Ok(CustomRule::Field(field.into_bytes(), kind)),
        (None, Some(pattern)) => {
            let regex = Regex::new(&pattern).map_err(|error| Error::Invalid(error.to_string()))?;
            if regex.is_match(b"") {
                let text = tr!(
                    "вираз \"{pattern}\" збігається з порожнім рядком",
                    "the expression \"{pattern}\" matches an empty string"
                );
                return Err(Error::Invalid(text));
            }
            Ok(CustomRule::Pattern(regex, kind))
        }
        _ => {
            let kind = entry.kind;
            let text = tr!(
                "правило \"{kind}\" має містити або field, або pattern",
                "the rule \"{kind}\" must have either field or pattern"
            );
            Err(Error::Invalid(text))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documented_example_is_valid() {
        let guide = include_str!("../docs/USER_GUIDE.md");
        let example = guide.split("```toml\n").nth(1).unwrap();
        let settings = Settings::parse(example.split("```").next().unwrap()).unwrap();
        assert_eq!(settings.mode, Some(Mode::Label));
        assert!(settings.zone.is_some());
        assert_eq!(settings.disabled, [Kind::Ip]);
        assert_eq!(settings.allowed, [b"support@company.example"]);
        assert!(matches!(
            settings.rules.as_slice(),
            [CustomRule::Field(name, Kind::Token), CustomRule::Pattern(..)]
                if name == b"x_partner_secret"
        ));
    }

    #[test]
    fn mistakes_are_not_ignored() {
        for text in [
            "mod = \"label\"",
            "mode = \"hide\"",
            "tz = \"Kyiv\"",
            "disable = [\"ips\"]",
            "[[rule]]\nkind = \"token\"",
            "[[rule]]\nkind = \"token\"\nfield = \"a\"\npattern = \"b\"",
            "[[rule]]\nkind = \"token\"\npattern = \"(\"",
            "[[rule]]\nkind = \"token\"\npattern = \"a*\"",
            "[[rule]]\nkind = \"Мій тип\"\nfield = \"a\"",
        ] {
            assert!(Settings::parse(text).is_err(), "{text}");
        }
    }
}
