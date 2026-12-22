//! Settings from `olc.toml` and the options that affect the rules.

use std::fs;
use std::path::{Path, PathBuf};

use jiff::tz::TimeZone;
use regex::bytes::Regex;
use serde::Deserialize;

use crate::detect::{CustomRule, Detector};
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::kind::{Kind, KindNames};
use crate::mask::{Key, Masker, Mode};
use crate::time;

/// Name of the settings file that is read from the current directory.
const DEFAULT: &str = "olc.toml";

/// Contents of the settings file.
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

/// A rule in the settings file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    kind: String,
    field: Option<String>,
    pattern: Option<String>,
}

/// Checked settings.
#[derive(Debug, Default)]
pub(crate) struct Settings {
    /// Where the settings come from.
    pub(crate) path: Option<PathBuf>,
    /// Preferred mode of masking.
    pub(crate) mode: Option<Mode>,
    /// Time zone of the times that the user types.
    pub(crate) zone: Option<TimeZone>,
    /// Kinds that are not masked.
    pub(crate) disabled: Vec<Kind>,
    /// Values that are not masked.
    pub(crate) allowed: Vec<Vec<u8>>,
    /// Additional rules.
    pub(crate) rules: Vec<CustomRule>,
    /// Built-in and additional kinds.
    pub(crate) names: KindNames,
    /// Values that must be masked.
    pub(crate) known_values: Vec<Vec<u8>>,
}

impl Settings {
    /// Reads the given settings file, or `olc.toml` if there is one, and the list of values.
    pub(crate) fn load(config: Option<&Path>, known_values: Option<&Path>) -> Result<Self> {
        let default = Path::new(DEFAULT);
        let path = config.or_else(|| default.exists().then_some(default));
        let mut settings = match path {
            Some(path) => {
                let text = fs::read_to_string(path).map_err(Error::file("прочитати", path))?;
                let mut settings = Self::parse(&text)
                    .map_err(|error| Error::Invalid(format!("{}: {error}", path.display())))?;
                settings.path = Some(path.to_owned());
                settings
            }
            None => Self::default(),
        };
        if let Some(path) = known_values {
            let text = fs::read(path).map_err(Error::file("прочитати", path))?;
            let lines = text.split(|&byte| byte == b'\n').map(<[u8]>::trim_ascii);
            settings.known_values = lines
                .filter(|line| !line.is_empty())
                .map(<[u8]>::to_vec)
                .collect();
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
                Error::Invalid(format!(
                    "тип \"{kind}\" має складатися з малих латинських літер, цифр і підкреслень"
                ))
            })?;
            settings.rules.push(rule(entry, kind)?);
        }
        for name in file.disable {
            let kind = settings.names.find(&name);
            settings.disabled.push(
                kind.ok_or_else(|| Error::Invalid(format!("невідомий тип \"{name}\" у disable")))?,
            );
        }
        settings.allowed = file.allow.into_iter().map(String::into_bytes).collect();
        Ok(settings)
    }

    /// Builds the engine with these settings.
    pub(crate) fn engine(self, mode: Mode, key: &Key) -> Result<Engine> {
        let detector = Detector::new(self.rules, &self.known_values)
            .ok_or_else(|| Error::Invalid("завеликий список відомих значень".to_owned()))?;
        let masker = Masker::new(mode, key, self.names)?;
        Ok(Engine::new(detector, masker, self.allowed, self.disabled))
    }
}

fn rule(entry: Entry, kind: Kind) -> Result<CustomRule> {
    match (entry.field, entry.pattern) {
        (Some(field), None) if !field.is_empty() => Ok(CustomRule::Field(field.into_bytes(), kind)),
        (None, Some(pattern)) => {
            let regex = Regex::new(&pattern).map_err(|error| Error::Invalid(error.to_string()))?;
            if regex.is_match(b"") {
                let text = format!("вираз \"{pattern}\" збігається з порожнім рядком");
                return Err(Error::Invalid(text));
            }
            Ok(CustomRule::Pattern(regex, kind))
        }
        _ => {
            let kind = entry.kind;
            let text = format!("правило \"{kind}\" має містити або field, або pattern");
            Err(Error::Invalid(text))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documented_example_is_valid() {
        let settings = Settings::parse(
            "mode = \"label\"\ntz = \"Europe/Kyiv\"\ndisable = [\"ip\"]\nallow = [\"a@b.example\"]\n\
            [[rule]]\nkind = \"token\"\nfield = \"x_partner_secret\"\n\
            [[rule]]\nkind = \"customer\"\npattern = 'CUST-\\d{8}'\n",
        )
        .unwrap();
        assert_eq!(settings.mode, Some(Mode::Label));
        assert!(settings.zone.is_some());
        assert_eq!(settings.disabled, [Kind::Ip]);
        assert_eq!(settings.rules.len(), 2);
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
