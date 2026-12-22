//! `olc rules`: shows the rules and explains what they do with an example.

use std::io::{self, IsTerminal, Read, Write};

use clap::{Args, Subcommand};
use jiff::tz::TimeZone;

use crate::cli::{RuleOptions, choose_mode};
use crate::config::Settings;
use crate::detect::CustomRule;
use crate::error::{Error, Result};
use crate::mask::Key;

/// Options of the command.
#[derive(Debug, Args)]
pub(crate) struct Options {
    #[command(subcommand)]
    action: Option<Action>,
    #[command(flatten)]
    rules: RuleOptions,
}

#[derive(Clone, Copy, Debug, Subcommand)]
enum Action {
    /// Прочитати текст зі стандартного вводу й пояснити, що спрацювало
    Test,
}

/// What the built-in rules look for.
const BUILTIN: [(&str, &str); 11] = [
    (
        "password",
        "паролі, хеші паролів, SMTP-авторизація, приватні ключі",
    ),
    ("card", "номери карток"),
    (
        "token",
        "API-ключі, JWT, OAuth, токени в посиланнях, вебхуки, підписи, cookies",
    ),
    ("session", "ідентифікатори сесій"),
    ("iban", "банківські рахунки"),
    ("email", "адреси email"),
    ("phone", "телефони"),
    ("login", "логіни, не схожі на email"),
    ("name", "імена в полях із відомою назвою"),
    ("address", "поштові адреси в полях із відомою назвою"),
    ("ip", "IPv4 та IPv6, крім локальних"),
];

/// Runs the command.
pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let rules = &options.rules;
    let settings = Settings::load(rules.config.as_deref(), rules.known_values.as_deref())?;
    match options.action {
        Some(Action::Test) => test(settings, output),
        None => list(&settings, output),
    }
}

fn list(settings: &Settings, output: &mut dyn Write) -> Result<()> {
    writeln!(output, "Вбудовані правила:")?;
    for (name, text) in BUILTIN {
        let is_disabled = settings
            .names
            .find(name)
            .is_some_and(|kind| settings.disabled.contains(&kind));
        let state = if is_disabled {
            " (вимкнено)"
        } else {
            ""
        };
        writeln!(output, "  {name:<10} {text}{state}")?;
    }
    let Some(path) = &settings.path else {
        writeln!(output, "\nФайлу налаштувань немає.")?;
        return Ok(());
    };
    writeln!(output, "\nНалаштування: {}", path.display())?;
    for rule in &settings.rules {
        let (kind, name, text) = match rule {
            CustomRule::Field(field, kind) => (kind, "поле", String::from_utf8_lossy(field)),
            CustomRule::Pattern(pattern, kind) => (kind, "вираз", pattern.as_str().into()),
        };
        writeln!(
            output,
            "  {:<10} {name}: {text}",
            settings.names.name(*kind)
        )?;
    }
    if let Some(name) = settings.zone.as_ref().and_then(TimeZone::iana_name) {
        writeln!(output, "  часова зона: {name}")?;
    }
    writeln!(output, "  дозволених значень: {}", settings.allowed.len())?;
    Ok(())
}

fn test(settings: Settings, output: &mut dyn Write) -> Result<()> {
    let mut input = io::stdin().lock();
    if input.is_terminal() {
        eprintln!("Введіть текст; Ctrl+D завершує введення.");
    }
    let mut text = Vec::new();
    input
        .read_to_end(&mut text)
        .map_err(Error::file("прочитати", "стандартний ввід".as_ref()))?;
    let mode = choose_mode(None, settings.mode);
    let engine = settings.engine(mode, &Key::random()?)?;
    let (cleaned, findings) = engine.clean_text(&text);
    output.write_all(&cleaned)?;
    if !cleaned.ends_with(b"\n") {
        writeln!(output)?;
    }
    writeln!(output)?;
    if findings.is_empty() {
        writeln!(output, "Жодне правило не спрацювало.")?;
    }
    for finding in findings {
        let name = engine.masker().names().name(finding.span.kind);
        let rule = finding.span.rule;
        let (start, length) = (finding.start(), finding.value.len());
        let method = rule.method.name();
        writeln!(
            output,
            "{name}: {method}/{}, з байта {start}, довжина {length}",
            rule.name
        )?;
    }
    Ok(())
}
