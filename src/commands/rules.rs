//! `olc rules`: shows the rules and explains what they do with an example.

use std::io::{self, IsTerminal, Read, Write};

use clap::{Args, Subcommand};
use jiff::tz::TimeZone;

use crate::cli::{RuleOptions, choose_mode};
use crate::config::Settings;
use crate::detect::CustomRule;
use crate::error::{Action, Error, Result};
use crate::language::{pick, tr};
use crate::masking::kind::Kind;
use crate::masking::mask::Key;

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[command(subcommand)]
    action: Option<Request>,
    #[command(flatten)]
    rules: RuleOptions,
}

#[derive(Clone, Copy, Debug, Subcommand)]
enum Request {
    #[command(about = pick(
        "Прочитати текст зі стандартного вводу й пояснити, що спрацювало",
        "Read a text from the standard input and explain which rules matched"
    ))]
    Test,
}

const DESCRIPTIONS: [(Kind, &str, &str); 12] = [
    (
        Kind::Password,
        "паролі, хеші паролів, SMTP-авторизація, приватні ключі",
        "passwords, their hashes, SMTP authorisation, private keys",
    ),
    (Kind::Card, "номери карток", "card numbers"),
    (
        Kind::Token,
        "API-ключі, JWT, OAuth, токени в посиланнях, вебхуки, підписи, cookies, випадкові рядки",
        "API keys, JWT, OAuth, tokens in links, webhooks, signatures, cookies, random strings",
    ),
    (Kind::Session, "ідентифікатори сесій", "session identifiers"),
    (Kind::Iban, "банківські рахунки", "bank accounts"),
    (
        Kind::Identity,
        "документи, податкові номери й дати народження в полях із відомою назвою",
        "documents, tax numbers and birthdays in fields with a known name",
    ),
    (Kind::Email, "адреси email", "email addresses"),
    (Kind::Phone, "телефони", "phone numbers"),
    (
        Kind::Login,
        "логіни, не схожі на email",
        "logins that do not look like an email",
    ),
    (
        Kind::Name,
        "імена в полях із відомою назвою",
        "names in fields with a known name",
    ),
    (
        Kind::Address,
        "поштові адреси в полях із відомою назвою",
        "postal addresses in fields with a known name",
    ),
    (
        Kind::Ip,
        "IPv4 та IPv6, крім 127.x, ::1, 0.0.0.0 і масок мережі",
        "IPv4 and IPv6, except 127.x, ::1, 0.0.0.0 and network masks",
    ),
];

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let settings = options.rules.settings()?;
    match options.action {
        Some(Request::Test) => test(settings, output),
        None => list(&settings, output),
    }
}

fn list(settings: &Settings, output: &mut dyn Write) -> Result<()> {
    writeln!(output, "{}", tr!("Вбудовані правила:", "Built-in rules:"))?;
    for (kind, ukrainian, english) in DESCRIPTIONS {
        let text = pick(ukrainian, english);
        let name = settings.names.name(kind);
        let is_disabled = settings.disabled.contains(&kind);
        let state = if is_disabled {
            pick(" (вимкнено)", " (disabled)")
        } else {
            ""
        };
        writeln!(output, "  {name:<10} {text}{state}")?;
    }
    let Some(path) = &settings.path else {
        writeln!(
            output,
            "{}",
            tr!("\nФайлу налаштувань немає.", "\nThere is no settings file.")
        )?;
        return Ok(());
    };
    writeln!(
        output,
        "{}",
        tr!("\nНалаштування: {}", "\nSettings: {}", path.display())
    )?;
    for rule in &settings.rules {
        let (kind, name, text) = match rule {
            CustomRule::Field(field, kind) => {
                (kind, pick("поле", "field"), String::from_utf8_lossy(field))
            }
            CustomRule::Pattern(pattern, kind) => {
                (kind, pick("вираз", "expression"), pattern.as_str().into())
            }
        };
        writeln!(
            output,
            "  {:<10} {name}: {text}",
            settings.names.name(*kind)
        )?;
    }
    if let Some(name) = settings.zone.as_ref().and_then(TimeZone::iana_name) {
        writeln!(
            output,
            "{}",
            tr!("  часова зона: {name}", "  time zone: {name}")
        )?;
    }
    writeln!(
        output,
        "{}",
        tr!(
            "  дозволених значень: {}",
            "  allowed values: {}",
            settings.allowed.len()
        )
    )?;
    Ok(())
}

fn test(settings: Settings, output: &mut dyn Write) -> Result<()> {
    let mut input = io::stdin().lock();
    if input.is_terminal() {
        eprintln!(
            "{}",
            tr!(
                "Введіть текст; Ctrl+D завершує введення.",
                "Type a text; Ctrl+D ends the input."
            )
        );
    }
    let mut text = Vec::new();
    input.read_to_end(&mut text).map_err(Error::file(
        Action::Read,
        pick("стандартний вхід", "standard input").as_ref(),
    ))?;
    let mode = choose_mode(None, settings.mode);
    let engine = settings.engine(mode, &Key::random()?)?;
    let (cleaned, findings) = engine.clean_text(&text);
    output.write_all(&cleaned)?;
    if !cleaned.ends_with(b"\n") {
        writeln!(output)?;
    }
    writeln!(output)?;
    if findings.is_empty() {
        writeln!(
            output,
            "{}",
            tr!("Жодне правило не спрацювало.", "No rule matched.")
        )?;
    }
    for finding in findings {
        let name = engine.masker().names().name(finding.span.kind);
        let rule = finding.span.rule;
        let (start, length) = (finding.start(), finding.value.len());
        let method = rule.method.name();
        writeln!(
            output,
            "{}",
            tr!(
                "{name}: {method}/{}, з байта {start}, довжина {length}",
                "{name}: {method}/{}, from byte {start}, length {length}",
                rule.name
            )
        )?;
    }
    Ok(())
}
