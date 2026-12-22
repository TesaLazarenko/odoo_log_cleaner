//! `olc label`: tells which label stands for a value in a cleaned log.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

use clap::Args;

use crate::config::Settings;
use crate::detect::is_email;
use crate::error::{Error, Result};
use crate::kind::Kind;
use crate::mask::{Key, Masker, Mode};

/// Options of the command.
#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Тип значення: email, phone, login, name, address, token, session, iban, ip
    #[arg(value_name = "ТИП")]
    kind: String,
    /// Файл із ключем, з яким очищено лог
    #[arg(long, value_name = "ФАЙЛ")]
    key_file: PathBuf,
    /// Файл налаштувань; типово olc.toml у поточній папці
    #[arg(long, value_name = "ФАЙЛ")]
    config: Option<PathBuf>,
}

/// Runs the command.
pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let settings = Settings::load(options.config.as_deref(), None)?;
    let kind = settings.names.find(&options.kind).ok_or_else(|| {
        let known: Vec<&str> = settings.names.labelled().collect();
        Error::Invalid(format!(
            "невідомий тип \"{}\"; є такі: {}",
            options.kind,
            known.join(", ")
        ))
    })?;
    if !kind.has_label() {
        return Err(Error::Invalid(
            "паролі й картки не мають міток: вони завжди замінюються на [PASSWORD] і [CARD]"
                .to_owned(),
        ));
    }
    let key = Key::read(&options.key_file)?;
    let masker = Masker::new(Mode::Label, &key, settings.names)?;
    let input = io::stdin().lock();
    if input.is_terminal() {
        eprintln!("Введіть значення; Ctrl+D завершує роботу.");
    }
    for line in input.lines() {
        let line = line.map_err(Error::file("прочитати", "стандартний ввід".as_ref()))?;
        let value = line.trim();
        if !value.is_empty() {
            // The cleaner treats such logins as email addresses too.
            let is_address = kind == Kind::Login && is_email(value.as_bytes());
            let kind = if is_address { Kind::Email } else { kind };
            output.write_all(&masker.mask(kind, value.as_bytes(), false))?;
            writeln!(output)?;
        }
    }
    Ok(())
}
