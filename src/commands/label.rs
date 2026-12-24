//! `olc label`: tells which label stands for a value in a cleaned log.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

use clap::Args;

use crate::config::Settings;
use crate::detect::login_kind;
use crate::error::{Error, Result};
use crate::masking::kind::Kind;
use crate::masking::mask::{Key, Masker, Mode, Secret};

#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Тип значення: email, phone, login, name, address, token, session, iban, identity, ip
    #[arg(value_name = "ТИП")]
    kind: String,
    /// Файл із ключем, з яким очищено лог
    #[arg(long, value_name = "ФАЙЛ")]
    key_file: PathBuf,
    /// Файл налаштувань; типово olc.toml у поточній папці
    #[arg(long, value_name = "ФАЙЛ")]
    config: Option<PathBuf>,
}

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
            let kind = if kind == Kind::Login {
                login_kind(value.as_bytes())
            } else {
                kind
            };
            output.write_all(&masker.mask(&Secret {
                kind,
                value: value.as_bytes(),
                is_unlabelled: false,
            }))?;
            writeln!(output)?;
        }
    }
    Ok(())
}
