//! `olc label`: tells which label stands for a value in a cleaned log.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

use clap::{Args, ValueHint};

use crate::config::Settings;
use crate::detect::login_kind;
use crate::error::{Action, Error, Result};
use crate::help;
use crate::language::tr;
use crate::masking::kind::Kind;
use crate::masking::mask::{Key, Masker, Mode, Secret};

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        value_name = tr!("KIND"),
        help_heading = help::arguments(),
        help = tr!("Kind of the value: email, phone, login, name, address, token, session, iban, \
            identity, ip")
    )]
    kind: String,
    #[arg(
        long,
        value_name = tr!("FILE"),
        value_hint = ValueHint::FilePath,
        help_heading = help::masking(),
        help = tr!("File with the key used to clean the log")
    )]
    key_file: PathBuf,
    #[arg(
        long,
        value_name = tr!("FILE"),
        value_hint = ValueHint::FilePath,
        help_heading = help::rules(),
        help = tr!("Settings file; by default olc.toml in the current folder")
    )]
    config: Option<PathBuf>,
}

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let settings = Settings::load(options.config.as_deref(), None)?;
    let kind = settings.names.find(&options.kind).ok_or_else(|| {
        let known: Vec<&str> = settings.names.labelled().collect();
        Error::Invalid(tr!(
            "unknown kind \"{kind}\"; there are: {known}",
            kind = options.kind,
            known = known.join(", ")
        ))
    })?;
    if !kind.has_label() {
        return Err(Error::Invalid(
            tr!("passwords and cards have no labels: they always become [PASSWORD] and [CARD]")
                .to_owned(),
        ));
    }
    let key = Key::read(&options.key_file)?;
    let masker = Masker::new(Mode::Label, &key, settings.names)?;
    let input = io::stdin().lock();
    if input.is_terminal() {
        eprintln!("{}", tr!("Type a value; Ctrl+D ends the work."));
    }
    for line in input.lines() {
        let line = line.map_err(Error::file(Action::Read, tr!("standard input").as_ref()))?;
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
