//! Answers about the command line itself: the help, the version and the mistakes in arguments.

use std::env;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Command, Error};

use crate::help;
use crate::language::{Language, pick, tr};

/// Shows what the parser has to say instead of running a command.
pub(crate) fn answer(error: &Error, arguments: &[OsString], program: &Command) -> ExitCode {
    let is_asked = matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    );
    if is_asked {
        let text = translated(error, io::stdout().is_terminal());
        let _ = io::stdout().write_all(text.as_bytes());
        return ExitCode::SUCCESS;
    }
    if error.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        eprint!("{}", translated(error, io::stderr().is_terminal()));
        return ExitCode::from(2);
    }
    let command = program.get_subcommands().map(Command::get_name);
    let command = command
        .into_iter()
        .find(|name| arguments.iter().any(|argument| argument == name));
    let mistake = mistake(error);
    eprintln!("{}", tr!("Помилка: {mistake}", "Error: {mistake}"));
    let example = help::first_example(command.unwrap_or("olc")).unwrap_or_default();
    let more = command.map_or_else(|| "olc".to_owned(), |name| format!("olc {name}"));
    eprintln!(
        "\n{}",
        tr!(
            "Приклад: {example}\nДокладніше: {more} --help",
            "Example: {example}\nMore: {more} --help"
        )
    );
    ExitCode::from(2)
}

/// Translates the words that the parser itself adds to the help.
fn translated(error: &Error, is_terminal: bool) -> String {
    const WORDS: [(&str, &str); 5] = [
        ("Usage:", "Використання:"),
        ("[OPTIONS]", "[ПАРАМЕТРИ]"),
        ("Possible values:", "Можливі значення:"),
        ("[possible values: ", "[можливі значення: "),
        ("[default: ", "[типово: "),
    ];
    let text = error.render();
    let has_colours = is_terminal && env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
    let text = if has_colours {
        text.ansi().to_string()
    } else {
        text.to_string()
    };
    match Language::current() {
        Language::Uk => WORDS
            .iter()
            .fold(text, |text, (english, own)| text.replace(english, own)),
        Language::En => text,
    }
}

fn mistake(error: &Error) -> String {
    let found = |kind| shown(error.get(kind)).unwrap_or_default();
    let argument = found(ContextKind::InvalidArg);
    let text = match error.kind() {
        ErrorKind::UnknownArgument => {
            tr!("невідомий параметр {argument}", "unknown option {argument}")
        }
        ErrorKind::InvalidSubcommand => {
            let name = found(ContextKind::InvalidSubcommand);
            tr!("невідома команда {name}", "unknown command {name}")
        }
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
            wrong_value(&argument, &found(ContextKind::InvalidValue))
        }
        ErrorKind::MissingRequiredArgument => {
            tr!("не вказано {argument}", "{argument} is not given")
        }
        ErrorKind::ArgumentConflict => conflict(&argument, &found(ContextKind::PriorArg)),
        ErrorKind::TooManyValues => tr!(
            "{argument} не приймає значення",
            "{argument} takes no value"
        ),
        ErrorKind::InvalidUtf8 => pick(
            "аргумент має бути текстом у UTF-8",
            "an argument must be a text in UTF-8",
        )
        .to_owned(),
        _ => pick("непридатні аргументи", "unusable arguments").to_owned(),
    };
    match advice(error) {
        Some(advice) => format!("{text}; {advice}"),
        None => text,
    }
}

fn wrong_value(argument: &str, value: &str) -> String {
    if value.is_empty() {
        tr!(
            "для {argument} потрібне значення",
            "{argument} needs a value"
        )
    } else {
        tr!(
            "непридатне значення \"{value}\" для {argument}",
            "unusable value \"{value}\" for {argument}"
        )
    }
}

fn conflict(argument: &str, other: &str) -> String {
    if other.is_empty() || argument == other {
        tr!("{argument} вказано двічі", "{argument} is given twice")
    } else {
        tr!(
            "{argument} не поєднується з {other}",
            "{argument} cannot be used with {other}"
        )
    }
}

fn advice(error: &Error) -> Option<String> {
    let values = shown(error.get(ContextKind::ValidValue));
    if let Some(values) = values.filter(|values| !values.is_empty()) {
        return Some(tr!("можливі: {values}", "possible: {values}"));
    }
    if error.kind() == ErrorKind::ValueValidation {
        let text = pick("потрібне ціле число", "a whole number is needed");
        return Some(text.to_owned());
    }
    let alike = [ContextKind::SuggestedArg, ContextKind::SuggestedSubcommand];
    let alike = alike.into_iter().find_map(|kind| shown(error.get(kind)))?;
    Some(tr!("можливо, {alike}", "perhaps {alike}"))
}

fn shown(value: Option<&ContextValue>) -> Option<String> {
    match value? {
        ContextValue::String(text) => Some(text.clone()),
        ContextValue::Strings(texts) => Some(texts.join(", ")),
        _ => None,
    }
}
