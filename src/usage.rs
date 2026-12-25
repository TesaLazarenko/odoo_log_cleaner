//! Answers about the command line itself: the help, the version and the mistakes in arguments.

use std::env;
use std::ffi::{OsStr, OsString};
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
        complain(&translated(error, io::stderr().is_terminal()));
        return ExitCode::from(2);
    }
    let mut given = arguments.iter().skip(1);
    let command = given.find_map(|argument| program.find_subcommand(argument));
    let mistake = command
        .and_then(|command| misplaced(error, arguments, command))
        .unwrap_or_else(|| mistake(error));
    let name = command.map_or("olc", Command::get_name);
    let example = help::first_example(name).unwrap_or_default();
    let more = command.map_or_else(|| name.to_owned(), |_| format!("olc {name}"));
    complain(&tr!(
        "Помилка: {mistake}\n\nПриклад: {example}\nДокладніше: {more} --help\n",
        "Error: {mistake}\n\nExample: {example}\nMore: {more} --help\n"
    ));
    ExitCode::from(2)
}

/// Prints the text; the exit code tells about the failure even where nobody can read it.
pub(crate) fn complain(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

/// Explains that the option belongs to the command but stands before it.
fn misplaced(error: &Error, arguments: &[OsString], command: &Command) -> Option<String> {
    if error.kind() != ErrorKind::UnknownArgument {
        return None;
    }
    let option = shown(error.get(ContextKind::InvalidArg))?;
    let name = command.get_name();
    let mut before = arguments.iter().take_while(|argument| *argument != name);
    let is_before = before.any(|argument| {
        let argument = argument.to_string_lossy();
        argument.split('=').next() == Some(option.as_str())
    });
    let is_known = command.get_arguments().any(|known| {
        let long = known.get_long().map(|long| format!("--{long}"));
        let short = known.get_short().map(|short| format!("-{short}"));
        long.as_ref() == Some(&option) || short.as_ref() == Some(&option)
    });
    (is_before && is_known).then(|| {
        tr!(
            "параметр {option} пишеться після команди: olc {name} {option}",
            "the option {option} goes after the command: olc {name} {option}"
        )
    })
}

fn has_colours(is_terminal: bool, terminal: Option<&OsStr>, refusal: Option<&OsStr>) -> bool {
    is_terminal
        && terminal.is_some_and(|name| name != "dumb")
        && refusal.is_none_or(OsStr::is_empty)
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
    let (terminal, refusal) = (env::var_os("TERM"), env::var_os("NO_COLOR"));
    let text = if has_colours(is_terminal, terminal.as_deref(), refusal.as_deref()) {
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
        ErrorKind::MissingSubcommand => {
            pick("не вказано команду", "no command is given").to_owned()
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
    let possible = [ContextKind::ValidValue, ContextKind::ValidSubcommand];
    let mut possible = possible
        .into_iter()
        .filter_map(|kind| shown(error.get(kind)));
    if let Some(values) = possible.find(|values| !values.is_empty()) {
        return Some(tr!("можливі: {values}", "possible: {values}"));
    }
    if error.kind() == ErrorKind::ValueValidation {
        let value = shown(error.get(ContextKind::InvalidValue)).unwrap_or_default();
        let is_number = value.bytes().all(|byte| byte.is_ascii_digit());
        let text = if is_number {
            pick("число завелике", "the number is too big")
        } else {
            pick("потрібне ціле число", "a whole number is needed")
        };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_capable_terminal_gets_colours() {
        let shown = |is_terminal, terminal: &str, refusal: &str| {
            has_colours(is_terminal, Some(terminal.as_ref()), Some(refusal.as_ref()))
        };
        assert!(shown(true, "xterm", ""));
        assert!(!shown(false, "xterm", ""));
        assert!(!shown(true, "dumb", ""));
        assert!(!shown(true, "xterm", "1"));
        assert!(!has_colours(true, None, None));
    }
}
