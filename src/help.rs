//! The help: groups of options, examples and explanations of the commands.

use std::fmt::Write;

use crate::language::{Language, mark, tr};

pub(crate) fn arguments() -> &'static str {
    tr!("Arguments")
}

pub(crate) fn result() -> &'static str {
    tr!("Result")
}

pub(crate) fn masking() -> &'static str {
    tr!("Masking")
}

pub(crate) fn rules() -> &'static str {
    tr!("Rules")
}

pub(crate) fn reading() -> &'static str {
    tr!("Reading")
}

pub(crate) fn general() -> &'static str {
    tr!("General")
}

struct Example {
    line: &'static str,
    meaning: &'static str,
}

const fn example(line: &'static str, meaning: &'static str) -> Example {
    Example { line, meaning }
}

struct Page {
    command: &'static str,
    examples: &'static [Example],
    notes: &'static [&'static str],
}

const ORIGINAL_STAYS: &str = mark!("The original does not change.");
const USUAL_CODES: &str = mark!("Exit code: 0 is success, 2 is an error.");
const SEARCH_CODES: &str =
    mark!("Exit code: 0 means no secrets, 1 means secrets are found, 2 is an error.");

const PAGES: &[Page] = &[
    Page {
        command: "olc",
        examples: &[
            example("olc scan odoo.log", mark!("see which secrets the log has")),
            example(
                "olc clean odoo.log -o clean.log",
                mark!("create a masked file"),
            ),
            example(
                "olc check clean.log --against odoo.log",
                mark!("check it before giving it to somebody"),
            ),
        ],
        notes: &[
            mark!(
                "To give a log to others, use clean. To read it yourself, use stream for a live log \
                and mount for a very big one."
            ),
            mark!("More about a command: olc clean --help"),
        ],
    },
    Page {
        command: "inspect",
        examples: &[
            example(
                "olc inspect odoo.log",
                mark!("the period, databases, requests, errors and warnings"),
            ),
            example(
                "olc inspect odoo.log --sort count --details",
                mark!("a detailed report, the most frequent requests first"),
            ),
            example(
                "olc inspect odoo.log --per day --tz Europe/Kyiv",
                mark!("requests of every day, also of the first endpoints"),
            ),
            example(
                "olc inspect odoo.log.1 odoo.log --merge --per month",
                mark!("months from several files"),
            ),
            example(
                "olc inspect odoo.log --level warning --top 50",
                mark!("only warnings and errors, up to 50 types"),
            ),
            example(
                "olc inspect odoo.log --accounts",
                mark!("who logged in, when and from where, and whose password was changed"),
            ),
        ],
        notes: &[
            mark!(
                "The times of the report are in the zone of --tz; in JSON they are in UTC, except the \
                periods."
            ),
            mark!(
                "The secrets in the report are masked, except the logins and addresses of \
                --accounts. The original does not change."
            ),
            USUAL_CODES,
        ],
    },
    Page {
        command: "scan",
        examples: &[
            example(
                "olc scan odoo.log",
                mark!("how many secrets of every kind there are and where the first one is"),
            ),
            example(
                "olc scan odoo.log --list --json",
                mark!("every finding as a separate JSON object"),
            ),
        ],
        notes: &[
            mark!("The secrets themselves are not shown. The original does not change."),
            SEARCH_CODES,
        ],
    },
    Page {
        command: "clean",
        examples: &[
            example(
                "olc clean odoo.log -o clean.log",
                mark!("create a masked file"),
            ),
            example(
                "olc clean odoo.log odoo.log.1 -o cleaned",
                mark!("several logs into an existing folder, with the same labels"),
            ),
            example(
                "olc clean odoo.log -o day.log --since 2026-12-22 --until 2026-12-22 --tz Europe/Kyiv",
                mark!("only the records of one day in the time of Kyiv"),
            ),
            example(
                "olc clean odoo.log -o labels.log --key-file key",
                mark!("keep the key, to find the label of a person with label later"),
            ),
        ],
        notes: &[
            mark!("The original does not change unless you add --in-place: then it is replaced."),
            mark!("Do not give the settings, the key or the list of values together with the log."),
            USUAL_CODES,
        ],
    },
    Page {
        command: "stream",
        examples: &[
            example("olc stream odoo.log", mark!("print the masked log")),
            example(
                "olc stream --follow --since 5m odoo.log",
                mark!("follow a live log, beginning with the last 5 minutes"),
            ),
            example(
                "cat odoo.log | olc stream --level error",
                mark!("mask the output of another program and keep only the errors"),
            ),
        ],
        notes: &[
            mark!(
                "A secret is hidden everywhere only after it is first recognised. --two-pass hides \
                the earlier places too, and for others clean is better."
            ),
            ORIGINAL_STAYS,
            USUAL_CODES,
        ],
    },
    Page {
        command: "mount",
        examples: &[
            example(
                "olc mount --two-pass odoo.log ./view",
                mark!("the masked log will appear as ./view/odoo.log"),
            ),
            example(
                "olc unmount ./view",
                mark!("remove it when it is not needed any more"),
            ),
        ],
        notes: &[
            mark!(
                "The secrets of new records are hidden everywhere. Without --two-pass a secret named \
                only in the records made before mount was started may stay open in other places."
            ),
            mark!(
                "A label is as long as the value: [TOKEN:9c1f03ab72de***], a shorter one is \
                [P~89fb4e] or only asterisks. --mode same-length gives similar made-up values instead."
            ),
            mark!("It needs /dev/fuse and the package fuse3. The original does not change."),
            USUAL_CODES,
        ],
    },
    Page {
        command: "unmount",
        examples: &[example(
            "olc unmount ./view",
            mark!("remove the masked log from the folder ./view"),
        )],
        notes: &[
            mark!("First close the programs that read this log. The original does not change."),
            USUAL_CODES,
        ],
    },
    Page {
        command: "check",
        examples: &[
            example(
                "olc check clean.log",
                mark!("look for secrets in the cleaned file"),
            ),
            example(
                "olc check clean.log --against odoo.log",
                mark!("more thorough: whether all values found in the original are gone"),
            ),
        ],
        notes: &[
            mark!(
                "Check a file of the mode same-length only with --against: made-up values look like \
                real ones."
            ),
            mark!("The rules are the same as in clean, so look through the file yourself too."),
            SEARCH_CODES,
        ],
    },
    Page {
        command: "label",
        examples: &[
            example(
                "olc label email --key-file key",
                mark!("type an address and get its label"),
            ),
            example(
                "echo anna@acme.example | olc label email --key-file key",
                mark!("the same for the output of another program"),
            ),
        ],
        notes: &[
            mark!("It needs the key with which the log was cleaned: clean --key-file key."),
            USUAL_CODES,
        ],
    },
    Page {
        command: "rules",
        examples: &[
            example("olc rules", mark!("show the built-in rules and your own")),
            example(
                "echo 'token=abcd1234efgh' | olc rules test",
                mark!("check what will be hidden and why"),
            ),
        ],
        notes: &[
            mark!("Your own rules are described in olc.toml. Put the options before test."),
            USUAL_CODES,
        ],
    },
    Page {
        command: "completions",
        examples: &[
            example(
                "olc completions bash > ~/.local/share/bash-completion/completions/olc",
                mark!("turn on in bash (the folder must exist)"),
            ),
            example(
                "olc completions zsh > ~/.zfunc/_olc",
                mark!(
                    "turn on in zsh (the folder must exist and be in fpath before compinit or oh-my-zsh)"
                ),
            ),
            example(
                "olc completions fish > ~/.config/fish/completions/olc.fish",
                mark!("turn on in fish"),
            ),
        ],
        notes: &[
            mark!("Then open a new terminal. Repeat the command after an update of the program."),
            USUAL_CODES,
        ],
    },
];

fn page(command: &str) -> Option<&'static Page> {
    PAGES.iter().find(|page| page.command == command)
}

/// Returns the examples and the explanations that follow the options in the full help.
pub(crate) fn details(command: &str) -> Option<String> {
    let (page, language) = (page(command)?, Language::current());
    let mut text = tr!("Examples:").to_owned();
    for Example { line, meaning } in page.examples {
        let _ = write!(text, "\n  {line}\n      {}", language.text(meaning));
    }
    text.push('\n');
    for note in page.notes {
        let _ = write!(text, "\n{}", language.text(note));
    }
    Some(text)
}

/// Returns the simplest example, to show it after a mistake in the arguments.
pub(crate) fn first_example(command: &str) -> Option<&'static str> {
    page(command)?.examples.first().map(|example| example.line)
}
