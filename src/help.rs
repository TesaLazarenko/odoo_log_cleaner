//! The help: groups of options, examples and explanations of the commands.

use std::fmt::Write;

use crate::language::pick;

pub(crate) fn arguments() -> &'static str {
    pick("Аргументи", "Arguments")
}

pub(crate) fn result() -> &'static str {
    pick("Результат", "Result")
}

pub(crate) fn masking() -> &'static str {
    pick("Маскування", "Masking")
}

pub(crate) fn rules() -> &'static str {
    pick("Правила", "Rules")
}

pub(crate) fn reading() -> &'static str {
    pick("Читання", "Reading")
}

pub(crate) fn general() -> &'static str {
    pick("Загальні", "General")
}

/// A text in Ukrainian and in English.
type Text = (&'static str, &'static str);

struct Example {
    line: &'static str,
    meaning: Text,
}

const fn example(line: &'static str, ukrainian: &'static str, english: &'static str) -> Example {
    Example {
        line,
        meaning: (ukrainian, english),
    }
}

struct Page {
    command: &'static str,
    examples: &'static [Example],
    notes: &'static [Text],
}

const ORIGINAL_STAYS: Text = ("Оригінал не змінюється.", "The original does not change.");
const USUAL_CODES: Text = (
    "Код завершення: 0 – успішно, 2 – помилка.",
    "Exit code: 0 is success, 2 is an error.",
);
const SEARCH_CODES: Text = (
    "Код завершення: 0 – секретів немає, 1 – знайдено секрети, 2 – помилка.",
    "Exit code: 0 means no secrets, 1 means secrets are found, 2 is an error.",
);

const PAGES: &[Page] = &[
    Page {
        command: "olc",
        examples: &[
            example(
                "olc scan odoo.log",
                "побачити, які секрети є в лозі",
                "see which secrets the log has",
            ),
            example(
                "olc clean odoo.log -o clean.log",
                "створити замаскований файл",
                "create a masked file",
            ),
            example(
                "olc check clean.log --against odoo.log",
                "перевірити його перед передачею",
                "check it before giving it to somebody",
            ),
        ],
        notes: &[
            (
                "Щоб передати лог іншим, беріть clean. Щоб дивитися самому: stream для живого лога, \
                mount для дуже великого.",
                "To give a log to others, use clean. To read it yourself, use stream for a live log \
                and mount for a very big one.",
            ),
            (
                "Докладніше про команду: olc clean --help",
                "More about a command: olc clean --help",
            ),
        ],
    },
    Page {
        command: "inspect",
        examples: &[
            example(
                "olc inspect odoo.log",
                "період, бази, помилки, найчастіші запити",
                "the period, databases, errors and most frequent requests",
            ),
            example(
                "olc inspect odoo.log --level error --top 5",
                "лише помилки, по 5 рядків у таблиці",
                "only errors, 5 lines in every table",
            ),
        ],
        notes: &[
            (
                "Секрети у звіті замасковано. Оригінал не змінюється.",
                "The secrets in the report are masked. The original does not change.",
            ),
            USUAL_CODES,
        ],
    },
    Page {
        command: "scan",
        examples: &[
            example(
                "olc scan odoo.log",
                "скільки яких секретів і де перший",
                "how many secrets of every kind there are and where the first one is",
            ),
            example(
                "olc scan odoo.log --list --json",
                "кожна знахідка окремим об'єктом JSON",
                "every finding as a separate JSON object",
            ),
        ],
        notes: &[
            (
                "Самі секрети не показуються. Оригінал не змінюється.",
                "The secrets themselves are not shown. The original does not change.",
            ),
            SEARCH_CODES,
        ],
    },
    Page {
        command: "clean",
        examples: &[
            example(
                "olc clean odoo.log -o clean.log",
                "створити замаскований файл",
                "create a masked file",
            ),
            example(
                "olc clean odoo.log odoo.log.1 -o cleaned",
                "кілька логів у наявну папку, з однаковими мітками",
                "several logs into an existing folder, with the same labels",
            ),
            example(
                "olc clean odoo.log -o day.log --since 2026-12-22 --until 2026-12-22 --tz Europe/Kyiv",
                "лише записи за один день за київським часом",
                "only the records of one day in the time of Kyiv",
            ),
            example(
                "olc clean odoo.log -o labels.log --key-file key",
                "зберегти ключ, щоб потім знайти мітку людини через label",
                "keep the key, to find the label of a person with label later",
            ),
        ],
        notes: &[
            (
                "Оригінал не змінюється, якщо не додати --in-place: тоді його буде замінено.",
                "The original does not change unless you add --in-place: then it is replaced.",
            ),
            (
                "Файл налаштувань, ключ і список значень не передавайте разом із логом.",
                "Do not give the settings, the key or the list of values together with the log.",
            ),
            USUAL_CODES,
        ],
    },
    Page {
        command: "stream",
        examples: &[
            example(
                "olc stream odoo.log",
                "вивести лог замаскованим",
                "print the masked log",
            ),
            example(
                "olc stream --follow --since 5m odoo.log",
                "стежити за живим логом, починаючи з останніх 5 хвилин",
                "follow a live log, beginning with the last 5 minutes",
            ),
            example(
                "cat odoo.log | olc stream --level error",
                "маскувати вивід іншої програми й лишити тільки помилки",
                "mask the output of another program and keep only the errors",
            ),
        ],
        notes: &[
            (
                "Секрет ховається всюди лише після того, як його вперше впізнано. Попередні згадки \
                ховає --two-pass, а для передачі іншим краще clean.",
                "A secret is hidden everywhere only after it is first recognised. --two-pass hides \
                the earlier places too, and for others clean is better.",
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
                "замаскований лог з'явиться як ./view/odoo.log",
                "the masked log will appear as ./view/odoo.log",
            ),
            example(
                "olc unmount ./view",
                "прибрати папку, коли вона вже не потрібна",
                "remove it when it is not needed any more",
            ),
        ],
        notes: &[
            (
                "Секрети з нових записів ховаються всюди. Без --two-pass секрет, названий лише в \
                записах, зроблених до запуску mount, може лишитися відкритим в інших місцях.",
                "The secrets of new records are hidden everywhere. Without --two-pass a secret named \
                only in the records made before mount was started may stay open in other places.",
            ),
            (
                "Мітка має довжину значення: [TOKEN:9c1f03ab72de***], коротша – [P~89fb4e] або \
                лише зірочки. Правдоподібні значення замість міток дає --mode same-length.",
                "A label is as long as the value: [TOKEN:9c1f03ab72de***], a shorter one is \
                [P~89fb4e] or only asterisks. --mode same-length gives similar made-up values instead.",
            ),
            (
                "Потрібні /dev/fuse і пакет fuse3. Оригінал не змінюється.",
                "It needs /dev/fuse and the package fuse3. The original does not change.",
            ),
            USUAL_CODES,
        ],
    },
    Page {
        command: "unmount",
        examples: &[example(
            "olc unmount ./view",
            "прибрати замаскований лог із папки ./view",
            "remove the masked log from the folder ./view",
        )],
        notes: &[
            (
                "Спершу закрийте програми, які читають цей лог. Оригінал не змінюється.",
                "First close the programs that read this log. The original does not change.",
            ),
            USUAL_CODES,
        ],
    },
    Page {
        command: "check",
        examples: &[
            example(
                "olc check clean.log",
                "пошукати секрети в очищеному файлі",
                "look for secrets in the cleaned file",
            ),
            example(
                "olc check clean.log --against odoo.log",
                "ретельніше: чи зникли всі значення, знайдені в оригіналі",
                "more thorough: whether all values found in the original are gone",
            ),
        ],
        notes: &[
            (
                "Файл у режимі same-length перевіряйте лише з --against: вигадані значення схожі \
                на справжні.",
                "Check a file of the mode same-length only with --against: made-up values look like \
                real ones.",
            ),
            (
                "Правила ті самі, що й у clean, тому перегляньте файл і очима.",
                "The rules are the same as in clean, so look through the file yourself too.",
            ),
            SEARCH_CODES,
        ],
    },
    Page {
        command: "label",
        examples: &[
            example(
                "olc label email --key-file key",
                "ввести адресу з клавіатури й отримати її мітку",
                "type an address and get its label",
            ),
            example(
                "echo anna@acme.example | olc label email --key-file key",
                "те саме для виводу іншої програми",
                "the same for the output of another program",
            ),
        ],
        notes: &[
            (
                "Потрібен той самий ключ, з яким лог очищено: clean --key-file key.",
                "It needs the key with which the log was cleaned: clean --key-file key.",
            ),
            USUAL_CODES,
        ],
    },
    Page {
        command: "rules",
        examples: &[
            example(
                "olc rules",
                "показати вбудовані та власні правила",
                "show the built-in rules and your own",
            ),
            example(
                "echo 'token=abcd1234efgh' | olc rules test",
                "перевірити, що сховається і чому",
                "check what will be hidden and why",
            ),
        ],
        notes: &[
            (
                "Власні правила описують в olc.toml. Параметри ставте перед test.",
                "Your own rules are described in olc.toml. Put the options before test.",
            ),
            USUAL_CODES,
        ],
    },
    Page {
        command: "completions",
        examples: &[
            example(
                "olc completions bash > ~/.local/share/bash-completion/completions/olc",
                "увімкнути в bash (папка має існувати)",
                "turn on in bash (the folder must exist)",
            ),
            example(
                "olc completions zsh > ~/.zfunc/_olc",
                "увімкнути в zsh, якщо ~/.zfunc є у fpath",
                "turn on in zsh if ~/.zfunc is in fpath",
            ),
            example(
                "olc completions fish > ~/.config/fish/completions/olc.fish",
                "увімкнути у fish",
                "turn on in fish",
            ),
        ],
        notes: &[
            (
                "Після цього відкрийте новий термінал. Після оновлення програми повторіть команду.",
                "Then open a new terminal. Repeat the command after an update of the program.",
            ),
            USUAL_CODES,
        ],
    },
];

fn page(command: &str) -> Option<&'static Page> {
    PAGES.iter().find(|page| page.command == command)
}

/// Returns the examples and the explanations that follow the options in the full help.
pub(crate) fn details(command: &str) -> Option<String> {
    let page = page(command)?;
    let mut text = pick("Приклади:", "Examples:").to_owned();
    for Example { line, meaning } in page.examples {
        let _ = write!(text, "\n  {line}\n      {}", pick(meaning.0, meaning.1));
    }
    text.push('\n');
    for note in page.notes {
        let _ = write!(text, "\n{}", pick(note.0, note.1));
    }
    Some(text)
}

/// Returns the simplest example, to show it after a mistake in the arguments.
pub(crate) fn first_example(command: &str) -> Option<&'static str> {
    page(command)?.examples.first().map(|example| example.line)
}
