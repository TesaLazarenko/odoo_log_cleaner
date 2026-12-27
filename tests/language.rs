//! Checks the help, the language of the texts and the completion scripts.

mod common;

use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::{COMMANDS, TestFolder, has_cyrillic, olc, read_sample, sample};

fn text_of(output: &Output) -> String {
    let parts = [&output.stdout, &output.stderr];
    parts.map(|part| String::from_utf8_lossy(part)).concat()
}

fn helps(folder: &TestFolder, language: &str) -> Vec<String> {
    let mut lines = vec![vec!["--help"], vec!["-h"], vec!["rules", "test", "--help"]];
    for command in COMMANDS {
        lines.push(vec![command, "--help"]);
        lines.push(vec![command, "-h"]);
    }
    lines
        .iter()
        .map(|line| folder.expect(0, &[&["--lang", language], line.as_slice()].concat()))
        .collect()
}

#[test]
fn the_help_is_in_one_language() {
    let folder = TestFolder::new("help-language");
    for help in helps(&folder, "en") {
        assert!(!has_cyrillic(&help), "{help}");
        assert!(help.contains("Usage:"), "{help}");
    }
    for help in helps(&folder, "uk") {
        assert!(help.contains("Використання:"), "{help}");
        for word in [
            "Usage",
            "ptions",
            "OPTIONS",
            "ossible",
            "default",
            "Print",
            "Arguments",
            "ommand",
            "COMMAND",
        ] {
            assert!(!help.contains(word), "{word}: {help}");
        }
    }
}

#[test]
fn messages_and_reports_follow_the_language() {
    let folder = TestFolder::new("message-language");
    let log = sample("odoo20.log");
    fs::copy(&log, folder.path_of("odoo.log")).unwrap();
    folder.write("bad.toml", "disable = [\"nothing\"]\n");
    fs::copy(sample("odoo17.log"), folder.path_of("traceback.log")).unwrap();
    let lines: [&[&str]; 28] = [
        &[],
        &["inspect", "traceback.log"],
        &["inspect", "traceback.log", "--json"],
        &["inspect", "odoo.log"],
        &["inspect", "odoo.log", "--json"],
        &["inspect", "traceback.log", "--details", "--per", "week"],
        &["inspect", "odoo.log", "traceback.log", "--merge"],
        &["inspect", "odoo.log", "--level", "error"],
        &["scan", "odoo.log"],
        &["scan", "odoo.log", "--list"],
        &[
            "clean",
            "odoo.log",
            "-o",
            "clean.log",
            "--key-file",
            "key",
            "--since",
            "2000-01-01",
        ],
        &["clean", "odoo.log", "-o", "clean.log"],
        &["clean", "odoo.log", "-o", "odoo.log"],
        &["clean", "odoo.log", "--in-place", "--level", "error"],
        &["check", "clean.log"],
        &["check", "clean.log", "--against", "odoo.log"],
        &["rules"],
        &["rules", "--config", "bad.toml"],
        &["rules", "test"],
        &["label", "password", "--key-file", "key"],
        &["label", "nothing", "--key-file", "key"],
        &["label", "email", "--key-file", "none"],
        &["scan", "none.log"],
        &["scan", "odoo.log", "--since", "never"],
        &["scan", "odoo.log", "--tz", "Nowhere"],
        &["scan", "odoo.log", "--threads", "many"],
        &["mount", "none.log", "view"],
        &["unmount", "."],
    ];
    for line in lines {
        let shown = text_of(&folder.run(&[line, &["--lang", "en"]].concat(), ""));
        assert!(!has_cyrillic(&shown), "{line:?}: {shown}");
    }
    let report = folder.expect(0, &["inspect", "traceback.log", "--lang", "en"]);
    assert!(report.contains("Exception in opt/"), "{report}");
    let options = ["--json", "--lang", "uk"];
    for log in ["traceback.log", "odoo.log"] {
        let json = folder.expect(0, &[&["inspect", log], options.as_slice()].concat());
        assert!(!has_cyrillic(&json), "{json}");
    }
    let shown = text_of(&folder.run(&["scan", "odoo.log"], ""));
    assert!(shown.contains("Знайдено чутливих значень"), "{shown}");
}

#[test]
fn the_option_wins_over_the_variable() {
    let folder = TestFolder::new("variable");
    let shown = |variable: &str, arguments: &[&str]| {
        let output = olc()
            .args(arguments)
            .current_dir(&folder.path)
            .env("OLC_LANG", variable)
            .output()
            .unwrap();
        (output.status.code(), text_of(&output))
    };
    let missing = ["scan", "none.log"];
    assert!(shown("en", &missing).1.starts_with("Error: cannot open"));
    assert!(shown("uk", &missing).1.starts_with("Помилка: "));
    let chosen = ["--lang", "uk", "scan", "none.log"];
    assert!(shown("en", &chosen).1.starts_with("Помилка: "));
    let (code, text) = shown("xx", &missing);
    assert_eq!(code, Some(2));
    assert!(
        text.contains("OLC_LANG=xx") && text.contains("possible: en, "),
        "{text}"
    );
}

#[test]
fn the_program_speaks_english_by_default() {
    let folder = TestFolder::new("default-language");
    for variable in [None, Some("")] {
        let mut command = olc();
        command.env_remove("OLC_LANG").current_dir(&folder.path);
        command.envs(variable.map(|value| ("OLC_LANG", value)));
        let shown = text_of(&command.arg("--help").output().unwrap());
        assert!(shown.contains("Usage:") && !has_cyrillic(&shown), "{shown}");
    }
}

#[test]
fn the_language_does_not_change_the_masked_log() {
    let folder = TestFolder::new("same-log");
    folder.clean("odoo17.log", &["--key-file", "key"]);
    let ukrainian = folder.read("odoo17.log");
    let options = ["--key-file", "key", "--force", "--lang", "en"];
    assert_eq!(ukrainian, folder.clean("odoo17.log", &options));
}

#[test]
fn a_mistake_in_arguments_is_explained_with_an_example() {
    let folder = TestFolder::new("mistakes");
    let cases: [(&[&str], &str); 17] = [
        (&["clean", "a"], "не вказано --output <ШЛЯХ>"),
        (
            &["scan", "--lst", "a"],
            "невідомий параметр --lst; можливо, --list",
        ),
        (&["scna"], "невідома команда scna; можливо, scan"),
        (
            &["clean", "a", "-o", "b", "--in-place"],
            "не поєднується з --in-place",
        ),
        (
            &["stream", "--only", "x"],
            "можливі: http, sql, rpc, mail, payment",
        ),
        (&["scan", "a", "--threads", "x"], "потрібне ціле число"),
        (&["scan", "a", "--json", "--json"], "--json вказано двічі"),
        (&["scan", "a", "--lang", "xx"], "можливі: en, "),
        (
            &["--lang", "uk"],
            "не вказано команду; можливі: inspect, scan",
        ),
        (&["scan", "a", "--threads", "100000"], "число завелике"),
        (
            &["--json", "scan", "a"],
            "параметр --json пишеться після команди: olc scan --json",
        ),
        (
            &["--level=error", "scan", "a"],
            "параметр --level пишеться після команди",
        ),
        (&["--top", "scan", "a"], "невідомий параметр --top"),
        (
            &["inspect", "a", "--per", "year"],
            "непридатне значення \"year\" для --per <ПЕРІОД>; можливі: hour, day, week, month",
        ),
        (
            &["inspect", "a", "--sort", "mean"],
            "непридатне значення \"mean\" для --sort <ПОРЯДОК>; можливі: count, total, p95, max",
        ),
        (
            &["inspect", "a", "--details", "--json"],
            "--details не поєднується з --json",
        ),
        (&["mount", "clean", "view", "--bad"], "olc mount --help"),
    ];
    for (arguments, expected) in cases {
        let output = folder.run(arguments, "");
        let shown = text_of(&output);
        assert_eq!(output.status.code(), Some(2), "{shown}");
        assert!(shown.contains(expected), "{shown}");
        assert!(shown.contains("\nПриклад: olc "), "{shown}");
        assert!(shown.contains("--help"), "{shown}");
    }
}

#[test]
fn a_mistake_has_its_code_even_when_nobody_can_read_it() {
    let code = |arguments: &[&str]| {
        let full = fs::File::options().write(true).open("/dev/full").unwrap();
        let mut command = olc();
        let status = command.args(arguments).stderr(full).status().unwrap();
        status.code()
    };
    assert_eq!(code(&[]), Some(2));
    assert_eq!(code(&["scna"]), Some(2));
    assert_eq!(code(&["scan", "none.log"]), Some(2));
}

fn examples(help: &str) -> Vec<&str> {
    let after = help.split_once("\nПриклади:\n").unwrap().1;
    let lines = after.lines().take_while(|line| !line.is_empty());
    lines
        .filter_map(|line| line.strip_prefix("  "))
        .filter(|line| !line.starts_with(' '))
        .collect()
}

#[test]
fn every_example_of_the_help_works() {
    let programs = Path::new(env!("CARGO_BIN_EXE_olc")).parent().unwrap();
    let paths = [programs.to_str().unwrap(), &env::var("PATH").unwrap()].join(":");
    for command in [
        "",
        "inspect",
        "scan",
        "clean",
        "stream",
        "check",
        "label",
        "rules",
        "completions",
    ] {
        let folder = TestFolder::new(&format!("examples-{command}"));
        let log = read_sample("odoo17.log");
        folder.write("odoo.log", &log);
        folder.write("odoo.log.1", &log);
        for path in [
            "cleaned",
            ".zfunc",
            ".config/fish/completions",
            ".local/share/bash-completion/completions",
        ] {
            fs::create_dir_all(folder.path_of(path)).unwrap();
        }
        if ["check", "label"].contains(&command) {
            folder.expect(
                0,
                &["clean", "odoo.log", "-o", "clean.log", "--key-file", "key"],
            );
        }
        let help: &[&str] = if command.is_empty() {
            &["--help"]
        } else {
            &[command, "--help"]
        };
        let help = folder.expect(0, help);
        let examples = examples(&help);
        assert!(examples.len() >= 2, "{help}");
        for example in examples {
            let is_endless = example.contains("--follow");
            let line = if is_endless {
                format!("timeout 1 {example}")
            } else {
                example.to_owned()
            };
            let output = Command::new("sh")
                .args(["-c", &line])
                .current_dir(&folder.path)
                .env("PATH", &paths)
                .env("HOME", &folder.path)
                .env("OLC_LANG", "uk")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let expected = match example {
                _ if is_endless => 124,
                _ if example.starts_with("olc scan") => 1,
                _ => 0,
            };
            let shown = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(expected), "{example}: {shown}");
        }
    }
}

#[test]
fn the_mount_examples_are_understood() {
    let folder = TestFolder::new("examples-mount");
    folder.write("odoo.log", &read_sample("odoo17.log"));
    let has_fuse = Path::new("/dev/fuse").exists();
    let help = folder.expect(0, &["mount", "--help"]);
    let examples = examples(&help);
    assert_eq!(examples.len(), 2);
    for example in examples {
        let arguments: Vec<&str> = example.split(' ').skip(1).collect();
        let output = folder.run(&arguments, "");
        let shown = text_of(&output);
        if has_fuse {
            assert_eq!(output.status.code(), Some(0), "{shown}");
        } else {
            let reason = if arguments.contains(&"mount") {
                "/dev/fuse"
            } else {
                "немає лога"
            };
            assert!(shown.contains(reason), "{shown}");
        }
    }
}

#[test]
fn the_background_process_gets_the_options_before_the_command() {
    let folder = TestFolder::new("mount-language");
    folder.write("odoo.log", &read_sample("odoo17.log"));
    if Path::new("/dev/fuse").exists() {
        return;
    }
    let output = folder.run(&["--lang", "en", "mount", "odoo.log", "view"], "");
    let shown = text_of(&output);
    assert!(shown.starts_with("Error: there is no /dev/fuse"), "{shown}");
}

#[test]
fn completion_scripts_know_every_command() {
    let folder = TestFolder::new("completions");
    for shell in ["bash", "zsh", "fish"] {
        let script = folder.expect(0, &["completions", shell]);
        for command in COMMANDS {
            assert!(script.contains(command), "{shell}: {command}");
        }
        for value in ["same-length", "critical", "payment", "lang"] {
            assert!(script.contains(value), "{shell}: {value}");
        }
        let script = folder.expect(0, &["completions", shell, "--lang", "en"]);
        assert!(!script.contains("Показати"), "{shell}");
    }
}

#[test]
fn zsh_completes_kinds_of_values() {
    let folder = TestFolder::new("completions-kinds");
    let script = folder.expect(0, &["completions", "zsh"]);
    let mut lines = script.lines();
    let kind = lines.find(|line| line.starts_with("':kind -- ")).unwrap();
    let offered = kind.rsplit_once(":(").unwrap().1;
    for name in ["email", "phone", "login", "token", "ip"] {
        assert!(offered.contains(name), "{name}: {kind}");
    }
}

#[test]
fn zsh_completes_options_after_the_files() {
    let folder = TestFolder::new("completions-zsh");
    let script = folder.expect(0, &["completions", "zsh"]);
    assert!(script.contains("'*:files -- "), "{script}");
    assert!(!script.contains("'*::files"), "{script}");
    assert_eq!(script.matches("':folder -- ").count(), 1, "{script}");
}
