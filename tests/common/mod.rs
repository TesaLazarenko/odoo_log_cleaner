//! Helpers of the end-to-end tests. All values in the samples are made up.

#![allow(dead_code, reason = "every test file uses its own part of the helpers")]
#![allow(
    missing_docs,
    unreachable_pub,
    reason = "the helpers are not a library"
)]

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;

pub const LOGS: [&str; 3] = ["odoo17.log", "odoo20.log", "odoo20-json.log"];

pub struct TestFolder {
    pub path: PathBuf,
}

impl TestFolder {
    pub fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        if path.exists() {
            fs::remove_dir_all(&path).unwrap();
        }
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub fn path_of(&self, name: &str) -> String {
        self.path.join(name).to_str().unwrap().to_owned()
    }

    pub fn write(&self, name: &str, text: &str) -> String {
        fs::write(self.path.join(name), text).unwrap();
        self.path_of(name)
    }

    pub fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path.join(name)).unwrap()
    }

    pub fn run(&self, arguments: &[&str], input: &str) -> Output {
        let mut child = olc()
            .args(arguments)
            .current_dir(&self.path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        thread::scope(|scope| {
            scope.spawn(move || {
                if let Err(error) = stdin.write_all(input.as_bytes()) {
                    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                }
            });
            child.wait_with_output().unwrap()
        })
    }

    /// Runs the program, checks the exit code and returns the standard output.
    pub fn expect(&self, code: i32, arguments: &[&str]) -> String {
        let output = self.run(arguments, "");
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{arguments:?}: {errors}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Cleans a sample into this directory and returns the result.
    pub fn clean(&self, log: &str, options: &[&str]) -> String {
        let source = sample(log);
        self.expect(0, &[&["clean", &source, "-o", log], options].concat());
        self.read(log)
    }
}

/// The program that speaks Ukrainian, whatever the shell of the developer has chosen.
pub fn olc() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olc"));
    command.env("OLC_LANG", "uk");
    command
}

pub fn sample(name: &str) -> String {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    folder.join(name).to_str().unwrap().to_owned()
}

pub fn read_sample(name: &str) -> String {
    fs::read_to_string(sample(name)).unwrap()
}

pub const COMMANDS: [&str; 10] = [
    "inspect",
    "scan",
    "clean",
    "stream",
    "mount",
    "unmount",
    "check",
    "label",
    "rules",
    "completions",
];

pub fn has_cyrillic(text: &str) -> bool {
    text.chars()
        .any(|letter| ('\u{400}'..='\u{52f}').contains(&letter))
}
