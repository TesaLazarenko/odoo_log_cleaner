//! `olc completions`: prints a script with which a shell completes the commands of `olc`.

use std::io::Write;

use clap::{Args, ValueEnum};
use clap_complete::{Shell, generate};

use crate::cli;
use crate::error::Result;
use crate::help;
use crate::language::pick;

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        value_enum,
        value_name = pick("ОБОЛОНКА", "SHELL"),
        help_heading = help::arguments(),
        help = pick("Для якої оболонки створити скрипт", "The shell to make the script for")
    )]
    shell: ShellName,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ShellName {
    Bash,
    Zsh,
    Fish,
}

impl From<ShellName> for Shell {
    fn from(name: ShellName) -> Self {
        match name {
            ShellName::Bash => Self::Bash,
            ShellName::Zsh => Self::Zsh,
            ShellName::Fish => Self::Fish,
        }
    }
}

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let mut script = Vec::new();
    let shell = Shell::from(options.shell);
    generate(shell, &mut cli::command(), "olc", &mut script);
    if matches!(options.shell, ShellName::Zsh) {
        script = completed_after_files(&String::from_utf8_lossy(&script)).into_bytes();
    }
    Ok(output.write_all(&script)?)
}

/// Lets zsh complete options after the names of files, and files in every place of `mount`.
fn completed_after_files(script: &str) -> String {
    const MANY_FILES: &str = "'*::files";
    let mut lines = Vec::new();
    let mut is_after_files = false;
    for line in script.lines() {
        if !(is_after_files && line.starts_with("':folder")) {
            lines.push(line.replace(MANY_FILES, "'*:files"));
        }
        is_after_files = line.starts_with(MANY_FILES);
    }
    lines.join("\n") + "\n"
}
