//! `olc completions`: prints a script with which a shell completes the commands of `olc`.

use std::io::Write;

use clap::{Args, ValueEnum};
use clap_complete::{Shell, generate};

use crate::cli;
use crate::config::Settings;
use crate::error::Result;
use crate::help;
use crate::language::tr;

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        value_enum,
        value_name = tr!("SHELL"),
        help_heading = help::arguments(),
        help = tr!("The shell to make the script for")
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
        script = improved_for_zsh(&String::from_utf8_lossy(&script)).into_bytes();
    }
    Ok(output.write_all(&script)?)
}

/// Lets zsh complete options after the names of files, files in every place of `mount`, and the
/// kinds of values in `label` instead of files.
fn improved_for_zsh(script: &str) -> String {
    const MANY_FILES: &str = "'*::files";
    let names = Settings::default().names;
    let kinds = names.labelled().collect::<Vec<_>>().join(" ");
    let mut lines = Vec::new();
    let mut is_after_files = false;
    for line in script.lines() {
        if !(is_after_files && line.starts_with("':folder")) {
            let line = line.replace(MANY_FILES, "'*:files");
            lines.push(if line.starts_with("':kind -- ") {
                line.replace(":_default'", &format!(":({kinds})'"))
            } else {
                line
            });
        }
        is_after_files = line.starts_with(MANY_FILES);
    }
    lines.join("\n") + "\n"
}
