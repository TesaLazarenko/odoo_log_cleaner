//! Command-line entry point of `olc`, the Odoo log cleaner.

use std::process::ExitCode;

fn main() -> ExitCode {
    odoo_log_cleaner::run()
}
