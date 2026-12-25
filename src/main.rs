//! Command-line entry point of `olc`, the Odoo log cleaner.

use std::process::ExitCode;

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    odoo_log_cleaner::run()
}
