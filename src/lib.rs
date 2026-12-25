//! Odoo log cleaner: recognises Odoo server logs, finds sensitive data in them and masks it.
//!
//! Every command uses the same pipeline: read the file in chunks, split it into records, detect
//! secrets, replace them.

mod bytes;
mod cli;
mod commands;
mod config;
mod detect;
mod error;
mod help;
mod language;
mod log;
mod masking;
#[cfg(target_os = "linux")]
mod mounting;
mod reading;
mod usage;
mod writing;

pub use cli::run;
