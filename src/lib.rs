//! Odoo log cleaner: recognises Odoo server logs, finds sensitive data in them and masks it.
//!
//! Every command uses the same pipeline: read the file in chunks, split it into records, detect
//! secrets, replace them.

mod bytes;
mod cli;
mod commands;
mod config;
mod detect;
mod engine;
mod error;
mod files;
mod json;
mod kind;
mod known;
mod mask;
mod parallel;
mod record;
mod view;

pub use cli::run;
