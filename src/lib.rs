//! Odoo log cleaner: recognises Odoo server logs, finds sensitive data in them and masks it.
//!
//! Every command uses the same pipeline: read the file in chunks, split it into records, detect
//! secrets, replace them.

mod access;
mod archive;
mod bytes;
mod cli;
mod commands;
mod config;
mod cutter;
mod detect;
mod engine;
mod entry;
mod error;
mod feed;
mod filter;
#[cfg(target_os = "linux")]
mod folder;
mod json;
mod kind;
mod known;
mod mask;
mod parallel;
mod prefix;
mod record;
mod source;
mod target;
mod text;
mod time;
mod view;
#[cfg(target_os = "linux")]
mod window;

pub use cli::run;
