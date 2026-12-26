//! `olc inspect`: tells what the log is and what happens in it.
//!
//! The statistics are gathered from the masked text, so secrets cannot get into the report.

mod json;
mod problems;
mod report;
mod stats;
mod table;
mod timing;

use std::io::Write;
use std::path::PathBuf;

use clap::{Args, ValueHint};
use jiff::tz::TimeZone;

use super::{check_records, for_blocks, learn, open};
use crate::cli::{ReadOptions, RuleOptions};
use crate::error::Result;
use crate::help;
use crate::language::{Language, tr};
use crate::log::filter::{Filter, FilterOptions};
use crate::log::period::{Calendar, Step};
use crate::log::record::{Format, Layout};
use crate::masking::engine::{Block, Engine};
use crate::masking::mask::{Key, Mode};
use crate::reading::source::Source;
use stats::{Order, Setup, Stats};

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        required = true,
        value_name = tr!("LOG"),
        value_hint = ValueHint::FilePath,
        help_heading = help::arguments(),
        help = tr!("Logs")
    )]
    files: Vec<PathBuf>,
    #[arg(
        long,
        value_enum,
        value_name = tr!("PERIOD"),
        help_heading = help::result(),
        help = tr!("Add tables of requests by periods")
    )]
    per: Option<Step>,
    #[arg(
        long,
        value_enum,
        value_name = tr!("ORDER"),
        default_value_t = Order::Count,
        help_heading = help::result(),
        help = tr!("Order of the endpoints: number of requests, total time, P95 or the longest request")
    )]
    sort: Order,
    #[arg(
        long,
        conflicts_with = "json",
        help_heading = help::result(),
        help = tr!("Also show P50, P99, SQL, the slowest requests and the loggers")
    )]
    details: bool,
    #[arg(
        long,
        help_heading = help::result(),
        help = tr!("Make one report of all the logs")
    )]
    merge: bool,
    #[arg(
        long,
        value_name = "N",
        default_value_t = 10,
        help_heading = help::result(),
        help = tr!("How many lines to show in every table, except the periods")
    )]
    top: usize,
    #[arg(
        long,
        help_heading = help::result(),
        help = tr!("Print the result as JSON in English, one object per file, or one for all with --merge")
    )]
    json: bool,
    #[command(flatten)]
    filter: FilterOptions,
    #[arg(
        long,
        value_name = tr!("ENDPOINT"),
        help_heading = tr!("Selection of records"),
        help = tr!("Only the requests of this endpoint; the name is as in the table: \"GET /shop\"")
    )]
    endpoint: Option<String>,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

/// How to show the statistics.
struct View {
    top: usize,
    order: Order,
    zone: TimeZone,
    has_details: bool,
    is_filtered: bool,
    is_merged: bool,
}

/// The statistics of a log or of several logs together.
struct Report<'a> {
    stats: &'a Stats,
    view: &'a View,
    files: Vec<String>,
    format: String,
    bytes: u64,
}

impl<'a> Report<'a> {
    fn new(stats: &'a Stats, view: &'a View, sources: &[Source], format: String) -> Self {
        let files = sources.iter();
        Self {
            stats,
            view,
            files: files.map(|own| own.path.display().to_string()).collect(),
            format,
            bytes: sources.iter().map(Source::size_at_opening).sum(),
        }
    }
}

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let settings = options.rules.settings()?;
    let zone = options.filter.zone(settings.zone.as_ref())?;
    let filter = Filter::in_zone(&options.filter, &zone)?;
    let sources = open(&options.files, &options.read, &filter)?;
    if options.endpoint.is_some() {
        sources.iter().try_for_each(check_records)?;
    }
    let calendar = options.per.map(|step| Calendar {
        step,
        zone: zone.clone(),
    });
    let setup = Setup {
        language: if options.json {
            Language::ENGLISH
        } else {
            Language::current()
        },
        slowest: options.top,
        endpoint: options.endpoint.clone(),
        calendar,
    };
    let view = View {
        top: options.top,
        order: options.sort,
        zone,
        has_details: options.details,
        is_filtered: !filter.is_empty() || options.endpoint.is_some(),
        is_merged: options.merge,
    };
    let mut engine = settings.engine(Mode::Redact, &Key::random()?)?;
    engine.set_filter(filter);
    learn(&mut engine, &sources, options.read.threads())?;
    let logs = if options.merge { sources.len() } else { 1 };
    let mut has_records = false;
    for (index, sources) in sources.chunks(logs).enumerate() {
        let mut stats = Stats::new(&setup);
        let mut formats = Formats::default();
        for source in sources {
            let own = gather(&engine, source, &setup, options.read.threads())?;
            formats.add(&own, source.layout, view.is_filtered);
            stats.merge(own);
        }
        let report = Report::new(&stats, &view, sources, formats.joined());
        if options.json {
            writeln!(output, "{}", report.to_json())?;
        } else {
            if index > 0 {
                writeln!(output)?;
            }
            report.print(output)?;
            has_records |= stats.records > 0;
        }
    }
    if has_records {
        print_advice(options, output)?;
    }
    Ok(())
}

/// Tells how to get the tables that the reports do not have.
fn print_advice(options: &Options, output: &mut dyn Write) -> Result<()> {
    let details = (!options.details).then(|| tr!("More: --details."));
    let periods = options.per.is_none();
    let periods = periods.then(|| tr!("By periods: --per hour, day, week or month"));
    let advice: Vec<&str> = details.into_iter().chain(periods).collect();
    if !advice.is_empty() {
        writeln!(output, "\n{}", advice.join(" "))?;
    }
    Ok(())
}

fn gather(engine: &Engine, source: &Source, setup: &Setup, threads: usize) -> Result<Stats> {
    let work = |block: &Block| {
        let text = engine.clean(block, source.layout, |_, _| {});
        let mut stats = Stats::new(setup);
        stats.read(&text, source.layout);
        Ok(stats)
    };
    let mut total = Stats::new(setup);
    for_blocks(source, threads, work, |stats| {
        total.merge(stats);
        Ok(())
    })?;
    Ok(total)
}

/// The different formats of the logs in one report.
#[derive(Default)]
struct Formats {
    known: Vec<String>,
    unknown: Vec<String>,
}

impl Formats {
    fn add(&mut self, stats: &Stats, layout: Layout, is_filtered: bool) {
        let language = stats.setup.language;
        let versions = (
            stats.has_requests_before_odoo_20,
            stats.has_requests_of_odoo_20,
        );
        let name = match (layout.format, versions) {
            (Format::Plain, _) => tr!(for language, "plain text, no records of Odoo are found"),
            (Format::Json, _) => tr!(for language, "JSON log of Odoo 20"),
            (Format::Text, (true, false)) => tr!(for language, "text log of Odoo 17–19"),
            (Format::Text, (false, true)) => tr!(for language, "text log of Odoo 20"),
            (Format::Text, (true, true)) => {
                tr!(for language, "text logs of different versions of Odoo")
            }
            (Format::Text, _) if is_filtered => {
                tr!(for language, "text log of Odoo, the version is unknown: no requests are selected")
            }
            (Format::Text, _) => {
                tr!(for language, "text log of Odoo, the version is unknown: there are no requests")
            }
        };
        let name = match layout.prefix.title(language) {
            Some(prefix) => format!("{name}, {prefix}"),
            None => name.to_owned(),
        };
        let is_unknown = layout.format == Format::Text && versions == (false, false);
        let names = if is_unknown {
            &mut self.unknown
        } else {
            &mut self.known
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }

    fn joined(self) -> String {
        let names = if self.known.is_empty() {
            self.unknown
        } else {
            self.known
        };
        names.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::prefix::Prefix;

    fn layout(format: Format, prefix: Prefix) -> Layout {
        Layout { format, prefix }
    }

    fn name(versions: (bool, bool), layout: Layout, is_filtered: bool) -> String {
        let mut stats = Stats::new(&Setup::default());
        (
            stats.has_requests_before_odoo_20,
            stats.has_requests_of_odoo_20,
        ) = versions;
        let mut formats = Formats::default();
        formats.add(&stats, layout, is_filtered);
        formats.joined()
    }

    #[test]
    fn json_keeps_the_names_of_formats() {
        let text = layout(Format::Text, Prefix::None);
        for (versions, is_filtered, expected) in [
            ((true, false), false, "text log of Odoo 17–19"),
            ((false, true), true, "text log of Odoo 20"),
            (
                (true, true),
                false,
                "text logs of different versions of Odoo",
            ),
            (
                (false, false),
                false,
                "text log of Odoo, the version is unknown: there are no requests",
            ),
            (
                (false, false),
                true,
                "text log of Odoo, the version is unknown: no requests are selected",
            ),
        ] {
            assert_eq!(name(versions, text, is_filtered), expected);
        }
        let plain = layout(Format::Plain, Prefix::None);
        let expected = "plain text, no records of Odoo are found";
        assert_eq!(name((false, false), plain, false), expected);
        for (prefix, expected) in [
            (Prefix::None, "JSON log of Odoo 20"),
            (
                Prefix::Compose,
                "JSON log of Odoo 20, output of docker compose",
            ),
            (
                Prefix::Time,
                "JSON log of Odoo 20, output of Docker with time",
            ),
            (Prefix::Journal, "JSON log of Odoo 20, output of journald"),
            (Prefix::DockerJson, "JSON log of Odoo 20, Docker json-file"),
        ] {
            let json = layout(Format::Json, prefix);
            assert_eq!(name((false, false), json, false), expected);
        }
    }
}
