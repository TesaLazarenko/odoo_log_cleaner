//! `olc stream`: masks a log on the way, without creating a file.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Args;

use super::{check_filter, clean_blocks, key, learn, open, warn_full};
use crate::bytes::count_lines;
use crate::cli::{ReadOptions, RuleOptions, choose_mode};
use crate::config::Settings;
use crate::cutter::Cutter;
use crate::engine::{Block, Engine};
use crate::error::{Error, Result};
use crate::feed::{Event, Feed, Follower, Pipe, Reading};
use crate::filter::{Filter, FilterOptions};
use crate::mask::Mode;
use crate::record::{Format, Layout};
use crate::source::SAMPLE;
use crate::text::too_long;

/// The layout is looked for in this number of lines.
const LINES: usize = 1000;

/// Options of the command.
#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Лог; без нього або з "-" читається стандартний вхід
    #[arg(value_name = "ЛОГ")]
    file: Option<PathBuf>,
    /// Чекати нових записів, як tail -F; ротація враховується
    #[arg(short, long)]
    follow: bool,
    /// Спершу прочитати весь файл, щоб сховати секрети й там, де вони стоять раніше, ніж їх
    /// видно за назвою поля
    #[arg(long)]
    two_pass: bool,
    /// Чим замінювати значення; типово label
    #[arg(long, value_enum, value_name = "РЕЖИМ")]
    mode: Option<Mode>,
    /// Файл із ключем міток; якщо його немає, буде створено
    #[arg(long, value_name = "ФАЙЛ")]
    key_file: Option<PathBuf>,
    #[command(flatten)]
    filter: FilterOptions,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

/// Runs the command.
pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let settings = Settings::load(
        options.rules.config.as_deref(),
        options.rules.known_values.as_deref(),
    )?;
    let filter = Filter::new(&options.filter, settings.zone.as_ref())?;
    let mode = choose_mode(options.mode, settings.mode);
    let engine = settings.engine(mode, &key(options.key_file.as_deref())?)?;
    let file = options
        .file
        .as_deref()
        .filter(|path| *path != Path::new("-"));
    match file {
        Some(path) if !is_pipe(path) => stream_file(options, engine, filter, output),
        _ => stream_pipe(options, engine, filter, output),
    }
}

/// Tells whether this is a named pipe or `/dev/stdin`, which cannot be read twice.
fn is_pipe(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|data| !data.is_file() && !data.is_dir())
}

fn stream_file(
    options: &Options,
    mut engine: Engine,
    filter: Filter,
    output: &mut dyn Write,
) -> Result<()> {
    let sources = open(options.file.as_slice(), &options.read, &Filter::default())?;
    let Some(mut source) = sources.into_iter().next() else {
        return Ok(());
    };
    if options.follow && source.packing.is_some() {
        let path = source.path.display();
        return Err(Error::Invalid(format!(
            "{path} – архів, у ньому не з'являться нові записи; приберіть --follow"
        )));
    }
    if !options.follow {
        check_filter(&source, &filter)?;
    }
    source.select(&filter)?;
    engine.set_filter(filter);
    if options.two_pass {
        let threads = options.read.threads();
        learn(&mut engine, std::slice::from_ref(&source), threads)?;
        if !options.follow {
            return clean_blocks(&engine, &source, threads, None, |text, _| {
                Ok(output.write_all(text)?)
            })
            .and_then(|()| Ok(output.flush()?));
        }
    }
    let mut stream = Stream::new(engine, source.layout, &source.path, output);
    if options.follow {
        stream.is_decided = options.read.format.is_some() || source.layout.format != Format::Plain;
        let start = source.range()?.start;
        let path = source.path.clone();
        return stream.run(&mut Follower::new(&path, source.into_file(), start)?);
    }
    stream.is_decided = true;
    stream.run(&mut Reading {
        path: &source.path,
        input: source.reader()?,
    })
}

fn stream_pipe(
    options: &Options,
    mut engine: Engine,
    filter: Filter,
    output: &mut dyn Write,
) -> Result<()> {
    if options.two_pass {
        return Err(Error::Invalid(
            "--two-pass потребує звичайного файлу: стандартний вхід не можна прочитати двічі"
                .to_owned(),
        ));
    }
    engine.set_filter(filter);
    let stdin = Path::new("стандартний вхід");
    let path = options
        .file
        .as_deref()
        .filter(|path| *path != Path::new("-"));
    let mut feed = match path {
        Some(path) => Pipe::new(
            File::open(path).map_err(Error::file("відкрити", path))?,
            path,
        ),
        None => Pipe::new(io::stdin(), stdin),
    };
    let mut layout = Layout::PLAIN;
    if let Some(format) = options.read.format {
        layout.format = format.into();
    }
    let mut stream = Stream::new(engine, layout, path.unwrap_or(stdin), output);
    stream.forced = options.read.format.map(Format::from);
    stream.run(&mut feed)
}

/// A log that is masked while it is being read.
struct Stream<'a> {
    engine: Engine,
    cutter: Cutter,
    path: PathBuf,
    output: &'a mut dyn Write,
    /// The format given by the user.
    forced: Option<Format>,
    /// The layout is known and is not looked for any more.
    is_decided: bool,
    /// Lines that were passed on before the layout was recognised.
    lines: usize,
    /// The output does not end with a line break.
    is_line_open: bool,
    is_warned: bool,
}

impl<'a> Stream<'a> {
    fn new(engine: Engine, layout: Layout, path: &Path, output: &'a mut dyn Write) -> Self {
        Self {
            engine,
            cutter: Cutter::new(layout),
            path: path.to_owned(),
            output,
            forced: None,
            is_decided: false,
            lines: 0,
            is_line_open: false,
            is_warned: false,
        }
    }

    fn run(&mut self, feed: &mut dyn Feed) -> Result<()> {
        loop {
            match feed.next()? {
                Event::Data(bytes) => {
                    self.cutter.push(&bytes);
                    self.write_records()?;
                }
                Event::Silence => {
                    let block = self.cutter.lines();
                    self.write(block)?;
                }
                Event::Rotation => {
                    let block = self.cutter.rest();
                    self.write(block)?;
                    if self.is_line_open {
                        self.output.write_all(b"\n")?;
                        self.is_line_open = false;
                    }
                }
                Event::End => {
                    self.decide(true)?;
                    self.write_records()?;
                    let block = self.cutter.rest();
                    return self.write(block);
                }
            }
        }
    }

    /// Writes the records that are complete for sure.
    fn write_records(&mut self) -> Result<()> {
        if !self.is_decided {
            self.decide(false)?;
        }
        while self.is_decided {
            let block = self.cutter.cut(1).map_err(|_| too_long(&self.path))?;
            if block.is_none() {
                break;
            }
            self.write(block)?;
        }
        Ok(())
    }

    /// Recognises the layout if there is enough text for that.
    fn decide(&mut self, is_over: bool) -> Result<()> {
        if self.is_decided {
            return Ok(());
        }
        let text = self.cutter.pending();
        let found = Layout::detect(text);
        let is_enough = self.lines + count_lines(text) >= LINES || text.len() >= SAMPLE;
        self.is_decided = found.format != Format::Plain || is_enough || is_over;
        if self.is_decided {
            self.cutter.layout = Layout {
                format: self.forced.unwrap_or(found.format),
                prefix: found.prefix,
            };
            if self.cutter.layout.format == Format::Plain && !self.engine.filter().is_empty() {
                return Err(super::no_records(&self.path));
            }
        }
        Ok(())
    }

    fn write(&mut self, block: Option<Block>) -> Result<()> {
        let Some(block) = block else {
            return Ok(());
        };
        if !self.is_decided {
            self.lines += count_lines(&block.data);
        }
        let text = self.engine.clean_and_learn(&block, self.cutter.layout);
        self.output.write_all(&text)?;
        self.output.flush()?;
        if let Some(last) = text.last() {
            self.is_line_open = *last != b'\n';
        }
        if self.engine.is_full() && !self.is_warned {
            warn_full(self.engine.known_count());
            self.is_warned = true;
        }
        Ok(())
    }
}
