//! `olc stream`: masks a log on the way, without creating a file.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, ValueHint};

use super::{check_filter, clean_blocks, key, learn};
use crate::bytes::{Bytes, count_lines};
use crate::cli::{ReadOptions, RuleOptions, choose_mode};
use crate::error::{Action, Error, Result};
use crate::help;
use crate::language::{pick, tr};
use crate::log::filter::{Filter, FilterOptions};
use crate::log::record::{Format, Layout, SAMPLE_LINES};
use crate::masking::engine::{Block, Engine};
use crate::masking::mask::Mode;
use crate::reading::cutter::Cutter;
use crate::reading::feed::{Event, Feed, Follower, Pipe, Reading};
use crate::reading::source::{CHUNK, SAMPLE, Source};
use crate::reading::text::too_long;

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[arg(
        value_name = pick("ЛОГ", "LOG"),
        value_hint = ValueHint::FilePath,
        help_heading = help::arguments(),
        help = pick(
            "Лог; без нього або з \"-\" читається стандартний вхід",
            "Log; without it or with \"-\" the standard input is read"
        )
    )]
    file: Option<PathBuf>,
    #[arg(
        short,
        long,
        help_heading = help::reading(),
        help = pick(
            "Чекати нових записів, як tail -F; ротація враховується",
            "Wait for new records like tail -F; rotation is followed"
        )
    )]
    follow: bool,
    #[arg(
        long,
        help_heading = help::masking(),
        help = pick(
            "Спершу прочитати весь файл, щоб сховати секрети й там, де вони стоять раніше, ніж \
            їх видно за назвою поля",
            "Read the whole file first, to hide secrets also where they stand before the name \
            of a field gives them away"
        )
    )]
    two_pass: bool,
    #[arg(
        long,
        value_enum,
        value_name = pick("РЕЖИМ", "MODE"),
        help_heading = help::masking(),
        help = pick(
            "Чим замінювати значення; типово label",
            "What to replace values with; label by default"
        )
    )]
    mode: Option<Mode>,
    #[arg(
        long,
        value_name = pick("ФАЙЛ", "FILE"),
        value_hint = ValueHint::FilePath,
        help_heading = help::masking(),
        help = pick(
            "Файл із ключем міток; якщо його немає, буде створено",
            "File with the key of the labels; created if it does not exist"
        )
    )]
    key_file: Option<PathBuf>,
    #[command(flatten)]
    filter: FilterOptions,
    #[command(flatten)]
    rules: RuleOptions,
    #[command(flatten)]
    read: ReadOptions,
}

pub(crate) fn run(options: &Options, output: &mut dyn Write) -> Result<()> {
    let settings = options.rules.settings()?;
    let filter = Filter::new(&options.filter, settings.zone.as_ref())?;
    let mode = choose_mode(options.mode, settings.mode);
    let engine = settings.engine(mode, &key(options.key_file.as_deref())?)?;
    let file = options
        .file
        .as_deref()
        .filter(|path| *path != Path::new("-"));
    match file {
        Some(path) if !is_pipe(path) => stream_file(options, path, engine, filter, output),
        _ => stream_pipe(options, file, engine, filter, output),
    }
}

fn is_pipe(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|data| !data.is_file() && !data.is_dir())
}

fn stream_file(
    options: &Options,
    path: &Path,
    mut engine: Engine,
    filter: Filter,
    output: &mut dyn Write,
) -> Result<()> {
    let mut source = Source::open(path)?;
    let is_recognised = source.layout.format != Format::Plain;
    source.layout = options.read.layout(source.layout);
    if options.follow && source.packing.is_some() {
        let path = source.path.display();
        return Err(Error::Invalid(tr!(
            "{path} – архів, у ньому не з'являться нові записи; приберіть --follow",
            "{path} is an archive, no new records will appear in it; remove --follow"
        )));
    }
    if options.follow {
        source.select_quickly(&filter)?;
    } else {
        check_filter(&source, &filter)?;
        source.select(&filter, options.read.threads())?;
    }
    engine.set_filter(filter);
    if options.two_pass {
        let threads = options.read.threads();
        learn(&mut engine, std::slice::from_ref(&source), threads)?;
        if options.follow {
            learn_growth(&engine, &source)?;
        } else {
            return clean_blocks(&engine, &source, threads, None, |text, _| {
                Ok(output.write_all(text)?)
            })
            .and_then(|()| Ok(output.flush()?));
        }
    }
    if options.follow {
        let mut stream = Stream::new(engine, source.layout, path, output);
        stream.chosen_format = options.read.format.map(Format::from);
        stream.undecided = (!is_recognised).then(Undecided::default);
        let start = source.chosen_bytes()?.start;
        return stream.run(&mut Follower::new(path, source.into_file(), start)?);
    }
    let mut stream = Stream::new(engine, source.layout, path, output);
    stream.run(&mut Reading {
        path,
        input: source.reader()?,
    })
}

/// Learns what was written to the log during the first pass.
fn learn_growth(engine: &Engine, source: &Source) -> Result<()> {
    let mut input = source.growth()?;
    let mut cutter = Cutter::new(source.layout);
    loop {
        let count = cutter.read_from(&mut input, CHUNK);
        let is_over = count.map_err(Error::file(Action::Read, &source.path))? == 0;
        let block = if is_over {
            cutter.complete_lines()
        } else {
            cutter.cut(1).map_err(|_| too_long(&source.path))?
        };
        if let Some(block) = block {
            engine.learn_new(&block, source.layout);
        }
        if is_over {
            return Ok(());
        }
    }
}

fn stream_pipe(
    options: &Options,
    path: Option<&Path>,
    mut engine: Engine,
    filter: Filter,
    output: &mut dyn Write,
) -> Result<()> {
    if options.two_pass {
        return Err(Error::Invalid(
            pick(
                "--two-pass потребує звичайного файлу: стандартний вхід не можна прочитати \
                двічі",
                "--two-pass needs a regular file: the standard input cannot be read twice",
            )
            .to_owned(),
        ));
    }
    engine.set_filter(filter);
    let stdin = Path::new(pick("стандартний вхід", "standard input"));
    let mut feed = match path {
        Some(path) => Pipe::new(
            File::open(path).map_err(Error::file(Action::Open, path))?,
            path,
        ),
        None => Pipe::new(io::stdin(), stdin),
    };
    let layout = options.read.layout(Layout::PLAIN);
    let mut stream = Stream::new(engine, layout, path.unwrap_or(stdin), output);
    stream.chosen_format = options.read.format.map(Format::from);
    stream.undecided = Some(Undecided::default());
    stream.run(&mut feed)
}

#[derive(Default)]
struct Undecided {
    is_after_rotation: bool,
    lines_written: usize,
}

struct Stream<'a> {
    engine: Engine,
    cutter: Cutter,
    path: PathBuf,
    output: &'a mut dyn Write,
    chosen_format: Option<Format>,
    undecided: Option<Undecided>,
    is_line_open: bool,
}

impl<'a> Stream<'a> {
    fn new(engine: Engine, layout: Layout, path: &Path, output: &'a mut dyn Write) -> Self {
        Self {
            engine,
            cutter: Cutter::new(layout),
            path: path.to_owned(),
            output,
            chosen_format: None,
            undecided: None,
            is_line_open: false,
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
                    let block = self.cutter.complete_lines();
                    self.write(block)?;
                }
                Event::Rotation => {
                    let block = self.cutter.end_file();
                    self.write(block)?;
                    if self.is_line_open {
                        self.output.write_all(b"\n")?;
                        self.is_line_open = false;
                    }
                    self.undecided = Some(Undecided {
                        is_after_rotation: true,
                        lines_written: 0,
                    });
                }
                Event::End => {
                    self.decide(true)?;
                    let block = self.cutter.rest();
                    return self.write(block);
                }
            }
        }
    }

    fn write_records(&mut self) -> Result<()> {
        self.decide(false)?;
        while self.undecided.is_none() {
            let block = self.cutter.cut(1).map_err(|_| too_long(&self.path))?;
            let Some(mut block) = block else {
                break;
            };
            self.cutter.add_next_lines(&mut block);
            self.write(Some(block))?;
        }
        Ok(())
    }

    fn decide(&mut self, is_over: bool) -> Result<()> {
        let Some(undecided) = &self.undecided else {
            return Ok(());
        };
        let text = self.cutter.pending();
        let found = Layout::detect(text);
        let is_enough =
            undecided.lines_written + count_lines(text) >= SAMPLE_LINES || text.len() >= SAMPLE;
        if found.format == Format::Plain && !is_enough && !is_over {
            return Ok(());
        }
        let keeps_layout = undecided.is_after_rotation && found.format == Format::Plain;
        self.undecided = None;
        if keeps_layout {
            return Ok(());
        }
        self.cutter.layout = Layout {
            format: self.chosen_format.unwrap_or(found.format),
            prefix: found.prefix,
        };
        if self.cutter.layout.format == Format::Plain && !self.engine.filter().is_empty() {
            return Err(super::no_records(&self.path));
        }
        Ok(())
    }

    fn write(&mut self, block: Option<Block>) -> Result<()> {
        let Some(block) = block else {
            return Ok(());
        };
        if let Some(undecided) = &mut self.undecided {
            let new = block.data.cut(block.core.start, block.core.end);
            undecided.lines_written += count_lines(new);
        }
        let text = self.engine.clean_and_learn(&block, self.cutter.layout);
        self.output.write_all(&text)?;
        self.output.flush()?;
        if let Some(last) = text.last() {
            self.is_line_open = *last != b'\n';
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::config::Settings;
    use crate::masking::mask::Key;

    #[test]
    fn secrets_written_during_the_first_pass_are_learnt() {
        let path = std::env::temp_dir().join(format!("olc-growth-{}", std::process::id()));
        let record = |text: &str| format!("2026-12-22 16:26:04,108 34 INFO db a.b: {text}\n");
        let mut log = File::create(&path).unwrap();
        let cut_record = record("one") + "2026-12-22 16:26:04,108 34 INFO db a.b: token=Zx81mKq2";
        log.write_all(cut_record.as_bytes()).unwrap();
        let source = Source::open(&path).unwrap();
        let rest = "0vTr\n".to_owned() + &record("two") + &record("token=Yw92nLr31wUs");
        log.write_all(rest.as_bytes()).unwrap();
        let key = Key::random().unwrap();
        let engine = Settings::default().engine(Mode::Redact, &key).unwrap();
        let result = learn_growth(&engine, &source);
        fs::remove_file(&path).unwrap();
        assert!(result.is_ok());
        assert!(engine.knows(b"Zx81mKq20vTr") && engine.knows(b"Yw92nLr31wUs"));
        assert!(!engine.knows(b"Zx81mKq2"));
    }
}
