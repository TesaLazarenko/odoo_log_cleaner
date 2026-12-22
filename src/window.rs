//! A masked log that can be read from any place.
//!
//! The stand-ins have the length of the values, so every offset is the same as in the original:
//! to answer a read, only the blocks around it are masked.

use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Instant;

use crate::bytes::Bytes;
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::feed::{MARK, SILENCE};
use crate::parallel::lock;
use crate::record::{Format, Layout};
use crate::source::SAMPLE;
use crate::text::{BLOCK, Text};

/// Masked text that is kept in memory, in bytes.
const CACHE: usize = 64 << 20;
/// How many times the size is taken if the log is being truncated.
const ATTEMPTS: usize = 10;
/// Memory taken by an empty block.
const OVERHEAD: usize = 1 << 10;

/// A masked log of the same size as the original.
///
/// The log may grow: only its complete records are visible.
pub(crate) struct Window {
    path: PathBuf,
    file: File,
    engine: Arc<Engine>,
    /// The format given by the user.
    format: Option<Format>,
    /// How many blocks are masked in advance when the log is read from the beginning to the end.
    ahead: usize,
    state: Mutex<State>,
    /// Some block is ready.
    changed: Condvar,
}

struct State {
    layout: Layout,
    /// The layout is known and is not looked for any more.
    is_decided: bool,
    /// Size of the file when it was opened: such a text is shown as a whole. It is 0 if the log is
    /// known to be live, then an unfinished last line is not shown.
    first: Option<u64>,
    /// Size of the file and when it was seen for the first time.
    size: u64,
    since: Instant,
    /// The bytes before that size: they change if the file is written anew.
    mark: Vec<u8>,
    /// End of the visible part.
    end: u64,
    /// Changes when the masked blocks are not valid any more.
    era: u64,
    blocks: Blocks,
    /// The last block that was read, and whether the reader came to it from the previous one.
    last: usize,
    is_sequential: bool,
}

/// What is visible at some moment.
#[derive(Clone, Copy)]
struct Sight {
    layout: Layout,
    end: u64,
    era: u64,
}

/// A masked block.
struct Piece {
    start: u64,
    text: Vec<u8>,
    /// The size of the visible part when the block was masked.
    seen: u64,
    /// The block will not change when the log grows.
    is_final: bool,
}

enum Slot {
    /// Some thread is masking the block.
    Busy,
    Ready {
        piece: Arc<Piece>,
        used: u64,
    },
}

/// Masked blocks; the ones that were not used for the longest time are forgotten.
#[derive(Default)]
struct Blocks {
    slots: HashMap<usize, Slot>,
    size: usize,
    clock: u64,
}

/// The right to mask a block; it is given back even if the thread panics.
struct Claim {
    window: Arc<Window>,
    era: u64,
    index: usize,
}

impl Blocks {
    fn get(&mut self, index: usize) -> Option<&Slot> {
        self.clock += 1;
        let slot = self.slots.get_mut(&index)?;
        if let Slot::Ready { used, .. } = slot {
            *used = self.clock;
        }
        Some(slot)
    }

    fn insert(&mut self, index: usize, slot: Slot) {
        self.size += slot.size();
        if let Some(old) = self.slots.insert(index, slot) {
            self.size -= old.size();
        }
        while self.size > CACHE
            && let Some(oldest) = self.oldest(index)
        {
            self.remove(oldest);
        }
    }

    fn remove(&mut self, index: usize) {
        if let Some(old) = self.slots.remove(&index) {
            self.size -= old.size();
        }
    }

    /// Finds the block that was not used for the longest time, except the given one.
    fn oldest(&self, except: usize) -> Option<usize> {
        let ready = self.slots.iter().filter_map(|(&index, slot)| match slot {
            Slot::Ready { used, .. } if index != except => Some((*used, index)),
            _ => None,
        });
        ready.min().map(|(_, index)| index)
    }
}

impl Slot {
    fn size(&self) -> usize {
        match self {
            Self::Busy => 0,
            Self::Ready { piece, .. } => piece.text.len() + OVERHEAD,
        }
    }
}

impl Piece {
    /// Tells whether the block is still correct when so much of the log is visible.
    fn fits(&self, end: u64) -> bool {
        self.is_final || self.seen >= end
    }
}

impl State {
    /// Forgets everything about the text; the layout most probably stays the same.
    fn restart(&mut self) {
        self.is_decided = false;
        self.first = Some(0);
        self.size = 0;
        self.mark.clear();
        self.end = 0;
        self.forget();
    }

    fn forget(&mut self) {
        self.era += 1;
        self.blocks = Blocks::default();
    }
}

impl Window {
    /// Prepares the opened log for reading; `format` is the one given by the user.
    pub(crate) fn new(
        (path, file): (PathBuf, File),
        layout: Layout,
        format: Option<Format>,
        engine: Arc<Engine>,
        ahead: usize,
    ) -> Self {
        Self {
            path,
            file,
            engine,
            format,
            ahead,
            state: Mutex::new(State {
                layout: Layout {
                    format: format.unwrap_or(layout.format),
                    prefix: layout.prefix,
                },
                is_decided: false,
                first: None,
                size: 0,
                since: Instant::now(),
                mark: Vec::new(),
                end: 0,
                era: 0,
                blocks: Blocks::default(),
                last: 0,
                is_sequential: false,
            }),
            changed: Condvar::new(),
        }
    }

    /// Tells that the log has taken the place of another one, so it is being written.
    pub(crate) fn after_rotation(self) -> Self {
        lock(&self.state).first = Some(0);
        self
    }

    /// Information about the original.
    pub(crate) fn metadata(&self) -> Result<Metadata> {
        let metadata = self.file.metadata();
        metadata.map_err(Error::file("перевірити", &self.path))
    }

    /// The layout of the log.
    pub(crate) fn layout(&self) -> Layout {
        lock(&self.state).layout
    }

    /// Size of the visible part: of the whole log, unless its last record is still being written.
    pub(crate) fn size(&self) -> Result<u64> {
        Ok(self.look()?.end)
    }

    /// Reads masked text; there may be less of it only at the end of the log.
    pub(crate) fn read(self: &Arc<Self>, offset: u64, length: usize) -> Result<Vec<u8>> {
        let sight = self.look()?;
        let end = sight.end.min(offset.saturating_add(length as u64));
        let mut output = Vec::new();
        let mut position = offset;
        while position < end {
            let piece = match self.piece_at(position, sight) {
                Ok(Some(piece)) => piece,
                Ok(None) => break,
                // The log was truncated while it was being read.
                Err(_) if self.look()?.era != sight.era => break,
                Err(error) => return Err(error),
            };
            let from = usize::try_from(position - piece.start).unwrap_or(usize::MAX);
            let left = usize::try_from(end - position).unwrap_or(usize::MAX);
            let part = piece.text.cut(from, from.saturating_add(left));
            output.extend_from_slice(part);
            position += part.len() as u64;
        }
        Ok(output)
    }

    /// Finds the masked block with this byte; returns `None` if the log was truncated.
    fn piece_at(self: &Arc<Self>, position: u64, sight: Sight) -> Result<Option<Arc<Piece>>> {
        let mut index = usize::try_from(position / BLOCK as u64).unwrap_or(usize::MAX);
        loop {
            let Some(piece) = self.piece(index, sight)? else {
                return Ok(None);
            };
            if position >= piece.start + piece.text.len() as u64 {
                return Err(self.mismatch());
            }
            if position >= piece.start {
                self.read_ahead(index, sight);
                return Ok(Some(piece));
            }
            // The record started in one of the previous blocks.
            index = index.checked_sub(1).ok_or_else(|| self.mismatch())?;
        }
    }

    /// Takes the masked block from the memory or masks it.
    fn piece(self: &Arc<Self>, index: usize, sight: Sight) -> Result<Option<Arc<Piece>>> {
        let mut state = lock(&self.state);
        loop {
            if state.era != sight.era {
                return Ok(None);
            }
            match state.blocks.get(index) {
                Some(Slot::Ready { piece, .. }) if piece.fits(sight.end) => {
                    return Ok(Some(Arc::clone(piece)));
                }
                Some(Slot::Busy) => state = self.wait(state),
                _ => break,
            }
        }
        let claim = self.claim(&mut state, index);
        drop(state);
        claim.mask(sight).map(Some)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        let state = self.changed.wait(state);
        state.unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(self: &Arc<Self>, state: &mut State, index: usize) -> Claim {
        state.blocks.insert(index, Slot::Busy);
        Claim {
            window: Arc::clone(self),
            era: state.era,
            index,
        }
    }

    /// Masks the next blocks on other threads if the log is read from the beginning to the end.
    fn read_ahead(self: &Arc<Self>, index: usize, sight: Sight) {
        let mut state = lock(&self.state);
        let is_next = index == state.last + 1 || (index == state.last && state.is_sequential);
        state.is_sequential = is_next;
        state.last = index;
        if !is_next || state.era != sight.era {
            return;
        }
        let mut claims = Vec::new();
        for next in index + 1..=index + self.ahead {
            let is_inside = ((next * BLOCK) as u64) < sight.end;
            if is_inside && !state.blocks.slots.contains_key(&next) {
                claims.push(self.claim(&mut state, next));
            }
        }
        // A claim locks the state when it is dropped.
        drop(state);
        for claim in claims {
            // Without a thread, or after an error, the block will be masked when it is needed.
            let _ = thread::Builder::new().spawn(move || drop(claim.mask(sight)));
        }
    }

    /// Finds out how much of the log is visible now.
    fn look(&self) -> Result<Sight> {
        let mut state = lock(&self.state);
        for _ in 1..ATTEMPTS {
            match self.observe(&mut state) {
                // The log was truncated after its size had been taken.
                Err(Error::File { source, .. }) if source.kind() == ErrorKind::UnexpectedEof => {}
                result => return result,
            }
        }
        self.observe(&mut state)
    }

    fn observe(&self, state: &mut State) -> Result<Sight> {
        let metadata = self.metadata()?;
        let size = metadata.len();
        state.first.get_or_insert(size);
        if size < state.size || !self.has_mark(state) {
            state.restart();
        }
        if size > state.size {
            let text = self.text(state.layout, size);
            state.mark = text.read(size.saturating_sub(MARK as u64), size)?;
            state.size = size;
            state.since = Instant::now();
            if !state.is_decided {
                self.recognise(state)?;
            }
        }
        if state.end < size {
            let age = metadata
                .modified()
                .ok()
                .and_then(|time| time.elapsed().ok());
            let is_quiet = age.is_some_and(|age| age >= SILENCE);
            let is_quiet = is_quiet || state.since.elapsed() >= SILENCE;
            let text = self.text(state.layout, size);
            let end = if !is_quiet {
                text.last_record()?
            } else if state.first == Some(size) {
                size
            } else {
                // A secret at the end of an unfinished line may be impossible to recognise.
                text.last_line()?
            };
            state.end = state.end.max(end);
        }
        Ok(Sight {
            layout: state.layout,
            end: state.end,
            era: state.era,
        })
    }

    /// Looks for the first record of a text whose layout is not certain yet.
    ///
    /// While there are no records, the layout stays as it was: before a rotation, for example.
    fn recognise(&self, state: &mut State) -> Result<()> {
        let size = state.size.min(SAMPLE as u64);
        let mut layout = Layout::detect(&self.text(state.layout, size).read(0, size)?);
        if layout.format == Format::Plain {
            state.is_decided = state.size >= SAMPLE as u64;
            return Ok(());
        }
        state.is_decided = true;
        layout.format = self.format.unwrap_or(layout.format);
        if layout != state.layout {
            state.layout = layout;
            state.forget();
        }
        Ok(())
    }

    /// Tells whether the known part of the file is still the same.
    fn has_mark(&self, state: &State) -> bool {
        let start = state.size - state.mark.len() as u64;
        let bytes = self.text(state.layout, state.size).read(start, state.size);
        bytes.is_ok_and(|bytes| bytes == state.mark)
    }

    fn text(&self, layout: Layout, size: u64) -> Text<'_> {
        Text {
            path: &self.path,
            file: &self.file,
            layout,
            size,
        }
    }

    fn mismatch(&self) -> Error {
        let path = self.path.display();
        Error::Invalid(format!("{path}: не вдалося знайти початок запису"))
    }
}

impl Claim {
    /// Masks the block and remembers it.
    fn mask(self, sight: Sight) -> Result<Arc<Piece>> {
        let window = &self.window;
        let block = window.text(sight.layout, sight.end).block(self.index)?;
        let text = window.engine.clean(&block, sight.layout, |_, _| {});
        // Otherwise the rest of the text would move, and masks would stand at wrong places.
        if text.len() != block.core.len() {
            return Err(window.mismatch());
        }
        let piece = Arc::new(Piece {
            start: block.offset + block.core.start as u64,
            text,
            seen: sight.end,
            is_final: block.offset + (block.data.len() as u64) < sight.end,
        });
        let mut state = lock(&window.state);
        if state.era == self.era {
            let slot = Slot::Ready {
                piece: Arc::clone(&piece),
                used: state.blocks.clock,
            };
            state.blocks.insert(self.index, slot);
        }
        Ok(piece)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut state = lock(&self.window.state);
        let is_mine = state.era == self.era;
        if is_mine && matches!(state.blocks.slots.get(&self.index), Some(Slot::Busy)) {
            state.blocks.remove(self.index);
        }
        drop(state);
        self.window.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use std::time::Duration;

    use super::*;
    use crate::config::Settings;
    use crate::known::Collector;
    use crate::mask::{Key, Mode};
    use crate::source::Source;

    /// A log in its own directory, which is removed in the end.
    struct Log(PathBuf);

    impl Log {
        fn new(name: &str, text: &str) -> Self {
            let name = format!("olc-window-{name}-{}", std::process::id());
            let folder = std::env::temp_dir().join(name);
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join("odoo.log"), text).unwrap();
            Self(folder)
        }

        fn path(&self) -> PathBuf {
            self.0.join("odoo.log")
        }

        fn append(&self, text: &str) {
            let mut file = OpenOptions::new().append(true).open(self.path()).unwrap();
            file.write_all(text.as_bytes()).unwrap();
        }

        fn window(&self, engine: &Arc<Engine>) -> Arc<Window> {
            let source = Source::open(&self.path()).unwrap();
            let layout = source.layout;
            let opened = (self.path(), source.into_file());
            Arc::new(Window::new(opened, layout, None, Arc::clone(engine), 3))
        }
    }

    impl Drop for Log {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn engine() -> Engine {
        let settings = Settings::load(None, None).unwrap();
        settings
            .engine(Mode::SameLength, &Key::random().unwrap())
            .unwrap()
    }

    fn sample(name: &str) -> String {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
        fs::read_to_string(folder.to_owned() + name).unwrap()
    }

    /// Masks the whole log in the ordinary way.
    fn cleaned(engine: &Engine, log: &Log) -> Vec<u8> {
        let source = Source::open(&log.path()).unwrap();
        let mut output = Vec::new();
        for job in source.jobs().unwrap() {
            let block = source.load(job.unwrap()).unwrap();
            output.extend(engine.clean(&block, source.layout, |_, _| {}));
        }
        output
    }

    fn wait_for_size(window: &Window, size: usize) {
        for _ in 0..500 {
            if window.size().unwrap() == size as u64 {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("{} instead of {size}", window.size().unwrap());
    }

    fn read_at_random(window: &Arc<Window>, expected: &[u8], seed: usize) {
        let mut place = seed;
        for _ in 0..200 {
            place = place
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(seed);
            let start = (place >> 20) % (expected.len() + 1000);
            let length = (place >> 7) % 200_000;
            let found = window.read(start as u64, length).unwrap();
            assert!(found == expected.cut(start, start + length), "{start}");
        }
    }

    #[test]
    fn any_place_reads_the_same_as_the_cleaned_log() {
        for name in ["odoo17.log", "odoo20.log", "odoo20-json.log"] {
            let text = sample(name);
            let log = Log::new(name, &text.repeat((9 << 20) / text.len()));
            let engine = Arc::new(engine());
            let expected = cleaned(&engine, &log);
            let window = log.window(&engine);
            wait_for_size(&window, expected.len());
            thread::scope(|scope| {
                for seed in 1..=4 {
                    let (window, expected) = (&window, &expected);
                    scope.spawn(move || read_at_random(window, expected, seed));
                }
            });
            let whole = window.read(0, usize::MAX).unwrap();
            assert!(whole == expected, "{name}");
        }
    }

    #[test]
    fn a_record_longer_than_a_block_is_masked_as_a_whole() {
        let head = "2026-12-22 16:05:02,100 27 INFO db odoo.x: ";
        let record = format!("{head}token=abcd1234efgh\n{}", "  line\n".repeat(700_000));
        let text = format!("{head}one\n{record}{head}two\n");
        let log = Log::new("long", &text);
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        wait_for_size(&window, text.len());
        for place in [text.len() - 5, 4_500_000, 2_500_000, 60, 0] {
            let found = window.read(place as u64, 100).unwrap();
            let expected = cleaned(&engine, &log);
            assert_eq!(found, expected.cut(place, place + 100), "{place}");
        }
    }

    #[test]
    fn only_complete_records_of_a_live_log_are_visible() {
        let record = |text: &str| format!("2026-12-22 16:05:02,100 27 INFO db odoo.x: {text}\n");
        let log = Log::new("live", "");
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        assert_eq!(window.size().unwrap(), 0);
        let mut size = 0;
        for index in 0..20 {
            log.append(&record("password=hunter2"));
            size += record("password=hunter2").len();
            // A half of a record is not visible as long as the other one is being written.
            let half = record(&format!("half {index} token=abcd1234efgh"));
            let place = 30 + index;
            log.append(&half[..place]);
            let seen = window.size().unwrap();
            log.append(&half[place..]);
            size += half.len();
            assert!(seen == 0 || seen <= (size - half.len()) as u64);
        }
        wait_for_size(&window, size);
        let text = window.read(0, size).unwrap();
        assert_eq!(text, cleaned(&engine, &log));
        assert_eq!(memchr::memmem::find(&text, b"hunter2"), None);
        assert_eq!(memchr::memmem::find(&text, b"abcd1234"), None);
        assert_eq!(window.layout().format, Format::Text);
    }

    #[test]
    fn an_unfinished_line_is_not_visible() {
        let head = "2026-12-22 16:05:02,100 27 INFO db odoo.x: ";
        let first = format!("{head}started\n");
        let log = Log::new("unfinished", &first);
        let window = log.window(&Arc::new(engine()));
        wait_for_size(&window, first.len());
        log.append(&format!("{head}sent\nto olena@acme"));
        thread::sleep(SILENCE * 2);
        let size = first.len() + head.len() + "sent\n".len();
        assert_eq!(window.size().unwrap(), size as u64);
        log.append(".example\n");
        wait_for_size(&window, size + "to olena@acme.example\n".len());
        let text = window.read(0, 1000).unwrap();
        assert_eq!(memchr::memmem::find(&text, b"olena@acme"), None);
    }

    #[test]
    fn a_log_that_does_not_grow_is_visible_as_a_whole() {
        let text = "2026-12-22 16:05:02,100 27 INFO db odoo.x: no line break";
        let log = Log::new("whole", text);
        wait_for_size(&log.window(&Arc::new(engine())), text.len());
    }

    #[test]
    fn a_new_text_may_have_another_layout() {
        let log = Log::new("layout", &sample("odoo17.log"));
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        window.size().unwrap();
        assert_eq!(window.layout().format, Format::Text);
        fs::write(log.path(), "").unwrap();
        window.size().unwrap();
        assert_eq!(window.layout().format, Format::Text);
        let json = sample("odoo20-json.log");
        log.append(&json);
        wait_for_size(&window, json.len());
        assert_eq!(window.layout().format, Format::Json);
        assert_eq!(window.read(0, json.len()).unwrap(), cleaned(&engine, &log));
    }

    #[test]
    fn the_prefix_is_found_even_if_the_format_is_given() {
        let log = Log::new("prefix", "");
        let opened = (log.path(), File::open(log.path()).unwrap());
        let format = Some(Format::Text);
        let window = Window::new(opened, Layout::PLAIN, format, Arc::new(engine()), 0);
        window.size().unwrap();
        log.append("odoo-1  | 2026-12-22 16:05:02,100 27 INFO db odoo.x: one\n");
        window.size().unwrap();
        assert_eq!(window.layout().prefix, crate::prefix::Prefix::Service);
    }

    #[test]
    fn truncation_during_reading_is_not_an_error() {
        let text = sample("odoo17.log");
        let log = Log::new("race", &text);
        let window = log.window(&Arc::new(engine()));
        // The file is not closed between the changes, otherwise each of them goes to the disk.
        let file = OpenOptions::new().write(true).open(log.path()).unwrap();
        thread::scope(|scope| {
            let writer = scope.spawn(|| {
                for _ in 0..20_000 {
                    file.set_len(0).unwrap();
                    file.write_all_at(text.as_bytes(), 0).unwrap();
                }
            });
            while !writer.is_finished() {
                window.size().unwrap();
            }
        });
    }

    #[test]
    fn a_truncated_log_is_read_anew() {
        let text = sample("odoo17.log");
        let log = Log::new("truncated", &text);
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        wait_for_size(&window, text.len());
        window.read(0, 1000).unwrap();
        // The new text is longer, so only the bytes tell that it is another one.
        let other = sample("odoo20.log").repeat(3);
        assert!(other.len() > text.len());
        fs::write(log.path(), &other).unwrap();
        wait_for_size(&window, other.len());
        assert!(window.read(0, other.len()).unwrap() == cleaned(&engine, &log));
    }

    #[test]
    fn the_dictionary_is_used() {
        let head = "2026-12-22 16:05:02,100 27 INFO db odoo.x: ";
        let text = format!("{head}sent Zx81mKq20vTr\n{head}token=Zx81mKq20vTr\n");
        let log = Log::new("dictionary", &text);
        let mut engine = engine();
        let mut known = Collector::default();
        known.add(b"Zx81mKq20vTr", crate::kind::Kind::Token);
        engine.set_known(known);
        let window = log.window(&Arc::new(engine));
        wait_for_size(&window, text.len());
        let found = window.read(0, text.len()).unwrap();
        assert_eq!(memchr::memmem::find(&found, b"Zx81mKq20vTr"), None);
    }

    #[test]
    fn old_blocks_are_forgotten() {
        let mut blocks = Blocks::default();
        for index in 0..100 {
            let piece = Piece {
                start: 0,
                text: vec![0; 1 << 20],
                seen: 0,
                is_final: true,
            };
            let used = blocks.clock;
            let piece = Arc::new(piece);
            blocks.insert(index, Slot::Ready { piece, used });
            assert!(blocks.get(0).is_some());
        }
        assert!(blocks.size <= CACHE && blocks.slots.len() > 60);
        assert!(!blocks.slots.contains_key(&1) && blocks.slots.contains_key(&99));
        let sizes = blocks.slots.values().map(Slot::size);
        assert_eq!(sizes.sum::<usize>(), blocks.size);
    }
}
