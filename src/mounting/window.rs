//! A masked log of the same size as the original, readable from any place.

use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::io::ErrorKind;
use std::mem::take;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Instant;

use crate::bytes::Bytes;
use crate::error::{Action, Error, Result};
use crate::language::tr;
use crate::log::record::{Format, Layout};
use crate::masking::engine::Engine;
use crate::mounting::learned::Learned;
use crate::reading::feed::{SILENCE, Tail, find_copy_made_before_truncation};
use crate::reading::parallel::lock;
use crate::reading::source::{SAMPLE, Source};
use crate::reading::text::{BLOCK, Text};

const CACHE_LIMIT: usize = 64 << 20;
const CACHE_FOR_READING_AHEAD: usize = CACHE_LIMIT / 4;
const ATTEMPTS: usize = 10;
const OVERHEAD: usize = 1 << 10;

pub(crate) struct Window {
    path: PathBuf,
    file: File,
    engine: Arc<Engine>,
    forced_format: Option<Format>,
    size_at_opening: u64,
    ahead: usize,
    learned: Mutex<Learned>,
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    layout: Layout,
    is_layout_certain: bool,
    is_live: bool,
    tail: Tail,
    last_growth: Instant,
    visible_end: u64,
    lines_end: u64,
    learning_start: u64,
    replaced_tail: Option<Tail>,
    era: u64,
    cache: BlockCache,
    last_read_block: usize,
    is_sequential: bool,
}

#[derive(Clone, Copy)]
struct Sight {
    layout: Layout,
    visible_end: u64,
    era: u64,
    revision: u64,
}

struct Piece {
    start: u64,
    text: Vec<u8>,
    visible_end: u64,
    revision: u64,
    is_final: bool,
}

enum Slot {
    Busy,
    Ready { piece: Arc<Piece>, used: u64 },
}

#[derive(Default)]
struct BlockCache {
    slots: HashMap<usize, Slot>,
    byte_size: usize,
    clock: u64,
}

struct Claim {
    window: Arc<Window>,
    sight: Sight,
    index: usize,
}

impl BlockCache {
    fn get(&mut self, index: usize) -> Option<&Slot> {
        self.clock += 1;
        let slot = self.slots.get_mut(&index)?;
        if let Slot::Ready { used, .. } = slot {
            *used = self.clock;
        }
        Some(slot)
    }

    fn insert(&mut self, index: usize, slot: Slot) {
        self.byte_size += slot.byte_size();
        if let Some(old) = self.slots.insert(index, slot) {
            self.byte_size -= old.byte_size();
        }
        while self.byte_size > CACHE_LIMIT
            && let Some(least_used) = self.least_recently_used(index)
        {
            self.remove(least_used);
        }
    }

    fn remove(&mut self, index: usize) {
        if let Some(old) = self.slots.remove(&index) {
            self.byte_size -= old.byte_size();
        }
    }

    fn is_ready_or_busy(&self, index: usize, sight: Sight) -> bool {
        self.slots.get(&index).is_some_and(|slot| match slot {
            Slot::Busy => true,
            Slot::Ready { piece, .. } => piece.is_valid_for(sight),
        })
    }

    fn least_recently_used(&self, except: usize) -> Option<usize> {
        let ready = self.slots.iter().filter_map(|(&index, slot)| match slot {
            Slot::Ready { used, .. } if index != except => Some((*used, index)),
            _ => None,
        });
        ready.min().map(|(_, index)| index)
    }
}

impl Slot {
    fn byte_size(&self) -> usize {
        match self {
            Self::Busy => 0,
            Self::Ready { piece, .. } => piece.text.len() + OVERHEAD,
        }
    }
}

impl Piece {
    fn is_valid_for(&self, sight: Sight) -> bool {
        self.revision >= sight.revision && (self.is_final || self.visible_end >= sight.visible_end)
    }
}

impl State {
    fn restart(&mut self) {
        self.is_layout_certain = false;
        self.is_live = true;
        self.replaced_tail = Some(take(&mut self.tail));
        self.visible_end = 0;
        self.lines_end = 0;
        self.learning_start = 0;
        self.forget();
    }

    fn forget(&mut self) {
        self.era += 1;
        self.cache = BlockCache::default();
    }
}

impl Window {
    pub(crate) fn new(
        source: Source,
        forced_format: Option<Format>,
        engine: Arc<Engine>,
        ahead: usize,
    ) -> Self {
        Self {
            path: source.path.clone(),
            engine,
            forced_format,
            size_at_opening: source.size_at_opening(),
            ahead: ahead.min(CACHE_FOR_READING_AHEAD / BLOCK),
            learned: Mutex::new(Learned::starting_at(0, 0)),
            state: Mutex::new(State {
                layout: Layout {
                    format: forced_format.unwrap_or(source.layout.format),
                    prefix: source.layout.prefix,
                },
                is_layout_certain: false,
                is_live: false,
                tail: Tail::default(),
                last_growth: Instant::now(),
                visible_end: 0,
                lines_end: 0,
                learning_start: 0,
                replaced_tail: None,
                era: 0,
                cache: BlockCache::default(),
                last_read_block: 0,
                is_sequential: false,
            }),
            changed: Condvar::new(),
            file: source.into_file(),
        }
    }

    pub(crate) fn into_live(self) -> Self {
        lock(&self.state).is_live = true;
        self
    }

    /// Learns only from the records that are written after the log was opened, or were being
    /// written then.
    pub(crate) fn skip_old_records(self) -> Result<Self> {
        let layout = self.layout();
        let old = self.text(layout, self.size_at_opening);
        let start = old.complete_records_end()?;
        lock(&self.state).learning_start = start;
        *lock(&self.learned) = Learned::starting_at(start, 0);
        Ok(self)
    }

    pub(crate) fn metadata(&self) -> Result<Metadata> {
        let metadata = self.file.metadata();
        metadata.map_err(Error::file(Action::Examine, &self.path))
    }

    pub(crate) fn layout(&self) -> Layout {
        lock(&self.state).layout
    }

    pub(crate) fn visible_size(&self) -> Result<u64> {
        Ok(self.look()?.visible_end)
    }

    /// Reads masked text; there is less of it at the end of the log or if the log was written anew.
    pub(crate) fn read(self: &Arc<Self>, offset: u64, length: usize) -> Result<Vec<u8>> {
        self.read_in(self.look()?, offset, length)
    }

    fn read_in(self: &Arc<Self>, sight: Sight, offset: u64, length: usize) -> Result<Vec<u8>> {
        let end = sight.visible_end.min(offset.saturating_add(length as u64));
        let mut output = Vec::new();
        let mut position = offset;
        while position < end {
            let piece = match self.piece_at(position, sight) {
                Ok(Some(piece)) => piece,
                Ok(None) => break,
                Err(_) if self.was_rewritten_since(sight)? => break,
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

    fn was_rewritten_since(&self, sight: Sight) -> Result<bool> {
        Ok(self.look()?.era != sight.era)
    }

    fn piece_at(self: &Arc<Self>, position: u64, sight: Sight) -> Result<Option<Arc<Piece>>> {
        let mut index = usize::try_from(position / BLOCK as u64).unwrap_or(usize::MAX);
        loop {
            let Some(piece) = self.piece(index, sight)? else {
                return Ok(None);
            };
            if position >= piece.start + piece.text.len() as u64 {
                return Err(self.mismatch());
            }
            let is_in_earlier_block = position < piece.start;
            if !is_in_earlier_block {
                self.read_ahead(index, sight);
                return Ok(Some(piece));
            }
            index = index.checked_sub(1).ok_or_else(|| self.mismatch())?;
        }
    }

    fn piece(self: &Arc<Self>, index: usize, sight: Sight) -> Result<Option<Arc<Piece>>> {
        let mut state = lock(&self.state);
        loop {
            if state.era != sight.era {
                return Ok(None);
            }
            match state.cache.get(index) {
                Some(Slot::Ready { piece, .. }) if piece.is_valid_for(sight) => {
                    return Ok(Some(Arc::clone(piece)));
                }
                Some(Slot::Busy) => state = self.wait(state),
                _ => break,
            }
        }
        let claim = self.claim(&mut state, index, sight);
        drop(state);
        claim.mask().map(Some)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        let state = self.changed.wait(state);
        state.unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(self: &Arc<Self>, state: &mut State, index: usize, sight: Sight) -> Claim {
        state.cache.insert(index, Slot::Busy);
        Claim {
            window: Arc::clone(self),
            sight,
            index,
        }
    }

    fn read_ahead(self: &Arc<Self>, index: usize, sight: Sight) {
        for claim in self.claim_next_blocks(index, sight) {
            claim.try_mask_in_background();
        }
    }

    fn claim_next_blocks(self: &Arc<Self>, index: usize, sight: Sight) -> Vec<Claim> {
        let mut state = lock(&self.state);
        let is_next = index == state.last_read_block + 1
            || (index == state.last_read_block && state.is_sequential);
        state.is_sequential = is_next;
        state.last_read_block = index;
        let mut claims = Vec::new();
        if !is_next || state.era != sight.era {
            return claims;
        }
        for next in index + 1..=index + self.ahead {
            let is_inside = ((next * BLOCK) as u64) < sight.visible_end;
            if is_inside && !state.cache.is_ready_or_busy(next, sight) {
                claims.push(self.claim(&mut state, next, sight));
            }
        }
        claims
    }

    /// Finds what can be shown; all secrets written up to this moment are learned before.
    fn look(&self) -> Result<Sight> {
        let mut learned = lock(&self.learned);
        for _ in 1..ATTEMPTS {
            match self.look_and_learn(&mut learned) {
                Err(error) if is_truncation(&error) => {}
                result => return result,
            }
        }
        self.look_and_learn(&mut learned)
    }

    fn look_and_learn(&self, learned: &mut Learned) -> Result<Sight> {
        let mut state = lock(&self.state);
        let sight = self.observe(&mut state)?;
        let end = state.lines_end.max(state.visible_end);
        let start = state.learning_start;
        let replaced_tail = state.replaced_tail.take();
        drop(state);
        if let Some(tail) = replaced_tail {
            self.learn_from_copy(learned, &tail);
        }
        if learned.era != sight.era {
            *learned = Learned::starting_at(start, sight.era);
        }
        learned.learn(self.text(sight.layout, end), &self.engine)?;
        Ok(Sight {
            revision: self.engine.revision(),
            ..sight
        })
    }

    /// Learns the last records of a truncated log; without a copy of it they are lost.
    fn learn_from_copy(&self, learned: &mut Learned, tail: &Tail) {
        let copy = find_copy_made_before_truncation(&self.path, &self.file, tail);
        let size = |file: &File| file.metadata().map(|data| data.len()).ok();
        if let Some(file) = &copy
            && let Some(size) = size(file)
        {
            let text = Text {
                file,
                ..self.text(learned.layout, size)
            };
            let _ = learned.learn(text, &self.engine);
        }
    }

    fn observe(&self, state: &mut State) -> Result<Sight> {
        let metadata = self.metadata()?;
        let size = metadata.len();
        state.is_live |= size != self.size_at_opening;
        if size < state.tail.end || !state.tail.is_in(&self.file) {
            state.restart();
        }
        if size > state.tail.end {
            let tail = Tail::before(&self.file, size);
            state.tail = tail.map_err(Error::file(Action::Read, &self.path))?;
            state.last_growth = Instant::now();
            if !state.is_layout_certain {
                self.detect_layout(state)?;
            }
        }
        if state.visible_end < size {
            let visible_end = self.find_visible_end(state, &metadata)?;
            state.visible_end = state.visible_end.max(visible_end);
            let text = self.text(state.layout, state.tail.end);
            state.lines_end = text.complete_lines_end()?;
        }
        Ok(Sight {
            layout: state.layout,
            visible_end: state.visible_end,
            era: state.era,
            revision: self.engine.revision(),
        })
    }

    fn find_visible_end(&self, state: &State, metadata: &Metadata) -> Result<u64> {
        let text = self.text(state.layout, state.tail.end);
        if !is_quiet(state, metadata) {
            text.complete_records_end()
        } else if state.is_live {
            text.complete_lines_end()
        } else {
            Ok(state.tail.end)
        }
    }

    /// Detects the layout; while there are no records, the previous one stays.
    fn detect_layout(&self, state: &mut State) -> Result<()> {
        let size = state.tail.end.min(SAMPLE as u64);
        let mut layout = Layout::detect(&self.text(state.layout, size).read(0, size)?);
        if layout.format == Format::Plain {
            state.is_layout_certain = state.tail.end >= SAMPLE as u64;
            return Ok(());
        }
        state.is_layout_certain = true;
        layout.format = self.forced_format.unwrap_or(layout.format);
        if layout != state.layout {
            state.layout = layout;
            state.forget();
        }
        Ok(())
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
        Error::Invalid(tr!(
            "{path}: не вдалося знайти початок запису",
            "{path}: cannot find the beginning of a record"
        ))
    }
}

fn is_truncation(error: &Error) -> bool {
    matches!(error, Error::File { source, .. } if source.kind() == ErrorKind::UnexpectedEof)
}

fn is_quiet(state: &State, metadata: &Metadata) -> bool {
    let modified = metadata.modified().ok();
    let age = modified.and_then(|time| time.elapsed().ok());
    age.is_some_and(|age| age >= SILENCE) || state.last_growth.elapsed() >= SILENCE
}

impl Claim {
    fn try_mask_in_background(self) {
        let _ = thread::Builder::new().spawn(move || drop(self.mask()));
    }

    fn mask(self) -> Result<Arc<Piece>> {
        let (window, sight) = (&self.window, self.sight);
        let text = window.text(sight.layout, sight.visible_end);
        let block = text.block(self.index)?;
        let revision = window.engine.revision();
        let text = window.engine.clean(&block, sight.layout, |_, _| {});
        let keeps_offsets = text.len() == block.core.len();
        if !keeps_offsets {
            return Err(window.mismatch());
        }
        let piece = Arc::new(Piece {
            start: block.offset + block.core.start as u64,
            text,
            visible_end: sight.visible_end,
            revision,
            is_final: block.offset + (block.data.len() as u64) < sight.visible_end,
        });
        let mut state = lock(&window.state);
        if state.era == sight.era {
            let slot = Slot::Ready {
                piece: Arc::clone(&piece),
                used: state.cache.clock,
            };
            state.cache.insert(self.index, slot);
        }
        Ok(piece)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut state = lock(&self.window.state);
        let is_mine = state.era == self.sight.era;
        if is_mine && matches!(state.cache.slots.get(&self.index), Some(Slot::Busy)) {
            state.cache.remove(self.index);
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
    use crate::masking::known::Collector;
    use crate::masking::mask::{Key, Mode};
    use crate::reading::source::Source;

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
            let window = Window::new(source, None, Arc::clone(engine), 3);
            Arc::new(window.skip_old_records().unwrap())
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
            if window.visible_size().unwrap() == size as u64 {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("{} instead of {size}", window.visible_size().unwrap());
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
        assert_eq!(window.visible_size().unwrap(), 0);
        let mut size = 0;
        for index in 0..20 {
            log.append(&record("password=hunter2"));
            size += record("password=hunter2").len();
            let complete = size;
            let half = record(&format!("half {index} token=abcd1234efgh"));
            let place = 30 + index;
            log.append(&half[..place]);
            assert!(window.visible_size().unwrap() <= complete as u64);
            log.append(&half[place..]);
            size += half.len();
        }
        wait_for_size(&window, size);
        let text = window.read(0, size).unwrap();
        assert_eq!(text, cleaned(&engine, &log));
        assert_eq!(memchr::memmem::find(&text, b"hunter2"), None);
        assert_eq!(memchr::memmem::find(&text, b"abcd1234"), None);
        assert_eq!(window.layout().format, Format::Text);
    }

    #[test]
    fn a_secret_in_an_unfinished_line_is_not_visible() {
        let head = "2026-12-22 16:05:02,100 27 INFO db odoo.x: ";
        let first = format!("{head}started\n");
        let log = Log::new("unfinished", &first);
        let window = log.window(&Arc::new(engine()));
        wait_for_size(&window, first.len());
        log.append(&format!("{head}sent\nto olena@acme"));
        thread::sleep(SILENCE * 2);
        let size = first.len() + head.len() + "sent\n".len();
        assert_eq!(window.visible_size().unwrap(), size as u64);
        let text = window.read(0, 1000).unwrap();
        assert_eq!(memchr::memmem::find(&text, b"olena@acme"), None);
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
        window.visible_size().unwrap();
        assert_eq!(window.layout().format, Format::Text);
        fs::write(log.path(), "").unwrap();
        window.visible_size().unwrap();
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
        let source = Source::open(&log.path()).unwrap();
        let window = Window::new(source, Some(Format::Text), Arc::new(engine()), 0);
        window.visible_size().unwrap();
        log.append("odoo-1  | 2026-12-22 16:05:02,100 27 INFO db odoo.x: one\n");
        window.visible_size().unwrap();
        assert_eq!(window.layout().prefix, crate::log::prefix::Prefix::Compose);
    }

    #[test]
    fn truncation_while_the_size_is_taken_is_not_an_error() {
        let text = sample("odoo17.log");
        let log = Log::new("race", &text);
        let window = log.window(&Arc::new(engine()));
        let kept_open = OpenOptions::new().write(true).open(log.path()).unwrap();
        thread::scope(|scope| {
            let writer = scope.spawn(|| {
                for _ in 0..20_000 {
                    kept_open.set_len(0).unwrap();
                    kept_open.write_all_at(text.as_bytes(), 0).unwrap();
                }
            });
            while !writer.is_finished() {
                window.visible_size().unwrap();
            }
        });
    }

    #[test]
    fn reading_a_truncated_log_returns_less_text() {
        let text = sample("odoo17.log");
        let log = Log::new("less", &text);
        let window = log.window(&Arc::new(engine()));
        wait_for_size(&window, text.len());
        let sight = window.look().unwrap();
        let file = OpenOptions::new().write(true).open(log.path()).unwrap();
        file.set_len(0).unwrap();
        assert_eq!(window.read_in(sight, 0, 1000).unwrap(), b"");
    }

    #[test]
    fn an_abandoned_claim_frees_the_block() {
        let text = sample("odoo17.log");
        let log = Log::new("abandoned", &text);
        let window = log.window(&Arc::new(engine()));
        wait_for_size(&window, text.len());
        let sight = window.look().unwrap();
        let claim = window.claim(&mut lock(&window.state), 0, sight);
        drop(claim);
        assert!(!lock(&window.state).cache.slots.contains_key(&0));
        assert_eq!(window.read(0, 100).unwrap().len(), 100);
    }

    #[test]
    fn a_claim_of_an_old_text_does_not_free_the_new_one() {
        let log = Log::new("old-claim", &sample("odoo17.log"));
        let window = log.window(&Arc::new(engine()));
        let sight = window.look().unwrap();
        let mut state = lock(&window.state);
        let old_claim = window.claim(&mut state, 0, sight);
        state.restart();
        let new_sight = Sight {
            era: state.era,
            ..sight
        };
        let new_claim = window.claim(&mut state, 0, new_sight);
        drop(state);
        drop(old_claim);
        let is_busy = matches!(lock(&window.state).cache.slots.get(&0), Some(Slot::Busy));
        assert!(is_busy);
        drop(new_claim);
    }

    #[test]
    fn a_log_replaced_by_a_longer_one_is_read_anew() {
        let text = sample("odoo17.log");
        let text = text.repeat(2 * BLOCK / text.len());
        let log = Log::new("replaced", &text);
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        wait_for_size(&window, text.len());
        window.read(0, 1000).unwrap();
        let other = sample("odoo20.log");
        let other = other.repeat(3 * BLOCK / other.len());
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
        known.add(b"Zx81mKq20vTr", crate::masking::kind::Kind::Token);
        engine.set_known(known);
        let window = log.window(&Arc::new(engine));
        wait_for_size(&window, text.len());
        let found = window.read(0, text.len()).unwrap();
        assert_eq!(memchr::memmem::find(&found, b"Zx81mKq20vTr"), None);
    }

    #[test]
    fn old_blocks_are_forgotten() {
        let mut cache = BlockCache::default();
        for index in 0..100 {
            let piece = Piece {
                start: 0,
                text: vec![0; 1 << 20],
                visible_end: 0,
                revision: 0,
                is_final: true,
            };
            let used = cache.clock;
            let piece = Arc::new(piece);
            cache.insert(index, Slot::Ready { piece, used });
            assert!(cache.get(0).is_some());
        }
        assert!(cache.byte_size <= CACHE_LIMIT && cache.slots.len() > 60);
        assert!(!cache.slots.contains_key(&1) && cache.slots.contains_key(&99));
        let sizes = cache.slots.values().map(Slot::byte_size);
        assert_eq!(sizes.sum::<usize>(), cache.byte_size);
    }

    const HEAD: &str = "2026-12-22 16:05:02,100 27 INFO db odoo.x: ";
    const NEW: &str = "Newpass2025y";

    fn record(text: &str) -> String {
        format!("{HEAD}{text}\n")
    }

    fn json(message: &str) -> String {
        format!("{{\"levelname\": \"INFO\", \"message\": \"{message}\"}}")
    }

    /// Ways to write a record with the message.
    fn styles() -> [fn(&str) -> String; 6] {
        [
            record,
            |message| json(message) + "\n",
            |message| format!("odoo-1  | {}", record(message)),
            |message| format!("odoo-1  | {}\n", json(message)),
            |message| format!("2026-12-22T16:05:02Z stdout F {}", record(message)),
            |message| {
                let line = serde_json::to_string(&(json(message) + "\n")).unwrap();
                let end = "\"stream\":\"stderr\",\"time\":\"2026-12-22T16:05:02Z\"";
                format!("{{\"log\":{line},{end}}}\n")
            },
        ]
    }

    fn whole(window: &Arc<Window>) -> String {
        String::from_utf8(window.read(0, usize::MAX).unwrap()).unwrap()
    }

    #[test]
    fn a_new_secret_is_hidden_without_a_hint() {
        for (index, style) in styles().into_iter().enumerate() {
            let first = style("started");
            let log = Log::new("new-secret", &first);
            let window = log.window(&Arc::new(engine()));
            let mut size = first.len();
            wait_for_size(&window, size);
            for message in [&format!("password={NEW}"), &format!("again {NEW} came")] {
                log.append(&style(message));
                size += style(message).len();
                assert!(!whole(&window).contains(NEW), "{index}");
            }
            wait_for_size(&window, size);
            let text = whole(&window);
            assert!(!text.contains(NEW), "{index}: {text}");
            assert_eq!(text.len(), size);
            assert!(text.contains("again ") && text.contains(" came"), "{text}");
        }
    }

    #[test]
    fn a_mention_before_the_record_that_reveals_the_secret_is_hidden_at_once() {
        for (index, style) in styles().into_iter().enumerate() {
            let first = style("started");
            let log = Log::new("mention", &first);
            let window = log.window(&Arc::new(engine()));
            wait_for_size(&window, first.len());
            let mention = style(&format!("sent {NEW} there"));
            log.append(&(mention.clone() + &style(&format!("password={NEW}"))));
            let text = whole(&window);
            assert!(text.len() >= first.len() + mention.len(), "{index}: {text}");
            assert!(!text.contains(NEW), "{index}: {text}");
        }
    }

    #[test]
    fn a_block_masked_before_the_secret_was_known_is_masked_again() {
        let mention = record(&format!("sent {NEW}"));
        let filler = record("nothing").repeat(5 * BLOCK / record("nothing").len());
        let text = mention.clone() + &filler;
        let log = Log::new("stale", &text);
        let window = log.window(&Arc::new(engine()));
        wait_for_size(&window, text.len());
        assert!(whole(&window).starts_with(&mention));
        log.append(&record(&format!("password={NEW}")));
        let shown = window.read(0, mention.len()).unwrap();
        assert_eq!(shown.len(), mention.len());
        assert_eq!(memchr::memmem::find(&shown, NEW.as_bytes()), None);
        assert!(!whole(&window).contains(NEW));
    }

    #[test]
    fn a_secret_written_in_parts_is_learned_as_a_whole() {
        let log = Log::new("parts", &record("started"));
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        let line = record(&format!("password={NEW}"));
        let (one, two) = line.split_at(line.len() - 4);
        log.append(one);
        thread::sleep(SILENCE * 2);
        window.visible_size().unwrap();
        assert!(!engine.knows(&NEW.as_bytes()[..NEW.len() - 3]));
        log.append(two);
        window.visible_size().unwrap();
        assert!(engine.knows(NEW.as_bytes()));
    }

    #[test]
    fn a_late_part_is_learned_with_the_beginning_of_its_record() {
        let part = |mark: &str, text: &str| format!("2026-12-22T16:05:02Z stdout {mark} {text}\n");
        let line = json(&format!("password={NEW} "));
        let (one, two) = line.split_at(line.find(NEW).unwrap());
        let log = Log::new("late-part", &part("F", &json("started")));
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        log.append(&part("P", one));
        thread::sleep(SILENCE * 2);
        window.visible_size().unwrap();
        log.append(&part("F", two));
        window.visible_size().unwrap();
        assert!(engine.knows(NEW.as_bytes()));
    }

    #[test]
    fn a_large_addition_is_learned_as_a_whole() {
        let log = Log::new("large", &record("started"));
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        let secret = |number: usize| format!("Newpass{number:06}y");
        let many = |number| record(&format!("password={} {}", secret(number), "-".repeat(999)));
        log.append(&(0..5000).map(many).collect::<String>());
        window.visible_size().unwrap();
        assert!((0..5000).all(|number| engine.knows(secret(number).as_bytes())));
    }

    #[test]
    fn only_new_records_are_learned() {
        let old = format!("password=Old{NEW}");
        let log = Log::new("only-new", &(record(&old) + HEAD + "password=New"));
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        log.append("pass2025y\n");
        window.visible_size().unwrap();
        assert!(engine.knows(NEW.as_bytes()));
        assert!(!engine.knows(format!("Old{NEW}").as_bytes()));
    }

    #[test]
    fn records_are_learned_anew_after_truncation() {
        for (has_copy, filler) in [(true, 0), (false, 0), (false, 50)] {
            let log = Log::new("truncated", &record("started"));
            let engine = Arc::new(engine());
            let window = log.window(&engine);
            window.visible_size().unwrap();
            if has_copy {
                log.append(&record("password=Lastpass2025y"));
                fs::copy(log.path(), log.0.join("odoo.log.1")).unwrap();
            }
            let filler = record("filler").repeat(filler);
            let text = record(&format!("password={NEW}")) + &filler;
            let mentions = record(&format!("sent {NEW} Lastpass2025y"));
            fs::write(log.path(), text.clone() + &mentions).unwrap();
            wait_for_size(&window, text.len() + mentions.len());
            let shown = whole(&window);
            assert!(!shown.contains(NEW), "{shown}");
            assert_eq!(!shown.contains("Lastpass"), has_copy, "{shown}");
        }
    }

    #[test]
    fn learning_starts_over_when_the_layout_is_found() {
        let log = Log::new("late-layout", "");
        let engine = Arc::new(engine());
        let window = log.window(&engine);
        log.append("a banner\n{\"levelname\": \"INFO\", \"password\"");
        window.visible_size().unwrap();
        log.append(&format!(": \"{NEW}\"}}\n"));
        window.visible_size().unwrap();
        assert_eq!(window.layout().format, Format::Json);
        assert!(engine.knows(NEW.as_bytes()));
    }
}
