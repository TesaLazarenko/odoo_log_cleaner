//! Cleaning of single records and blocks of records.

use std::iter;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock, RwLockReadGuard};

use crate::bytes::Bytes;
use crate::detect::{Detector, Method, SHORTEST_PIN, Span, Surroundings, is_placeholder};
use crate::log::entry::Entry;
use crate::log::filter::Filter;
use crate::log::json;
use crate::log::prefix::{Lines, Prefix};
use crate::log::record::{Format, Header, Layout, Records};
use crate::masking::kind::Kind;
use crate::masking::known::{Collector, Known};
use crate::masking::mask::{Masker, Mode, Secret};
use crate::masking::padded::asterisks;
use crate::masking::view::View;

pub(crate) struct Block {
    pub(crate) data: Vec<u8>,
    pub(crate) core: Range<usize>,
    pub(crate) offset: u64,
    pub(crate) beginning_of_cut_record: Option<Vec<u8>>,
}

struct Part<'a> {
    start: usize,
    beginning_of_cut_record: Option<&'a [u8]>,
    record: &'a [u8],
    core: Range<usize>,
}

impl<'a> Part<'a> {
    fn new(block: &'a Block, start: usize, record: &'a [u8]) -> Option<Self> {
        let core = block.core.start.max(start)..block.core.end.min(start + record.len());
        let beginning = block.beginning_of_cut_record.as_deref();
        (core.start < core.end).then(|| Self {
            start,
            beginning_of_cut_record: beginning.filter(|_| start == 0),
            record,
            core: core.start - start..core.end - start,
        })
    }
}

#[derive(Debug)]
pub(crate) struct Finding {
    pub(crate) span: Span,
    pub(crate) value: Vec<u8>,
    pub(crate) pieces: Vec<Range<usize>>,
    /// What stands around the mask of a JSON number.
    quote: &'static [u8],
}

impl Finding {
    pub(crate) fn start(&self) -> usize {
        self.pieces.first().map_or(0, |piece| piece.start)
    }

    fn is_worth_learning(&self) -> bool {
        let is_from_context = matches!(
            self.span.rule.method,
            Method::Custom | Method::Place | Method::Field
        );
        is_from_context && !self.span.is_unlabelled
    }
}

#[derive(Default)]
struct Context<'a> {
    around: Surroundings<'a>,
    needs_quotes: bool,
}

struct Search {
    findings: Vec<Finding>,
    mentions_person: bool,
    may_describe_person: bool,
}

/// A record of a block that is being learnt.
struct Searched<'a> {
    start: usize,
    record: &'a [u8],
    findings: Vec<Finding>,
    learnt: Vec<(Vec<u8>, Kind)>,
}

/// Tells whether the record has one of the values in any of the views that are searched.
fn is_mentioned(values: &Known, record: &[u8], layout: Layout) -> bool {
    if values.is_empty() {
        return false;
    }
    let message = record.tail(layout.prefix.length(record));
    let lines = layout.prefix.lines_of(record);
    if layout.has_split_json() {
        let view = View::without_prefixes(message, 0, lines);
        let prefix = Prefix::None;
        return is_mentioned(values, view.text(), Layout { prefix, ..layout });
    }
    let view = match layout.format {
        Format::Json => View::from_json(message, 0),
        Format::Text | Format::Plain => View::new(message, 0, lines),
    };
    let others = [view.without_quoted_printable(), view.with_decoded_xml()];
    let mut views = iter::once(&view).chain(others.iter().flatten());
    views.any(|view| values.is_in(view.text()))
}

/// Returns the name that tells how to hide the value, unless it is the logger of the record.
fn name_of<'a>(text: &'a [u8], value: &json::Value) -> Option<&'a [u8]> {
    let name = value.secret_name.as_ref().or(value.header.as_ref());
    let name = name.unwrap_or(&value.name);
    let name = text.cut(name.start, name.end);
    let is_logger = value.is_top_level && name == b"name";
    (!is_logger).then_some(name)
}

/// Tells the count in `"passwords": 3` from the codes in `"pins": [4821, "7733"]` and in
/// `"pins": {"bob": 4821}`.
fn may_be_count(text: &[u8], value: &json::Value) -> bool {
    let before = text.skip_back(value.content.start, |byte| byte.is_ascii_whitespace());
    let is_alone = text.before(before) == b':' && value.secret_name.as_ref() == Some(&value.name);
    !value.is_quoted && (is_alone || value.content.len() < SHORTEST_PIN)
}

/// Makes a valid JSON number of a mask.
fn keep_number(mut mask: Vec<u8>) -> Vec<u8> {
    let first_digit = usize::from(mask.first() == Some(&b'-'));
    for (index, byte) in mask.iter_mut().enumerate() {
        let is_sign = index < first_digit;
        let is_leading_zero = index == first_digit && *byte == b'0';
        if is_leading_zero || !(is_sign || byte.is_ascii_digit() || *byte == b'.') {
            *byte = b'1';
        }
    }
    mask
}

/// Adds the findings of the other view, except those that differ from the known ones or from a mask
/// only by the remains of codes such as `3D`.
fn merge(found: &mut Vec<Finding>, others: Vec<Finding>) {
    const LONGEST_CODE_REMAINS: usize = 3;
    let known = joined(
        found
            .iter()
            .flat_map(|finding| finding.pieces.iter().cloned()),
    );
    let missed = |finding: &Finding| {
        let pieces = finding.pieces.iter();
        let uncovered = pieces.map(|piece| piece.len() - covered(&known, piece));
        uncovered.sum::<usize>()
    };
    let is_masked = |finding: &Finding| {
        let value = finding.value.strip_prefix(b"3D");
        value.is_some_and(is_placeholder)
    };
    let before = found.len();
    found.extend(others.into_iter().filter(|finding| {
        let length: usize = finding.pieces.iter().map(Range::len).sum();
        let missed = missed(finding);
        !is_masked(finding) && (missed == length || missed > LONGEST_CODE_REMAINS)
    }));
    if found.len() > before {
        found.sort_by_key(Finding::start);
    }
}

/// Returns the places of the names before the message: of the container or the computer in every
/// line, of the database and the logger in the header.
fn names_around_message(record: &[u8], layout: Layout) -> Vec<Range<usize>> {
    let mut places = Vec::new();
    let mut add = |start: usize, names: &[Range<usize>]| {
        let names = names.iter();
        places.extend(names.map(|name| start + name.start..start + name.end));
    };
    if matches!(layout.prefix, Prefix::Compose | Prefix::Journal) {
        let mut start = 0;
        while start < record.len() {
            add(start, &layout.prefix.names(record.tail(start)));
            start = record.line_end(start) + 1;
        }
    }
    if layout.format == Format::Text {
        let start = layout.prefix.length(record);
        if let Some(header) = Header::parse(record.tail(start)) {
            add(start, &header.names());
        }
    }
    places
}

/// Joins the ranges that overlap.
fn joined(ranges: impl Iterator<Item = Range<usize>>) -> Vec<Range<usize>> {
    let mut ranges: Vec<_> = ranges.collect();
    ranges.sort_by_key(|range| range.start);
    let mut joined: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match joined.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => joined.push(range),
        }
    }
    joined
}

fn covered(ranges: &[Range<usize>], piece: &Range<usize>) -> usize {
    let first = ranges.partition_point(|range| range.end <= piece.start);
    let near = ranges.iter().skip(first);
    near.take_while(|range| range.start < piece.end)
        .map(|range| range.end.min(piece.end) - range.start.max(piece.start))
        .sum()
}

pub(crate) struct Engine {
    detector: Detector,
    masker: Masker,
    known: RwLock<Known>,
    revision: AtomicU64,
    allowed: Vec<Vec<u8>>,
    disabled: Vec<Kind>,
    filter: Filter,
}

impl Engine {
    pub(crate) fn new(
        detector: Detector,
        masker: Masker,
        allowed: Vec<Vec<u8>>,
        disabled: Vec<Kind>,
    ) -> Self {
        Self {
            detector,
            masker,
            known: RwLock::default(),
            revision: AtomicU64::new(0),
            allowed,
            disabled,
            filter: Filter::default(),
        }
    }

    pub(crate) fn set_filter(&mut self, filter: Filter) {
        self.filter = filter;
    }

    pub(crate) fn filter(&self) -> &Filter {
        &self.filter
    }

    pub(crate) fn set_known(&mut self, collector: Collector) {
        self.known = RwLock::new(Known::new(collector));
    }

    fn known(&self) -> RwLockReadGuard<'_, Known> {
        self.known.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes whenever the dictionary begins to hide more.
    pub(crate) fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub(crate) fn masker(&self) -> &Masker {
        &self.masker
    }

    pub(crate) fn find(&self, record: &[u8], layout: Layout) -> Vec<Finding> {
        let mut found = self.find_in_message(record, layout);
        if self.detector.has_own_values() {
            for range in names_around_message(record, layout) {
                let raw = record.cut(range.start, range.end);
                let view = View::new(raw, range.start, Prefix::None.lines_of(raw));
                found.extend(self.find_own_values(&view));
            }
            found.sort_by_key(Finding::start);
        }
        found
    }

    fn find_own_values(&self, view: &View<'_>) -> Vec<Finding> {
        let spans = self.detector.detect_own_values(view);
        self.findings(view, spans, false)
    }

    fn find_in_message(&self, record: &[u8], layout: Layout) -> Vec<Finding> {
        let start = layout.prefix.length(record);
        let lines = layout.prefix.lines_of(record);
        if layout.has_split_json() {
            return self.find_in_split_json(record, start, lines);
        }
        if layout.format == Format::Json
            && let Some(found) = self.find_in_json(record.tail(start), start)
        {
            return found;
        }
        let header = match layout.format {
            Format::Text => Header::parse(record.tail(start)),
            Format::Json | Format::Plain => None,
        };
        let message = start + header.map_or(0, |header| header.message_start);
        let view = View::new(record.tail(message), message, lines);
        self.find_in_view(&view, &Context::default()).findings
    }

    fn find_in_split_json(&self, record: &[u8], start: usize, lines: Lines) -> Vec<Finding> {
        let view = View::without_prefixes(record.tail(start), start, lines);
        let layout = Layout {
            format: Format::Json,
            prefix: Prefix::None,
        };
        let mut found = self.find(view.text(), layout);
        for finding in &mut found {
            let pieces = finding.pieces.iter();
            finding.pieces = pieces.flat_map(|piece| view.pieces(piece)).collect();
            if lines.prefix == Prefix::DockerJson && !finding.quote.is_empty() {
                finding.quote = b"\\\"";
            }
        }
        found
    }

    /// Returns `None` if the text is not a JSON record.
    fn find_in_json(&self, text: &[u8], base: usize) -> Option<Vec<Finding>> {
        let contents = json::contents(text, |name| self.detector.secrecy(name))?;
        let find = |value: &json::Value, is_near_person: bool| {
            let raw = text.cut(value.content.start, value.content.end);
            let view = View::from_json(raw, base + value.content.start);
            let context = Context {
                around: Surroundings {
                    name: name_of(text, value),
                    may_be_count: may_be_count(text, value),
                    is_in_credentials: value.is_in_credentials,
                    is_near_person,
                },
                needs_quotes: !value.is_quoted,
            };
            self.find_in_view(&view, &context)
        };
        let values = contents.values.iter();
        let values = values.filter(|value| {
            let content = text.cut(value.content.start, value.content.end);
            let is_known_field = value.is_quoted || value.secret_name.is_some();
            is_known_field || self.detector.may_be_secret_number(content)
        });
        let mut searches: Vec<_> = values.map(|value| (value, find(value, false))).collect();
        let may_describe_person = searches
            .iter()
            .any(|(_, search)| search.may_describe_person);
        let mentions_person = || {
            let mut names = contents.names.iter();
            searches.iter().any(|(_, search)| search.mentions_person)
                || names.any(|name| self.detector.is_contact(text.cut(name.start, name.end)))
        };
        if may_describe_person && mentions_person() {
            for (value, search) in &mut searches {
                if search.may_describe_person && !search.mentions_person {
                    *search = find(value, true);
                }
            }
        }
        let mut found: Vec<Finding> = searches
            .into_iter()
            .flat_map(|(_, search)| search.findings)
            .collect();
        let is_unusual = |name: &[u8]| {
            let is_letter = |byte: &u8| byte.is_ascii_alphabetic() || *byte == b'_';
            !name.iter().all(is_letter)
        };
        for name in &contents.names {
            let raw = text.cut(name.start, name.end);
            let view = || View::from_json(raw, base + name.start);
            if is_unusual(raw) {
                found.extend(self.find_in_view(&view(), &Context::default()).findings);
            } else if self.detector.has_own_values() {
                found.extend(self.find_own_values(&view()));
            }
        }
        found.sort_by_key(Finding::start);
        Some(found)
    }

    fn find_in_view(&self, view: &View<'_>, context: &Context<'_>) -> Search {
        let mut search = self.search(view, context);
        let others = [view.without_quoted_printable(), view.with_decoded_xml()];
        for other in others.into_iter().flatten() {
            let other = self.search(&other, context);
            merge(&mut search.findings, other.findings);
            search.mentions_person |= other.mentions_person;
            search.may_describe_person |= other.may_describe_person;
        }
        search
    }

    fn search(&self, view: &View<'_>, context: &Context<'_>) -> Search {
        let detection = self.detector.detect_in(view, &context.around);
        let mut spans = detection.spans;
        self.known().extend(view.text(), &mut spans);
        if context.needs_quotes {
            spans.truncate(1);
            for span in &mut spans {
                span.range = 0..view.text().len();
            }
        }
        Search {
            findings: self.findings(view, spans, context.needs_quotes),
            mentions_person: detection.mentions_person,
            may_describe_person: detection.may_describe_person,
        }
    }

    fn findings(&self, view: &View<'_>, spans: Vec<Span>, needs_quotes: bool) -> Vec<Finding> {
        let mut findings = Vec::new();
        for mut span in spans {
            let value = view.text().cut(span.range.start, span.range.end).to_vec();
            let known_kind = self.known().kind(&value);
            if let Some(kind) = known_kind {
                span.kind = span.kind.min(kind);
            }
            if self.disabled.contains(&span.kind) || self.allowed.contains(&value) {
                continue;
            }
            let pieces = view.pieces(&span.range);
            findings.push(Finding {
                span,
                value,
                pieces,
                quote: if needs_quotes { b"\"" } else { b"" },
            });
        }
        findings
    }

    pub(crate) fn learn(&self, block: &Block, layout: Layout, collector: &mut Collector) {
        for (_, record) in Records::new(&block.data, layout) {
            for finding in self.find(record, layout) {
                if finding.is_worth_learning() {
                    collector.add(&finding.value, finding.span.kind);
                }
            }
        }
    }

    pub(crate) fn write(
        &self,
        record: &[u8],
        findings: &[Finding],
        core: &Range<usize>,
        output: &mut Vec<u8>,
    ) {
        let keeps_length = self.masker.mode().keeps_length();
        let mut done = core.start;
        let masks = findings.iter();
        let mut masks: Vec<_> = masks
            .flat_map(|finding| self.masks(record, finding))
            .collect();
        masks.sort_by_key(|(piece, _)| piece.start);
        for (piece, mask) in masks {
            let (start, end) = (piece.start.max(done), piece.end.min(core.end));
            if start >= end {
                continue;
            }
            output.extend_from_slice(record.cut(done, start));
            if keeps_length {
                output.extend_from_slice(mask.cut(start - piece.start, end - piece.start));
            } else if core.contains(&piece.start) {
                output.extend_from_slice(&mask);
            }
            done = end;
        }
        output.extend_from_slice(record.cut(done, core.end));
    }

    pub(crate) fn knows(&self, value: &[u8]) -> bool {
        self.known().kind(value).is_some()
    }

    /// Returns a mask for every piece; a label takes the place of the first one, the others
    /// disappear.
    fn masks(&self, record: &[u8], finding: &Finding) -> Vec<(Range<usize>, Vec<u8>)> {
        let secret = Secret {
            kind: finding.span.kind,
            value: &finding.value,
            is_unlabelled: finding.span.is_unlabelled,
        };
        let first = match self.masker.mode() {
            Mode::PaddedLabel | Mode::SameLength => {
                return self.masks_of_same_length(record, finding, &secret);
            }
            Mode::Redact | Mode::Label => {
                let mask = self.masker.mask(&secret);
                [finding.quote, mask.as_slice(), finding.quote].concat()
            }
        };
        let masks = iter::once(first).chain(iter::repeat(Vec::new()));
        finding.pieces.iter().cloned().zip(masks).collect()
    }

    /// Puts a label in the first piece; made-up values take all pieces together, because an escape
    /// may be cut between them.
    fn masks_of_same_length(
        &self,
        record: &[u8],
        finding: &Finding,
        secret: &Secret<'_>,
    ) -> Vec<(Range<usize>, Vec<u8>)> {
        let pieces = finding.pieces.iter();
        let raw: Vec<&[u8]> = pieces
            .map(|piece| record.cut(piece.start, piece.end))
            .collect();
        let first = raw.first().map_or(0, |piece| piece.len());
        let raw = raw.concat();
        let quote = finding.quote;
        let has_label = self.masker.mode() == Mode::PaddedLabel;
        let has_place_for_quotes = finding.pieces.len() == 1 && raw.len() > 2 * quote.len();
        let mut mask = if quote.is_empty() && has_label {
            let mut mask = self.masker.same_length(secret, raw.cut(0, first));
            mask.extend(asterisks(raw.tail(first)));
            mask
        } else if quote.is_empty() {
            self.masker.same_length(secret, &raw)
        } else if has_label && has_place_for_quotes {
            let inner = raw.cut(quote.len(), raw.len() - quote.len());
            [quote, &self.masker.same_length(secret, inner), quote].concat()
        } else {
            keep_number(self.masker.same_length(secret, &raw))
        };
        let mut masks = Vec::with_capacity(finding.pieces.len());
        for piece in &finding.pieces {
            let rest = mask.split_off(piece.len().min(mask.len()));
            masks.push((piece.clone(), mask));
            mask = rest;
        }
        masks
    }

    pub(crate) fn visit(
        &self,
        block: &Block,
        layout: Layout,
        mut visit: impl FnMut(usize, &[Finding]),
    ) {
        for part in self.parts(block, layout) {
            let mut findings = self.find(part.record, layout);
            if self.filter.needs_text() && !self.write_if_wanted(&part, &findings, &mut Vec::new())
            {
                continue;
            }
            findings.retain(|finding| part.core.contains(&finding.start()));
            visit(part.start, &findings);
        }
    }

    /// Cleans the block; `visit` receives every chosen record that belongs to it and its secrets.
    pub(crate) fn clean(
        &self,
        block: &Block,
        layout: Layout,
        mut visit: impl FnMut(usize, &[Finding]),
    ) -> Vec<u8> {
        let mut output = Vec::with_capacity(block.core.len() + block.core.len() / 8);
        for part in self.parts(block, layout) {
            let mut findings = self.find(part.record, layout);
            if self.write_if_wanted(&part, &findings, &mut output) {
                findings.retain(|finding| part.core.contains(&finding.start()));
                visit(part.start, &findings);
            }
        }
        output
    }

    /// Cleans the block after its secrets were added to the dictionary, so that a secret is hidden
    /// also in the records before the one that gives it away.
    pub(crate) fn clean_and_learn(&self, block: &Block, layout: Layout) -> Vec<u8> {
        let mut searched = self.search_and_learn(block, layout);
        self.search_again_for_later_secrets(&mut searched, layout);
        let mut output = Vec::with_capacity(block.core.len() + block.core.len() / 8);
        for one in searched {
            if let Some(part) = Part::new(block, one.start, one.record)
                && self.is_chosen(&part, layout)
            {
                self.write_if_wanted(&part, &one.findings, &mut output);
            }
        }
        output
    }

    fn search_and_learn<'a>(&self, block: &'a Block, layout: Layout) -> Vec<Searched<'a>> {
        let records = Records::new(&block.data, layout);
        let unseen = records.filter(|(start, record)| start + record.len() > block.core.start);
        unseen
            .map(|(start, record)| {
                let findings = self.find(record, layout);
                let learnt = self.remember(&findings);
                Searched {
                    start,
                    record,
                    findings,
                    learnt,
                }
            })
            .collect()
    }

    fn search_again_for_later_secrets(&self, searched: &mut [Searched<'_>], layout: Layout) {
        let mut later = Known::default();
        for one in searched.iter_mut().rev() {
            for (value, kind) in &one.learnt {
                later.add(value, *kind);
            }
            if !one.learnt.is_empty() || is_mentioned(&later, one.record, layout) {
                one.findings = self.find(one.record, layout);
            }
        }
    }

    /// Adds the secrets of the records to the dictionary; returns whether masks may change.
    pub(crate) fn learn_new(&self, block: &Block, layout: Layout) -> bool {
        let mut is_new = false;
        for (_, record) in Records::new(&block.data, layout) {
            is_new |= !self.remember(&self.find(record, layout)).is_empty();
        }
        is_new
    }

    /// Returns the secrets that were not in the dictionary, or had a less important kind there.
    fn remember(&self, findings: &[Finding]) -> Vec<(Vec<u8>, Kind)> {
        let mut unknown: Vec<_> = findings.iter().collect();
        {
            let known = self.known();
            unknown.retain(|finding| {
                let is_seen_again = || {
                    finding.span.rule.method == Method::Known
                        && known.kind(&finding.value).is_some()
                };
                (finding.is_worth_learning() || is_seen_again())
                    && !known.is_fresh(&finding.value, finding.span.kind)
            });
        }
        if unknown.is_empty() {
            return Vec::new();
        }
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        unknown.retain(|finding| known.add(&finding.value, finding.span.kind));
        if !unknown.is_empty() {
            self.revision.fetch_add(1, Ordering::Release);
        }
        let learnt = unknown.into_iter();
        learnt
            .map(|finding| (finding.value.clone(), finding.span.kind))
            .collect()
    }

    fn parts<'a>(&'a self, block: &'a Block, layout: Layout) -> impl Iterator<Item = Part<'a>> {
        Records::new(&block.data, layout)
            .filter_map(|(start, record)| Part::new(block, start, record))
            .filter(move |part| self.is_chosen(part, layout))
    }

    fn is_chosen(&self, part: &Part<'_>, layout: Layout) -> bool {
        if !self.filter.needs_fields() {
            return true;
        }
        match Entry::read(part.record, layout) {
            Some(entry) => self.filter.accepts(&entry),
            None => part
                .beginning_of_cut_record
                .and_then(|beginning| Entry::read(beginning, layout))
                .is_some_and(|entry| self.filter.accepts(&entry)),
        }
    }

    fn write_if_wanted(&self, part: &Part<'_>, findings: &[Finding], output: &mut Vec<u8>) -> bool {
        let length = output.len();
        self.write(part.record, findings, &part.core, output);
        let is_wanted = self.filter.matches_text(output.tail(length));
        if !is_wanted {
            output.truncate(length);
        }
        is_wanted
    }

    pub(crate) fn clean_text(&self, text: &[u8]) -> (Vec<u8>, Vec<Finding>) {
        let findings = self.find(text, Layout::detect(text));
        let mut output = Vec::new();
        self.write(text, &findings, &(0..text.len()), &mut output);
        (output, findings)
    }
}

#[cfg(test)]
mod tests {
    use crate::detect::CustomRule;
    use clap::{Args, Command, FromArgMatches};

    use super::*;
    use crate::config::Settings;
    use crate::detect::Rule;
    use crate::log::filter::FilterOptions;
    use crate::masking::mask::Key;

    fn engine() -> Engine {
        let key = Key::random().unwrap();
        Settings::default().engine(Mode::Redact, &key).unwrap()
    }

    fn finding(piece: Range<usize>) -> Finding {
        Finding {
            span: Span {
                range: piece.clone(),
                kind: Kind::Token,
                rule: Rule::new(Method::Field, "token"),
                is_unlabelled: false,
            },
            value: Vec::new(),
            pieces: vec![piece],
            quote: b"",
        }
    }

    fn redacted(record: &str, layout: Layout) -> String {
        let engine = engine();
        let bytes = record.as_bytes();
        let mut output = Vec::new();
        let findings = engine.find(bytes, layout);
        engine.write(bytes, &findings, &(0..bytes.len()), &mut output);
        String::from_utf8(output).unwrap()
    }

    const JSON: Layout = Layout {
        format: Format::Json,
        prefix: Prefix::None,
    };

    fn assert_redacted(record: &str, expected: &str) {
        let masked = redacted(record, JSON);
        assert_eq!(masked, expected);
        assert!(serde_json::from_str::<serde_json::Value>(&masked).is_ok());
    }

    #[test]
    fn a_name_inside_a_contact_is_hidden_beside_another_secret() {
        assert_redacted(
            r#"{"email": {"name": "Olena K", "birthday": "1990-05-06"}}"#,
            r#"{"email": {"name": "[NAME]", "birthday": "[IDENTITY]"}}"#,
        );
        assert_redacted(
            r#"{"phone": {"pin": "4821", "name": "Olena K"}}"#,
            r#"{"phone": {"pin": "[PASSWORD]", "name": "[NAME]"}}"#,
        );
        let without_contact = r#"{"product": {"name": "Olena K", "x": "1990-05-06"}}"#;
        assert_redacted(without_contact, without_contact);
    }

    #[test]
    fn fields_inside_credentials_keep_their_kinds() {
        assert_redacted(
            r#"{"credential": {"login": "olena", "email": "a@acme.example", "type": "key", "x": 1}}"#,
            r#"{"credential": {"login": "[LOGIN]", "email": "[EMAIL]", "type": "[PASSWORD]", "x": "[PASSWORD]"}}"#,
        );
    }

    #[test]
    fn everything_inside_credentials_is_hidden_in_json() {
        assert_redacted(
            r#"{"credential": {"type": "totp", "token": 12345, "vat": "ab", "tokens": [48213377]}}"#,
            r#"{"credential": {"type": "[PASSWORD]", "token": "[PASSWORD]", "vat": "[PASSWORD]", "tokens": ["[PASSWORD]"]}}"#,
        );
        assert_redacted(
            r#"{"vat": {"credentials": "hunter"}, "tokens": {"credentials": 482133}}"#,
            r#"{"vat": {"credentials": "[PASSWORD]"}, "tokens": {"credentials": "[PASSWORD]"}}"#,
        );
        assert_redacted(
            r#"{"pins": {"bob": 4821, "eve": 3}, "passwords": 12000}"#,
            r#"{"pins": {"bob": "[PASSWORD]", "eve": 3}, "passwords": 12000}"#,
        );
    }

    #[test]
    fn ordinary_words_of_credentials_are_not_remembered() {
        let layout = JSON;
        let engine = Settings::default()
            .engine(Mode::Redact, &Key::random().unwrap())
            .unwrap();
        let text = "{\"credentials\": [\"webauthn_key\", \"S3cret-Val9\"]}\n\
            {\"message\": \"webauthn_key S3cret-Val9\"}\n";
        let block = Block {
            data: text.as_bytes().to_vec(),
            core: 0..text.len(),
            offset: 0,
            beginning_of_cut_record: None,
        };
        let masked = String::from_utf8(engine.clean_and_learn(&block, layout)).unwrap();
        assert_eq!(
            masked,
            "{\"credentials\": [\"[PASSWORD]\", \"[PASSWORD]\"]}\n\
            {\"message\": \"webauthn_key [PASSWORD]\"}\n"
        );
    }

    fn learnt_together(text: &str, core: Range<usize>, layout: Layout) -> String {
        let block = Block {
            data: text.as_bytes().to_vec(),
            core,
            offset: 0,
            beginning_of_cut_record: None,
        };
        String::from_utf8(engine().clean_and_learn(&block, layout)).unwrap()
    }

    #[test]
    fn a_secret_is_hidden_before_its_name_in_every_view() {
        let header = "2026-12-22 16:05:02,100 27 INFO db odoo.x:";
        let text = |mention: &str| {
            let records = format!("{header} sent {mention}\n{header} token=Zx81/Kq20vTr\n");
            (records, Format::Text)
        };
        let json = |mention: &str| {
            let records = format!(
                "{{\"message\": \"sent {mention}\"}}\n{{\"message\": \"token=Zx81/Kq20vTr\"}}\n"
            );
            (records, Format::Json)
        };
        for (records, format) in [
            text("Zx81/Kq20vTr"),
            text("Zx81%2FKq20vTr"),
            text("b'Zx81/Kq'\n  b'20vTr'"),
            text("quoted-printable Zx81=2FKq20vTr"),
            json("Zx81/Kq20vTr"),
            json("Zx81\\/Kq20vTr"),
            json("Zx81%2FKq20vTr"),
        ] {
            let layout = Layout {
                format,
                prefix: Prefix::None,
            };
            let masked = learnt_together(&records, 0..records.len(), layout);
            assert_eq!(masked.matches("[TOKEN]").count(), 2, "{masked}");
            assert!(
                !masked.contains("Kq20") && !masked.contains("20vTr"),
                "{masked}"
            );
        }
    }

    #[test]
    fn a_number_with_a_known_secret_inside_is_not_learnt() {
        let engine = engine();
        let text = "{\"password\": \"48151623\"}\n{\"id\": 994815162342}\n";
        let block = Block {
            data: text.as_bytes().to_vec(),
            core: 0..text.len(),
            offset: 0,
            beginning_of_cut_record: None,
        };
        engine.clean_and_learn(&block, JSON);
        assert!(engine.knows(b"48151623"));
        assert!(!engine.knows(b"994815162342"));
    }

    #[test]
    fn records_after_a_block_are_learnt_but_not_shown() {
        let first = "{\"message\": \"sent Zx81mKq20vTr\"}\n";
        let text = format!("{first}{{\"message\": \"token=Zx81mKq20vTr\"}}\n");
        let masked = learnt_together(&text, 0..first.len(), JSON);
        assert_eq!(masked, "{\"message\": \"sent [TOKEN]\"}\n");
    }

    #[test]
    fn codes_in_a_json_list_are_not_counts() {
        assert_redacted(
            r#"{"passwords": ["a1b2", 4821, 7], "pins": "4821", "x": {"passwords": 12000}}"#,
            r#"{"passwords": ["[PASSWORD]", "[PASSWORD]", 7], "pins": "[PASSWORD]", "x": {"passwords": 12000}}"#,
        );
    }

    #[test]
    fn a_person_is_hidden_in_all_fields_of_a_json_record() {
        assert_redacted(
            r#"{"name": "odoo.x", "partner": {"display_name": "Anna", "phone": "0671234567"}, "city": "Lviv"}"#,
            r#"{"name": "odoo.x", "partner": {"display_name": "[NAME]", "phone": "[PHONE]"}, "city": "[ADDRESS]"}"#,
        );
        let without_contact =
            r#"{"name": "odoo.x", "partner": {"display_name": "Anna"}, "city": "Lviv"}"#;
        assert_redacted(without_contact, without_contact);
    }

    #[test]
    fn numbers_of_a_json_record_are_examined() {
        assert_redacted(
            r#"{"created": 1766419502.4111, "x": 4111111111111111, "y": [5555555555554444], "z": 20}"#,
            r#"{"created": 1766419502.4111, "x": "[CARD]", "y": ["[CARD]"], "z": 20}"#,
        );
    }

    #[test]
    fn names_of_json_fields_are_examined() {
        assert_redacted(
            r#"{"anna@acme.example": 1, "users": {"10.1.2.3": {"x-y": "email=bob@acme.example"}}}"#,
            r#"{"[EMAIL]": 1, "users": {"[IP]": {"x-y": "email=[EMAIL]"}}}"#,
        );
    }

    #[test]
    fn a_name_of_two_words_hides_the_value_in_json() {
        assert_redacted(
            r#"{"API key": "hunter2", "extra": {"api key": "hunter3"}}"#,
            r#"{"API key": "[TOKEN]", "extra": {"api key": "[TOKEN]"}}"#,
        );
    }

    #[test]
    fn an_own_field_is_hidden_after_any_word() {
        let rule = CustomRule::Field(b"key".to_vec(), Kind::Card);
        let settings = Settings {
            rules: vec![rule],
            ..Settings::default()
        };
        let layout = Layout {
            format: Format::Plain,
            prefix: Prefix::None,
        };
        let cleaned = cleaned_with(settings, "service key: hunter", layout);
        assert_eq!(cleaned, "service key: [CARD]");
    }

    #[test]
    fn known_values_are_hidden_in_names_and_numbers_of_json() {
        let mut engine = engine();
        let mut collector = Collector::default();
        collector.add(b"20260987", Kind::Token);
        engine.set_known(collector);
        let record = br#"{"a": 20260987, "b": 202609870, "x 20260987": true}"#;
        let mut output = Vec::new();
        let findings = engine.find(record, JSON);
        engine.write(record, &findings, &(0..record.len()), &mut output);
        let expected = r#"{"a": "[TOKEN]", "b": "[TOKEN]", "x [TOKEN]": true}"#;
        assert_eq!(String::from_utf8(output).unwrap(), expected);
    }

    fn cleaned_with(settings: Settings, record: &str, layout: Layout) -> String {
        let engine = settings.engine(Mode::Redact, &Key::random().unwrap());
        let engine = engine.unwrap();
        let bytes = record.as_bytes();
        let mut output = Vec::new();
        let findings = engine.find(bytes, layout);
        engine.write(bytes, &findings, &(0..bytes.len()), &mut output);
        String::from_utf8(output).unwrap()
    }

    fn with_known_values(record: &str, layout: Layout) -> String {
        let settings = Settings {
            known_values: vec![b"acme".to_vec(), b"acme_prod".to_vec()],
            ..Settings::default()
        };
        cleaned_with(settings, record, layout)
    }

    #[test]
    fn known_values_are_hidden_in_the_header() {
        let record = |database: &str, addon: &str| {
            format!("2026-12-22 16:05:02,100 27 INFO {database} odoo.{addon}.x: started\n")
        };
        let text = Layout {
            format: Format::Text,
            prefix: Prefix::None,
        };
        let masked = with_known_values(&record("acme_prod", "acme"), text);
        assert_eq!(masked, record("[CUSTOM]", "[CUSTOM]"));
        assert_eq!(
            with_known_values(&record("shop", "sale"), text),
            record("shop", "sale")
        );
    }

    #[test]
    fn known_values_are_hidden_in_the_name_of_a_container() {
        let record = |name: &str| {
            let line = |text: &str| format!("{name}-odoo-1  | {text}\n");
            line("2026-12-22 16:05:02,100 27 INFO db x: (b'cookie', b'a=YGWLnrNIVkj1'")
                + &line("  b'qTy6Yj4taA')")
        };
        let layout = Layout {
            format: Format::Text,
            prefix: Prefix::Compose,
        };
        let expected = record("[CUSTOM]")
            .replace("YGWLnrNIVkj1", "[TOKEN]")
            .replace("qTy6Yj4taA", "");
        assert_eq!(with_known_values(&record("acme"), layout), expected);
        assert_eq!(Layout::detect(expected.as_bytes()), layout);
    }

    #[test]
    fn own_patterns_keep_the_header_readable() {
        let clean = |pattern: &str, record: &str, prefix: Prefix| {
            let layout = Layout {
                format: Format::Text,
                prefix,
            };
            let mut settings = Settings::default();
            let kind = settings.names.add("customer").unwrap();
            let pattern = regex::bytes::Regex::new(pattern).unwrap();
            settings.rules = vec![CustomRule::Pattern(pattern, kind)];
            let masked = cleaned_with(settings, record, layout);
            assert_eq!(Layout::detect(masked.as_bytes()), layout, "{masked}");
            masked
        };
        let header = "2026-12-22 16:05:02,100 27 INFO acme_prod acme.sale: contract 654321\n";
        assert_eq!(
            clean(r"acme\S*", header, Prefix::None),
            "2026-12-22 16:05:02,100 27 INFO [CUSTOMER] [CUSTOMER]: contract 654321\n"
        );
        let journal = |host: &str, unit: &str| {
            format!("2026-12-22T16:05:02.123456+02:00 {host} {unit}[27]: ")
        };
        let masked = clean(
            r"\d{6}|web\S*|acme\S*",
            &(journal("web01", "acme") + header),
            Prefix::Journal,
        );
        assert!(
            masked.starts_with(&journal("[CUSTOMER]", "[CUSTOMER]")),
            "{masked}"
        );
        assert!(masked.ends_with("contract [CUSTOMER]\n"));
        let compose = "shop-1  | 2026-12-22T16:05:02.123456789Z ";
        let masked = clean(r"\d{6}", &(compose.to_owned() + header), Prefix::Compose);
        assert!(masked.starts_with(compose), "{masked}");
    }

    #[test]
    fn docker_may_cut_a_record_anywhere() {
        let record = "{\"created\": 1.5, \"levelname\": \"INFO\", \"message\": \"some text\", \
            \"extra\": {\"display_name\": \"\\u0410\\u043d\\t\\\"x\", \"phone\": \"0671234567\"}}\n";
        let line = |text: &str| {
            let text = serde_json::to_string(text).unwrap();
            format!(
                "{{\"log\":{text},\"stream\":\"stderr\",\"time\":\"2026-12-22T16:05:02.1Z\"}}\n"
            )
        };
        let layout = Layout {
            format: Format::Json,
            prefix: Prefix::DockerJson,
        };
        let first_cut = record.find("extra").unwrap();
        for mode in [Mode::Redact, Mode::PaddedLabel, Mode::SameLength] {
            let engine = Settings::default()
                .engine(mode, &Key::random().unwrap())
                .unwrap();
            for cut in first_cut..record.len() - 1 {
                let lines = line(&record[..cut]) + &line(&record[cut..]);
                let findings = engine.find(lines.as_bytes(), layout);
                let mut output = Vec::new();
                engine.write(lines.as_bytes(), &findings, &(0..lines.len()), &mut output);
                let output = String::from_utf8(output).unwrap();
                let texts = output.lines().map(|line| {
                    let line: serde_json::Value = serde_json::from_str(line).unwrap();
                    line["log"].as_str().unwrap().to_owned()
                });
                let joined: String = texts.collect();
                let inner: serde_json::Value = serde_json::from_str(&joined).unwrap();
                assert_ne!(inner["extra"]["phone"], "0671234567", "{cut}: {output}");
                assert_ne!(
                    inner["extra"]["display_name"], "\u{410}\u{43d}\t\"x",
                    "{cut}"
                );
            }
        }
    }

    #[test]
    fn json_inside_docker_json_stays_valid() {
        let wrap = |record: &str| {
            let text = serde_json::to_string(record).unwrap();
            let end = r#","stream":"stderr","time":"2026-12-22T16:05:02.1Z"}"#;
            format!("{{\"log\":{text}{end}\n")
        };
        let record = "{\"created\": 1.5, \"levelname\": \"INFO\", \"password\": 20261234, \
            \"partner\": {\"display_name\": \"\\u0410\\u043d\\t\\\"x\", \"phone\": \"0671234567\"}, \
            \"db_secret\": \"Ab1\\nCd2\\u0410x\"}\n";
        let layout = Layout {
            format: Format::Json,
            prefix: Prefix::DockerJson,
        };
        for mode in [
            Mode::Redact,
            Mode::Label,
            Mode::PaddedLabel,
            Mode::SameLength,
        ] {
            let line = wrap(record);
            let engine = Settings::default()
                .engine(mode, &Key::random().unwrap())
                .unwrap();
            let findings = engine.find(line.as_bytes(), layout);
            let mut output = Vec::new();
            engine.write(line.as_bytes(), &findings, &(0..line.len()), &mut output);
            let outer: serde_json::Value = serde_json::from_slice(&output).unwrap();
            let inner: serde_json::Value =
                serde_json::from_str(outer["log"].as_str().unwrap()).unwrap();
            assert_ne!(inner["password"], 20_261_234, "{inner}");
            assert_ne!(inner["partner"]["display_name"], "\u{410}\u{43d}\t\"x");
            assert_ne!(inner["db_secret"], "Ab1\nCd2\u{410}x");
        }
    }

    #[test]
    fn known_values_are_hidden_in_all_names_of_json() {
        let masked = with_known_values(r#"{"totals": {"acme": 1}}"#, JSON);
        assert_eq!(masked, r#"{"totals": {"[CUSTOM]": 1}}"#);
    }

    #[test]
    fn a_narrow_field_does_not_open_a_secret() {
        let layout = JSON;
        for name in [
            "email",
            "city",
            "code",
            "session_id",
            "phone",
            "address",
            "card_number",
            "iban",
            "display_name",
            "name",
            "cookie",
            "login",
        ] {
            let record = |value: &str| format!(r#"{{"password": {{"{name}": "{value}"}}}}"#);
            assert_eq!(redacted(&record("hunter2"), layout), record("[PASSWORD]"));
        }
        let record = |value: &str| format!(r#"{{"token": ["display_name", "{value}"]}}"#);
        let masked = redacted(&record("Zx81mKq20vTr"), layout);
        assert!(!masked.contains("Zx81"), "{masked}");
    }

    #[test]
    fn secrets_in_lines_cut_by_kubernetes_are_masked() {
        let line = |mark: &str, text: &str| format!("2026-12-22T16:05:02Z stdout {mark} {text}\n");
        for (format, start, end) in [
            (Format::Text, "2026-12-22 16:26:04,108 34 INFO db a.b: ", ""),
            (Format::Json, "{\"message\": \"", "\"}"),
        ] {
            let layout = Layout {
                format,
                prefix: Prefix::Time,
            };
            let record = |first: &str, rest: &str| {
                let first = line("P", &format!("{start}password={first}"));
                first + &line("F", &format!("{rest}{end}"))
            };
            let masked = redacted(&record("hunt", "er2longsecret"), layout);
            assert_eq!(masked, record("[PASSWORD]", ""));
        }
    }

    #[test]
    fn records_that_are_not_read_as_json_are_masked_as_text() {
        let secret = r#"{"password": "hunter2"}"#;
        let deep = format!("{{\"a\": {}{secret}{}}}", "[".repeat(200), "]".repeat(200));
        let broken = r#"{"password": "hunter2""#.to_owned();
        let layout = Layout {
            format: Format::Json,
            prefix: Prefix::None,
        };
        for record in [deep, broken] {
            let bytes = record.as_bytes();
            assert_eq!(json::contents(bytes, |_| None), None);
            let engine = engine();
            let mut output = Vec::new();
            let findings = engine.find(bytes, layout);
            engine.write(bytes, &findings, &(0..bytes.len()), &mut output);
            let expected = record.replace("hunter2", "[PASSWORD]");
            assert_eq!(String::from_utf8(output).unwrap(), expected);
        }
    }

    #[test]
    fn masked_numbers_stay_numbers() {
        for mask in ["9s6", "8.8o+18", "-03", "0123", "0.5", "***", "4-2"] {
            let number = keep_number(mask.as_bytes().to_vec());
            assert_eq!(number.len(), mask.len());
            assert!(serde_json::from_slice::<serde_json::Number>(&number).is_ok());
        }
    }

    #[test]
    fn remains_of_codes_are_not_findings() {
        let merged = |other: Range<usize>| {
            let mut found = vec![finding(10..20)];
            merge(&mut found, vec![finding(other)]);
            found.iter().map(Finding::start).collect::<Vec<usize>>()
        };
        assert_eq!(merged(7..20), [10]);
        assert_eq!(merged(6..20), [6, 10]);
        assert_eq!(merged(30..32), [10, 30]);
    }

    fn chosen_errors(text: &str, core: Range<usize>) -> String {
        chosen_errors_of(text, core, None)
    }

    fn chosen_errors_of(text: &str, core: Range<usize>, beginning: Option<Vec<u8>>) -> String {
        let command = FilterOptions::augment_args(Command::new("olc"));
        let arguments = command.get_matches_from(["olc", "--level", "error"]);
        let options = FilterOptions::from_arg_matches(&arguments).unwrap();
        let mut engine = engine();
        engine.set_filter(Filter::new(&options, None).unwrap());
        let block = Block {
            data: text.as_bytes().to_vec(),
            core,
            offset: 0,
            beginning_of_cut_record: beginning,
        };
        let layout = Layout {
            format: Format::Text,
            prefix: Prefix::None,
        };
        String::from_utf8(engine.clean(&block, layout, |_, _| {})).unwrap()
    }

    #[test]
    fn the_rest_of_a_record_is_chosen_by_its_beginning() {
        let text = "middle\nrest\n";
        for (level, expected) in [("ERROR", "rest\n"), ("INFO", "")] {
            let beginning = format!("2026-12-22 16:05:02,100 27 {level} db odoo.x: Failed\n");
            let chosen = chosen_errors_of(text, 7..text.len(), Some(beginning.into_bytes()));
            assert_eq!(chosen, expected);
        }
    }

    #[test]
    fn text_before_all_records_is_not_chosen() {
        let text = "banner\n2026-12-22 16:05:02,100 27 ERROR db odoo.x: Failed\n";
        assert_eq!(chosen_errors(text, 0..text.len()), &text[7..]);
    }

    #[test]
    fn nested_pieces_are_counted_once() {
        let ranges = [0..10, 2..4, 3..12, 20..22].into_iter();
        let known = joined(ranges);
        assert_eq!(known, [0..12, 20..22]);
        assert_eq!(covered(&known, &(1..21)), 12);
    }
}
