//! Cleaning of single records and blocks of records.

use std::ops::Range;

use crate::bytes::Bytes;
use crate::detect::{Detector, Method, Span};
use crate::filter::Filter;
use crate::json;
use crate::kind::Kind;
use crate::known::{Collector, Known};
use crate::mask::{Masker, Mode};
use crate::prefix::Prefix;
use crate::record::{Format, Header, Layout, Records};
use crate::view::View;

/// A part of the file that is processed at once.
pub(crate) struct Block {
    /// Bytes of the file, possibly with some context around the block itself.
    pub(crate) data: Vec<u8>,
    /// The block itself.
    pub(crate) core: Range<usize>,
    /// Offset of `data` in the file.
    pub(crate) offset: u64,
}

/// A record or its part that belongs to a block.
struct Part<'a> {
    /// Offset of the record in the data of the block.
    start: usize,
    /// The record with its context.
    record: &'a [u8],
    /// The part itself, relative to the record.
    core: Range<usize>,
}

impl<'a> Part<'a> {
    /// Returns `None` if the record is only a context of the block.
    fn new(block: &Block, start: usize, record: &'a [u8]) -> Option<Self> {
        let core = block.core.start.max(start)..block.core.end.min(start + record.len());
        (core.start < core.end).then(|| Self {
            start,
            record,
            core: core.start - start..core.end - start,
        })
    }
}

/// A secret in the raw text.
#[derive(Debug)]
pub(crate) struct Finding {
    /// The secret and the rule that found it; the range belongs to the decoded text.
    pub(crate) span: Span,
    /// Decoded value.
    pub(crate) value: Vec<u8>,
    /// Raw pieces of the value, relative to the record.
    pub(crate) pieces: Vec<Range<usize>>,
    /// The mask has to be put in quotes: the value was a JSON number.
    quoted: bool,
}

impl Finding {
    /// Offset of the first raw byte.
    pub(crate) fn start(&self) -> usize {
        self.pieces.first().map_or(0, |piece| piece.start)
    }

    fn is_from_context(&self) -> bool {
        matches!(
            self.span.rule.method,
            Method::Custom | Method::Place | Method::Field
        )
    }
}

/// Makes a stand-in for a JSON number a valid number.
fn keep_number(mut mask: Vec<u8>) -> Vec<u8> {
    for (index, byte) in mask.iter_mut().enumerate() {
        if *byte == b'*' || (index == 0 && *byte == b'0') {
            *byte = b'1';
        }
    }
    mask
}

/// Adds the findings of another view that the first one has missed.
fn merge(found: &mut Vec<Finding>, others: Vec<Finding>) {
    /// The value in the other view may have the remains of codes: `3D` before it and `=` after.
    const REMAINS: usize = 3;
    let known: Vec<Range<usize>> = found
        .iter()
        .flat_map(|finding| finding.pieces.iter().cloned())
        .collect();
    let missed = |finding: &Finding| {
        let pieces = finding.pieces.iter();
        let uncovered = pieces.map(|piece| piece.len() - covered(&known, piece));
        uncovered.sum::<usize>()
    };
    let before = found.len();
    found.extend(others.into_iter().filter(|finding| {
        let length: usize = finding.pieces.iter().map(Range::len).sum();
        let missed = missed(finding);
        missed == length || missed > REMAINS
    }));
    if found.len() > before {
        found.sort_by_key(Finding::start);
    }
}

/// Counts the bytes of `piece` that lie in the sorted `ranges`.
fn covered(ranges: &[Range<usize>], piece: &Range<usize>) -> usize {
    let first = ranges.partition_point(|range| range.end <= piece.start);
    let near = ranges.iter().skip(first);
    near.take_while(|range| range.start < piece.end)
        .map(|range| range.end.min(piece.end) - range.start.max(piece.start))
        .sum()
}

/// Finds and replaces secrets.
pub(crate) struct Engine {
    detector: Detector,
    masker: Masker,
    known: Option<Known>,
    allowed: Vec<Vec<u8>>,
    disabled: Vec<Kind>,
    filter: Filter,
}

impl Engine {
    /// Creates an engine without a dictionary.
    pub(crate) fn new(
        detector: Detector,
        masker: Masker,
        allowed: Vec<Vec<u8>>,
        disabled: Vec<Kind>,
    ) -> Self {
        Self {
            detector,
            masker,
            known: None,
            allowed,
            disabled,
            filter: Filter::default(),
        }
    }

    /// Sets which records are shown; the secrets are still learnt from all of them.
    pub(crate) fn set_filter(&mut self, filter: Filter) {
        self.filter = filter;
    }

    /// The filter.
    pub(crate) fn filter(&self) -> &Filter {
        &self.filter
    }

    /// Sets the dictionary of the values that are hidden wherever they occur.
    pub(crate) fn set_known(&mut self, collector: Collector) {
        self.known = Some(Known::new(collector));
    }

    /// The masker.
    pub(crate) fn masker(&self) -> &Masker {
        &self.masker
    }

    /// Finds secrets in one record.
    pub(crate) fn find(&self, record: &[u8], layout: Layout) -> Vec<Finding> {
        let start = layout.prefix.length(record);
        if layout.format == Format::Json && layout.prefix == Prefix::DockerJson {
            return self.find_in_docker(record, start);
        }
        let mut found = Vec::new();
        if layout.format == Format::Json
            && let Some(values) = json::values(record.tail(start))
        {
            for value in values {
                self.find_in_json(record, &value.shifted(start), &mut found);
            }
            return found;
        }
        let header = match layout.format {
            Format::Text => Header::parse(record.tail(start)),
            Format::Json | Format::Plain => None,
        };
        let body = start + header.map_or(0, |header| header.body);
        let raw = record.tail(body);
        let view = View::new(raw, body, layout.prefix);
        found = self.collect(&view, None, false);
        if let Some(other) = view.without_letter(raw) {
            merge(&mut found, self.collect(&other, None, false));
        }
        found
    }

    /// Finds secrets in a JSON record that Docker has put inside a string of its own JSON.
    fn find_in_docker(&self, record: &[u8], start: usize) -> Vec<Finding> {
        let view = View::shell(record.tail(start), start, Prefix::DockerJson);
        let layout = Layout {
            format: Format::Json,
            prefix: Prefix::None,
        };
        let mut found = self.find(view.text(), layout);
        for finding in &mut found {
            let pieces = finding.pieces.iter();
            finding.pieces = pieces.flat_map(|piece| view.pieces(piece)).collect();
        }
        found
    }

    fn find_in_json(&self, record: &[u8], value: &json::Value, found: &mut Vec<Finding>) {
        let raw = record.cut(value.range.start, value.range.end);
        let name = record.cut(value.name.start, value.name.end);
        // The logger of the record, not the name of a person.
        let name = Some(name).filter(|&name| name != b"name");
        let is_sensitive = || name.is_some_and(|name| self.detector.is_sensitive(name));
        if !value.is_string && !is_sensitive() {
            return;
        }
        let quoted = !value.is_string;
        let view = View::from_json(raw, value.range.start);
        let mut here = self.collect(&view, name, quoted);
        if let Some(other) = view.without_letter(raw) {
            merge(&mut here, self.collect(&other, name, quoted));
        }
        found.append(&mut here);
    }

    fn collect(&self, view: &View<'_>, name: Option<&[u8]>, quoted: bool) -> Vec<Finding> {
        let mut found = Vec::new();
        let mut spans = self.detector.detect_in(view, name);
        if let Some(known) = &self.known {
            known.extend(view.text(), &mut spans);
        }
        for mut span in spans {
            let value = view.text().cut(span.range.start, span.range.end).to_vec();
            if let Some(kind) = self.known.as_ref().and_then(|known| known.kind(&value)) {
                span.kind = span.kind.min(kind);
            }
            if self.disabled.contains(&span.kind) || self.allowed.contains(&value) {
                continue;
            }
            let pieces = view.pieces(&span.range);
            found.push(Finding {
                span,
                value,
                pieces,
                quoted,
            });
        }
        found
    }

    /// Remembers the secrets of the block that were recognised by their context.
    pub(crate) fn learn(&self, block: &Block, layout: Layout, collector: &mut Collector) {
        for (_, record) in Records::new(&block.data, layout) {
            for finding in self.find(record, layout) {
                if finding.is_from_context() && !finding.span.plain {
                    collector.add(&finding.value, finding.span.kind);
                }
            }
        }
    }

    /// Appends the record to `output` with masks in place of secrets.
    ///
    /// Only the part inside `core` is written.
    pub(crate) fn write(
        &self,
        record: &[u8],
        findings: &[Finding],
        core: &Range<usize>,
        output: &mut Vec<u8>,
    ) {
        let keeps_length = self.masker.mode() == Mode::SameLength;
        let mut done = core.start;
        for (piece, mask) in findings
            .iter()
            .flat_map(|finding| self.masks(record, finding))
        {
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

    /// Number of values in the dictionary.
    pub(crate) fn known_count(&self) -> usize {
        self.known.as_ref().map_or(0, Known::len)
    }

    /// Tells whether the dictionary has no room for new values.
    pub(crate) fn is_full(&self) -> bool {
        self.known.as_ref().is_some_and(Known::is_full)
    }

    /// Returns the masks for all pieces of the value.
    ///
    /// A label takes the place of the first piece, the others disappear.
    fn masks(&self, record: &[u8], finding: &Finding) -> Vec<(Range<usize>, Vec<u8>)> {
        let Span { kind, plain, .. } = finding.span;
        let mut offset = 0;
        let mut masks = Vec::with_capacity(finding.pieces.len());
        for piece in &finding.pieces {
            let raw = record.cut(piece.start, piece.end);
            let mask = match (self.masker.mode(), offset) {
                (Mode::SameLength, _) => {
                    let mask = self.masker.same_length(kind, &finding.value, raw, offset);
                    if finding.quoted {
                        keep_number(mask)
                    } else {
                        mask
                    }
                }
                (_, 0) if finding.quoted => [
                    b"\"",
                    self.masker.mask(kind, &finding.value, plain).as_slice(),
                    b"\"",
                ]
                .concat(),
                (_, 0) => self.masker.mask(kind, &finding.value, plain),
                _ => Vec::new(),
            };
            offset += raw.len();
            masks.push((piece.clone(), mask));
        }
        masks
    }

    /// Passes every chosen record that belongs to the block and its secrets to `visit`.
    pub(crate) fn visit(
        &self,
        block: &Block,
        layout: Layout,
        mut visit: impl FnMut(usize, &[Finding]),
    ) {
        for part in self.parts(block, layout) {
            let mut findings = self.find(part.record, layout);
            if self.filter.has_expression()
                && self.masked(&part, &findings, &mut Vec::new()).is_none()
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
            if self.masked(&part, &findings, &mut output).is_some() {
                findings.retain(|finding| part.core.contains(&finding.start()));
                visit(part.start, &findings);
            }
        }
        output
    }

    /// Cleans the block and remembers its secrets for the text that follows.
    pub(crate) fn clean_and_learn(&mut self, block: &Block, layout: Layout) -> Vec<u8> {
        let mut output = Vec::with_capacity(block.core.len() + block.core.len() / 8);
        for (start, record) in Records::new(&block.data, layout) {
            let Some(part) = Part::new(block, start, record) else {
                continue;
            };
            let mut findings = self.find(record, layout);
            if self.remember(&findings) {
                findings = self.find(record, layout);
            }
            if self.is_chosen(&part, layout) {
                self.masked(&part, &findings, &mut output);
            }
        }
        output
    }

    /// Adds the secrets recognised by context to the dictionary; returns whether any is new.
    fn remember(&mut self, findings: &[Finding]) -> bool {
        let known = self.known.get_or_insert_default();
        let mut is_new = false;
        for finding in findings {
            if finding.is_from_context() && !finding.span.plain {
                is_new |= known.add(&finding.value, finding.span.kind);
            }
        }
        is_new
    }

    /// Iterates over the records that belong to the block and pass the filter by their fields.
    fn parts<'a>(&'a self, block: &'a Block, layout: Layout) -> impl Iterator<Item = Part<'a>> {
        Records::new(&block.data, layout)
            .filter_map(|(start, record)| Part::new(block, start, record))
            .filter(move |part| self.is_chosen(part, layout))
    }

    /// A part of a long record has no fields: it is never lost, unlike a text before all records.
    fn is_chosen(&self, part: &Part<'_>, layout: Layout) -> bool {
        let accepted = self.filter.accepts(part.record, layout);
        accepted.unwrap_or(layout.format != Format::Plain && part.core.start > 0)
    }

    /// Appends the masked record to `output`, or returns `None` if the filter does not want it.
    fn masked(&self, part: &Part<'_>, findings: &[Finding], output: &mut Vec<u8>) -> Option<()> {
        let length = output.len();
        self.write(part.record, findings, &part.core, output);
        let is_wanted = self.filter.finds(output.tail(length));
        if !is_wanted {
            output.truncate(length);
        }
        is_wanted.then_some(())
    }

    /// Cleans a short text, for example a line typed by the user.
    pub(crate) fn clean_text(&self, text: &[u8]) -> (Vec<u8>, Vec<Finding>) {
        let findings = self.find(text, Layout::detect(text));
        let mut output = Vec::new();
        self.write(text, &findings, &(0..text.len()), &mut output);
        (output, findings)
    }
}
