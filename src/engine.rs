//! Cleaning of single records and blocks of records.

use std::ops::Range;

use crate::bytes::Bytes;
use crate::detect::{Detector, Method, Span};
use crate::json;
use crate::kind::Kind;
use crate::known::{Collector, Known};
use crate::mask::{Masker, Mode};
use crate::record::{Format, Header, Records};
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
        }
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
    pub(crate) fn find(&self, record: &[u8], format: Format) -> Vec<Finding> {
        let mut found = Vec::new();
        if format == Format::Json
            && let Some(values) = json::values(record)
        {
            for value in values {
                self.find_in_json(record, &value, &mut found);
            }
            return found;
        }
        let body = match format {
            Format::Text => Header::parse(record).map_or(0, |header| header.body),
            Format::Json | Format::Plain => 0,
        };
        let raw = record.tail(body);
        let view = View::new(raw, body);
        found = self.collect(&view, None, false);
        if let Some(other) = view.without_letter(raw, false) {
            merge(&mut found, self.collect(&other, None, false));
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
        if let Some(other) = view.without_letter(raw, true) {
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
    pub(crate) fn learn(&self, block: &Block, format: Format, collector: &mut Collector) {
        for (_, record) in Records::new(&block.data, format) {
            for finding in self.find(record, format) {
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

    /// Passes every record that belongs to the block and its secrets to `visit`.
    pub(crate) fn visit(
        &self,
        block: &Block,
        format: Format,
        mut visit: impl FnMut(usize, &[Finding]),
    ) {
        for (start, record) in Records::new(&block.data, format) {
            let core = block.core.start.max(start)..block.core.end.min(start + record.len());
            let mut findings = self.find(record, format);
            findings.retain(|finding| core.contains(&(start + finding.start())));
            if !core.is_empty() {
                visit(start, &findings);
            }
        }
    }

    /// Cleans the block; `visit` receives every record that belongs to it and its secrets.
    pub(crate) fn clean(
        &self,
        block: &Block,
        format: Format,
        mut visit: impl FnMut(usize, &[Finding]),
    ) -> Vec<u8> {
        let mut output = Vec::with_capacity(block.core.len() + block.core.len() / 8);
        for (start, record) in Records::new(&block.data, format) {
            let core = block.core.start.max(start)..block.core.end.min(start + record.len());
            if core.start >= core.end {
                continue;
            }
            let mut findings = self.find(record, format);
            let core = core.start - start..core.end - start;
            self.write(record, &findings, &core, &mut output);
            findings.retain(|finding| core.contains(&finding.start()));
            visit(start, &findings);
        }
        output
    }

    /// Cleans a short text, for example a line typed by the user.
    pub(crate) fn clean_text(&self, text: &[u8]) -> (Vec<u8>, Vec<Finding>) {
        let format = Format::detect(text);
        let findings = self.find(text, format);
        let mut output = Vec::new();
        self.write(text, &findings, &(0..text.len()), &mut output);
        (output, findings)
    }
}
