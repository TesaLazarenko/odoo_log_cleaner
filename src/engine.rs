//! Cleaning of single records and blocks of records.

use std::ops::Range;

use crate::bytes::Bytes;
use crate::detect::{Detector, Method, Span};
use crate::entry::Entry;
use crate::filter::Filter;
use crate::json;
use crate::kind::Kind;
use crate::known::{Collector, Known};
use crate::mask::{Masker, Mode};
use crate::prefix::Prefix;
use crate::record::{Format, Header, Layout, Records};
use crate::view::View;

pub(crate) struct Block {
    pub(crate) data: Vec<u8>,
    pub(crate) core: Range<usize>,
    pub(crate) offset: u64,
}

struct Part<'a> {
    start: usize,
    record: &'a [u8],
    core: Range<usize>,
}

impl Part<'_> {
    fn continues_a_record(&self) -> bool {
        self.core.start > 0
    }
}

impl<'a> Part<'a> {
    fn new(block: &Block, start: usize, record: &'a [u8]) -> Option<Self> {
        let core = block.core.start.max(start)..block.core.end.min(start + record.len());
        (core.start < core.end).then(|| Self {
            start,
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
    needs_quotes: bool,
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

fn keep_number(mut mask: Vec<u8>) -> Vec<u8> {
    for (index, byte) in mask.iter_mut().enumerate() {
        if *byte == b'*' || (index == 0 && *byte == b'0') {
            *byte = b'1';
        }
    }
    mask
}

/// Adds the findings of the other view, except those that differ only by the remains of codes
/// such as `3D`.
fn merge(found: &mut Vec<Finding>, others: Vec<Finding>) {
    const LONGEST_CODE_REMAINS: usize = 3;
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
        missed == length || missed > LONGEST_CODE_REMAINS
    }));
    if found.len() > before {
        found.sort_by_key(Finding::start);
    }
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
    known: Known,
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
            known: Known::default(),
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
        self.known = Known::new(collector);
    }

    pub(crate) fn masker(&self) -> &Masker {
        &self.masker
    }

    pub(crate) fn find(&self, record: &[u8], layout: Layout) -> Vec<Finding> {
        let start = layout.prefix.length(record);
        if layout.format == Format::Json && layout.prefix == Prefix::DockerJson {
            return self.find_in_docker(record, start);
        }
        if layout.format == Format::Json
            && let Some(values) = json::values(record.tail(start), |name| {
                is_not_logger(&name) && self.detector.is_sensitive(name)
            })
        {
            let find = |value: &json::Value| self.find_in_json(record, &value.shifted(start));
            return values.iter().flat_map(find).collect();
        }
        let header = match layout.format {
            Format::Text => Header::parse(record.tail(start)),
            Format::Json | Format::Plain => None,
        };
        let message = start + header.map_or(0, |header| header.message_start);
        let view = View::new(record.tail(message), message, layout.prefix);
        self.find_in_view(&view, None, false)
    }

    fn find_in_docker(&self, record: &[u8], start: usize) -> Vec<Finding> {
        let view = View::without_prefixes(record.tail(start), start, Prefix::DockerJson);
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

    fn find_in_json(&self, record: &[u8], value: &json::Value) -> Vec<Finding> {
        if !value.is_quoted && value.secret_name.is_none() {
            return Vec::new();
        }
        let name = value.secret_name.as_ref().or(value.header.as_ref());
        let name = name.unwrap_or(&value.name);
        let name = Some(record.cut(name.start, name.end)).filter(is_not_logger);
        let raw = record.cut(value.content.start, value.content.end);
        let view = View::from_json(raw, value.content.start);
        self.find_in_view(&view, name, !value.is_quoted)
    }

    fn find_in_view(
        &self,
        view: &View<'_>,
        name: Option<&[u8]>,
        needs_quotes: bool,
    ) -> Vec<Finding> {
        let mut found = self.collect(view, name, needs_quotes);
        if let Some(other) = view.without_quoted_printable() {
            merge(&mut found, self.collect(&other, name, needs_quotes));
        }
        found
    }

    fn collect(&self, view: &View<'_>, name: Option<&[u8]>, needs_quotes: bool) -> Vec<Finding> {
        let mut found = Vec::new();
        let mut spans = self.detector.detect_in(view, name);
        self.known.extend(view.text(), &mut spans);
        for mut span in spans {
            let value = view.text().cut(span.range.start, span.range.end).to_vec();
            if let Some(kind) = self.known.kind(&value) {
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
                needs_quotes,
            });
        }
        found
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

    pub(crate) fn known_count(&self) -> usize {
        self.known.len()
    }

    pub(crate) fn is_dictionary_full(&self) -> bool {
        self.known.is_full()
    }

    /// Returns a mask for every piece; a label takes the place of the first one, the others
    /// disappear.
    fn masks(&self, record: &[u8], finding: &Finding) -> Vec<(Range<usize>, Vec<u8>)> {
        let Span {
            kind,
            is_unlabelled,
            ..
        } = finding.span;
        let mut offset = 0;
        let mut masks = Vec::with_capacity(finding.pieces.len());
        for piece in &finding.pieces {
            let raw = record.cut(piece.start, piece.end);
            let mask = match (self.masker.mode(), offset) {
                (Mode::SameLength, _) => {
                    let mask = self.masker.same_length(kind, &finding.value, raw, offset);
                    if finding.needs_quotes {
                        keep_number(mask)
                    } else {
                        mask
                    }
                }
                (_, 0) if finding.needs_quotes => [
                    b"\"",
                    self.masker
                        .mask(kind, &finding.value, is_unlabelled)
                        .as_slice(),
                    b"\"",
                ]
                .concat(),
                (_, 0) => self.masker.mask(kind, &finding.value, is_unlabelled),
                _ => Vec::new(),
            };
            offset += raw.len();
            masks.push((piece.clone(), mask));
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
                self.write_if_wanted(&part, &findings, &mut output);
            }
        }
        output
    }

    fn remember(&mut self, findings: &[Finding]) -> bool {
        let mut is_new = false;
        for finding in findings {
            if finding.is_worth_learning() {
                is_new |= self.known.add(&finding.value, finding.span.kind);
            }
        }
        is_new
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
            None => layout.format != Format::Plain && part.continues_a_record(),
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

fn is_not_logger(name: &&[u8]) -> bool {
    *name != b"name"
}

#[cfg(test)]
mod tests {
    use clap::{Args, Command, FromArgMatches};

    use super::*;
    use crate::config::Settings;
    use crate::detect::Rule;
    use crate::filter::FilterOptions;
    use crate::mask::Key;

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
            needs_quotes: false,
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
            assert_eq!(json::values(bytes, |_| false), None);
            let engine = engine();
            let mut output = Vec::new();
            let findings = engine.find(bytes, layout);
            engine.write(bytes, &findings, &(0..bytes.len()), &mut output);
            let expected = record.replace("hunter2", "[PASSWORD]");
            assert_eq!(String::from_utf8(output).unwrap(), expected);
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
        let command = FilterOptions::augment_args(Command::new("olc"));
        let arguments = command.get_matches_from(["olc", "--level", "error"]);
        let options = FilterOptions::from_arg_matches(&arguments).unwrap();
        let mut engine = engine();
        engine.set_filter(Filter::new(&options, None).unwrap());
        let block = Block {
            data: text.as_bytes().to_vec(),
            core,
            offset: 0,
        };
        let layout = Layout {
            format: Format::Text,
            prefix: Prefix::None,
        };
        String::from_utf8(engine.clean(&block, layout, |_, _| {})).unwrap()
    }

    #[test]
    fn the_rest_of_a_long_record_is_not_lost() {
        let text = "beginning\nrest\n";
        assert_eq!(chosen_errors(text, 10..text.len()), "rest\n");
    }

    #[test]
    fn text_before_all_records_is_not_chosen() {
        let text = "banner\n2026-12-22 16:05:02,100 27 ERROR db odoo.x: Failed\n";
        assert_eq!(chosen_errors(text, 0..text.len()), &text[7..]);
    }
}
