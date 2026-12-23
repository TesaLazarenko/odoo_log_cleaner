//! Finding secrets in the text of a record.

mod fields;
mod keys;
mod places;
mod shapes;
mod sql;
#[cfg(test)]
mod tests;
mod triggers;
mod values;

use std::ops::Range;

use regex::bytes::Regex;

pub(crate) use fields::login_kind;
pub(crate) use keys::classify;

use crate::bytes::Bytes;
use crate::kind::Kind;
use crate::mask::mask_length;
use crate::view::View;
use keys::Field;
use triggers::{Trigger, Triggers};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Method {
    Custom,
    Place,
    Field,
    Shape,
    Known,
}

impl Method {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Custom => "custom",
            Self::Place => "place",
            Self::Field => "field",
            Self::Shape => "shape",
            Self::Known => "known",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Rule {
    pub(crate) method: Method,
    pub(crate) name: &'static str,
}

impl Rule {
    pub(crate) const fn new(method: Method, name: &'static str) -> Self {
        Self { method, name }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) range: Range<usize>,
    pub(crate) kind: Kind,
    pub(crate) rule: Rule,
    pub(crate) is_unlabelled: bool,
}

struct Page<'a> {
    view: &'a View<'a>,
    text: &'a [u8],
    spans: Vec<Span>,
    spans_if_person: Vec<Span>,
    mentions_person: bool,
}

impl Page<'_> {
    fn add(&mut self, range: Range<usize>, kind: Kind, rule: Rule) {
        self.push(Span {
            range,
            kind,
            rule,
            is_unlabelled: false,
        });
    }

    fn push(&mut self, span: Span) {
        let found = self.slice(&span.range);
        if !found.is_empty() && mask_length(found) != Some(found.len()) {
            self.spans.push(span);
        }
    }

    fn slice(&self, range: &Range<usize>) -> &[u8] {
        self.text.cut(range.start, range.end)
    }
}

#[derive(Debug)]
pub(crate) enum CustomRule {
    Field(Vec<u8>, Kind),
    Pattern(Regex, Kind),
}

pub(crate) struct Detector {
    triggers: Triggers,
    custom: Vec<CustomRule>,
}

impl Detector {
    pub(crate) fn new(custom: Vec<CustomRule>, known_values: &[Vec<u8>]) -> Option<Self> {
        let names = custom.iter().filter_map(|rule| match rule {
            CustomRule::Field(name, _) => Some(name.as_slice()),
            CustomRule::Pattern(..) => None,
        });
        let triggers = Triggers::new(names, known_values)?;
        Some(Self { triggers, custom })
    }

    pub(crate) fn is_sensitive(&self, name: &[u8]) -> bool {
        self.field(name).is_some()
    }

    /// Finds secrets in a text or in the value of a JSON field with a known name.
    ///
    /// The result is sorted and has no overlaps.
    pub(crate) fn detect_in(&self, view: &View<'_>, name: Option<&[u8]>) -> Vec<Span> {
        let mut page = Page {
            view,
            text: view.text(),
            spans: Vec::new(),
            spans_if_person: Vec::new(),
            mentions_person: false,
        };
        if let Some(field) = name.and_then(|name| self.field(name)) {
            fields::whole(&mut page, field);
        } else if name == Some(b"ident") {
            places::session_ident(&mut page);
        }
        self.run_triggers(&mut page);
        shapes::scan(&mut page);
        self.run_patterns(&mut page);
        if page.mentions_person {
            page.spans.append(&mut page.spans_if_person);
        }
        join_overlapping(page.spans)
    }

    fn field(&self, name: &[u8]) -> Option<Field> {
        let custom = self.custom.iter().find_map(|rule| match rule {
            CustomRule::Field(known, kind) if known.eq_ignore_ascii_case(name) => Some(*kind),
            _ => None,
        });
        custom.map(Field::Custom).or_else(|| classify(name))
    }

    fn run_triggers(&self, page: &mut Page<'_>) {
        let mut names_read_until = 0;
        for (trigger, range) in self.triggers.find(page.text) {
            match trigger {
                Trigger::Stem => {
                    if range.end > names_read_until {
                        names_read_until = self.run_stem(page, &range);
                    }
                }
                Trigger::Place(place) => places::run(page, place, &range),
                Trigger::Prefix(prefix) => shapes::prefixed(page, prefix, &range),
                Trigger::KnownValue => {
                    let (start, end) = (range.start, range.end);
                    let whole = !crate::bytes::is_word(page.text.at(end))
                        && crate::bytes::starts_word(page.text, start);
                    if whole {
                        page.add(
                            range,
                            Kind::KNOWN_VALUE,
                            Rule::new(Method::Custom, "known-values"),
                        );
                    }
                }
            }
        }
    }

    fn run_stem(&self, page: &mut Page<'_>, stem: &Range<usize>) -> usize {
        let name = fields::name_around(page.text, stem);
        if let Some(end) = end_of_mask_around(page.text, &name) {
            return end;
        }
        if let Some((link, value)) = values::link(page.text, &name)
            && let Some(field) = self.field(page.slice(&name))
        {
            let before = page.spans.len();
            fields::read(page, field, &name, link, value);
            let hidden = page.spans.get(before..).unwrap_or_default();
            let hidden_until = hidden.iter().map(|span| span.range.end).max();
            return hidden_until.unwrap_or(0).max(name.end);
        }
        name.end
    }

    fn run_patterns(&self, page: &mut Page<'_>) {
        for rule in &self.custom {
            let CustomRule::Pattern(pattern, kind) = rule else {
                continue;
            };
            for found in pattern.captures_iter(page.text) {
                if let Some(secret) = found.get(1).or_else(|| found.get(0)) {
                    page.add(secret.range(), *kind, Rule::new(Method::Custom, "pattern"));
                }
            }
        }
    }
}

fn end_of_mask_around(text: &[u8], name: &Range<usize>) -> Option<usize> {
    let open = name.start.checked_sub(1)?;
    Some(open + mask_length(text.tail(open))?)
}

/// Joins the spans that overlap; the more reliable rule names the joined span.
fn join_overlapping(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by_key(|span| (span.range.start, span.rule.method, span.kind));
    let mut result: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        match result.last_mut() {
            Some(last) if span.range.start < last.range.end => {
                let end = last.range.end.max(span.range.end);
                let start = last.range.start;
                if (span.rule.method, span.kind) < (last.rule.method, last.kind) {
                    *last = span;
                }
                last.range = start..end;
            }
            _ => result.push(span),
        }
    }
    result
}
