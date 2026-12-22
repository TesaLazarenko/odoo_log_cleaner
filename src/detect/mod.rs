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

pub(crate) use keys::classify;
pub(crate) use shapes::is_email;

use crate::bytes::Bytes;
use crate::kind::Kind;
use crate::view::View;
use keys::Field;
use triggers::{Trigger, Triggers};

/// How a secret was found. The order is the priority of overlapping findings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Method {
    /// By a rule from the settings.
    Custom,
    /// By its place in a message of Odoo.
    Place,
    /// By the name of the field.
    Field,
    /// By the look of the value.
    Shape,
    /// The same value was found elsewhere.
    Known,
}

impl Method {
    /// Name for reports.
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

/// The rule that found a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Rule {
    /// The way of searching.
    pub(crate) method: Method,
    /// Name of the rule.
    pub(crate) name: &'static str,
}

impl Rule {
    /// Creates a rule.
    pub(crate) const fn new(method: Method, name: &'static str) -> Self {
        Self { method, name }
    }
}

/// A secret in the decoded text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    /// Its place in the text of the view.
    pub(crate) range: Range<usize>,
    /// What it is.
    pub(crate) kind: Kind,
    /// Why it was found.
    pub(crate) rule: Rule,
    /// The mask must not carry a label.
    pub(crate) plain: bool,
}

/// The text under examination and the secrets found in it so far.
struct Page<'a> {
    view: &'a View<'a>,
    text: &'a [u8],
    spans: Vec<Span>,
    /// Values that are secret only if the record describes a person.
    weak: Vec<Span>,
    /// The record has a field with an email, a phone or a login.
    person: bool,
}

impl Page<'_> {
    fn add(&mut self, range: Range<usize>, kind: Kind, rule: Rule) {
        self.push(Span {
            range,
            kind,
            rule,
            plain: false,
        });
    }

    /// Records the secret unless it is empty or is already a mask.
    fn push(&mut self, span: Span) {
        let found = self.slice(&span.range);
        if !found.is_empty() && values::mask_length(found) != Some(found.len()) {
            self.spans.push(span);
        }
    }

    fn slice(&self, range: &Range<usize>) -> &[u8] {
        self.text.cut(range.start, range.end)
    }
}

/// A rule from the settings.
#[derive(Debug)]
pub(crate) enum CustomRule {
    /// A field with this name.
    Field(Vec<u8>, Kind),
    /// A value that matches the expression; the first group, if any, is the secret itself.
    Pattern(Regex, Kind),
}

/// Searches texts for secrets.
pub(crate) struct Detector {
    triggers: Triggers,
    custom: Vec<CustomRule>,
}

impl Detector {
    /// Prepares the built-in rules together with the rules from the settings.
    pub(crate) fn new(custom: Vec<CustomRule>, known_values: &[Vec<u8>]) -> Option<Self> {
        let names = custom.iter().filter_map(|rule| match rule {
            CustomRule::Field(name, _) => Some(name.as_slice()),
            CustomRule::Pattern(..) => None,
        });
        let triggers = Triggers::new(names, known_values)?;
        Some(Self { triggers, custom })
    }

    /// Tells whether the value of a JSON field with this name is a secret by itself.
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
            weak: Vec::new(),
            person: false,
        };
        if let Some(field) = name.and_then(|name| self.field(name)) {
            fields::whole(&mut page, field);
        } else if name == Some(b"ident") {
            places::session_ident(&mut page);
        }
        self.run_triggers(&mut page);
        shapes::scan(&mut page);
        self.run_patterns(&mut page);
        if page.person {
            let weak = std::mem::take(&mut page.weak);
            page.spans.extend(weak);
        }
        resolve(page.spans)
    }

    /// Tells what a field with this name holds, with regard to the settings.
    fn field(&self, name: &[u8]) -> Option<Field> {
        let custom = self.custom.iter().find_map(|rule| match rule {
            CustomRule::Field(known, kind) if known.eq_ignore_ascii_case(name) => Some(*kind),
            _ => None,
        });
        custom.map(Field::Custom).or_else(|| classify(name))
    }

    fn run_triggers(&self, page: &mut Page<'_>) {
        let mut done = 0;
        for (trigger, range) in self.triggers.find(page.text) {
            match trigger {
                Trigger::Stem => {
                    if range.end > done {
                        done = self.run_stem(page, &range);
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
                            Kind::KNOWN,
                            Rule::new(Method::Custom, "known-values"),
                        );
                    }
                }
            }
        }
    }

    /// Examines the field name around a stem; returns the end of the name or of its value.
    fn run_stem(&self, page: &mut Page<'_>, stem: &Range<usize>) -> usize {
        let name = fields::name_around(page.text, stem);
        // `[TOKEN:9c1f03ab72de]` is our own mask, not a field named `TOKEN`.
        if let Some(length) = values::mask_length(page.text.tail(name.start.saturating_sub(1))) {
            return name.start - 1 + length;
        }
        if let Some((link, value)) = values::link(page.text, &name)
            && let Some(field) = self.field(page.slice(&name))
        {
            let before = page.spans.len();
            fields::read(page, field, &name, link, value);
            // Names inside a value that is already hidden are of no interest.
            let found = page.spans.get(before..).unwrap_or_default();
            let ends = found.iter().map(|span| span.range.end);
            return ends.max().unwrap_or(0).max(name.end);
        }
        name.end
    }

    fn run_patterns(&self, page: &mut Page<'_>) {
        for rule in &self.custom {
            let CustomRule::Pattern(pattern, kind) = rule else {
                continue;
            };
            for found in pattern.captures_iter(page.text) {
                if let Some(group) = found.get(1).or_else(|| found.get(0)) {
                    page.add(group.range(), *kind, Rule::new(Method::Custom, "pattern"));
                }
            }
        }
    }
}

/// Sorts the spans and joins the overlapping ones; the more reliable rule names the result.
fn resolve(mut spans: Vec<Span>) -> Vec<Span> {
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
