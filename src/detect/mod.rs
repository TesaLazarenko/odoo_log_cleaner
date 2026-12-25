//! Finding secrets in the text of a record.

mod fields;
mod keys;
mod links;
mod places;
mod random;
mod runs;
mod shapes;
mod sql;
#[cfg(test)]
mod tests;
mod triggers;
mod values;

use std::ops::Range;

use regex::bytes::Regex;

pub(crate) use fields::{SHORTEST_PIN, login_kind};
pub(crate) use keys::{Secrecy, classify};
pub(crate) use values::is_placeholder;

use crate::bytes::{Bytes, is_blank, is_quote, is_token, is_word, starts_word};
use crate::masking::kind::Kind;
use crate::masking::mask::mask_length;
use crate::masking::view::View;
use keys::{Field, classify_title};
use runs::{Run, Runs};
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

impl Span {
    /// Tells whether the value only looks random, so that every other rule knows it better.
    pub(crate) fn is_guess(&self) -> bool {
        self.rule == random::RULE
    }
}

pub(crate) struct Detection {
    /// Sorted and without overlaps.
    pub(crate) spans: Vec<Span>,
    pub(crate) mentions_person: bool,
    pub(crate) may_describe_person: bool,
}

/// What is known about a value besides the value itself.
#[derive(Clone, Copy, Default)]
pub(crate) struct Surroundings<'a> {
    pub(crate) name: Option<&'a [u8]>,
    pub(crate) may_be_count: bool,
    pub(crate) is_in_credentials: bool,
    pub(crate) is_near_person: bool,
}

struct Page<'a> {
    view: &'a View<'a>,
    text: &'a [u8],
    spans: Vec<Span>,
    spans_if_person: Vec<Span>,
    mentions_person: bool,
    runs: Runs,
    disabled: &'a [Kind],
}

impl<'a> Page<'a> {
    fn new(view: &'a View<'a>, disabled: &'a [Kind]) -> Self {
        Self {
            view,
            text: view.text(),
            spans: Vec::new(),
            spans_if_person: Vec::new(),
            mentions_person: false,
            runs: Runs::default(),
            disabled,
        }
    }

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
        let is_mask = mask_length(found) == Some(found.len());
        if !(found.is_empty() || is_mask || self.disabled.contains(&span.kind)) {
            self.spans.push(span);
        }
    }

    /// Returns the end of the long value at `start`; `find` looks for it if it is not known yet.
    fn end_of_run(&mut self, run: Run, start: usize, find: impl FnOnce() -> usize) -> usize {
        self.runs.end(run, start).unwrap_or_else(|| {
            let end = find();
            self.runs.remember(run, start..end);
            end
        })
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
    disabled: Vec<Kind>,
    has_own_values: bool,
}

impl Detector {
    pub(crate) fn new(
        custom: Vec<CustomRule>,
        known_values: &[Vec<u8>],
        disabled: Vec<Kind>,
    ) -> Option<Self> {
        let names = custom.iter().filter_map(|rule| match rule {
            CustomRule::Field(name, _) => Some(name.as_slice()),
            CustomRule::Pattern(..) => None,
        });
        let triggers = Triggers::new(names, known_values)?;
        let is_pattern = |rule: &CustomRule| matches!(rule, CustomRule::Pattern(..));
        let has_own_values = !known_values.is_empty() || custom.iter().any(is_pattern);
        Some(Self {
            triggers,
            custom,
            disabled,
            has_own_values,
        })
    }

    /// Tells whether there are values or patterns that the user wants to hide everywhere.
    pub(crate) fn has_own_values(&self) -> bool {
        self.has_own_values
    }

    /// Finds only the values and the patterns of the user.
    pub(crate) fn detect_own_values(&self, view: &View<'_>) -> Vec<Span> {
        let mut page = Page::new(view, &self.disabled);
        for (trigger, range) in self.triggers.find(page.text) {
            if matches!(trigger, Trigger::KnownValue) {
                known_value(&mut page, range);
            }
        }
        self.run_patterns(&mut page);
        join_overlapping(page.spans)
    }

    /// Tells whether a number alone, without the name of its field, may be a secret.
    pub(crate) fn may_be_secret_number(&self, text: &[u8]) -> bool {
        const SHORTEST: usize = 8;
        let is_long_enough = text.len() >= SHORTEST || self.has_own_values;
        is_long_enough && text.iter().all(u8::is_ascii_digit)
    }

    pub(crate) fn is_contact(&self, name: &[u8]) -> bool {
        self.field(name).is_some_and(Field::is_contact)
    }

    pub(crate) fn secrecy(&self, name: &[u8]) -> Option<Secrecy> {
        self.field_of_title(name).map(Field::secrecy)
    }

    /// Finds secrets in a text or in the value of a JSON field with a known name.
    ///
    /// Names and addresses count if a contact is mentioned here or `is_near_person` is true.
    pub(crate) fn detect_in(&self, view: &View<'_>, around: &Surroundings<'_>) -> Detection {
        let mut page = Page::new(view, &self.disabled);
        if let Some(field) = around.name.and_then(|name| self.field_of_title(name)) {
            fields::whole(&mut page, field, around);
        } else if around.name == Some(b"ident") {
            places::session_ident(&mut page);
        }
        self.run_triggers(&mut page);
        shapes::scan(&mut page, around.name);
        self.run_patterns(&mut page);
        let may_describe_person = !page.spans_if_person.is_empty();
        if page.mentions_person || around.is_near_person {
            page.spans.append(&mut page.spans_if_person);
        }
        Detection {
            spans: join_overlapping(page.spans),
            mentions_person: page.mentions_person,
            may_describe_person,
        }
    }

    fn field(&self, name: &[u8]) -> Option<Field> {
        let custom = self.custom.iter().find_map(|rule| match rule {
            CustomRule::Field(known, kind) if known.eq_ignore_ascii_case(name) => Some(*kind),
            _ => None,
        });
        custom.map(Field::Custom).or_else(|| classify(name))
    }

    fn field_of_title(&self, title: &[u8]) -> Option<Field> {
        self.field(title).or_else(|| classify_title(title))
    }

    fn run_triggers(&self, page: &mut Page<'_>) {
        let mut read = ReadNames::default();
        for (trigger, range) in self.triggers.find(page.text) {
            match trigger {
                Trigger::Stem => {
                    if !read.covers(page, &range) {
                        self.run_stem(page, &range, &mut read);
                    }
                }
                Trigger::Place(place) => places::run(page, place, &range),
                Trigger::Prefix(prefix) => shapes::prefixed(page, prefix, &range),
                Trigger::KnownValue => known_value(page, range),
            }
        }
    }

    fn run_stem(&self, page: &mut Page<'_>, stem: &Range<usize>, read: &mut ReadNames) {
        let name = fields::name_around(page.text, stem);
        let title = fields::title_around(page.text, &name)
            .filter(|_| self.field(page.slice(&name)).is_none());
        let name = title.unwrap_or(name);
        if let Some(end) = end_of_mask_around(page.text, &name) {
            read.until = end;
            return;
        }
        read.until = name.end;
        if let Some((link, value)) = links::link(page.text, &name)
            && let Some(field) = self.field_of_title(page.slice(&name))
        {
            let before = page.spans.len();
            fields::read(page, field, &name, link, value);
            read.add_hidden(page, before);
        }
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

/// The part of a text where the names of fields are already read.
#[derive(Default)]
struct ReadNames {
    until: usize,
    /// The hidden values of the last field, as places in the list of spans.
    hidden: Range<usize>,
}

impl ReadNames {
    /// Tells whether the stem is in a name that was read or in a hidden value.
    fn covers(&mut self, page: &Page<'_>, stem: &Range<usize>) -> bool {
        if stem.end <= self.until {
            return true;
        }
        while let Some(span) = page
            .spans
            .get(self.hidden.clone())
            .and_then(<[Span]>::first)
        {
            if span.range.end >= stem.end {
                return span.range.start <= stem.start
                    && !is_last_name(page.text, stem.end, &span.range);
            }
            self.hidden.start += 1;
        }
        false
    }

    /// Remembers the spans from the place `first` unless the last field ends later.
    fn add_hidden(&mut self, page: &Page<'_>, first: usize) {
        let end = |places: Range<usize>| {
            let last = page.spans.get(places).and_then(<[Span]>::last);
            last.map_or(0, |span| span.range.end)
        };
        let found = first..page.spans.len();
        if end(found.clone()) > end(self.hidden.clone()) {
            self.hidden = found;
        }
    }
}

/// Recognises `Login` at the end of the value in `Wrong password: Login: bob`.
fn is_last_name(text: &[u8], stem_end: usize, value: &Range<usize>) -> bool {
    const LONGEST: usize = 64;
    let next = text.at(value.end);
    let is_whole_string = is_quote(next)
        && text.before(value.start) == next
        && fields::ends_value(text.at(value.end + 1));
    let rest = text.cut(stem_end, value.end);
    let is_sign = |byte: u8| matches!(byte, b'=' | b':');
    let is_followed_by_sign = is_sign(text.at(text.skip(value.end, is_blank)));
    let name = match rest.split_last() {
        Some((&sign, name)) if is_sign(sign) => name,
        _ if is_followed_by_sign => rest,
        _ => return false,
    };
    !is_whole_string && name.len() < LONGEST && name.iter().all(|&byte| is_token(byte))
}

fn known_value(page: &mut Page<'_>, range: Range<usize>) {
    let is_whole = starts_word(page.text, range.start) && !is_word(page.text.at(range.end));
    if is_whole {
        let rule = Rule::new(Method::Custom, "known-values");
        page.add(range, Kind::KNOWN_VALUE, rule);
    }
}

fn end_of_mask_around(text: &[u8], name: &Range<usize>) -> Option<usize> {
    let open = name.start.checked_sub(1)?;
    Some(open + mask_length(text.tail(open))?)
}

/// Joins the spans that overlap; the more reliable rule names the joined span.
pub(crate) fn join_overlapping(mut spans: Vec<Span>) -> Vec<Span> {
    let doubt = |span: &Span| (span.is_guess(), span.rule.method, span.kind);
    spans.sort_by_key(|span| (span.range.start, doubt(span)));
    let mut result: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        match result.last_mut() {
            Some(last) if span.range.start < last.range.end => {
                let end = last.range.end.max(span.range.end);
                let start = last.range.start;
                if doubt(&span) < doubt(last) {
                    *last = span;
                }
                last.range = start..end;
            }
            _ => result.push(span),
        }
    }
    result
}
