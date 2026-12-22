//! Fragments of text from which the search for secrets starts.

use std::ops::Range;

use aho_corasick::{AhoCorasick, AhoCorasickKind};

use super::keys::STEMS;

/// What a found fragment means.
#[derive(Clone, Copy, Debug)]
pub(super) enum Trigger {
    /// A part of a field name.
    Stem,
    /// A phrase after which Odoo writes a secret.
    Place(Place),
    /// The beginning of a value with a recognisable look.
    Prefix(Prefix),
    /// A value from the `--known-values` file.
    KnownValue,
}

/// Places in the messages of Odoo and its libraries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// A method whose string arguments are passwords.
    PasswordArguments,
    /// A call with a login and a password among the arguments.
    LoginArguments,
    /// `set_param('key', 'value')`.
    Parameter,
    /// `AUTH PLAIN dGVzdA==`.
    SmtpAuth,
    /// `send: 'dGVzdA==\r\n'`, the second step of `AUTH LOGIN`.
    SmtpSend,
    /// `Session rotated: aaaa -> bbbb`.
    SessionRotated,
    /// `inserts device log: aaaa - 10.0.0.1`.
    DeviceLog,
    /// ` S/aaaaaaaa - [`.
    SessionPrefix,
    /// `/sessions/aa/aaaa...`.
    SessionFile,
    /// `email sent for user <login>`.
    ResetEmail,
    /// `Password change for 'login'`.
    PasswordChange,
    /// The next part of the path is a token.
    PathToken,
    /// `hooks.slack.com/services/T/B/token`.
    SlackHook,
    /// `api.telegram.org/bot123:token`.
    TelegramBot,
    /// `Key (login)=(olena) already exists`.
    UniqueKey,
    /// `INSERT INTO table (...) VALUES (...)`.
    SqlInsert,
    /// `(VALUES (...)) AS "__tmp"("id", "name")`.
    SqlBatch,
    /// A part of a letter in base64.
    Base64Body,
}

/// Values that are recognised by their beginning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Prefix {
    /// `eyJ...` of JSON web tokens.
    Jwt,
    /// `Bearer` and `Basic` credentials.
    Scheme,
    /// Keys and tokens of well-known services; the number is the least length of the rest.
    Service(u8),
    /// Hashes of passwords.
    Hash,
    /// Private keys.
    PrivateKey,
}

const PLACES: [(&str, Place); 37] = [
    ("change_password(", Place::PasswordArguments),
    ("set_password(", Place::PasswordArguments),
    ("check_identity(", Place::PasswordArguments),
    ("check_credentials(", Place::PasswordArguments),
    ("authenticate(", Place::LoginArguments),
    ("_login(", Place::LoginArguments),
    ("execute_kw(", Place::LoginArguments),
    ("set_param(", Place::Parameter),
    ("auth plain ", Place::SmtpAuth),
    ("auth login ", Place::SmtpAuth),
    ("auth xoauth2 ", Place::SmtpAuth),
    ("send: '", Place::SmtpSend),
    ("session rotated: ", Place::SessionRotated),
    ("device log: ", Place::DeviceLog),
    ("device log (", Place::DeviceLog),
    (" s/", Place::SessionPrefix),
    ("/sessions/", Place::SessionFile),
    ("email sent for user <", Place::ResetEmail),
    ("email sent for password reset of user <", Place::ResetEmail),
    ("password reset attempt for <", Place::ResetEmail),
    ("password change for '", Place::PasswordChange),
    (") by '", Place::PasswordChange),
    ("/web/hook/", Place::PathToken),
    ("/survey/start/", Place::PathToken),
    ("/survey/print/", Place::PathToken),
    ("/survey/retry/", Place::PathToken),
    ("/survey/begin/", Place::PathToken),
    ("/survey/submit/", Place::PathToken),
    ("/calendar/join/", Place::PathToken),
    ("/webhooks/", Place::PathToken),
    ("hooks.slack.com/services/", Place::SlackHook),
    ("/services/t", Place::SlackHook),
    ("api.telegram.org/bot", Place::TelegramBot),
    ("key (", Place::UniqueKey),
    ("insert into ", Place::SqlInsert),
    ("(values (", Place::SqlBatch),
    ("transfer-encoding: base64", Place::Base64Body),
];

const PREFIXES: [(&str, Prefix); 34] = [
    ("eyj", Prefix::Jwt),
    ("bearer ", Prefix::Scheme),
    ("basic ", Prefix::Scheme),
    ("$pbkdf2", Prefix::Hash),
    ("$argon2", Prefix::Hash),
    ("$2a$", Prefix::Hash),
    ("$2b$", Prefix::Hash),
    ("$2y$", Prefix::Hash),
    ("$6$", Prefix::Hash),
    ("-----begin ", Prefix::PrivateKey),
    ("sk_live_", Prefix::Service(16)),
    ("sk_test_", Prefix::Service(16)),
    ("rk_live_", Prefix::Service(16)),
    ("rk_test_", Prefix::Service(16)),
    ("whsec_", Prefix::Service(16)),
    ("tok_", Prefix::Service(14)),
    ("ghp_", Prefix::Service(30)),
    ("gho_", Prefix::Service(30)),
    ("ghs_", Prefix::Service(30)),
    ("github_pat_", Prefix::Service(30)),
    ("glpat-", Prefix::Service(16)),
    ("xoxb-", Prefix::Service(16)),
    ("xoxp-", Prefix::Service(16)),
    ("xapp-", Prefix::Service(16)),
    ("shpat_", Prefix::Service(16)),
    ("shpss_", Prefix::Service(16)),
    ("sk-ant-", Prefix::Service(16)),
    ("sk-proj-", Prefix::Service(16)),
    ("akia", Prefix::Service(16)),
    ("aiza", Prefix::Service(30)),
    ("ya29.", Prefix::Service(16)),
    ("4/0a", Prefix::Service(16)),
    ("1//0", Prefix::Service(24)),
    ("sg.", Prefix::Service(32)),
];

/// Finds all fragments in one pass.
pub(super) struct Triggers {
    automaton: AhoCorasick,
    meanings: Vec<Trigger>,
}

impl Triggers {
    /// Builds the automaton; returns `None` if there are too many patterns for it.
    pub(super) fn new<'a>(
        names: impl Iterator<Item = &'a [u8]>,
        known_values: &'a [Vec<u8>],
    ) -> Option<Self> {
        let stems = STEMS.iter().map(|stem| (stem.as_bytes(), Trigger::Stem));
        let places = PLACES
            .iter()
            .map(|item| (item.0.as_bytes(), Trigger::Place(item.1)));
        let prefixes = PREFIXES
            .iter()
            .map(|item| (item.0.as_bytes(), Trigger::Prefix(item.1)));
        let known = known_values
            .iter()
            .map(|value| (value.as_slice(), Trigger::KnownValue));
        let names = names.map(|name| (name, Trigger::Stem));
        let (patterns, meanings): (Vec<&[u8]>, Vec<Trigger>) = stems
            .chain(places)
            .chain(prefixes)
            .chain(names)
            .chain(known)
            .unzip();
        let small = patterns.len() < 1000;
        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .kind(small.then_some(AhoCorasickKind::DFA))
            .build(patterns)
            .ok()?;
        Some(Self {
            automaton,
            meanings,
        })
    }

    /// Returns the fragments in the order of their ends.
    pub(super) fn find(&self, text: &[u8]) -> impl Iterator<Item = (Trigger, Range<usize>)> {
        self.automaton
            .find_overlapping_iter(text)
            .filter_map(|found| {
                let trigger = self.meanings.get(found.pattern().as_usize())?;
                Some((*trigger, found.range()))
            })
    }
}
