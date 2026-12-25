//! Fragments of text from which the search for secrets starts.

use std::ops::Range;

use aho_corasick::{AhoCorasick, AhoCorasickKind};

use super::keys::STEMS;

#[derive(Clone, Copy, Debug)]
pub(super) enum Trigger {
    Stem,
    Place(Place),
    Prefix(SecretPrefix),
    KnownValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    PasswordArguments,
    LoginArguments,
    SetParam,
    SmtpAuth,
    SmtpSend,
    SessionRotated,
    DeviceLog,
    AccessLogSession,
    SessionFile,
    ResetEmail,
    PasswordChange,
    PathToken,
    SlackHook,
    TelegramBot,
    TelegramToken,
    SignedLink,
    IdentifiedBy,
    UniqueKey,
    FailingRow,
    SqlInsert,
    SqlBatch,
    Base64Body,
    Curl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SecretPrefix {
    Jwt,
    AuthScheme,
    Service {
        least_rest: u8,
    },
    /// Has letters and digits without signs after a short beginning in the exact case.
    Random {
        beginning: &'static [u8],
        least_run: u8,
    },
    Hash {
        least_length: u8,
        has_colons: bool,
    },
    PrivateKey,
}

const fn hash(least_length: u8) -> SecretPrefix {
    SecretPrefix::Hash {
        least_length,
        has_colons: false,
    }
}

const fn hash_with_colons(least_length: u8) -> SecretPrefix {
    SecretPrefix::Hash {
        least_length,
        has_colons: true,
    }
}

const fn service(least_rest: u8) -> SecretPrefix {
    SecretPrefix::Service { least_rest }
}

const fn random(beginning: &'static [u8], least_run: u8) -> SecretPrefix {
    SecretPrefix::Random {
        beginning,
        least_run,
    }
}

const PLACES: [(&str, Place); 45] = [
    ("change_password(", Place::PasswordArguments),
    ("set_password(", Place::PasswordArguments),
    ("check_identity(", Place::PasswordArguments),
    ("check_credentials(", Place::PasswordArguments),
    ("authenticate(", Place::LoginArguments),
    ("_login(", Place::LoginArguments),
    ("execute_kw(", Place::LoginArguments),
    ("set_param(", Place::SetParam),
    ("auth plain ", Place::SmtpAuth),
    ("auth login ", Place::SmtpAuth),
    ("auth xoauth2 ", Place::SmtpAuth),
    ("send: '", Place::SmtpSend),
    ("session rotated: ", Place::SessionRotated),
    ("device log: ", Place::DeviceLog),
    ("device log (", Place::DeviceLog),
    (" s/", Place::AccessLogSession),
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
    ("/webhook/", Place::PathToken),
    ("/webhooks/", Place::PathToken),
    ("hooks.slack.com/services/", Place::SlackHook),
    ("/services/t", Place::SlackHook),
    ("api.telegram.org/bot", Place::TelegramBot),
    (":aa", Place::TelegramToken),
    ("?sig=", Place::SignedLink),
    ("&sig=", Place::SignedLink),
    ("&amp;sig=", Place::SignedLink),
    ("identified by ", Place::IdentifiedBy),
    ("key (", Place::UniqueKey),
    ("failing row contains (", Place::FailingRow),
    ("insert into ", Place::SqlInsert),
    ("(values (", Place::SqlBatch),
    ("transfer-encoding: base64", Place::Base64Body),
    ("curl", Place::Curl),
];

const PREFIXES: [(&str, SecretPrefix); 71] = [
    ("eyj", SecretPrefix::Jwt),
    ("bearer ", SecretPrefix::AuthScheme),
    ("basic ", SecretPrefix::AuthScheme),
    ("$pbkdf2", hash(40)),
    ("$argon2", hash(40)),
    ("$scrypt$", hash(40)),
    ("$2a$", hash(40)),
    ("$2b$", hash(40)),
    ("$2y$", hash(40)),
    ("$1$", hash(26)),
    ("$5$", hash(40)),
    ("$6$", hash(40)),
    ("{sha}", hash(28)),
    ("{ssha}", hash(28)),
    ("{ssha256}", hash(40)),
    ("{ssha512}", hash(40)),
    ("scrypt:", hash_with_colons(40)),
    ("pbkdf2:", hash_with_colons(40)),
    ("scram-sha-256$", hash_with_colons(40)),
    ("-----begin ", SecretPrefix::PrivateKey),
    ("sk_live_", service(16)),
    ("sk_test_", service(16)),
    ("rk_live_", service(16)),
    ("rk_test_", service(16)),
    ("whsec_", service(16)),
    ("tok_", service(14)),
    ("ghp_", service(30)),
    ("gho_", service(30)),
    ("ghs_", service(30)),
    ("github_pat_", service(30)),
    ("glpat-", service(16)),
    ("xoxb-", service(16)),
    ("xoxp-", service(16)),
    ("xapp-", service(16)),
    ("shpat_", service(16)),
    ("shpss_", service(16)),
    ("sk-ant-", service(16)),
    ("sk-proj-", service(16)),
    ("akia", service(16)),
    ("aiza", service(30)),
    ("ya29.", service(16)),
    ("4/0a", service(16)),
    ("1//0", service(24)),
    ("sg.", service(32)),
    ("sk-", random(b"sk-", 20)),
    ("ghu_", service(30)),
    ("ghr_", service(30)),
    ("glptt-", service(16)),
    ("glrt-", service(16)),
    ("gldt-", service(16)),
    ("npm_", random(b"npm_", 30)),
    ("pypi-", service(60)),
    ("hf_", random(b"hf_", 30)),
    ("gocspx-", service(20)),
    ("shpca_", service(16)),
    ("shppa_", service(16)),
    ("dop_v1_", service(30)),
    ("doo_v1_", service(30)),
    ("dor_v1_", service(30)),
    ("dckr_pat_", service(20)),
    ("sq0atp-", service(20)),
    ("sq0csp-", service(20)),
    ("xoxa-", service(16)),
    ("xoxr-", service(16)),
    ("eaa", random(b"EAA", 60)),
    ("asia", random(b"ASIA", 16)),
    ("key-", random(b"key-", 32)),
    ("xkeysib-", service(30)),
    ("xsmtpsib-", service(30)),
    ("access_token$production$", service(20)),
    ("access_token$sandbox$", service(20)),
];

pub(super) struct Triggers {
    automaton: AhoCorasick,
    meanings: Vec<Trigger>,
}

impl Triggers {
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

    pub(super) fn find(&self, text: &[u8]) -> impl Iterator<Item = (Trigger, Range<usize>)> {
        self.automaton
            .find_overlapping_iter(text)
            .filter_map(|found| {
                let trigger = self.meanings.get(found.pattern().as_usize())?;
                Some((*trigger, found.range()))
            })
    }
}
