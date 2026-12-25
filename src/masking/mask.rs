//! Replacing secrets with masks.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::bytes::{Bytes, hex_pair};
use crate::error::{Action, Error, Result};
use crate::language::{pick, tr};
use crate::masking::kind::{Kind, KindNames};
use crate::masking::padded::{CUT_CODE, FEWEST_DIGITS, Label, WHOLE_CODE, asterisks};
use crate::masking::view::percent_code;
use crate::writing::draft::Draft;

const KEY_LENGTH: usize = 32;
const LABEL_DIGITS: usize = 12;
pub(crate) const LOGGED_SESSION_LENGTH: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Mode {
    #[value(help = pick(
        "[EMAIL:9c1f03ab72de]: однакові значення мають однакову мітку",
        "[EMAIL:9c1f03ab72de]: equal values have equal labels"
    ))]
    #[default]
    Label,
    #[value(help = pick(
        "[EMAIL]: видно лише тип значення",
        "[EMAIL]: only the kind of the value is seen"
    ))]
    Redact,
    #[value(help = pick(
        "[EMAIL:9c1f03ab72de***]: мітка тієї самої довжини, що й значення",
        "[EMAIL:9c1f03ab72de***]: a label as long as the value"
    ))]
    PaddedLabel,
    #[value(help = pick(
        "Підставне значення тієї самої довжини",
        "A made-up value of the same length"
    ))]
    SameLength,
}

impl Mode {
    pub(crate) fn keeps_length(self) -> bool {
        matches!(self, Self::PaddedLabel | Self::SameLength)
    }
}

pub(crate) struct Key([u8; KEY_LENGTH]);

impl Key {
    pub(crate) fn random() -> Result<Self> {
        let path = Path::new("/dev/urandom");
        let mut bytes = [0; KEY_LENGTH];
        fs::File::open(path)
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(Error::file(Action::MakeKeyFrom, path))?;
        Ok(Self(bytes))
    }

    pub(crate) fn read(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(Error::file(Action::ReadKey, path))?;
        let text = text.trim().as_bytes();
        let mut bytes = [0; KEY_LENGTH];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = hex_pair(text, index * 2).ok_or_else(|| Self::damaged(path))?;
        }
        if text.len() != KEY_LENGTH * 2 {
            return Err(Self::damaged(path));
        }
        Ok(Self(bytes))
    }

    pub(crate) fn read_or_create(path: &Path) -> Result<Self> {
        if path.symlink_metadata().is_ok() {
            return Self::read(path);
        }
        let key = Self::random()?;
        match key.create(path) {
            Ok(()) => Ok(key),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Self::read(path),
            Err(error) => Err(Error::file(Action::CreateKey, path)(error)),
        }
    }

    /// Writes the whole key before its file gets the name, so nobody reads a part of it.
    fn create(&self, path: &Path) -> io::Result<()> {
        let text = to_hex(&self.0) + "\n";
        let mut draft = Draft::beside(path)?;
        draft.file.write_all(text.as_bytes())?;
        draft.file.sync_all()?;
        match draft.publish(path) {
            Err(error) if error.kind() != ErrorKind::AlreadyExists => {
                Self::create_without_links(path, &text)
            }
            result => result,
        }
    }

    /// Some file systems, such as FAT, have no hard links.
    fn create_without_links(path: &Path, text: &str) -> io::Result<()> {
        let mut options = OpenOptions::new();
        let mut file = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(text.as_bytes())
    }

    pub(crate) fn is_exposed(path: &Path) -> bool {
        fs::metadata(path).is_ok_and(|data| data.permissions().mode() & 0o077 != 0)
    }

    fn damaged(path: &Path) -> Error {
        let path = path.display();
        Error::Invalid(tr!(
            "файл {path} не схожий на ключ: очікується 64 шістнадцяткові символи",
            "the file {path} does not look like a key: 64 hexadecimal digits are expected"
        ))
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let digits = bytes.iter().flat_map(|byte| [byte >> 4, byte & 15]);
    digits
        .filter_map(|digit| char::from_digit(u32::from(digit), 16))
        .collect()
}

pub(crate) struct Secret<'a> {
    pub(crate) kind: Kind,
    pub(crate) value: &'a [u8],
    pub(crate) is_unlabelled: bool,
}

impl Secret<'_> {
    fn is_comparable(&self) -> bool {
        !self.is_unlabelled && self.kind.has_label()
    }
}

pub(crate) struct Masker {
    mode: Mode,
    state: Hmac<Sha256>,
    names: KindNames,
}

impl Masker {
    pub(crate) fn new(mode: Mode, key: &Key, names: KindNames) -> Result<Self> {
        let state = Hmac::new_from_slice(&key.0)
            .map_err(|_| Error::Invalid(pick("непридатний ключ", "unusable key").to_owned()))?;
        Ok(Self { mode, state, names })
    }

    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }

    pub(crate) fn names(&self) -> &KindNames {
        &self.names
    }

    pub(crate) fn mask(&self, secret: &Secret<'_>) -> Vec<u8> {
        let Secret { kind, value, .. } = *secret;
        let label = self.mode == Mode::Label && secret.is_comparable();
        if kind == Kind::Ip && label {
            return self.fake_ip(value);
        }
        let name = self.names.name(kind).to_ascii_uppercase();
        if !label {
            return format!("[{name}]").into_bytes();
        }
        format!("[{name}:{}]", self.code(secret)).into_bytes()
    }

    /// Returns a code that always has a letter, so that a number of twelve digits is not a code.
    fn code(&self, secret: &Secret<'_>) -> String {
        let digest = self.digest(&normalize(secret.kind, secret.value));
        let mut code = to_hex(digest.cut(0, LABEL_DIGITS / 2));
        if !has_letter(code.as_bytes()) {
            code.replace_range(..1, "a");
        }
        code
    }

    /// Returns a mask as long as `raw`, the value as it is written in the log.
    pub(crate) fn same_length(&self, secret: &Secret<'_>, raw: &[u8]) -> Vec<u8> {
        if !secret.is_comparable() {
            return asterisks(raw).collect();
        }
        if self.mode == Mode::PaddedLabel {
            let name = self.names.name(secret.kind).to_ascii_uppercase();
            let label = Label {
                name: &name,
                short_name: secret.kind.short_name(),
                code: &self.code(secret),
            };
            return label.in_place_of(raw);
        }
        let seed = self.digest(&normalize(secret.kind, secret.value));
        let mut noise = Noise {
            masker: self,
            seed,
            block: seed,
            index: 0,
        };
        let mut stand_in = substitute(raw, &mut noise, secret.kind == Kind::Ip);
        if stand_in.text == raw {
            stand_in.change_last_replaced();
        }
        stand_in.text
    }

    fn digest(&self, value: &[u8]) -> [u8; 32] {
        let mut state = self.state.clone();
        state.update(value);
        state.finalize().into_bytes().into()
    }

    fn fake_ip(&self, value: &[u8]) -> Vec<u8> {
        let digest = self.digest(&normalize(Kind::Ip, value));
        let address: IpAddr = if value.contains(&b':') {
            fake_ipv6(&digest).into()
        } else {
            fake_ipv4(&digest).into()
        };
        address.to_string().into_bytes()
    }
}

fn fake_ipv4(digest: &[u8; 32]) -> Ipv4Addr {
    let [first, second, third, fourth, ..] = *digest;
    Ipv4Addr::new(0xF0 | first, second, third, fourth.min(254))
}

fn fake_ipv6(digest: &[u8; 32]) -> Ipv6Addr {
    let group = |index: usize| u16::from_be_bytes([digest.at(index), digest.at(index + 1)]);
    let last = group(6) | 1;
    Ipv6Addr::new(0x100, 0, 0, 0, group(0), group(2), group(4), last)
}

pub(crate) fn is_fake_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.octets()[0] >= 0xF0,
        IpAddr::V6(address) => address.octets().starts_with(&[1, 0, 0, 0, 0, 0, 0, 0]),
    }
}

/// Returns the length of the mask at the beginning of the text, with the asterisks after it: `[EMAIL]`,
/// `[EMAIL:9c1f03ab72de***]`, `[EMAIL~9c1f]` or `[IP***]`.
///
/// Programs write `[TOKEN:123456]` themselves, so a short code is known by the sign `~`.
pub(crate) fn mask_length(text: &[u8]) -> Option<usize> {
    if text.first() != Some(&b'[') || !text.at(1).is_ascii_uppercase() {
        return None;
    }
    let name = text.skip(1, |byte| {
        byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
    });
    let sign = text.at(name);
    let start = name + usize::from(matches!(sign, WHOLE_CODE | CUT_CODE));
    let end_of_code = text.skip(start, |byte| {
        byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
    });
    let code = text.cut(start, end_of_code);
    let end = text.skip(end_of_code, |byte| byte == b'*');
    let is_mask = match sign {
        WHOLE_CODE => code.len() == LABEL_DIGITS && has_letter(code),
        CUT_CODE => (FEWEST_DIGITS..LABEL_DIGITS).contains(&code.len()) && end == end_of_code,
        _ => code.is_empty() && name > 2,
    };
    (is_mask && text.at(end) == b']').then(|| text.skip(end + 1, |byte| byte == b'*'))
}

fn has_letter(code: &[u8]) -> bool {
    code.iter().any(u8::is_ascii_alphabetic)
}

/// Brings different spellings of one value together, so that they get the same label.
pub(crate) fn normalize(kind: Kind, value: &[u8]) -> Vec<u8> {
    let keep = |accept: fn(&u8) -> bool| value.iter().copied().filter(accept).collect::<Vec<u8>>();
    match kind {
        Kind::Email => value.to_ascii_lowercase(),
        Kind::Phone => keep(u8::is_ascii_digit),
        Kind::Identity if let Some(date) = date_of_arguments(value) => date,
        Kind::Iban | Kind::Identity => keep(u8::is_ascii_alphanumeric).to_ascii_uppercase(),
        Kind::Session => value.cut(0, LOGGED_SESSION_LENGTH).to_vec(),
        Kind::Ip => {
            let text = String::from_utf8_lossy(value);
            let address = text.parse::<IpAddr>();
            address.map_or_else(
                |_| value.to_vec(),
                |address| address.to_string().into_bytes(),
            )
        }
        _ => value.to_vec(),
    }
}

/// Brings `1990, 5, 6` of `datetime.date(1990, 5, 6)` to `19900506`, as `1990-05-06`.
fn date_of_arguments(value: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(value).ok()?;
    let parts = text.split(',').map(|part| part.trim().parse::<u32>());
    let parts: Vec<u32> = parts.map(std::result::Result::ok).collect::<Option<_>>()?;
    let [year, month, day] = parts.as_slice() else {
        return None;
    };
    Some(format!("{year}{month:02}{day:02}").into_bytes())
}

struct Noise<'a> {
    masker: &'a Masker,
    seed: [u8; 32],
    block: [u8; 32],
    index: usize,
}

impl Noise<'_> {
    fn next(&mut self) -> u8 {
        if self.index > 0 && self.index.is_multiple_of(32) {
            let mut input = self.seed.to_vec();
            input.extend_from_slice(&self.index.to_le_bytes());
            self.block = self.masker.digest(&input);
        }
        let byte = self.block.at(self.index % 32);
        self.index += 1;
        byte
    }

    fn pick(&mut self, first: u8, count: u8) -> u8 {
        first + self.next() % count
    }
}

#[derive(Default)]
struct StandIn {
    text: Vec<u8>,
    last_replaced: Option<usize>,
}

impl StandIn {
    fn keep(&mut self, text: &[u8]) {
        self.text.extend_from_slice(text);
    }

    fn replace(&mut self, replacement: &[u8]) {
        self.text.extend_from_slice(replacement);
        self.last_replaced = self.text.len().checked_sub(1);
    }

    /// The digit of a number in an IP address or of a code stays suitable for its place.
    fn change_last_replaced(&mut self) {
        let last = self
            .last_replaced
            .and_then(|index| self.text.get_mut(index));
        if let Some(byte) = last {
            *byte = match *byte {
                b'0' | b'1' | b'a' | b'A' => *byte + 1,
                other => other - 1,
            };
        }
    }
}

/// Replaces letters with letters and digits with digits; escapes and punctuation stay.
fn substitute(raw: &[u8], noise: &mut Noise<'_>, is_ip: bool) -> StandIn {
    let mut result = StandIn::default();
    let mut index = 0;
    while index < raw.len() {
        if let Some(code) = percent_code(raw, index) {
            let end = index + code.length;
            if code.byte.is_ascii_alphanumeric() || code.byte >= 0x80 {
                result.keep(raw.cut(index, end - 2));
                result.replace(&hex_of_stand_in(code.byte, noise));
            } else {
                result.keep(raw.cut(index, end));
            }
            index = end;
            continue;
        }
        if raw.at(index) == b'\\' {
            let slashes = raw.skip(index, |byte| byte == b'\\');
            let last = slashes - 1;
            if is_unicode_escape(raw, last) {
                let escape = escaped_letter(noise);
                result.keep(raw.cut(index, last));
                result.replace(&escape);
                index = last + escape.len();
            } else {
                let has_letter = b"nrtbf".contains(&raw.at(slashes));
                let end = slashes + usize::from(has_letter);
                result.keep(raw.cut(index, end));
                index = end;
            }
            continue;
        }
        let byte = raw.at(index);
        let replacement = match byte {
            b'0'..=b'9' if is_ip => octet_digit(raw, index, noise, &result.text),
            b'0'..=b'9' => noise.pick(b'0', 10),
            b'a'..=b'f' if is_ip => noise.pick(b'a', 6),
            b'A'..=b'F' if is_ip => noise.pick(b'A', 6),
            b'a'..=b'z' | 0x80.. => noise.pick(b'a', 26),
            b'A'..=b'Z' => noise.pick(b'A', 26),
            _ => {
                result.keep(&[byte]);
                index += 1;
                continue;
            }
        };
        result.replace(&[replacement]);
        index += 1;
    }
    result
}

fn is_unicode_escape(raw: &[u8], index: usize) -> bool {
    raw.cut(index, index + 2) == b"\\u"
        && hex_pair(raw, index + 2).is_some()
        && hex_pair(raw, index + 4).is_some()
}

fn escaped_letter(noise: &mut Noise<'_>) -> [u8; 6] {
    [b'\\', b'u', b'0', b'0', b'6', noise.pick(b'1', 9)]
}

/// Returns the code of a random digit for a digit and of a random letter for another byte.
fn hex_of_stand_in(byte: u8, noise: &mut Noise<'_>) -> [u8; 2] {
    if byte.is_ascii_digit() {
        [b'3', noise.pick(b'0', 10)]
    } else {
        [b'6', noise.pick(b'1', 9)]
    }
}

/// Picks a digit so that a number of an IPv4 address stays below 256 and keeps its length.
fn octet_digit(raw: &[u8], index: usize, noise: &mut Noise<'_>, done: &[u8]) -> u8 {
    let start = raw.skip_back(index, |byte| byte.is_ascii_digit());
    let length = raw.skip(index, |byte| byte.is_ascii_digit()) - start;
    if raw.contains(&b':') || length > 3 {
        return noise.pick(b'0', 10);
    }
    let position = index - start;
    let previous = done.before(done.len());
    match (length, position) {
        (3, 0) => noise.pick(b'1', 2),
        (3, 1) if previous == b'2' => noise.pick(b'0', 5),
        (2, 0) => noise.pick(b'1', 9),
        _ => noise.pick(b'0', 10),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker(mode: Mode) -> Masker {
        Masker::new(mode, &Key([7; KEY_LENGTH]), KindNames::default()).unwrap()
    }

    fn secret(kind: Kind, value: &[u8]) -> Secret<'_> {
        Secret {
            kind,
            value,
            is_unlabelled: false,
        }
    }

    fn label(kind: Kind, value: &str) -> String {
        let mask = masker(Mode::Label).mask(&secret(kind, value.as_bytes()));
        String::from_utf8(mask).unwrap()
    }

    fn stand_in(kind: Kind, raw: &str) -> String {
        let secret = secret(kind, raw.as_bytes());
        let mask = masker(Mode::SameLength).same_length(&secret, raw.as_bytes());
        assert_eq!(mask.len(), raw.len(), "{raw}");
        String::from_utf8(mask).unwrap()
    }

    #[test]
    fn a_number_in_brackets_is_not_a_mask() {
        assert_eq!(mask_length(b"[27]: x"), None);
        assert_eq!(mask_length(b"[4821]"), None);
        assert_eq!(mask_length(b"[RULE_2]"), Some(8));
    }

    #[test]
    fn both_forms_of_a_date_have_one_label() {
        let date = normalize(Kind::Identity, b"1990-05-06");
        assert_eq!(date, b"19900506");
        assert_eq!(normalize(Kind::Identity, b"1990, 5, 6"), date);
        assert_eq!(normalize(Kind::Identity, b"ab 12, 5"), b"AB125");
    }

    #[test]
    fn spellings_of_one_value_share_a_label() {
        assert_eq!(
            label(Kind::Email, "Olena@Acme.example"),
            label(Kind::Email, "olena@acme.example")
        );
        assert_eq!(
            label(Kind::Phone, "+380 67 550-54-48"),
            label(Kind::Phone, "+380675505448")
        );
        assert_eq!(
            label(Kind::Iban, "DE89 3704"),
            label(Kind::Iban, "DE893704")
        );
        assert_eq!(
            label(Kind::Ip, "2001:DB8::1"),
            label(Kind::Ip, "2001:db8:0::1")
        );
        assert_ne!(label(Kind::Token, "abc"), label(Kind::Token, "abd"));
    }

    #[test]
    fn a_session_and_its_beginning_in_the_access_log_share_a_label() {
        assert_eq!(
            label(Kind::Session, "GiROqL4Y"),
            label(Kind::Session, "GiROqL4Yabcdef")
        );
    }

    #[test]
    fn own_masks_are_recognised() {
        let mut names = KindNames::default();
        let mut kinds = vec![
            Kind::Password,
            Kind::Card,
            Kind::Token,
            Kind::Session,
            Kind::Iban,
            Kind::Email,
            Kind::Phone,
            Kind::Login,
            Kind::Name,
            Kind::Address,
            Kind::KNOWN_VALUE,
        ];
        kinds.push(names.add("contract_2").unwrap());
        let masker = Masker::new(Mode::Label, &Key([7; KEY_LENGTH]), names).unwrap();
        for kind in kinds {
            for is_unlabelled in [false, true] {
                let mask = masker.mask(&Secret {
                    is_unlabelled,
                    ..secret(kind, b"value")
                });
                assert_eq!(mask_length(&mask), Some(mask.len()), "{kind:?}");
            }
        }
    }

    #[test]
    fn padded_labels_are_recognised() {
        let mut names = KindNames::default();
        let kinds = [
            Kind::Session,
            Kind::Phone,
            Kind::Identity,
            Kind::Ip,
            Kind::KNOWN_VALUE,
            names.add("vat").unwrap(),
            names.add("api_token").unwrap(),
            names.add("secret_of_a_partner").unwrap(),
        ];
        let masker = Masker::new(Mode::PaddedLabel, &Key([7; KEY_LENGTH]), names).unwrap();
        for kind in kinds {
            for length in 8..40 {
                let value = vec![b'7'; length];
                let mask = masker.same_length(&secret(kind, &value), &value);
                assert_eq!(mask.len(), length);
                assert_eq!(mask_length(&mask), Some(length), "{kind:?} {length}");
            }
        }
    }

    #[test]
    fn values_in_brackets_are_not_masks() {
        for text in [
            "[PORT:8069]",
            "[TOKEN:123456]",
            "[TOKEN:9f8e7d6c5b]",
            "[PHONE:0671234567]",
            "[PHONE:380671234567]",
            "[S:abc123]",
            "[EMAIL~9c]",
            "[EMAIL~9c1f*]",
            "[EMAIL~9c1f03ab72de]",
            "[P]",
            "[P***]",
        ] {
            assert_eq!(mask_length(text.as_bytes()), None, "{text}");
        }
    }

    #[test]
    fn every_code_has_a_letter() {
        let masker = masker(Mode::Label);
        for number in 0..5000 {
            let value = number.to_string();
            let mask = masker.mask(&secret(Kind::Phone, value.as_bytes()));
            assert_eq!(mask_length(&mask), Some(mask.len()), "{value}");
        }
    }

    #[test]
    fn a_padded_label_begins_like_the_ordinary_one() {
        let value = b"olena.kovalenko@acme.example";
        let secret = secret(Kind::Email, value);
        let padded = masker(Mode::PaddedLabel).same_length(&secret, value);
        let label = masker(Mode::Label).mask(&secret);
        assert!(padded.starts_with(&label[..label.len() - 1]));
        assert!(padded.ends_with(b"********]"));
    }

    #[test]
    fn fake_addresses_are_recognised() {
        for address in ["10.0.0.1", "2001:db8::1"] {
            assert!(!is_fake_ip(address.parse().unwrap()));
            assert!(is_fake_ip(label(Kind::Ip, address).parse().unwrap()));
        }
    }

    #[test]
    fn fake_addresses_are_never_broadcast() {
        assert!(!fake_ipv4(&[255; 32]).is_broadcast());
    }

    #[test]
    fn redacted_masks_have_no_label() {
        let masker = masker(Mode::Redact);
        assert_eq!(masker.mask(&secret(Kind::Ip, b"10.0.0.1")), b"[IP]");
        assert_eq!(masker.mask(&secret(Kind::Email, b"olena@a.b")), b"[EMAIL]");
    }

    #[test]
    fn labels_have_the_documented_look() {
        let text = label(Kind::Email, "olena@acme.example");
        assert!(text.starts_with("[EMAIL:") && text.len() == 20, "{text}");
        assert_eq!(label(Kind::Password, "x"), "[PASSWORD]");
        assert_eq!(label(Kind::Card, "4111"), "[CARD]");
        assert!(
            label(Kind::Ip, "10.0.0.1")
                .parse::<Ipv4Addr>()
                .unwrap()
                .octets()[0]
                >= 240
        );
        assert!(label(Kind::Ip, "fe80::1").starts_with("100::"));
    }

    #[test]
    fn stand_ins_keep_the_shape() {
        let mask = |kind, raw: &str| {
            let text = stand_in(kind, raw);
            assert_ne!(text, raw);
            text
        };
        let email = mask(Kind::Email, "olena%40acme.example");
        assert_eq!((&email[5..8], &email[12..13]), ("%40", "."));
        for ip in ["10.1.22.255", "8.8.8.8", "203.0.113.7", "1.1.1.1"] {
            assert!(mask(Kind::Ip, ip).parse::<Ipv4Addr>().is_ok(), "{ip}");
        }
        assert!(mask(Kind::Ip, "2001:db8::1f").parse::<Ipv6Addr>().is_ok());
        assert_eq!(mask(Kind::Password, "it\\'s"), "*****");
    }

    #[test]
    fn escaped_stand_ins_stay_valid_json() {
        let text = stand_in(Kind::Name, r#"\u041e\u043b\"\n"#);
        let decoded: String = serde_json::from_str(&format!("\"{text}\"")).unwrap();
        assert!(decoded.ends_with("\"\n") && decoded.len() == 4, "{decoded}");
    }

    #[test]
    fn encoded_stand_ins_can_be_decoded() {
        let text = stand_in(Kind::Email, "olena%2540acme");
        assert_eq!(&text[5..10], "%2540");
        for raw in ["%D0%BE", "%25D0%25BE", "a%31"] {
            let text = stand_in(Kind::Login, raw);
            assert_ne!(text, raw);
            let mut codes = text.match_indices('%');
            assert!(codes.all(|(at, _)| hex_pair(text.as_bytes(), at + 1).is_some()));
        }
    }

    #[test]
    fn a_cut_unicode_escape_keeps_the_length() {
        stand_in(Kind::Login, r"CORP\udad");
    }

    #[test]
    fn a_stand_in_never_equals_the_value() {
        for byte in (b'0'..=b'9').chain(b'a'..=b'z').chain(b'A'..=b'Z') {
            let raw = char::from(byte).to_string();
            assert_ne!(stand_in(Kind::Token, &raw), raw);
            if byte.is_ascii_digit() {
                assert_ne!(stand_in(Kind::Ip, &raw), raw);
                assert!(stand_in(Kind::Login, &format!(r"{raw}\t")).ends_with(r"\t"));
                assert!(stand_in(Kind::Login, &format!("{raw}%40")).ends_with("%40"));
            }
        }
    }

    #[test]
    fn an_octet_changed_by_force_stays_an_octet() {
        for octet in 0..=255_u8 {
            let text = octet.to_string().into_bytes();
            let last_replaced = Some(text.len() - 1);
            let mut stand_in = StandIn {
                text,
                last_replaced,
            };
            stand_in.change_last_replaced();
            let changed: u8 = String::from_utf8(stand_in.text).unwrap().parse().unwrap();
            assert_ne!(changed, octet);
        }
    }

    #[test]
    fn unlabelled_values_become_asterisks() {
        let secret = Secret {
            is_unlabelled: true,
            ..secret(Kind::Login, b"MyS3cretPass")
        };
        let mask = masker(Mode::SameLength).same_length(&secret, secret.value);
        assert_eq!(mask, [b'*'; 12]);
    }

    #[test]
    fn long_stand_ins_do_not_repeat() {
        let text = stand_in(Kind::Token, &"a".repeat(96));
        let blocks: Vec<&[u8]> = text.as_bytes().chunks(32).collect();
        assert!(blocks[0] != blocks[1] && blocks[1] != blocks[2] && blocks[0] != blocks[2]);
    }
}
