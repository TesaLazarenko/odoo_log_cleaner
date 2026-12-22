//! Replacing secrets with masks.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::bytes::{Bytes, hex_pair};
use crate::error::{Error, Result};
use crate::kind::{Kind, KindNames};

/// Length of the secret key in bytes.
const KEY_LENGTH: usize = 32;

/// What to put in place of a secret.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Mode {
    /// `[EMAIL:9c1f03ab72de]`: однакові значення мають однакову мітку
    #[default]
    Label,
    /// `[EMAIL]`: видно лише тип значення
    Redact,
    /// Підставне значення тієї самої довжини
    SameLength,
}

/// The key that labels depend on.
pub(crate) struct Key([u8; KEY_LENGTH]);

impl Key {
    /// Creates a random key.
    pub(crate) fn random() -> Result<Self> {
        let path = Path::new("/dev/urandom");
        let mut bytes = [0; KEY_LENGTH];
        fs::File::open(path)
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(Error::file("створити ключ із", path))?;
        Ok(Self(bytes))
    }

    /// Reads the key from a file.
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(Error::file("прочитати ключ", path))?;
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

    /// Reads the key from a file, creating the file if there is none.
    pub(crate) fn read_or_create(path: &Path) -> Result<Self> {
        let key = Self::random()?;
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(mut file) => {
                let mut text = to_hex(&key.0);
                text.push('\n');
                file.write_all(text.as_bytes())
                    .map_err(Error::file("записати ключ", path))?;
                Ok(key)
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Self::read(path),
            Err(error) => Err(Error::file("створити ключ", path)(error)),
        }
    }

    /// Tells whether other users of the computer can read the file.
    pub(crate) fn is_exposed(path: &Path) -> bool {
        fs::metadata(path).is_ok_and(|data| data.permissions().mode() & 0o077 != 0)
    }

    fn damaged(path: &Path) -> Error {
        let path = path.display();
        Error::Invalid(format!(
            "файл {path} не схожий на ключ: очікується 64 шістнадцяткові символи"
        ))
    }
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            // Writing to a string cannot fail.
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Replaces values with masks.
pub(crate) struct Masker {
    mode: Mode,
    state: Hmac<Sha256>,
    names: KindNames,
}

impl Masker {
    /// Creates a masker; masks of the same key and mode are the same.
    pub(crate) fn new(mode: Mode, key: &Key, names: KindNames) -> Result<Self> {
        let state = Hmac::new_from_slice(&key.0)
            .map_err(|_| Error::Invalid("непридатний ключ".to_owned()))?;
        Ok(Self { mode, state, names })
    }

    /// The chosen mode.
    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }

    /// Names of the kinds.
    pub(crate) fn names(&self) -> &KindNames {
        &self.names
    }

    /// Returns the mask of `value` for the modes that do not keep the length.
    pub(crate) fn mask(&self, kind: Kind, value: &[u8], plain: bool) -> Vec<u8> {
        let label = self.mode == Mode::Label && !plain && kind.has_label();
        if kind == Kind::Ip && label {
            return self.fake_ip(value);
        }
        let name = self.names.name(kind).to_ascii_uppercase();
        if !label {
            return format!("[{name}]").into_bytes();
        }
        let digest = self.digest(&normalize(kind, value));
        format!("[{name}:{}]", to_hex(digest.cut(0, 6))).into_bytes()
    }

    /// Returns a stand-in for one raw piece of a value; `offset` is the length of the pieces
    /// before it.
    pub(crate) fn same_length(
        &self,
        kind: Kind,
        value: &[u8],
        raw: &[u8],
        offset: usize,
    ) -> Vec<u8> {
        if !kind.has_label() {
            return raw
                .iter()
                .map(|&byte| if byte == b'\n' { byte } else { b'*' })
                .collect();
        }
        let seed = self.digest(&normalize(kind, value));
        let mut noise = Noise {
            masker: self,
            seed,
            block: seed,
            index: 0,
        };
        noise.skip(offset);
        let is_ip = kind == Kind::Ip;
        let mut result = substitute(raw, &mut noise, is_ip);
        if result == raw
            && let Some(byte) = result.iter_mut().rfind(|byte| byte.is_ascii_alphanumeric())
        {
            *byte = match *byte {
                b'9' => b'8',
                b'z' | b'Z' | b'f' | b'F' => *byte - 1,
                other => other + 1,
            };
        }
        result
    }

    fn digest(&self, value: &[u8]) -> [u8; 32] {
        let mut state = self.state.clone();
        state.update(value);
        state.finalize().into_bytes().into()
    }

    /// Returns an address from the ranges that are not used on the internet.
    fn fake_ip(&self, value: &[u8]) -> Vec<u8> {
        let digest = self.digest(&normalize(Kind::Ip, value));
        let [first, second, third, fourth, ..] = digest;
        if value.contains(&b':') {
            let group = |index: usize| u16::from_be_bytes([digest.at(index), digest.at(index + 1)]);
            let tail = [group(0), group(2), group(4), group(6) | 1];
            return Ipv6Addr::new(0x100, 0, 0, 0, tail[0], tail[1], tail[2], tail[3])
                .to_string()
                .into_bytes();
        }
        // 255.255.255.255 is a broadcast address.
        Ipv4Addr::new(0xF0 | first, second, third, fourth.min(254))
            .to_string()
            .into_bytes()
    }
}

/// Brings different spellings of one value together, so that they get the same label.
pub(crate) fn normalize(kind: Kind, value: &[u8]) -> Vec<u8> {
    let keep = |accept: fn(&u8) -> bool| value.iter().copied().filter(accept).collect::<Vec<u8>>();
    match kind {
        Kind::Email => value.to_ascii_lowercase(),
        Kind::Phone => keep(u8::is_ascii_digit),
        Kind::Iban => keep(u8::is_ascii_alphanumeric).to_ascii_uppercase(),
        // Odoo 20 writes only the beginning of the identifier to the access log.
        Kind::Session => value.cut(0, 8).to_vec(),
        Kind::Ip => {
            let text = String::from_utf8_lossy(value);
            let address = text.parse::<std::net::IpAddr>();
            address.map_or_else(
                |_| value.to_vec(),
                |address| address.to_string().into_bytes(),
            )
        }
        _ => value.to_vec(),
    }
}

/// An endless sequence of bytes that depends on the value and the key.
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

    fn skip(&mut self, count: usize) {
        for _ in 0..count {
            self.next();
        }
    }

    /// Returns a byte from `first` on, one of `count`.
    fn pick(&mut self, first: u8, count: u8) -> u8 {
        first + self.next() % count
    }
}

/// Replaces letters with letters and digits with digits; escapes and punctuation stay.
fn substitute(raw: &[u8], noise: &mut Noise<'_>, is_ip: bool) -> Vec<u8> {
    let mut result = Vec::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        let kept = escape_length(raw, index);
        if kept > 0 {
            result.extend_from_slice(raw.cut(index, index + kept));
            index += kept;
            continue;
        }
        let byte = raw.at(index);
        if raw.cut(index, index + 2) == b"\\u" && hex_pair(raw, index + 2).is_some() {
            // A JSON escape becomes the escape of some letter from `a` to `i`.
            result.extend_from_slice(b"\\u006");
            result.push(noise.pick(b'1', 9));
            index += 6;
            continue;
        }
        result.push(match byte {
            b'0'..=b'9' if is_ip => octet_digit(raw, index, noise, &result),
            b'0'..=b'9' => noise.pick(b'0', 10),
            b'a'..=b'f' if is_ip => noise.pick(b'a', 6),
            b'A'..=b'F' if is_ip => noise.pick(b'A', 6),
            b'a'..=b'z' | 0x80.. => noise.pick(b'a', 26),
            b'A'..=b'Z' => noise.pick(b'A', 26),
            _ => byte,
        });
        index += 1;
    }
    result
}

/// Returns the length of an escape that must stay readable: `%40`, `\"`.
fn escape_length(raw: &[u8], index: usize) -> usize {
    match raw.at(index) {
        b'%' => match hex_pair(raw, index + 1) {
            Some(byte) if byte.is_ascii_alphanumeric() || byte >= 0x80 => 1,
            Some(b'%') if hex_pair(raw, index + 3).is_some() => 3,
            Some(_) => 3,
            None => 0,
        },
        b'\\' if b"nrtbf\"'\\/".contains(&raw.at(index + 1)) => 2,
        _ => 0,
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

    fn label(kind: Kind, value: &str) -> String {
        String::from_utf8(masker(Mode::Label).mask(kind, value.as_bytes(), false)).unwrap()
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
            label(Kind::Session, "GiROqL4Y"),
            label(Kind::Session, "GiROqL4Yabcdef")
        );
        assert_eq!(
            label(Kind::Ip, "2001:DB8::1"),
            label(Kind::Ip, "2001:db8:0::1")
        );
        assert_ne!(label(Kind::Token, "abc"), label(Kind::Token, "abd"));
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
        let redacted = masker(Mode::Redact).mask(Kind::Ip, b"10.0.0.1", false);
        assert_eq!(redacted, b"[IP]");
    }

    #[test]
    fn stand_ins_keep_the_shape() {
        let masker = masker(Mode::SameLength);
        let mask = |kind, raw: &[u8]| {
            let text = masker.same_length(kind, raw, raw, 0);
            assert_eq!(text.len(), raw.len());
            assert_ne!(text, raw);
            String::from_utf8(text).unwrap()
        };
        let email = mask(Kind::Email, b"olena%40acme.example");
        assert_eq!((&email[5..8], &email[12..13]), ("%40", "."));
        for ip in ["10.1.22.255", "8.8.8.8", "203.0.113.7", "1.1.1.1"] {
            assert!(
                mask(Kind::Ip, ip.as_bytes()).parse::<Ipv4Addr>().is_ok(),
                "{ip}"
            );
        }
        assert!(mask(Kind::Ip, b"2001:db8::1f").parse::<Ipv6Addr>().is_ok());
        assert_eq!(mask(Kind::Password, b"it\\'s"), "*****");
    }
}
