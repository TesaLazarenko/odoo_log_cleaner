//! Labels that take exactly as much place as the value they replace.

use memchr::memchr;

use crate::bytes::Bytes;

pub(super) const FEWEST_DIGITS: usize = 3;
pub(super) const WHOLE_CODE: u8 = b':';
pub(super) const CUT_CODE: u8 = b'~';
const BRACKETS_AND_SIGN: usize = 3;
const BRACKETS: usize = 2;

pub(super) struct Label<'a> {
    pub(super) name: &'a str,
    pub(super) short_name: &'a str,
    pub(super) code: &'a str,
}

impl Label<'_> {
    /// Puts the label in place of the first line and asterisks in place of the others.
    pub(super) fn in_place_of(&self, raw: &[u8]) -> Vec<u8> {
        let first_line = memchr(b'\n', raw).unwrap_or(raw.len());
        let mut mask = self.of_length(first_line);
        mask.extend(asterisks(raw.tail(first_line)));
        mask
    }

    /// Returns `[PHONE:9c1f03ab72de***]`, `[PHONE~9c1f]`, `[P~9c1f03]` or `***`: what fits.
    fn of_length(&self, length: usize) -> Vec<u8> {
        let digits_after = |name: &str| length.saturating_sub(name.len() + BRACKETS_AND_SIGN);
        let names = [self.name, self.short_name];
        let name = names
            .into_iter()
            .find(|name| digits_after(name) >= FEWEST_DIGITS);
        let text = if let Some(name) = name {
            let (sign, digits) = match self.code.get(..digits_after(name)) {
                Some(digits) if digits != self.code => (CUT_CODE, digits),
                _ => (WHOLE_CODE, self.code),
            };
            format!("[{name}{}{digits}", char::from(sign))
        } else if length >= self.name.len() + BRACKETS {
            format!("[{}", self.name)
        } else {
            return vec![b'*'; length];
        };
        let mut mask = text.into_bytes();
        mask.resize(length - 1, b'*');
        mask.push(b']');
        mask
    }
}

pub(super) fn asterisks(raw: &[u8]) -> impl Iterator<Item = u8> {
    raw.iter()
        .map(|&byte| if byte == b'\n' { byte } else { b'*' })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(name: &str, short_name: &str, raw: &str) -> String {
        let label = Label {
            name,
            short_name,
            code: "9c1f03ab72de",
        };
        let mask = label.in_place_of(raw.as_bytes());
        assert_eq!(mask.len(), raw.len(), "{raw}");
        String::from_utf8(mask).unwrap()
    }

    #[test]
    fn a_label_shows_as_much_as_fits() {
        for (length, expected) in [
            (24, "[PHONE:9c1f03ab72de****]"),
            (20, "[PHONE:9c1f03ab72de]"),
            (19, "[PHONE~9c1f03ab72d]"),
            (11, "[PHONE~9c1]"),
            (10, "[P~9c1f03]"),
            (7, "[P~9c1]"),
            (6, "******"),
            (1, "*"),
            (0, ""),
        ] {
            assert_eq!(label("PHONE", "P", &"x".repeat(length)), expected);
        }
        assert_eq!(label("IP", "IP", "8.8.8.8"), "[IP***]");
        assert_eq!(label("IP", "IP", "10.0.0.1"), "[IP~9c1]");
    }

    #[test]
    fn line_breaks_stay_at_their_places() {
        assert_eq!(label("NAME", "N", "Olena Koval\nx\n"), "[NAME~9c1f]\n*\n");
        assert_eq!(label("NAME", "N", "\nOlena"), "\n*****");
    }
}
