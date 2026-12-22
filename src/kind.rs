//! Kinds of sensitive data.

/// A kind of sensitive data. The order is the priority when one value has several kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Kind {
    /// Passwords, password hashes, SMTP credentials, private keys.
    Password,
    /// Payment card numbers and codes.
    Card,
    /// API keys, access tokens, secrets and signatures.
    Token,
    /// Session identifiers.
    Session,
    /// Bank accounts.
    Iban,
    /// Email addresses.
    Email,
    /// Phone numbers.
    Phone,
    /// Logins that are not email addresses.
    Login,
    /// Names of people.
    Name,
    /// Postal addresses.
    Address,
    /// IP addresses.
    Ip,
    /// A kind from the settings; the number is its index in [`KindNames`].
    Custom(u8),
}

/// Built-in kinds with the names used in the settings, in the `label` command and in masks.
const BUILTIN: [(Kind, &str); 11] = [
    (Kind::Password, "password"),
    (Kind::Card, "card"),
    (Kind::Token, "token"),
    (Kind::Session, "session"),
    (Kind::Iban, "iban"),
    (Kind::Email, "email"),
    (Kind::Phone, "phone"),
    (Kind::Login, "login"),
    (Kind::Name, "name"),
    (Kind::Address, "address"),
    (Kind::Ip, "ip"),
];

impl Kind {
    /// Kind of the values given with `--known-values`.
    pub(crate) const KNOWN: Self = Self::Custom(0);

    /// Tells whether masks of this kind carry a label that tells values apart.
    pub(crate) fn has_label(self) -> bool {
        !matches!(self, Self::Password | Self::Card)
    }
}

/// Names of all kinds, built-in and custom.
#[derive(Clone, Debug)]
pub(crate) struct KindNames {
    custom: Vec<String>,
}

impl Default for KindNames {
    fn default() -> Self {
        Self {
            custom: vec!["custom".to_owned()],
        }
    }
}

impl KindNames {
    /// Returns the kind with this name.
    pub(crate) fn find(&self, name: &str) -> Option<Kind> {
        if let Some((kind, _)) = BUILTIN.iter().find(|item| item.1 == name) {
            return Some(*kind);
        }
        let index = self.custom.iter().position(|known| known == name)?;
        u8::try_from(index).ok().map(Kind::Custom)
    }

    /// Returns the kind with this name, adding it if needed.
    ///
    /// Returns `None` when the name is not made of lowercase letters, digits and underscores or
    /// when there are too many kinds.
    pub(crate) fn add(&mut self, name: &str) -> Option<Kind> {
        if let Some(kind) = self.find(name) {
            return Some(kind);
        }
        let valid = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
        if name.len() < 2 || !name.bytes().all(valid) {
            return None;
        }
        let index = u8::try_from(self.custom.len()).ok()?;
        self.custom.push(name.to_owned());
        Some(Kind::Custom(index))
    }

    /// Returns the name of the kind.
    pub(crate) fn name(&self, kind: Kind) -> &str {
        if let Kind::Custom(index) = kind {
            return self
                .custom
                .get(usize::from(index))
                .map_or("custom", String::as_str);
        }
        BUILTIN
            .iter()
            .find(|item| item.0 == kind)
            .map_or("custom", |item| item.1)
    }

    /// Returns the names of the kinds that have labels.
    pub(crate) fn labelled(&self) -> impl Iterator<Item = &str> {
        let builtin = BUILTIN
            .iter()
            .filter(|item| item.0.has_label())
            .map(|item| item.1);
        builtin.chain(self.custom.iter().map(String::as_str))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_kinds_get_their_own_names() {
        let mut names = KindNames::default();
        let customer = names.add("customer").unwrap();
        assert_eq!(names.add("customer"), Some(customer));
        assert_eq!(names.name(customer), "customer");
        assert_eq!(names.add("email"), Some(Kind::Email));
        assert_eq!(names.add("Bad name"), None);
        assert_eq!(names.name(Kind::KNOWN), "custom");
    }
}
