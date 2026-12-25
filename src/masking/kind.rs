//! Kinds of sensitive data.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Kind {
    Password,
    Card,
    Token,
    Session,
    Iban,
    Identity,
    Email,
    Phone,
    Login,
    Name,
    Address,
    Ip,
    Custom { index: u8 },
}

const BUILTIN: [(Kind, &str); 12] = [
    (Kind::Password, "password"),
    (Kind::Card, "card"),
    (Kind::Token, "token"),
    (Kind::Session, "session"),
    (Kind::Iban, "iban"),
    (Kind::Identity, "identity"),
    (Kind::Email, "email"),
    (Kind::Phone, "phone"),
    (Kind::Login, "login"),
    (Kind::Name, "name"),
    (Kind::Address, "address"),
    (Kind::Ip, "ip"),
];

const KNOWN_VALUE_NAME: &str = "custom";

impl Kind {
    pub(crate) const KNOWN_VALUE: Self = Self::Custom { index: 0 };

    pub(crate) fn has_label(self) -> bool {
        !matches!(self, Self::Password | Self::Card)
    }

    /// Returns the name for a label of a value that has no place for the full name.
    pub(crate) fn short_name(self) -> &'static str {
        match self {
            Self::Password | Self::Phone => "P",
            Self::Card | Self::Custom { .. } => "C",
            Self::Token => "T",
            Self::Session => "S",
            Self::Iban => "IB",
            Self::Identity => "ID",
            Self::Email => "E",
            Self::Login => "L",
            Self::Name => "N",
            Self::Address => "A",
            Self::Ip => "IP",
        }
    }

    /// Tells whether labels have this name without any settings of the user.
    pub(crate) fn is_name_of_label(name: &[u8]) -> bool {
        let builtin = BUILTIN.iter().copied();
        let mut known = builtin.chain([(Self::KNOWN_VALUE, KNOWN_VALUE_NAME)]);
        known.any(|(kind, full_name)| {
            let is_name = name.eq_ignore_ascii_case(full_name.as_bytes())
                || name == kind.short_name().as_bytes();
            kind.has_label() && is_name
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct KindNames {
    custom: Vec<String>,
}

impl Default for KindNames {
    fn default() -> Self {
        Self {
            custom: vec![KNOWN_VALUE_NAME.to_owned()],
        }
    }
}

impl KindNames {
    pub(crate) fn find(&self, name: &str) -> Option<Kind> {
        if let Some((kind, _)) = BUILTIN.iter().find(|item| item.1 == name) {
            return Some(*kind);
        }
        let index = self.custom.iter().position(|known| known == name)?;
        let index = u8::try_from(index).ok()?;
        Some(Kind::Custom { index })
    }

    pub(crate) fn add(&mut self, name: &str) -> Option<Kind> {
        if let Some(kind) = self.find(name) {
            return Some(kind);
        }
        let valid = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
        let starts_with_letter = name.starts_with(|first: char| first.is_ascii_lowercase());
        if name.len() < 2 || !starts_with_letter || !name.bytes().all(valid) {
            return None;
        }
        let index = u8::try_from(self.custom.len()).ok()?;
        self.custom.push(name.to_owned());
        Some(Kind::Custom { index })
    }

    pub(crate) fn name(&self, kind: Kind) -> &str {
        if let Kind::Custom { index } = kind {
            return self
                .custom
                .get(usize::from(index))
                .map_or(KNOWN_VALUE_NAME, String::as_str);
        }
        BUILTIN
            .iter()
            .find(|item| item.0 == kind)
            .map_or(KNOWN_VALUE_NAME, |item| item.1)
    }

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
        assert_eq!(names.add("2fa"), None);
        assert_eq!(names.name(Kind::KNOWN_VALUE), "custom");
    }

    #[test]
    fn the_order_of_kinds_goes_from_the_most_dangerous() {
        let kinds = [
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
            Kind::Ip,
            Kind::KNOWN_VALUE,
        ];
        assert!(kinds.is_sorted());
    }
}
