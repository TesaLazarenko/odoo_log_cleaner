//! Recognising sensitive fields by their names.

use crate::bytes::Bytes;
use crate::kind::Kind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Field {
    Password,
    Token,
    Session,
    Cookie,
    Authorization,
    Card,
    Iban,
    Phone,
    Login,
    Email,
    Name,
    Address,
    NameNearPerson,
    AddressNearPerson,
    Code,
    Custom(Kind),
}

impl Field {
    pub(super) fn is_contact(self) -> bool {
        matches!(self, Self::Email | Self::Phone | Self::Login)
    }
}

pub(crate) const STEMS: [&str; 40] = [
    "pass",
    "pwd",
    "token",
    "secret",
    "signature",
    "key",
    "jwt",
    "otp",
    "csrf",
    "hmac",
    "sess",
    "sid",
    "cookie",
    "authorization",
    "card",
    "pan",
    "cvv",
    "cvc",
    "ccnumber",
    "cc_number",
    "iban",
    "acc_",
    "account",
    "phone",
    "mobile",
    "fax",
    "msisdn",
    "login",
    "username",
    "user_name",
    "name",
    "street",
    "address",
    "city",
    "zip",
    "postcode",
    "postal",
    "mail",
    "code",
    "holder",
];

const EXAMINED_TAIL: usize = 48;

pub(crate) fn classify(name: &[u8]) -> Option<Field> {
    let mut buffer = [0; EXAMINED_TAIL * 2];
    let name = normalize(name, &mut buffer);
    exact(name).or_else(|| by_words(name))
}

/// Brings `apiKey`, `X-Api-Key` and `api_key1` to `api_key`.
fn normalize<'a>(name: &[u8], buffer: &'a mut [u8; EXAMINED_TAIL * 2]) -> &'a [u8] {
    let name = name.tail(name.len().saturating_sub(EXAMINED_TAIL));
    let mut length = 0;
    let mut previous = 0_u8;
    let mut push = |byte: u8| {
        if let Some(place) = buffer.get_mut(length) {
            *place = byte;
            length += 1;
        }
    };
    for &byte in name {
        if byte.is_ascii_uppercase() && previous.is_ascii_lowercase() {
            push(b'_');
        }
        push(if byte == b'-' {
            b'_'
        } else {
            byte.to_ascii_lowercase()
        });
        previous = byte;
    }
    let text: &'a [u8] = buffer.get(..length).unwrap_or_default();
    let end = text.skip_back(text.len(), |byte| byte.is_ascii_digit() || byte == b'_');
    text.tail(text.skip(0, |byte| byte == b'_')).cut(0, end)
}

fn exact(name: &[u8]) -> Option<Field> {
    let field = match name {
        b"cookie" | b"set_cookie" | b"http_cookie" => Field::Cookie,
        b"authorization" | b"proxy_authorization" | b"http_authorization" => Field::Authorization,
        b"session_id"
        | b"sessionid"
        | b"session"
        | b"session_key"
        | b"session_token"
        | b"sid"
        | b"session_identifier"
        | b"phpsessid"
        | b"jsessionid" => Field::Session,
        b"card"
        | b"card_number"
        | b"cardnumber"
        | b"card_no"
        | b"cardno"
        | b"card_num"
        | b"pan"
        | b"card_pan"
        | b"card_code"
        | b"cvv"
        | b"cvc"
        | b"card_cvv"
        | b"card_cvc"
        | b"cc_number"
        | b"ccnumber"
        | b"credit_card"
        | b"credit_card_number" => Field::Card,
        b"iban"
        | b"acc_number"
        | b"account_number"
        | b"sanitized_acc_number"
        | b"bank_account"
        | b"sanitized_account_number"
        | b"bank_account_number"
        | b"account_no" => Field::Iban,
        b"login" | b"username" | b"user_name" | b"user_login" | b"login_name" => Field::Login,
        b"code" | b"auth_code" | b"authorization_code" => Field::Code,
        _ => return person(name),
    };
    Some(field)
}

fn person(name: &[u8]) -> Option<Field> {
    let field = match name {
        b"first_name"
        | b"firstname"
        | b"last_name"
        | b"lastname"
        | b"middle_name"
        | b"surname"
        | b"full_name"
        | b"fullname"
        | b"partner_name"
        | b"contact_name"
        | b"customer_name"
        | b"employee_name"
        | b"card_holder"
        | b"cardholder"
        | b"cardholder_name"
        | b"card_name"
        | b"card_holder_name"
        | b"holder_name"
        | b"acc_holder_name"
        | b"account_holder"
        | b"account_holder_name"
        | b"recipient_name"
        | b"sender_name"
        | b"buyer_name"
        | b"payer_name"
        | b"billing_name"
        | b"shipping_name" => Field::Name,
        b"name" | b"display_name" | b"complete_name" => Field::NameNearPerson,
        b"street" | b"street_name" | b"address_line" | b"street_address" | b"address_street"
        | b"private_street" | b"home_address" | b"billing_address" | b"shipping_address"
        | b"delivery_address" => Field::Address,
        b"address" | b"city" | b"zip" | b"zipcode" | b"zip_code" | b"postcode" | b"postal_code" => {
            Field::AddressNearPerson
        }
        _ => return None,
    };
    Some(field)
}

fn by_words(name: &[u8]) -> Option<Field> {
    let start = name.skip_back(name.len(), |byte| byte != b'_');
    let last = name.tail(start);
    let head = name.cut(0, start.saturating_sub(1));
    let previous = head.tail(head.skip_back(head.len(), |byte| byte != b'_'));
    if is_password(last) {
        return Some(Field::Password);
    }
    match last {
        b"hash" | b"crypt" | b"new" | b"old" | b"current" | b"confirm" | b"confirmation"
        | b"value" | b"plain"
            if is_password(previous) =>
        {
            Some(Field::Password)
        }
        b"key" if is_secret_key(previous) => Some(Field::Token),
        b"jwt" | b"otp" | b"totp" | b"csrf" | b"hmac" | b"signature" => Some(Field::Token),
        b"phone" | b"mobile" | b"telephone" | b"fax" | b"msisdn" => Some(Field::Phone),
        b"number" | b"sanitized" if matches!(previous, b"phone" | b"mobile" | b"telephone") => {
            Some(Field::Phone)
        }
        b"email" | b"mail" => Some(Field::Email),
        _ if ["token", "secret", "apikey"]
            .iter()
            .any(|end| last.ends_with(end.as_bytes())) =>
        {
            Some(Field::Token)
        }
        _ => None,
    }
}

fn is_password(word: &[u8]) -> bool {
    matches!(
        word,
        b"password" | b"passwd" | b"passphrase" | b"pwd" | b"pass"
    )
}

fn is_secret_key(previous: &[u8]) -> bool {
    matches!(
        previous,
        b"api"
            | b"private"
            | b"secret"
            | b"access"
            | b"auth"
            | b"encryption"
            | b"account"
            | b"shared"
            | b"merchant"
            | b"master"
            | b"signing"
            | b"webhook"
            | b"client"
            | b"app"
            | b"license"
            | b"hmac"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_names_are_recognised() {
        let cases: [(&[u8], Field); 16] = [
            (b"password", Field::Password),
            (b"new_password1", Field::Password),
            (b"db-passwd", Field::Password),
            (b"password_hash", Field::Password),
            (b"apiKey", Field::Token),
            (b"X-Api-Key", Field::Token),
            (b"clientSecret", Field::Token),
            (b"hash_token", Field::Token),
            (b"session_id", Field::Session),
            (b"Set-Cookie", Field::Cookie),
            (b"cardNumber", Field::Card),
            (b"customer_phone", Field::Phone),
            (b"phone_sanitized", Field::Phone),
            (b"card_holder", Field::Name),
            (b"street2", Field::Address),
            (b"USERNAME", Field::Login),
        ];
        for (name, field) in cases {
            assert_eq!(
                classify(name),
                Some(field),
                "{}",
                String::from_utf8_lossy(name)
            );
        }
    }

    #[test]
    fn harmless_names_are_ignored() {
        let names: [&[u8]; 11] = [
            b"token_type",
            b"password_policy_minlength",
            b"key",
            b"foreign_key",
            b"card_type",
            b"product_id",
            b"filename",
            b"ip_address",
            b"company",
            b"bypass",
            b"country_code",
        ];
        for name in names {
            assert_eq!(classify(name), None, "{}", String::from_utf8_lossy(name));
        }
    }

    #[test]
    fn only_the_end_of_a_long_name_matters() {
        let long = "x".repeat(100) + "_password";
        assert_eq!(classify(long.as_bytes()), Some(Field::Password));
        let growing = "aB".repeat(EXAMINED_TAIL / 2) + "_token";
        assert_eq!(classify(growing.as_bytes()), Some(Field::Token));
    }

    #[test]
    fn every_known_name_has_a_stem() {
        const NAMES: &str = "cookie set_cookie http_cookie authorization proxy_authorization \
            http_authorization session_id sessionid session session_key session_token sid \
            session_identifier phpsessid jsessionid card card_number cardnumber card_no cardno \
            card_num pan card_pan card_code cvv cvc card_cvv card_cvc cc_number ccnumber \
            credit_card credit_card_number iban acc_number account_number sanitized_acc_number \
            bank_account sanitized_account_number bank_account_number account_no login username \
            user_name user_login login_name code auth_code authorization_code \
            first_name firstname last_name lastname middle_name surname full_name fullname \
            partner_name contact_name customer_name employee_name card_holder cardholder \
            cardholder_name card_name card_holder_name holder_name acc_holder_name account_holder \
            account_holder_name recipient_name sender_name buyer_name payer_name billing_name \
            shipping_name name display_name complete_name street street_name address_line \
            street_address address_street private_street home_address billing_address \
            shipping_address delivery_address address city zip zipcode zip_code postcode \
            postal_code password passwd passphrase pwd pass password_hash api_key jwt otp totp \
            csrf hmac signature phone mobile telephone fax msisdn phone_number phone_sanitized \
            email mail token secret apikey";
        let camel = |name: &str| {
            let mut words = name.split('_');
            let mut joined = words.next().unwrap().to_owned();
            for word in words {
                joined += &word[..1].to_ascii_uppercase();
                joined += &word[1..];
            }
            joined
        };
        for name in NAMES.split_whitespace() {
            for spelling in [name.to_owned(), camel(name)] {
                assert!(classify(spelling.as_bytes()).is_some(), "{spelling}");
                let lowercase = spelling.to_ascii_lowercase();
                assert!(
                    STEMS.iter().any(|stem| lowercase.contains(stem)),
                    "{spelling}"
                );
            }
        }
    }
}
