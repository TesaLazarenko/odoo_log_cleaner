//! Records about logins and passwords.

use super::event::first_line;
use super::quoted;
use crate::log::entry::Entry;

/// A login in a database; the database may be unknown.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Account {
    pub(crate) database: Option<String>,
    pub(crate) login: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Login {
    /// A login by API has no address.
    Successful(Account, Option<String>),
    /// The login may be a password that stands in the wrong field.
    Failed(Account),
    Blocked,
    /// The password is right and the second factor is not.
    WrongCode(Account),
    PasswordChange {
        account: Account,
        author: String,
    },
    ResetEmail(Account),
}

impl Login {
    pub(crate) fn read(entry: &Entry<'_>) -> Option<Self> {
        let logger = entry.logger.strip_prefix("odoo.addons.")?;
        let logger = logger.strip_suffix(".models.res_users")?;
        let text = String::from_utf8_lossy(first_line(&entry.message));
        let database = Some(&*entry.database).filter(|name| !matches!(*name, "" | "?" | "None"));
        match logger {
            "base" => of_base(&text, database),
            "auth_signup" => {
                let rest = text.strip_prefix("Password reset email sent for user <")?;
                let (login, _) = rest.rsplit_once("> to <")?;
                Some(Self::ResetEmail(account(database, login)))
            }
            "auth_totp" | "auth_totp_mail" | "auth_totp_mail_enforce" => {
                let starts = ["2FA check: FAIL for ", "2FA check (mail): FAIL for "];
                let user = starts.iter().find_map(|start| text.strip_prefix(start))?;
                let (login, _) = quoted::string(user.split_once(") ")?.1)?;
                Some(Self::WrongCode(account(database, &login)))
            }
            _ => None,
        }
    }
}

fn of_base(text: &str, database: Option<&str>) -> Option<Login> {
    if let Some(rest) = text.strip_prefix("Login successful for ") {
        let (account, address) = attempt(rest, database)?;
        let address = (address != "n/a").then(|| address.to_owned());
        Some(Login::Successful(account, address))
    } else if let Some(rest) = text.strip_prefix("Login failed for ") {
        Some(Login::Failed(attempt(rest, database)?.0))
    } else if text.starts_with("Login attempt ignored for ") {
        Some(Login::Blocked)
    } else {
        let (login, rest) = quoted::string(text.strip_prefix("Password change for ")?)?;
        let (_, rest) = rest.split_once(" by ")?;
        Some(Login::PasswordChange {
            account: account(database, &login),
            author: quoted::string(rest)?.0,
        })
    }
}

/// Reads `db:shop login:kate o'neil from 10.0.0.1`; Odoo 19 and 20 do not write the database.
fn attempt<'a>(text: &'a str, database: Option<&str>) -> Option<(Account, &'a str)> {
    let (user, address) = text.rsplit_once(" from ")?;
    let own = user.strip_prefix("db:");
    let own = own.and_then(|rest| rest.split_once(" login:"));
    let found = match own {
        Some((database, login)) => account(Some(database), login),
        None => account(database, user.strip_prefix("login:")?),
    };
    Some((found, address))
}

fn account(database: Option<&str>, login: &str) -> Account {
    Account {
        database: database.map(str::to_owned),
        login: login.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(module: &str, database: &str, message: &str) -> Option<Login> {
        Login::read(&Entry {
            stamp: "".into(),
            pid: "1".into(),
            level: "INFO".into(),
            database: database.into(),
            logger: format!("odoo.addons.{module}.models.res_users").into(),
            message: format!("{message} \n").into_bytes().into(),
        })
    }

    #[test]
    fn logins_are_read() {
        let address = Some("10.0.0.1".to_owned());
        for (login, written) in [
            ("anna@acme.example", "anna@acme.example"),
            ("kate o'neil", "kate o'neil"),
            (r"ACME\ivan", r"ACME\ivan"),
            ("a from b", "a from b"),
        ] {
            let of = |database| account(database, login);
            let old = format!("db:shop login:{written} from ");
            let new = format!("login:{written} from ");
            for (database, text, expected) in [
                ("None", &old, Some("shop")),
                ("shop", &new, Some("shop")),
                ("None", &new, None),
            ] {
                let success = format!("Login successful for {text}10.0.0.1");
                let expected_login = Login::Successful(of(expected), address.clone());
                assert_eq!(found("base", database, &success), Some(expected_login));
                let api = format!("Login successful for {text}n/a");
                let expected_login = Login::Successful(of(expected), None);
                assert_eq!(found("base", database, &api), Some(expected_login));
                let failure = format!("Login failed for {text}10.0.0.1");
                let expected_login = Login::Failed(of(expected));
                assert_eq!(found("base", database, &failure), Some(expected_login));
            }
        }
        let blocked = "Login attempt ignored for 10.0.0.1 (user 'bob') on shop: 10 failures since";
        assert_eq!(found("base", "shop", blocked), Some(Login::Blocked));
    }

    #[test]
    fn passwords_and_codes_are_read() {
        let of = |login| account(Some("shop"), login);
        for (text, login, author) in [
            (r"'ACME\\ivan' (#5) by 'admin' (#2)", r"ACME\ivan", "admin"),
            (
                "\"kate o'neil\" (#5) by \"kate o'neil\" (#5)",
                "kate o'neil",
                "kate o'neil",
            ),
        ] {
            let text = format!("Password change for {text} from 10.0.0.1");
            let expected = Login::PasswordChange {
                account: of(login),
                author: author.to_owned(),
            };
            assert_eq!(found("base", "shop", &text), Some(expected));
        }
        let email = "Password reset email sent for user <kate o'neil> to <anna@acme.example>";
        let expected = Login::ResetEmail(of("kate o'neil"));
        assert_eq!(found("auth_signup", "shop", email), Some(expected));
        for (module, kind) in [
            ("auth_totp", ""),
            ("auth_totp_mail", " (mail)"),
            ("auth_totp_mail_enforce", " (mail)"),
        ] {
            let text = |result| format!("2FA check{kind}: {result} for res.users(7,) 'anna'");
            let expected = Login::WrongCode(of("anna"));
            assert_eq!(found(module, "shop", &text("FAIL")), Some(expected));
            assert_eq!(found(module, "shop", &text("SUCCESS")), None);
        }
    }

    #[test]
    fn other_records_are_not_logins() {
        let success = "Login successful for login:anna from 10.0.0.1";
        for (module, text) in [
            ("sale", success),
            ("auth_signup", success),
            ("base", "GC'd 5 user log entries"),
            ("base", "Login failed for something else"),
        ] {
            assert_eq!(found(module, "shop", text), None, "{text}");
        }
    }
}
