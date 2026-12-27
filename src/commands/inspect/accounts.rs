//! Who logged in and whose password was changed.
//!
//! Only here the statistics are gathered from the text of the log before masking.

use std::cmp::Reverse;
use std::collections::BTreeSet;

use memchr::memmem;

use super::stats::{Names, Span};
use crate::bytes::Bytes;
use crate::log::entry::Entry;
use crate::log::login::{Account, Login};
use crate::log::record::{Layout, next_record};
use crate::masking::engine::Block;

/// The logins of an account; it has a successful one or a wrong code after the right password.
#[derive(Default)]
pub(super) struct Logins {
    pub(super) successful: u64,
    pub(super) by_api: u64,
    pub(super) wrong_codes: u64,
    /// The time of the successful logins.
    pub(super) span: Span,
}

impl Logins {
    fn merge(&mut self, other: &Self) {
        self.successful += other.successful;
        self.by_api += other.by_api;
        self.wrong_codes += other.wrong_codes;
        self.span.merge(&other.span);
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Visit {
    pub(super) stamp: String,
    pub(super) account: Account,
    pub(super) address: Option<String>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Password {
    pub(super) stamp: String,
    pub(super) account: Account,
    /// Who changed the password; nobody if an email to reset it was sent.
    pub(super) author: Option<String>,
}

#[derive(Default)]
pub(super) struct Accounts {
    top: usize,
    pub(super) known: Names<Account, Logins>,
    /// Failed logins; those without an account may be passwords, so they must not be shown.
    failed: Names<Account, u64>,
    all_failed: u64,
    addresses: Names<(Account, String), ()>,
    pub(super) blocked: u64,
    pub(super) successful: u64,
    pub(super) changed: u64,
    pub(super) sent: u64,
    /// The newest logins, not more than the report shows.
    pub(super) visits: Vec<Visit>,
    pub(super) passwords: Vec<Password>,
}

impl Accounts {
    pub(super) fn new(top: usize) -> Self {
        Self {
            top,
            ..Self::default()
        }
    }

    /// Reads the record that begins at this place, if it does not belong to the previous block.
    pub(super) fn read(&mut self, block: &Block, start: usize, layout: Layout) {
        if start < block.core.start {
            return;
        }
        let end = next_record(&block.data, start, layout).unwrap_or(block.data.len());
        let record = block.data.cut(start, end);
        if memmem::find(record, b"res_users").is_none() {
            return;
        }
        if let Some(entry) = Entry::read(record, layout)
            && let Some(login) = Login::read(&entry)
        {
            self.add(login, &entry.stamp);
        }
    }

    fn add(&mut self, login: Login, stamp: &str) {
        let stamp = stamp.to_owned();
        match login {
            Login::Successful(account, address) => {
                self.successful += 1;
                self.known.change(&account, |own| {
                    own.successful += 1;
                    own.by_api += u64::from(address.is_none());
                    own.span.add(&stamp);
                });
                if let Some(address) = address.clone() {
                    self.addresses.change(&(account.clone(), address), |()| {});
                }
                let visit = Visit {
                    stamp,
                    account,
                    address,
                };
                add_row(&mut self.visits, visit, self.top);
            }
            Login::Failed(account) => {
                self.all_failed += 1;
                self.failed.change(&account, |count| *count += 1);
            }
            Login::Blocked => self.blocked += 1,
            Login::WrongCode(account) => {
                self.known.change(&account, |own| own.wrong_codes += 1);
            }
            Login::PasswordChange { account, author } => {
                self.changed += 1;
                self.add_password(stamp, account, Some(author));
            }
            Login::ResetEmail(account) => {
                self.sent += 1;
                self.add_password(stamp, account, None);
            }
        }
    }

    fn add_password(&mut self, stamp: String, account: Account, author: Option<String>) {
        let password = Password {
            stamp,
            account,
            author,
        };
        add_row(&mut self.passwords, password, self.top);
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.known.merge(other.known, |own, new| own.merge(&new));
        self.failed.merge(other.failed, |own, new| *own += new);
        self.addresses.merge(other.addresses, |(), ()| {});
        for (own, new) in [
            (&mut self.all_failed, other.all_failed),
            (&mut self.blocked, other.blocked),
            (&mut self.successful, other.successful),
            (&mut self.changed, other.changed),
            (&mut self.sent, other.sent),
        ] {
            *own += new;
        }
        self.visits.extend(other.visits);
        keep_newest(&mut self.visits, self.top);
        self.passwords.extend(other.passwords);
        keep_newest(&mut self.passwords, self.top);
    }

    /// Gives the accounts without a database to the only database of the log.
    pub(super) fn set_database(&mut self, name: &str) {
        let full = |account: Account| Account {
            database: account.database.or_else(|| Some(name.to_owned())),
            ..account
        };
        self.known.rename(full, |own, new| own.merge(&new));
        self.failed.rename(full, |own, new| *own += new);
        let pair = |(account, address)| (full(account), address);
        self.addresses.rename(pair, |(), ()| {});
        for visit in &mut self.visits {
            visit.account = full(visit.account.clone());
        }
        for password in &mut self.passwords {
            password.account = full(password.account.clone());
        }
    }

    /// Returns the accounts with the most logins.
    pub(super) fn top(&self) -> Vec<(&Account, &Logins)> {
        let mut rows: Vec<_> = self.known.known.iter().collect();
        rows.sort_by_key(|(_, own)| Reverse(own.successful));
        rows.truncate(self.top);
        rows
    }

    pub(super) fn failed(&self, account: &Account) -> u64 {
        self.failed.known.get(account).copied().unwrap_or_default()
    }

    /// Counts the failed logins that belong to no known account.
    pub(super) fn other_failed(&self) -> u64 {
        let known = self.known.known.keys().map(|account| self.failed(account));
        self.all_failed - known.sum::<u64>()
    }

    pub(super) fn addresses(&self, account: &Account) -> u64 {
        let first = (account.clone(), String::new());
        let own = self.addresses.known.range(first..);
        own.take_while(|((owner, _), ())| owner == account).count() as u64
    }

    pub(super) fn is_empty(&self) -> bool {
        self.known.known.is_empty() && self.all_failed + self.blocked == 0
    }

    /// Tells whether the names need their databases to be told apart.
    pub(super) fn has_several_databases(&self) -> bool {
        let accounts = self.known.known.keys();
        let accounts = accounts.chain(self.passwords.iter().map(|own| &own.account));
        let databases: BTreeSet<_> = accounts.map(|account| &account.database).collect();
        databases.len() > 1
    }
}

fn add_row<Row: Ord>(rows: &mut Vec<Row>, row: Row, top: usize) {
    rows.push(row);
    if rows.len() > top.saturating_mul(4) {
        keep_newest(rows, top);
    }
}

/// Leaves the newest rows in the order of time.
fn keep_newest<Row: Ord>(rows: &mut Vec<Row>, top: usize) {
    rows.sort_unstable();
    rows.drain(..rows.len().saturating_sub(top));
}
