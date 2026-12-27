//! Tables about accounts, and the same in JSON.

use std::io::Write;

use serde_json::{Value, json};

use super::Report;
use super::accounts::{Accounts, Logins};
use super::report::{TIME, amount, local, rest_of};
use super::table::{Table, number, printable, text};
use crate::commands::grouped;
use crate::error::Result;
use crate::language::tr;
use crate::log::login::Account;

impl Report<'_> {
    pub(super) fn print_accounts(&self, output: &mut dyn Write) -> Result<()> {
        let Some(accounts) = &self.stats.accounts else {
            return Ok(());
        };
        if accounts.is_empty() {
            writeln!(output, "\n{}", tr!("Accounts: no logins in these records"))?;
        } else {
            self.print_logins(accounts, output)?;
        }
        self.print_visits(accounts, output)?;
        self.print_passwords(accounts, output)
    }

    fn print_logins(&self, accounts: &Accounts, output: &mut dyn Write) -> Result<()> {
        let count = amount(&accounts.known);
        let title = tr!(
            "Accounts: {count}. Logins and addresses are not hidden",
            count
        );
        writeln!(output, "\n{title}")?;
        let mut table = Table::new(vec![
            number(tr!("successful"), 0),
            number(tr!("by API"), 0),
            number(tr!("failed"), 0),
            number(tr!("wrong code"), 0),
            number(tr!("addresses"), 0),
            text(tr!("first login"), 11),
            text(tr!("last login"), 11),
        ]);
        let shown = accounts.top();
        let mut rest = accounts.successful;
        for (account, own) in &shown {
            rest -= own.successful;
            let counts = [
                own.successful,
                own.by_api,
                accounts.failed(account),
                own.wrong_codes,
                accounts.addresses(account),
            ];
            let mut cells = counts.map(grouped).to_vec();
            cells.extend(self.dates_of(own));
            table.row(cells, &name_of(account, accounts));
        }
        if let Some(count) = rest_of(&accounts.known, shown.len()) {
            let name = format!("… {}", tr!("other accounts: {count}", count));
            table.row(vec![grouped(rest)], &name);
        }
        if !shown.is_empty() {
            table.print(output)?;
        }
        let failed = accounts.other_failed();
        if failed > 0 {
            let text = tr!(
                "Failed logins with other names: {count}. They are not shown: a password may stand \
                there instead of a login",
                count = grouped(failed)
            );
            writeln!(output, "  {text}")?;
        }
        if accounts.blocked > 0 {
            let count = grouped(accounts.blocked);
            let text = tr!("Attempts blocked after many failures: {count}", count);
            writeln!(output, "  {text}")?;
        }
        Ok(())
    }

    fn dates_of(&self, logins: &Logins) -> [String; 2] {
        if logins.successful == 0 {
            return ["–", "–"].map(str::to_owned);
        }
        self.dates(&logins.span)
    }

    fn print_visits(&self, accounts: &Accounts, output: &mut dyn Write) -> Result<()> {
        if accounts.visits.is_empty() {
            return Ok(());
        }
        writeln!(output, "\n{}", tr!("Last logins"))?;
        let mut table = Table::new(vec![text(tr!("when"), 19), text(tr!("from"), 0)]);
        add_earlier(&mut table, accounts.successful, accounts.visits.len());
        for visit in &accounts.visits {
            let address = visit.address.as_deref();
            let address = address.map_or_else(|| "API".to_owned(), printable);
            let cells = vec![local(&visit.stamp, &self.view.zone, TIME), address];
            table.row(cells, &name_of(&visit.account, accounts));
        }
        table.print(output)
    }

    fn print_passwords(&self, accounts: &Accounts, output: &mut dyn Write) -> Result<()> {
        let (changed, sent) = (accounts.changed, accounts.sent);
        if accounts.passwords.is_empty() {
            return Ok(());
        }
        let title = tr!(
            "Passwords: changed {changed}, reset emails sent {sent}",
            changed = grouped(changed),
            sent = grouped(sent)
        );
        writeln!(output, "\n{title}")?;
        let mut table = Table::new(vec![text(tr!("when"), 19), text(tr!("event"), 0)]);
        add_earlier(&mut table, changed + sent, accounts.passwords.len());
        for password in &accounts.passwords {
            let login = name_of(&password.account, accounts);
            let (event, name) = match &password.author {
                None => (tr!("reset email"), login),
                Some(author) if *author == password.account.login => (tr!("changed"), login),
                Some(author) => {
                    let name = tr!("{login}, changed by: {author}", login, author);
                    (tr!("changed"), name)
                }
            };
            let time = local(&password.stamp, &self.view.zone, TIME);
            table.row(vec![time, event.to_owned()], &name);
        }
        table.print(output)
    }

    pub(super) fn accounts(&self) -> Option<Value> {
        let accounts = self.stats.accounts.as_ref()?;
        let row = |(account, own): (&Account, &Logins)| {
            let has_time = own.successful > 0;
            json!({
                "database": account.database,
                "login": account.login,
                "successful": own.successful,
                "by_api": own.by_api,
                "failed": accounts.failed(account),
                "wrong_code": own.wrong_codes,
                "addresses": accounts.addresses(account),
                "first": has_time.then_some(&own.span.first),
                "last": has_time.then_some(&own.span.last),
            })
        };
        let visits = accounts.visits.iter().map(|visit| {
            json!({
                "time": visit.stamp,
                "database": visit.account.database,
                "login": visit.account.login,
                "address": visit.address,
            })
        });
        let passwords = accounts.passwords.iter().map(|password| {
            let is_change = password.author.is_some();
            json!({
                "time": password.stamp,
                "event": if is_change { "change" } else { "reset_email" },
                "database": password.account.database,
                "login": password.account.login,
                "author": password.author,
            })
        });
        Some(json!({
            "count": accounts.known.known.len(),
            "other_failed": accounts.other_failed(),
            "blocked": accounts.blocked,
            "list": accounts.top().into_iter().map(row).collect::<Vec<_>>(),
            "last_logins": visits.collect::<Vec<_>>(),
            "passwords_changed": accounts.changed,
            "reset_emails": accounts.sent,
            "passwords": passwords.collect::<Vec<_>>(),
        }))
    }
}

fn add_earlier(table: &mut Table, count: u64, shown: usize) {
    let earlier = count - shown as u64;
    if earlier > 0 {
        let count = grouped(earlier);
        table.row(Vec::new(), &format!("… {}", tr!("earlier: {count}", count)));
    }
}

fn name_of(account: &Account, accounts: &Accounts) -> String {
    match &account.database {
        Some(database) if accounts.has_several_databases() => {
            format!("{database}: {}", account.login)
        }
        _ => account.login.clone(),
    }
}
