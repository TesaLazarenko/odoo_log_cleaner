//! Queries and rows of tables.

use super::{assert_redacted, assert_unchanged, redacted};

#[test]
fn sql_functions_around_a_value_are_skipped() {
    for functions in ["lower(unaccent(", "UPPER(unaccent(", "unaccent(lower("] {
        let query = |login: &str| format!("login = {functions}'{login}'))");
        assert_eq!(redacted(&query("crm-bot")), query("[LOGIN]"));
    }
}

#[test]
fn long_queries_and_lists_are_read_to_the_end() {
    let query = |login: &str| {
        let row = format!(" ('{login}', 1),").repeat(120_000);
        format!("INSERT INTO \"res_users\" (\"login\", \"id\") VALUES{row}")
    };
    assert_eq!(redacted(&query("crm-bot")), query("[LOGIN]"));
    let list = |phone: &str| format!("'phone': [{}]", format!("'{phone}', ").repeat(12_000));
    assert_eq!(redacted(&list("067 123 45")), list("[PHONE]"));
}

#[test]
fn sql_values_are_matched_with_columns() {
    assert_redacted(&[
        (
            "INSERT INTO \"res_users\" (\"active\", \"login\", \"password\") VALUES \
            (true, 'crm-bot', 'S3cret'), (false, 'bob', NULL) RETURNING \"id\"",
            "INSERT INTO \"res_users\" (\"active\", \"login\", \"password\") VALUES \
            (true, '[LOGIN]', '[PASSWORD]'), (false, '[LOGIN]', NULL) RETURNING \"id\"",
        ),
        (
            "INSERT INTO \"ir_config_parameter\" (\"key\", \"value\") VALUES \
            ('database.secret', 'abc-1234567')",
            "INSERT INTO \"ir_config_parameter\" (\"key\", \"value\") VALUES \
            ('database.secret', '[TOKEN]')",
        ),
    ]);
    assert_unchanged(&[
        "INSERT INTO \"ir_config_parameter\" (\"key\", \"value\") VALUES \
        ('web.base.url', 'abc-1234567')",
    ]);
}

#[test]
fn tables_with_a_schema_are_read() {
    for table in ["public.res_users", "\"public\".\"res_users\""] {
        let query = |name: &str, password: &str| {
            format!("INSERT INTO {table} (\"name\", \"password\") VALUES ('{name}', '{password}')")
        };
        let expected = query("[NAME]", "[PASSWORD]");
        assert_eq!(redacted(&query("Anna Smith", "S3cretWord")), expected);
    }
}

#[test]
fn expressions_in_unique_keys_are_read() {
    assert_redacted(&[
        (
            "Key (lower(login::text))=(crm-bot) already exists.",
            "Key (lower(login::text))=([LOGIN]) already exists.",
        ),
        (
            "Key (lower(login::text), company_id)=(crm-bot, 1) already exists.",
            "Key (lower(login::text), company_id)=([LOGIN], 1) already exists.",
        ),
    ]);
}

#[test]
fn repeated_keys_are_matched_with_columns() {
    assert_redacted(&[
        (
            "Key (login)=(crm-bot) already exists.",
            "Key (login)=([LOGIN]) already exists.",
        ),
        (
            "Key (login, company_id)=(crm-bot, 1) already exists.",
            "Key (login, company_id)=([LOGIN], 1) already exists.",
        ),
        (
            "Key (login)=(crm) bot) already exists.",
            "Key (login)=([LOGIN]) already exists.",
        ),
    ]);
}

#[test]
fn names_are_hidden_in_batches_of_persons() {
    let batch = |table: &str, name: &str| {
        format!(
            "UPDATE \"{table}\" SET \"name\" = \"__tmp\".\"name\" \
            FROM (VALUES (1, '{name}')) AS \"__tmp\"(\"id\", \"name\")"
        )
    };
    assert_eq!(
        redacted(&batch("res_partner", "Olena Koval")),
        batch("res_partner", "[NAME]")
    );
    assert_unchanged(&[&batch("sale_order", "Olena Koval")]);
}

#[test]
fn rows_without_column_names_are_hidden() {
    assert_redacted(&[
        (
            "DETAIL:  Failing row contains (12, null, Anna Koval, anna.k, a@acme.example, t, \
             2026-12-22 10:00:00.123, 1250.00, 380671234567, 1990-05-06, Main St 5 (left), , x).",
            "DETAIL:  Failing row contains (12, null, [NAME], [NAME], [EMAIL], t, \
             2026-12-22 10:00:00.123, 1250.00, [PHONE], [IDENTITY], [NAME], , x).",
        ),
        (
            "Failing row contains (5, Anna (HR). Boss, +380 67 123 45 67).\nCONTEXT: Main (x).",
            "Failing row contains (5, [NAME], [PHONE]).\nCONTEXT: Main (x).",
        ),
        (
            "Failing row contains (5, $pbkdf2-sha512$600000$abc, Anna",
            "Failing row contains (5, [PASSWORD], [NAME]",
        ),
    ]);
}
