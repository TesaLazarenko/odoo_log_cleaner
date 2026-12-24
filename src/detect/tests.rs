//! Examples of what the rules hide and what they leave alone. All values are made up.

use std::ops::Range;

use super::{Method, Rule, Span, join_overlapping};
use crate::config::Settings;
use crate::kind::Kind;
use crate::mask::{Key, Mode};

fn masked(mode: Mode, text: &str) -> String {
    let key = Key::random().unwrap();
    let engine = Settings::default().engine(mode, &key).unwrap();
    String::from_utf8(engine.clean_text(text.as_bytes()).0).unwrap()
}

fn redacted(text: &str) -> String {
    masked(Mode::Redact, text)
}

fn assert_redacted(cases: &[(&str, &str)]) {
    for (text, expected) in cases {
        assert_eq!(redacted(text), *expected, "для {text}");
    }
}

fn assert_unchanged(texts: &[&str]) {
    for text in texts {
        assert_eq!(redacted(text), *text);
    }
}

#[test]
fn messages_of_odoo_are_known() {
    assert_redacted(&[
        (
            "Login successful for db:odoo17 login:anna@acme.example from 10.1.2.3",
            "Login successful for db:odoo17 login:[EMAIL] from [IP]",
        ),
        (
            "Login failed for db:odoo17 login:My secret 7 from 2001:db8::7",
            "Login failed for db:odoo17 login:[LOGIN] from [IP]",
        ),
        (
            "Password reset email sent for user <crm-bot> to <anna@acme.example>",
            "Password reset email sent for user <[LOGIN]> to <[EMAIL]>",
        ),
        (
            "Password change for 'crm-bot' (#5) by 'admin' (#2) from 10.1.2.3",
            "Password change for '[LOGIN]' (#5) by '[LOGIN]' (#2) from [IP]",
        ),
        (
            "User 2 inserts device log (blYkicMPGtLo4jY-TPTL6kETuMt6rVthZqKY7Su6S5)",
            "User 2 inserts device log ([SESSION])",
        ),
        (
            "call res.users(2,).change_password('0ld-Pass', 'N3w, Pass')",
            "call res.users(2,).change_password('[PASSWORD]', '[PASSWORD]')",
        ),
        (
            "10.1.2.3 S/KXhOyo-W - [22/Dec/2026 16:05:55] \"GET /web HTTP/1.1\" 200",
            "[IP] S/[SESSION] - [22/Dec/2026 16:05:55] \"GET /web HTTP/1.1\" 200",
        ),
    ]);
}

#[test]
fn links_lose_their_secrets() {
    assert_redacted(&[
        (
            "GET /my/orders/6?access_token=945ee317-86d2-4967-907a-d403375bfd5e&page=2 HTTP/1.1",
            "GET /my/orders/6?access_token=[TOKEN]&page=2 HTTP/1.1",
        ),
        (
            "GET /pay?customer_email=anna%40acme.example&customer_phone=%2B380671234567&amount=10",
            "GET /pay?customer_email=[EMAIL]&customer_phone=[PHONE]&amount=10",
        ),
        (
            "GET /web/login?redirect=%2Fweb%3Faccess_token%3DaB3dE6gH9jK2mN5p%26debug%3D1 HTTP",
            "GET /web/login?redirect=%2Fweb%3Faccess_token%3D[TOKEN]%26debug%3D1 HTTP",
        ),
        (
            "401 for https://crm-bot:s3cr3t%21@api.crm.example/v2",
            "401 for https://[LOGIN]:[PASSWORD]@api.crm.example/v2",
        ),
        (
            "&state={\"id\":+1,+\"csrf_token\":+\"KE0E0lpvTXWIZnZghfMOHyWe\",+\"d\":+\"odoo18\"}",
            "&state={\"id\":+1,+\"csrf_token\":+\"[TOKEN]\",+\"d\":+\"odoo18\"}",
        ),
    ]);
}

#[test]
fn fields_of_dictionaries_and_headers_are_hidden() {
    assert_redacted(&[
        (
            "{'name': 'Anna', 'phone': '+380671234567', 'password': \"it's\", 'active': True}",
            "{'name': '[NAME]', 'phone': '[PHONE]', 'password': \"[PASSWORD]\", 'active': True}",
        ),
        (
            "headers={'Authorization': 'Bearer aB3dE6gH9jK2', 'X-Api-Key': 'k3y-0123456789'}",
            "headers={'Authorization': 'Bearer [TOKEN]', 'X-Api-Key': '[TOKEN]'}",
        ),
        (
            "Cookie: frontend_lang=uk_UA; session_id=YGWLnrNIVkj1AHhE3t2g; cids=1",
            "Cookie: frontend_lang=uk_UA; session_id=[SESSION]; cids=1",
        ),
        (
            "{'card_number': '4111111111111111', 'iban': 'DE07522180455429122757'}",
            "{'card_number': '[CARD]', 'iban': '[IBAN]'}",
        ),
        ("password = hunter2", "password = [PASSWORD]"),
    ]);
}

#[test]
fn values_in_quotes_and_lists_are_hidden() {
    assert_redacted(&[
        (
            "Wrong password = \"hunter2\".",
            "Wrong password = \"[PASSWORD]\".",
        ),
        ("password=.Hunter2x", "password=[PASSWORD]"),
        (
            "password: ['hunter2', 'b4']",
            "password: ['[PASSWORD]', '[PASSWORD]']",
        ),
        (
            "password=('hunter2', 'b4')",
            "password=('[PASSWORD]', '[PASSWORD]')",
        ),
        ("password: [hunter2]", "password: [PASSWORD]"),
        ("{'password': '%Tr0ub4dors'}", "{'password': '[PASSWORD]'}"),
        (
            "{username: 'bob', password: 'x1y2'}",
            "{username: '[LOGIN]', password: '[PASSWORD]'}",
        ),
        ("username: \"bob\"", "username: \"[LOGIN]\""),
        ("acc-number: 26001234567890", "acc-number: [IBAN]"),
        ("<td>10.1.2.3</td>", "<td>[IP]</td>"),
    ]);
}

#[test]
fn sql_functions_around_a_value_are_skipped() {
    for functions in ["lower(unaccent(", "UPPER(unaccent(", "unaccent(lower("] {
        let query = |login: &str| format!("login = {functions}'{login}'))");
        assert_eq!(redacted(&query("crm-bot")), query("[LOGIN]"));
    }
}

#[test]
fn a_password_with_a_dot_is_not_a_column() {
    assert_redacted(&[
        ("db_password = ab12.cd34", "db_password = [PASSWORD]"),
        ("login = olena.k", "login = [LOGIN]"),
        ("password = Secret.", "password = [PASSWORD]"),
    ]);
}

#[test]
fn values_split_by_the_log_are_joined() {
    assert_redacted(&[
        (
            "(b'set-cookie',\n  b'session_id=YGWLnrNIVkj1AHhE3t2g'\n  b'qTy6Yj4taAvWXI4Z; Path=/'),",
            "(b'set-cookie',\n  b'session_id=[SESSION]'\n  b'; Path=/'),",
        ),
        (
            "Content-Transfer-Encoding: quoted-printable\\r\\n\\r\\n\
            href=3D\"/web/reset_password?token=3DoTIvMdp=\\r\\n69khAb3dE6gH&amp;db=3Dx\"",
            "Content-Transfer-Encoding: quoted-printable\\r\\n\\r\\n\
            href=3D\"/web/reset_password?token=3D[TOKEN]=\\r\\n&amp;db=3Dx\"",
        ),
    ]);
}

#[test]
fn parts_of_a_letter_without_codes_are_read_as_they_are() {
    assert_redacted(&[(
        "Content-Transfer-Encoding: quoted-printable\\r\\n?token=3DaB3dE6gH9jK2\\r\\n\
        GET /my?access_token=71930a7f-79e8-4e8a-814b-d50764efd324 HTTP",
        "Content-Transfer-Encoding: quoted-printable\\r\\n?token=3D[TOKEN]\\r\\n\
        GET /my?access_token=[TOKEN] HTTP",
    )]);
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
fn names_count_only_next_to_a_person() {
    assert_redacted(&[(
        "{'name': 'Anna', 'email': 'anna@acme.example'}",
        "{'name': '[NAME]', 'email': '[EMAIL]'}",
    )]);
    assert_unchanged(&["{'name': 'Anna', 'state': 'done'}"]);
}

#[test]
fn a_login_that_may_be_a_password_has_no_label() {
    for (text, expected) in [
        (
            "Login failed for db:x login:Secret7 from 10.1.2.3",
            "login:[LOGIN] from",
        ),
        (
            "password reset attempt for <crm-bot>",
            "password reset attempt for <[LOGIN]>",
        ),
        (
            "Login successful for db:x login:crm-bot from 10.1.2.3",
            "login:[LOGIN:",
        ),
        (
            "Login failed for db:x login:anna@acme.example from 10.1.2.3",
            "login:[EMAIL:",
        ),
    ] {
        let found = masked(Mode::Label, text);
        assert!(found.contains(expected), "{found}");
    }
}

#[test]
fn names_inside_a_hidden_value_are_not_read() {
    assert_redacted(&[(
        "{'password': \"abc token=\", 'state': 'done'}",
        "{'password': \"[PASSWORD]\", 'state': 'done'}",
    )]);
}

#[test]
fn an_indented_assignment_is_code_only_in_a_traceback() {
    assert_redacted(&[(
        "message\n    password = hunter2x",
        "message\n    password = [PASSWORD]",
    )]);
    assert_unchanged(&["  File \"/a.py\", line 1, in x\n    password = hunter2x"]);
}

#[test]
fn a_long_word_after_a_colon_is_a_token() {
    assert_redacted(&[("token: abcdefghijklmnop", "token: [TOKEN]")]);
    assert_unchanged(&["token: abcdefghijklmno"]);
}

#[test]
fn values_are_recognised_by_their_look() {
    assert_redacted(&[
        (
            "paid with 4111 1111 1111 1111 yesterday",
            "paid with [CARD] yesterday",
        ),
        (
            "got eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXZhbHVl!",
            "got [TOKEN]!",
        ),
        ("ask anna.k@acme.example.", "ask [EMAIL]."),
        (" <anna@acme.example>", " <[EMAIL]>"),
        (
            "\"Olena Kovalenko\" <olena@acme.example>",
            "\"[NAME]\" <[EMAIL]>",
        ),
    ]);
}

#[test]
fn phones_have_from_8_to_15_digits() {
    assert_redacted(&[("+12345678", "[PHONE]"), ("+123456789012345", "[PHONE]")]);
    assert_unchanged(&["+1234567", "+1234567890123456"]);
}

#[test]
fn cards_have_from_13_to_19_digits() {
    assert_redacted(&[
        ("4000000000006", "[CARD]"),
        ("4000000000000000006", "[CARD]"),
    ]);
    assert_unchanged(&["400000000002", "40000000000000000002"]);
}

#[test]
fn ibans_may_have_spaces() {
    assert_redacted(&[("DE89 3704 0044 0532 0130 00", "[IBAN]")]);
    assert_unchanged(&["DE88 3704 0044 0532 0130 00"]);
}

#[test]
fn keys_of_services_have_a_long_rest() {
    let key = |length: usize| format!("ghp_{}", "a".repeat(length));
    assert_eq!(redacted(&key(30)), "[TOKEN]");
    assert_unchanged(&[&key(29)]);
}

#[test]
fn password_hashes_are_hidden() {
    assert_redacted(&[(
        "$pbkdf2-sha512$25000$abcdefghijkl$mnopqrstuvwxyz0123456789",
        "[PASSWORD]",
    )]);
}

#[test]
fn private_keys_are_hidden_to_their_end() {
    let begin = "-----BEGIN RSA PRIVATE KEY-----\nabc\n";
    let whole = format!("key\n{begin}-----END RSA PRIVATE KEY-----\nnext line");
    assert_eq!(redacted(&whole), "key\n[PASSWORD]\nnext line");
    let unfinished = format!("key\n{begin}next line");
    assert_eq!(redacted(&unfinished), "key\n[PASSWORD]");
    assert_unchanged(&["-----BEGIN CERTIFICATE-----\nabc\n"]);
}

#[test]
fn random_uuids_in_paths_are_tokens() {
    assert_redacted(&[(
        "/my/orders/945ee317-86d2-4967-907a-d403375bfd5e/x",
        "/my/orders/[TOKEN]/x",
    )]);
    assert_unchanged(&[
        "/my/orders/945ee317-86d2-1967-907a-d403375bfd5e/x",
        "order 945ee317-86d2-4967-907a-d403375bfd5e/x",
    ]);
}

#[test]
fn secrets_without_a_field_name_are_found() {
    assert_redacted(&[
        (
            "authenticate('db', 'bob', 'pw1x', {})",
            "authenticate('db', '[LOGIN]', '[PASSWORD]', {})",
        ),
        (
            "execute_kw('db', 2, 'pw1x', 'res.users')",
            "execute_kw('db', 2, '[PASSWORD]', 'res.users')",
        ),
        (
            "set_param('database.secret', 'ab12cd34')",
            "set_param('database.secret', '[TOKEN]')",
        ),
        ("AUTH PLAIN AGJvYgBwdzF4", "AUTH PLAIN [PASSWORD]"),
        ("send: 'dGVzdA==\\r\\n'", "send: '[PASSWORD]\\r\\n'"),
        (
            "session rotated: aaaaaaaabbbb -> ccccccccdddd",
            "session rotated: [SESSION] -> [SESSION]",
        ),
        (
            "/sessions/ab/abcdefabcdefabcdefabcdef",
            "/sessions/[SESSION]/[SESSION]",
        ),
        (
            "hooks.slack.com/services/T000/B000/abcdefabcdefabcd99",
            "hooks.slack.com/services/T000/B000/[TOKEN]",
        ),
        ("api.telegram.org/bot123:abc", "api.telegram.org/bot[TOKEN]"),
        ("/survey/start/71930a7f1234", "/survey/start/[TOKEN]"),
    ]);
    assert_unchanged(&[
        "set_param('web.base.url', 'ab12cd34')",
        "send: 'data\\r\\n'",
        "send: 'QUIT\\r\\n'",
    ]);
}

#[test]
fn a_letter_body_is_hidden_up_to_the_boundary() {
    let letter = "Content-Transfer-Encoding: base64\n\nYWJj\nZGVm\n--b1\nafter";
    let expected = "Content-Transfer-Encoding: base64\n\n[TOKEN]\n[TOKEN]\n--b1\nafter";
    let escaped = |text: &str| text.replace('\n', "\\r\\n");
    assert_redacted(&[(letter, expected), (&escaped(letter), &escaped(expected))]);
}

#[test]
fn a_session_in_the_ident_of_a_json_record_is_hidden() {
    let record = |ident: &str| {
        format!("{{\"levelname\": \"INFO\", \"ident\":\"{ident}\", \"message\": \"x\"}}")
    };
    assert_eq!(redacted(&record("S/KXhOyo-W")), record("S/[SESSION]"));
}

#[test]
fn passwords_in_xml_are_hidden() {
    assert_redacted(&[
        (
            "<wsse:Password Type=\"http://x/a#PasswordText\">hunter2</wsse:Password>",
            "<wsse:Password Type=\"http://x/a#PasswordText\">[PASSWORD]</wsse:Password>",
        ),
        (
            "<password type='x'>my long pass</password>",
            "<password type='x'>[PASSWORD]</password>",
        ),
        (
            "<member><name>password</name>\n<value><string>hunter2</string></value></member>",
            "<member><name>password</name>\n<value><string>[PASSWORD]</string></value></member>",
        ),
        (
            "<password><![CDATA[a<b>c]]></password>",
            "<password><![CDATA[[PASSWORD]]]></password>",
        ),
    ]);
    assert_unchanged(&[
        "<password/><value>5</value>",
        "<td>password</td><td>policy</td>",
    ]);
}

#[test]
fn fields_of_forms_are_hidden() {
    assert_redacted(&[
        (
            "[('password', 'hunter2'), ('login', 'olena.k'), ('pin', 4821)]",
            "[('password', '[PASSWORD]'), ('login', '[LOGIN]'), ('pin', [PASSWORD])]",
        ),
        (
            "[[\"password\", \"hunter2\"]]",
            "[[\"password\", \"[PASSWORD]\"]]",
        ),
        (
            "name='password', value='hunter2'",
            "name='password', value='[PASSWORD]'",
        ),
        (
            "{\"key\": \"password\", \"value\": \"hunter2\"}",
            "{\"key\": \"password\", \"value\": \"[PASSWORD]\"}",
        ),
        (
            "<input name=\"password\" type=\"password\" value=\"hunter2\">",
            "<input name=\"password\" type=\"password\" value=\"[PASSWORD]\">",
        ),
    ]);
    for line_break in ["\r\n", "\n", "\\r\\n"] {
        let form = |value: &str| {
            let text = format!("form-data; name=\"password\"||{value}|--b1|");
            text.replace('|', line_break)
        };
        assert_eq!(redacted(&form("hunter 2")), form("[PASSWORD]"));
    }
    assert_unchanged(&[
        "read(['login', 'password', 'name'])",
        "['password', 'login']",
        "INSERT INTO \"res_users\" (\"login\", \"id\") SELECT 1",
        "[('password', 'Password'), ('token', 'Token')]",
    ]);
}

#[test]
fn other_names_of_secrets_are_known() {
    assert_redacted(&[
        ("PGPASSWORD=hunter2 psql", "PGPASSWORD=[PASSWORD] psql"),
        ("dbpassword=hunter2", "dbpassword=[PASSWORD]"),
        (
            "{'passwords': ['hunter2', 'x1']}",
            "{'passwords': ['[PASSWORD]', '[PASSWORD]']}",
        ),
        (
            "{'tokens': ['ab12cd'], 'api_keys': ['ef34gh']}",
            "{'tokens': ['[TOKEN]'], 'api_keys': ['[TOKEN]']}",
        ),
        (
            "{'credentials': 'hunter2', 'pin': '4821', 'passcode': 'abc'}",
            "{'credentials': '[PASSWORD]', 'pin': '[PASSWORD]', 'passcode': '[PASSWORD]'}",
        ),
    ]);
    assert_unchanged(&[
        "Invalid credentials: user is archived",
        "'max_tokens': 128000, 'total_tokens': 1234567",
    ]);
}

#[test]
fn passwords_in_commands_are_hidden() {
    assert_redacted(&[
        (
            "odoo-bin --db_password hunter2 -d shop",
            "odoo-bin --db_password [PASSWORD] -d shop",
        ),
        (
            "['odoo-bin', '--db_password', 'hunter2']",
            "['odoo-bin', '--db_password', '[PASSWORD]']",
        ),
        (
            "curl -u olena:hunter2 https://api.example",
            "curl -u [LOGIN]:[PASSWORD] https://api.example",
        ),
        (
            "curl --user='olena:hunt er2' https://api.example",
            "curl --user='[LOGIN]:[PASSWORD]' https://api.example",
        ),
        (
            "['curl', '-u', 'olena:hunter2']",
            "['curl', '-u', '[LOGIN]:[PASSWORD]']",
        ),
        ("password='''hunter2'''", "password='''[PASSWORD]'''"),
        (
            "password = \"\"\"a 'b' c\"\"\"",
            "password = \"\"\"[PASSWORD]\"\"\"",
        ),
    ]);
    assert_unchanged(&[
        "docker run -u 1000:1000 odoo",
        "odoo-bin -u sale,stock -d shop",
        "curl --user-agent olc:1 https://api.example",
        "usage: x [--password] [--verbose]",
    ]);
}

#[test]
fn a_value_inside_a_call_is_hidden() {
    assert_redacted(&[
        (
            "{'password': Markup('hunter2')}",
            "{'password': Markup('[PASSWORD]')}",
        ),
        (
            "{'name': Markup('Olena K'), 'email': 'o@acme.example'}",
            "{'name': Markup('[NAME]'), 'email': '[EMAIL]'}",
        ),
        (
            "{'password': SecretStr(hunter2)}",
            "{'password': [PASSWORD]}",
        ),
    ]);
    assert_unchanged(&["  File \"/a.py\", line 1, in x\n    password = os.environ.get('DB_PASS')"]);
}

#[test]
fn documents_and_birthdays_are_hidden() {
    assert_redacted(&[
        (
            "{'identification_id': 'AB123456', 'passport_id': 'FE112233', 'ssnid': '123-45-6789'}",
            "{'identification_id': '[IDENTITY]', 'passport_id': '[IDENTITY]', \
            'ssnid': '[IDENTITY]'}",
        ),
        (
            "{'birthday': datetime.date(1990, 5, 6), 'vat': 'UA12345678'}",
            "{'birthday': datetime.date([IDENTITY]), 'vat': '[IDENTITY]'}",
        ),
        (
            "INSERT INTO \"hr_employee\" (\"birthday\") VALUES ('1990-05-06')",
            "INSERT INTO \"hr_employee\" (\"birthday\") VALUES ('[IDENTITY]')",
        ),
    ]);
    assert_unchanged(&[
        "{'birthday': False, 'vat': False}",
        "vat: 1250000.00",
        "{'vat': 20.0}",
    ]);
}

#[test]
fn keys_of_popular_services_are_known() {
    let rest = "Zx81mKq20vTrAb12Cd34Ef56Gh78Jk90Mn12Pq34";
    for start in [
        "sk-", "npm_", "hf_", "GOCSPX-", "ghu_", "shpca_", "dop_v1_", "glrt-", "xoxr-",
    ] {
        assert_eq!(
            redacted(&format!("got {start}{rest} here")),
            "got [TOKEN] here"
        );
    }
    let facebook = format!("got EAAC{rest}{rest} here");
    assert_eq!(redacted(&facebook), "got [TOKEN] here");
    assert_unchanged(&[
        "the locale sk-SK",
        "task-1234567890123456789012345678901234567890",
    ]);
}

#[test]
fn windows_line_breaks_do_not_open_secrets() {
    assert_redacted(&[
        (
            "(b'set-cookie',\r\n  b'session_id=YGWLnrNIVkj1AHhE3t2g'\r\n  b'qTy6Yj4taAvWXI4Z'),",
            "(b'set-cookie',\r\n  b'session_id=[SESSION]'\r\n  b''),",
        ),
        (
            "Content-Transfer-Encoding: base64\r\n\r\nYWJj\r\nZGVm\r\n--b1\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n[TOKEN]\r\n[TOKEN]\r\n--b1\r\n",
        ),
        (
            "Authorization: Bearer Zx81mKq20vTr\r\nHost: x",
            "Authorization: Bearer [TOKEN]\r\nHost: x",
        ),
    ]);
}

#[test]
fn a_disabled_kind_does_not_open_other_secrets() {
    let settings = |disabled: Vec<Kind>| Settings {
        disabled,
        ..Settings::default()
    };
    let clean = |disabled: Vec<Kind>, text: &str| {
        let key = Key::random().unwrap();
        let engine = settings(disabled).engine(Mode::Redact, &key).unwrap();
        String::from_utf8(engine.clean_text(text.as_bytes()).0).unwrap()
    };
    let text = "{'display_name': 'Olena <olena@acme.example>', 'street': 'Main 1, +380671234567'}";
    let expected = "{'display_name': 'Olena <[EMAIL]>', 'street': 'Main 1, [PHONE]'}";
    assert_eq!(clean(vec![Kind::Name, Kind::Address], text), expected);
    let text = "{'birthday': '1990-05-06'}";
    assert_eq!(clean(vec![Kind::Identity], text), text);
}

/// Long lines without spaces took minutes when every name read the rest of the line.
#[test]
fn repeated_names_in_a_long_line_are_read_once() {
    for (part, count) in [
        ("code=", 400_000),
        ("$6$", 600_000),
        ("sk-live.", 200_000),
        ("eyJ-", 400_000),
        ("/webhooks/a1", 150_000),
        ("cookie: ", 200_000),
        ("cookie=", 200_000),
        ("a@a://a@", 100_000),
        ("sk-", 400_000),
        ("<login password='a'>", 50_000),
        ("'code': ['a', ", 100_000),
        ("vat = f(", 200_000),
        ("credentials=A(b='c', ", 50_000),
        ("tokens: x(y='", 60_000),
    ] {
        let started = std::time::Instant::now();
        redacted(&part.repeat(count));
        assert!(started.elapsed().as_secs() < 10, "{part}");
    }
}

#[test]
fn every_header_of_one_line_is_read() {
    assert_redacted(&[
        (
            r"reply: 'HTTP/1.1 200 OK\r\nSet-Cookie: lang=uk; Path=/\r\nSet-Cookie: tid=aB3dE6gH9jK2; Path=/\r\n'",
            r"reply: 'HTTP/1.1 200 OK\r\nSet-Cookie: lang=uk; Path=/\r\nSet-Cookie: tid=[TOKEN]; Path=/\r\n'",
        ),
        (
            r"Proxy-Authorization: Basic Ym9iOnMzY3IzdA==\r\nAuthorization: Custom Zm9v-s3cr3tvalue\r\n",
            r"Proxy-Authorization: Basic [TOKEN]\r\nAuthorization: [TOKEN]\r\n",
        ),
    ]);
}

#[test]
fn names_between_a_field_and_its_value_are_read() {
    assert_redacted(&[
        (
            r#"<login password="S3cretQw">bob</login>"#,
            r#"<login password="[PASSWORD]">[LOGIN]</login>"#,
        ),
        (
            r#"<card cvv="123" holder_name="Olena Koval">4111111111111111</card>"#,
            r#"<card cvv="[CARD]" holder_name="[NAME]">[CARD]</card>"#,
        ),
        (
            r#"<input name="login" data-password="S3cretQw" value="bob"/>"#,
            r#"<input name="login" data-password="[PASSWORD]" value="[LOGIN]"/>"#,
        ),
    ]);
}

#[test]
fn lists_inside_lists_are_read() {
    assert_redacted(&[
        (
            "{'tokens': [Token(access_token=['aB3dE6gH9jK2'], id=1)]}",
            "{'tokens': [Token(access_token=['[TOKEN]'], id=1)]}",
        ),
        (
            "tokens=['aB3dE6gH9jK2', Token(token=['zB3dE6gH9jK9'])]",
            "tokens=['[TOKEN]', Token(token=['[TOKEN]'])]",
        ),
        (
            "{'phone': [\"x 'phone': ['067 123 45 67']\"]}",
            "{'phone': [\"x 'phone': ['[PHONE]']\"]}",
        ),
    ]);
}

#[test]
fn a_password_that_looks_like_a_call_is_hidden() {
    for text in [
        "\"password\": Xk(9)pQ2z7",
        "name='pwd' value=Zq8638491(k)Kx",
        "password=Xk7Lm(\"a\")",
        "password=Zq9014319Kx(\"a\".\"b\" = 1",
    ] {
        let masked = redacted(text);
        for part in ["Xk", "pQ2", "Zq", "Kx", "\"a\""] {
            assert!(!masked.contains(part), "{masked}");
        }
    }
}

#[test]
fn quoted_text_of_a_tag_is_hidden() {
    assert_redacted(&[
        (
            "<session_id>\"YGWLnrNIVkj1AHhE3t2g\"</session_id>",
            "<session_id>\"[SESSION]\"</session_id>",
        ),
        ("<iban>'Zq7044671Kx'</iban>", "<iban>'[IBAN]'</iban>"),
        (
            "<password>\"a\"b</password>",
            "<password>[PASSWORD]</password>",
        ),
    ]);
}

#[test]
fn pairs_of_names_are_not_secrets() {
    assert_unchanged(&[
        "search_read([], ['login', 'active'])",
        "search_read([], ['login', 'partner_share'])",
        "fields ['password', 'write_date'] of res.users",
        "order [('login', 'asc'), ('phone', 'DESC')]",
        "[('api_key', 'API Key'), ('basic', 'Basic Auth')]",
    ]);
    assert_redacted(&[
        (
            "[['a', 'b'], ['login', 'bob'], ['password', 'x1']]",
            "[['a', 'b'], ['login', '[LOGIN]'], ['password', '[PASSWORD]']]",
        ),
        (
            "('password', Markup('S3cretQw'))",
            "('password', Markup('[PASSWORD]'))",
        ),
    ]);
}

#[test]
fn sums_and_counts_are_not_secrets() {
    assert_unchanged(&[
        "{'price_vat': 208.33333333333334, 'amount_vat': 1250.0000001}",
        "{'vat': 262.49999999999994} then 262.49999999999994",
        "{'vat': -1250.00, 'price_vat': '1,250.00', 'total_vat': '1.250,00 EUR'}",
        "total vat: 1234.5678",
        "Field account.tax.vat: 20.000000",
        "{'vat': 6.123233995736766e-17, 'amount_vat': 1250000}",
        "{'tokens': 1234567, 'model': 'gpt-4.1'}",
        "{'num_tokens': 152340, 'used_tokens': '128k'}",
        "Tokens: 152340 used",
        "x-ratelimit-remaining-tokens: 1499900",
        "Imported cards: 250",
        "{'cards': 250, 'passwords': 12, 'pins': 3, 'is_pinned': True}",
    ]);
    assert_redacted(&[
        ("{'vat': '06.05.1990'}", "{'vat': '[IDENTITY]'}"),
        ("{'pins': ['4821']}", "{'pins': ['[PASSWORD]']}"),
        ("{'cards': ['4111111111111111']}", "{'cards': ['[CARD]']}"),
    ]);
}

#[test]
fn ordinary_words_near_new_names_stay() {
    assert_unchanged(&[
        "module pos_pin: creating or updating database tables",
        "Field hr.employee.pin: unknown comodel_name",
        "{'credentials': 'same-origin'} Sec-Fetch-Site: same-origin",
        "GET /sk-sk/shop/category/nabytok-kancelarske-stolicky-15 HTTP/1.1",
        "GET /shop/sk-kablovy-organizer-na-stol-biely-plast-123 HTTP/1.1",
        "image SK-12345-BLACK-LARGE-STEEL-FRAME-WITH-ARMREST",
        "checksum eaa1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ff ok",
        "at hf_transformers_model_loading_utilities_bert_base_uncased/a",
        "npm_package_dependencies_react_router_dom",
    ]);
}

#[test]
fn numbers_of_documents_are_hidden_under_long_names() {
    for name in [
        "permit_no",
        "employee_passport_number",
        "employee_identification_id",
        "partner_vat_number",
        "taxnumber",
        "VATNumber",
    ] {
        let record = |value: &str| format!("{{'{name}': '{value}'}}");
        assert_eq!(redacted(&record("AB1234568")), record("[IDENTITY]"));
    }
}

#[test]
fn quotes_inside_a_triple_quoted_password_are_hidden() {
    assert_redacted(&[(
        "password = \'\'\'it's S3cret\'\'\'",
        "password = \'\'\'[PASSWORD]\'\'\'",
    )]);
}

#[test]
fn all_forms_of_the_user_of_curl_are_hidden() {
    for start in ["'--user', '", "'-u','", "\"--user\", \"", "\"-u\",\""] {
        let quote = start.chars().last().unwrap();
        let command = |user: &str| format!("curl {start}{user}{quote}");
        assert_eq!(
            redacted(&command("bob:S3cretQw")),
            command("[LOGIN]:[PASSWORD]")
        );
    }
}

#[test]
fn an_address_in_a_link_is_hidden_without_the_kind_login() {
    let clean = |disabled: Kind, text: &str| {
        let settings = Settings {
            disabled: vec![disabled],
            ..Settings::default()
        };
        let engine = settings.engine(Mode::Redact, &Key::random().unwrap());
        String::from_utf8(engine.unwrap().clean_text(text.as_bytes()).0).unwrap()
    };
    assert_eq!(
        clean(
            Kind::Login,
            "smtp://olena@acme.example:Tr0ub4dor@mail.example:587/"
        ),
        "smtp://[EMAIL]:[PASSWORD]@mail.example:587/"
    );
    assert_eq!(
        clean(Kind::Token, "https://olena@acme.example@x.example/"),
        "https://[EMAIL]@x.example/"
    );
    assert_eq!(
        clean(Kind::Password, "https://olena:Tr0ub4dor@x.example/"),
        "https://[LOGIN]:Tr0ub4dor@x.example/"
    );
}

#[test]
fn arguments_with_names_are_hidden() {
    let long = "x y ".repeat(80);
    let open =
        format!("credentials=Credentials(login='bob77', password='S3cretQ1', extra='{long}')");
    let hidden = open
        .replace("bob77", "[LOGIN]")
        .replace("S3cretQ1", "[PASSWORD]")
        .replace(&long, "[PASSWORD]");
    assert_redacted(&[
        (
            "credentials=Credentials(login='bob77', password='S3cretQ1')",
            "credentials=Credentials(login='[LOGIN]', password='[PASSWORD]')",
        ),
        (
            "credentials=(login='bob77')",
            "credentials=(login='[LOGIN]')",
        ),
        (
            "tokens = Tokens(value='aB3dE6gH9jK7')",
            "tokens = Tokens([TOKEN])",
        ),
        (
            "password: Secret(value='S3cretQ1') x",
            "password: Secret([PASSWORD]) x",
        ),
        (&open, &hidden),
    ]);
    assert_unchanged(&["Failed auth, credentials=res.users(2,), 'credentials': res.users(5,)"]);
}

#[test]
fn arguments_of_nested_objects_are_hidden() {
    let secrets = ["bob77", "aB3dE6gH9jK7", "S3cretQ1", "Kx9Zq", "retQ1", "x77"];
    for text in [
        "credentials=[Credentials(login='bob77', role='x')]",
        "credentials=(Credentials(login='bob77'), 5)",
        "credentials: OAuth2Token(access_token='aB3dE6gH9jK7', x=1)",
        "credentials=OAuth2Credentials(token='aB3dE6gH9jK7', login='bob77')",
        "password=OAuth2Credentials(token='aB3dE6gH9jK7')",
        "credentials=Credentials(uid=2,password='S3cretQ1')",
        "credentials=Credentials(user=User(login='bob77'))",
        "credentials=Credentials(password=Markup('S3cretQ1'))",
        "credentials=login='bob77'",
        "passwords=[Password(value='S3cretQ1')]",
        "credentials=Credentials(login='bob77', password='ab),Kx9Zq')",
        "credentials=Credentials(login='bob77', password='S3c);retQ1')",
        "credentials=Credentials(login='bob) x77', password='S3cretQ1')",
        "password=Secret(value='ab),Kx9Zq')",
        "?password=S3cretQ1='}",
    ] {
        let json = format!("{{\"message\": {}}}", serde_json::to_string(text).unwrap());
        for text in [text, &json] {
            let found = redacted(text);
            let open = secrets.iter().find(|secret| found.contains(**secret));
            assert_eq!(open, None, "{text} -> {found}");
        }
    }
}

#[test]
fn a_password_may_look_like_a_field() {
    assert_redacted(&[
        ("password: 'pin: hunter two'", "password: '[PASSWORD]'"),
        (
            "Authorization: token: ab cd9 efgh12",
            "Authorization: [TOKEN]",
        ),
        (
            "Authorization: token=\"aB3dE6gH9jK7\", x=\"other9\"",
            "Authorization: [TOKEN]",
        ),
    ]);
}

#[test]
fn a_field_after_a_title_is_read() {
    assert_redacted(&[
        (
            "Tokens: 'access_token': 'aB3dE6gH9jK7'",
            "Tokens: 'access_token': '[TOKEN]'",
        ),
        (
            "Invalid credentials: 'login': 'bob77', 'password': 'S3cretQ1'",
            "Invalid credentials: 'login': '[LOGIN]', 'password': '[PASSWORD]'",
        ),
        (
            "Invalid credentials: refresh_access_token: aB3dE6gH9jK7",
            "Invalid credentials: refresh_access_token: [TOKEN]",
        ),
        (
            "Passwords: admin_password = 'S3cretQ1'",
            "Passwords: admin_password = '[PASSWORD]'",
        ),
        ("password: secret:abc", "password: [PASSWORD]"),
        (
            "'password': ZqHVRX(dZCRF8yW, x",
            "'password': [PASSWORD], x",
        ),
        (
            "'password': ZqHVRX(dZCRF8yW, x ('login', 'bob')",
            "'password': [PASSWORD], x ('login', '[LOGIN]')",
        ),
        (
            "'password': Secret(5, 'S3cretQ1')",
            "'password': Secret([PASSWORD])",
        ),
        ("{'password': aBcD(eFgH)}", "{'password': [PASSWORD]}"),
    ]);
}

#[test]
fn other_text_in_a_tag_does_not_open_the_value() {
    assert_redacted(&[
        (
            "<phone>0671234567, 0501234567</phone>",
            "<phone>[PHONE], [PHONE]</phone>",
        ),
        (
            "<phone>0671234567 (mobile)</phone>",
            "<phone>[PHONE] (mobile)</phone>",
        ),
        (
            "<phone>067-123-45-67 ext. 5</phone>",
            "<phone>[PHONE] ext. 5</phone>",
        ),
        (
            "<acc_number>UA12345678901234 (UAH)</acc_number>",
            "<acc_number>[IBAN] (UAH)</acc_number>",
        ),
        (
            "<card_number>4821480000001234 (Visa)</card_number>",
            "<card_number>[CARD] (Visa)</card_number>",
        ),
        (
            "<session_id>aB3dE6gH9jK2lmNoP expired</session_id>",
            "<session_id>[SESSION] expired</session_id>",
        ),
    ]);
}

#[test]
fn values_of_a_selection_are_not_secrets() {
    assert_unchanged(&[
        "[['signature', 'Online Signature'], ['payment', 'Online Payment']]",
        "[('token', 'Payment Token'), ('login', 'User Login')]",
        "[('token', 'Invited people only'), ('public', 'Anyone with the link')]",
        "WHERE (\"ir_ui_view\".\"visibility\" IN ('password', 'connected')) SMTPServerDisconnected",
        "[('access_mode', 'in', ('token', 'public'))]",
        "[(\\\"access_mode\\\", \\\"not in\\\", ('token', 'public'))]",
        "ValueError: 'foo' not in ('password', 'connected')",
    ]);
    assert_redacted(&[(
        "[('login', 'bob'), ('token', 'Bearer aBcDeFgHiJkL')]",
        "[('login', '[LOGIN]'), ('token', 'Bearer [TOKEN]')]",
    )]);
}

#[test]
fn a_birthday_does_not_hide_other_dates() {
    for date in ["1990-05-06", "06-05-1990", "1990/05/06", "06.05.1990"] {
        let record = |birthday: &str| format!("{{'birthday': '{birthday}'}} period {date} closed");
        assert_eq!(redacted(&record(date)), record("[IDENTITY]"));
    }
}

#[test]
fn harmless_text_stays() {
    assert_unchanged(&[
        "SET \"password\" = \"__tmp\".\"password\"",
        "login = lower(\"res_users\".\"login\")",
        "WHERE login = other.login",
        "WHERE u.login = p.email",
        "\"login\" = p.email",
        "password = self.password",
        "could not login in Edge",
        "Resetting password in Email template",
        "[17.0.1.2>]",
        "module>17.0.1.2",
        "Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0.0.0 Safari/537.36",
        "module base: version 17.0.1.3 loaded in 0.12s, 4021 queries",
        "version 17.0.1.3",
        "SELECT \"res_users\".\"id\", \"res_users\".\"login\", \"res_users\".\"password\" FROM x",
        "  File \"/usr/lib/python3/odoo/http.py\", line 7, in check\n    token = self.get_token()",
        "HTTP service (werkzeug) running on 127.0.0.1:8069",
        "invalid token: expected string",
        "<img src=\"/web/image/logo@2x.png\">",
        "2026-12-22 16:06:57.718901 order 1234567890123456 of 01.02.2026",
        "token=False, password=None, login=''",
        "boundary=\"===============2969124372614800389==\"",
        "<123.456-openerp-private@host.example>",
        "mask 255.255.255.0",
        "WHERE login = other.login",
        "code 'SO', name of the module: 'sale_management'",
    ]);
}

#[test]
fn masks_are_not_secrets() {
    assert_unchanged(&[
        "login:[EMAIL:9c1f03ab72de] from 250.1.2.3",
        "from 100::1:2:3:5",
        "'Authorization': 'Bearer [TOKEN:9c1f03ab72de]', 'signature': '[TOKEN]'",
        "https://[LOGIN:9c1f03ab72de]:[PASSWORD]@api.crm.example",
        "sent for user <[EMAIL:9c1f03ab72de]> to <[EMAIL:9c1f03ab72de]>",
    ]);
}

fn span(range: Range<usize>, method: Method, kind: Kind) -> Span {
    Span {
        range,
        kind,
        rule: Rule::new(method, "rule"),
        is_unlabelled: false,
    }
}

#[test]
fn the_more_reliable_rule_names_the_joined_span() {
    let from_the_most_reliable = [
        Method::Custom,
        Method::Place,
        Method::Field,
        Method::Shape,
        Method::Known,
    ];
    for pair in from_the_most_reliable.windows(2) {
        let joined = join_overlapping(vec![
            span(0..10, pair[1], Kind::Password),
            span(5..15, pair[0], Kind::Ip),
        ]);
        assert_eq!(joined, [span(0..15, pair[0], Kind::Ip)]);
    }
}

#[test]
fn touching_spans_stay_apart() {
    let spans = [
        span(0..5, Method::Field, Kind::Token),
        span(5..8, Method::Field, Kind::Token),
    ];
    assert_eq!(join_overlapping(spans.to_vec()), spans);
}

#[test]
fn spans_are_sorted() {
    let [first, second] = [0..2, 7..9].map(|range| span(range, Method::Shape, Kind::Ip));
    let joined = join_overlapping(vec![second.clone(), first.clone()]);
    assert_eq!(joined, [first, second]);
}

#[test]
fn a_secret_that_ends_like_a_field_is_hidden() {
    assert_redacted(&[
        ("password=MyPassword='x", "password=[PASSWORD]'x"),
        ("password=mypassword='x", "password=[PASSWORD]'x"),
        (
            "get https://x/y?access_token=AbCd3Efgh_Pin='",
            "get https://x/y?access_token=[TOKEN]'",
        ),
        ("password: Xk7Password='x", "password: [PASSWORD]'x"),
        (
            "password: Xk7Password: next",
            "password: [PASSWORD] [PASSWORD]",
        ),
        (
            "Invalid credentials: Login: bob7",
            "Invalid credentials: Login: [LOGIN]",
        ),
        (
            "credentials: password='hunter2'",
            "credentials: password='[PASSWORD]'",
        ),
    ]);
}

#[test]
fn every_cookie_header_of_a_line_is_read() {
    assert_redacted(&[
        (
            "Set-Cookie: lang=en; Path=/, Set-Cookie: im_x=S3cretQw; Path=/",
            "Set-Cookie: lang=en; Path=/, Set-Cookie: im_x=[TOKEN]; Path=/",
        ),
        (
            "Cookie: frontend_lang=en_US Cookie: im_x=S3cretQw",
            "Cookie: frontend_lang=en_US Cookie: im_x=[TOKEN]",
        ),
    ]);
}

#[test]
fn fields_after_credentials_keep_their_kinds() {
    assert_redacted(&[
        (
            "credentials = login: bob7 password: hunter2",
            "credentials = login: [LOGIN] password: [PASSWORD]",
        ),
        (
            "tokens = access_token: 'ab12cd34'",
            "tokens = access_token: '[TOKEN]'",
        ),
        (
            "Credentials(login='bob7', type='webauthn', data='S3cret') credentials=\
             Credentials(login='bob7', type='webauthn', data='S3cret')",
            "Credentials(login='[LOGIN]', type='webauthn', data='S3cret') credentials=\
             Credentials(login='[LOGIN]', type='[PASSWORD]', data='[PASSWORD]')",
        ),
        (
            "credentials: ('bob@acme.example', 'hunter2')",
            "credentials: ('[EMAIL]', '[PASSWORD]')",
        ),
    ]);
}

#[test]
fn joined_options_of_curl_are_read() {
    for (start, end) in [
        ("curl -su ", ""),
        ("curl -k -sSLu '", "'"),
        ("['curl', '-su', '", "']"),
        ("curl --proxy-user ", " https://x"),
    ] {
        let command = |user: &str| format!("{start}{user}{end}");
        assert_eq!(
            redacted(&command("bob:S3cretQw")),
            command("[LOGIN]:[PASSWORD]")
        );
    }
    assert_unchanged(&["curl -su bob https://x", "curl -vvv -o a:b https://x"]);
}

#[test]
fn elements_with_the_name_of_a_field_are_hidden() {
    assert_redacted(&[
        (
            "<field name=\"password\">hunter2</field>",
            "<field name=\"password\">[PASSWORD]</field>",
        ),
        (
            "<param type='x' name='password' y='z'>my pass</param>",
            "<param type='x' name='password' y='z'>[PASSWORD]</param>",
        ),
        (
            "{\"xml\": \"<field name=\\\"password\\\">my pass<\\/field>\"}",
            "{\"xml\": \"<field name=\\\"password\\\">[PASSWORD]<\\/field>\"}",
        ),
    ]);
    assert_unchanged(&[
        "<field name=\"password\"/><field name=\"x\">abc</field>",
        "<field name=\"password\">\n  <group>abc</group></field>",
        "<label name=\"password\">Password</label>",
    ]);
}

#[test]
fn passwords_in_escaped_xml_are_hidden() {
    assert_redacted(&[
        (
            "&lt;password&gt;my pass&lt;/password&gt;",
            "&lt;password&gt;[PASSWORD]&lt;/password&gt;",
        ),
        (
            "&lt;ns:password type=&quot;x&quot;&gt;my pass&lt;/ns:password&gt;",
            "&lt;ns:password type=&quot;x&quot;&gt;[PASSWORD]&lt;/ns:password&gt;",
        ),
        (
            "<password>my pass<\\/password>",
            "<password>[PASSWORD]<\\/password>",
        ),
        (
            "<password>a&lt;b c</password>",
            "<password>[PASSWORD]</password>",
        ),
    ]);
    assert_unchanged(&["&lt;password/&gt;&lt;x&gt;abc&lt;/x&gt;"]);
}

#[test]
fn numbers_in_a_list_of_codes_are_hidden() {
    assert_redacted(&[
        ("pins: [4821, 7733]", "pins: [[PASSWORD], [PASSWORD]]"),
        (
            "{'pins': ['a1b2', 4821, 7]}",
            "{'pins': ['[PASSWORD]', [PASSWORD], 7]}",
        ),
        (
            "{'pins': [4821,\n  7733,\n  9911]}",
            "{'pins': [[PASSWORD],\n  [PASSWORD],\n  [PASSWORD]]}",
        ),
        ("pins: [4821, 'a1b2c3']", "pins: [[PASSWORD], '[PASSWORD]']"),
        (
            "pins: [(1, 4821), (2, 7733)]",
            "pins: [(1, [PASSWORD]), (2, [PASSWORD])]",
        ),
        ("passwords: []S3cretQw", "passwords: [PASSWORD]"),
        ("passwords=(4821)aBc", "passwords=[PASSWORD]"),
    ]);
    let list = |code: &str| format!("pins: [{}]", [code; 500].join(", "));
    assert_eq!(redacted(&list("4821")), list("[PASSWORD]"));
    assert_unchanged(&["passwords: 4821", "{'passwords': 12000}", "passwords: []"]);
}

#[test]
fn a_value_after_a_second_name_is_hidden() {
    assert_redacted(&[
        (
            "Wrong password: Password: S3cretQw",
            "Wrong password: [PASSWORD] [PASSWORD]",
        ),
        (
            "Wrong password: Login: bob7",
            "Wrong password: [PASSWORD] [LOGIN]",
        ),
        ("password=login='bob7'", "password=[PASSWORD]'[LOGIN]'"),
        (
            "Wrong password: Password = S3cretQw",
            "Wrong password: [PASSWORD] = [PASSWORD]",
        ),
        (
            "password: DB_PASSWORD='S3cret Qw'",
            "password: [PASSWORD]'[PASSWORD]'",
        ),
        (
            "Invalid password: credentials: S3cretQw1",
            "Invalid password: credentials: [PASSWORD]",
        ),
        (
            "passwords=['x1', it's token='S3cret Qw'",
            "passwords=['[PASSWORD]', it'[PASSWORD]'[TOKEN]'",
        ),
        (
            "{'password': 'mytoken=', 'x': 'y z'}",
            "{'password': '[PASSWORD]', 'x': 'y z'}",
        ),
    ]);
}

#[test]
fn all_arguments_of_credentials_are_hidden() {
    let token = "aB3dE6gH".repeat(60);
    let long = |token: &str, data: &str| {
        format!("credentials=Credentials(login='x', token='{token}', data='{data}')")
    };
    assert_eq!(
        redacted(&long(&token, "S3cret")),
        long("[TOKEN]", "[PASSWORD]")
    );
    assert_redacted(&[
        (
            "credentials=Credentials(login='bob7', code=48213377, x=abc123xyz)",
            "credentials=Credentials(login='[LOGIN]', code=[PASSWORD], x=[PASSWORD])",
        ),
        (
            "credentials=Credentials(vat='S3cret', email='S3cret', name='S3cret', token='ab1')",
            "credentials=Credentials(vat='[PASSWORD]', email='[PASSWORD]', name='[PASSWORD]', \
             token='[PASSWORD]')",
        ),
        (
            "{'credentials': Credentials(5, 'S3cretQw')}",
            "{'credentials': Credentials([PASSWORD], '[PASSWORD]')}",
        ),
        (
            "credentials=Cred(Login='bob7', data=Markup('S3cret'), active=True)",
            "credentials=Cred(Login='[LOGIN]', data=Markup('[PASSWORD]'), active=True)",
        ),
        (
            "credentials=Cred(Raw('S3cret'), 482133, x='S3cret'), 'x'",
            "credentials=Cred(Raw('[PASSWORD]'), [PASSWORD], x='[PASSWORD]'), 'x'",
        ),
        (
            "credentials=OAuth2(access='S3cret', refresh='S3cret')",
            "credentials=OAuth2(access='[PASSWORD]', refresh='[PASSWORD]')",
        ),
        (
            "credentials=Cred('S3cret', refresh='S3cret",
            "credentials=Cred('[PASSWORD]', refresh='[PASSWORD]",
        ),
        (
            "credentials=Cred(vat=S3cretQw', 5)",
            "credentials=Cred(vat=[PASSWORD]'[PASSWORD]",
        ),
        (
            "'credentials=Cred(vat=[S3cretQw'",
            "'credentials=[PASSWORD]'",
        ),
        (
            "{'credentials': Credentials(login=bob7, x=S3cretQw), 'uid': 5}",
            "{'credentials': [PASSWORD], 'uid': 5}",
        ),
        (
            "tokens=Tokens(accessToken='ab12cd34', refresh='S3cretQw')",
            "tokens=Tokens([TOKEN])",
        ),
    ]);
}

#[test]
fn dictionaries_of_secrets_are_hidden() {
    assert_redacted(&[
        (
            "api_keys = {'stripe': 'S3cretQw', 'count': 12}",
            "api_keys = {'stripe': '[TOKEN]', 'count': 12}",
        ),
        (
            "{'passwords': {'bob': 'S3cretQw', 'eve': ['x1', 4821]}, 'note': 'abc'}",
            "{'passwords': {'bob': '[PASSWORD]', 'eve': ['[PASSWORD]', [PASSWORD]]}, 'note': 'abc'}",
        ),
        (
            "{'passwords': [('bob', 'S3cretQw')]}",
            "{'passwords': [('[PASSWORD]', '[PASSWORD]')]}",
        ),
        (
            "credentials = [{'login': 'bob7'}, 'S3cretQw']",
            "credentials = [{'login': '[LOGIN]'}, '[PASSWORD]']",
        ),
        (
            "passwords = [<Secret 'S3cretQw'>, 'x1']",
            "passwords = [<Secret '[PASSWORD]'>, '[PASSWORD]']",
        ),
        (
            "{'passwords': {'bob': 'S3cretQw",
            "{'passwords': {'bob': '[PASSWORD]",
        ),
    ]);
    assert_unchanged(&[
        "{'password': {'type': 'char', 'string': 'New Password'}}",
        "{'tokens': {'input': 1200, 'output': 30}}",
        "fetch(url, {credentials: 'include'})",
    ]);
}

#[test]
fn cookies_joined_with_a_comma_are_hidden() {
    assert_redacted(&[(
        "'Set-Cookie': 'lang=en; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, im_x=S3cretQw; Path=/'",
        "'Set-Cookie': 'lang=en; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, im_x=[TOKEN]; Path=/'",
    )]);
}

#[test]
fn every_form_of_the_options_of_curl_is_read() {
    for (start, end) in [
        ("curl -su", " https://x"),
        ("curl -sU ", ""),
        ("curl -k \\\n  -u ", " \\\n https://x"),
        ("curl -u \\\n  ", ""),
        ("curl --user=", " https://x"),
        ("[\\\"curl\\\", \\\"-su\\\", \\\"", "\\\"]"),
    ] {
        let command = |user: &str| format!("{start}{user}{end}");
        assert_eq!(
            redacted(&command("bob:S3cretQw")),
            command("[LOGIN]:[PASSWORD]")
        );
    }
    for (start, end) in [
        ("[\"curl\",\"-su\",\"", "\"]"),
        ("curl -su'", "' x"),
        ("curl --user \"", "\" x"),
    ] {
        let command = |user: &str| format!("{start}{user}{end}");
        assert_eq!(
            redacted(&command("bob:S3cret Qw")),
            command("[LOGIN]:[PASSWORD]")
        );
    }
    let far = format!("curl -H '{}' -u ", "x: y ".repeat(2000));
    assert_eq!(
        redacted(&format!("{far}bob:S3cretQw")),
        format!("{far}[LOGIN]:[PASSWORD]")
    );
    assert_unchanged(&[
        "curl -Hu a:b",
        "curl https://x\ndocker run -u 1000:1000 odoo",
    ]);
}

#[test]
fn escaped_xml_is_read_like_plain_one() {
    assert_redacted(&[
        (
            "&lt;field name=\"password\"&gt;S3cret Qw&lt;/field&gt;",
            "&lt;field name=\"password\"&gt;[PASSWORD]&lt;/field&gt;",
        ),
        (
            "&lt;field name=&#34;password&#34;&gt;S3cret Qw&lt;/field&gt;",
            "&lt;field name=&#34;password&#34;&gt;[PASSWORD]&lt;/field&gt;",
        ),
        (
            "&lt;password&gt;&lt;![CDATA[S3cret Qw]]&gt;&lt;/password&gt;",
            "&lt;password&gt;&lt;![CDATA[[PASSWORD]]]&gt;&lt;/password&gt;",
        ),
        (
            "&lt;password = S3cretQw&gt; x",
            "&lt;password = [PASSWORD] x",
        ),
        (
            "a &lt;token = 'S3cretQw' and b &gt; 5",
            "a &lt;token = '[TOKEN]' and b &gt; 5",
        ),
        (
            "<item\tkey=\"password\">S3cret Qw</item>",
            "<item\tkey=\"password\">[PASSWORD]</item>",
        ),
    ]);
}
