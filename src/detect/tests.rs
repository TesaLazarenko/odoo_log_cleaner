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
fn harmless_text_stays() {
    assert_unchanged(&[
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
