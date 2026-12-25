//! Values next to the names of their fields.

use super::{assert_redacted, assert_unchanged, masked, redacted};
use crate::masking::mask::Mode;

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
        ("a1b+/", 400_000),
        (":a:1-x@", 200_000),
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
fn a_birthday_does_not_hide_other_dates() {
    for date in ["1990-05-06", "06-05-1990", "1990/05/06", "06.05.1990"] {
        let record = |birthday: &str| format!("{{'birthday': '{birthday}'}} period {date} closed");
        assert_eq!(redacted(&record(date)), record("[IDENTITY]"));
    }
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
fn passwords_without_a_sign_are_hidden() {
    assert_redacted(&[
        (
            "bad query: ALTER ROLE odoo WITH PASSWORD 'S3cretQw'",
            "bad query: ALTER ROLE odoo WITH PASSWORD '[PASSWORD]'",
        ),
        (
            "CREATE USER bob IDENTIFIED BY 'S3cretQw'",
            "CREATE USER bob IDENTIFIED BY '[PASSWORD]'",
        ),
        ("password \"S3cretQw\"", "password \"[PASSWORD]\""),
        ("password => 'S3cretQw'", "password => '[PASSWORD]'"),
        (
            "['password' => 'S3cretQw', 'x' => 1]",
            "['password' => '[PASSWORD]', 'x' => 1]",
        ),
        ("password -> S3cretQw next", "password -> [PASSWORD] next"),
        ("Password is S3cretQw", "Password is [PASSWORD]"),
        ("the token is 'S3cretQw'", "the token is '[TOKEN]'"),
        ("--password 'S3cretQw' --x", "--password '[PASSWORD]' --x"),
    ]);
    assert_unchanged(&[
        "Password is required",
        "Password is too short: 8 letters are needed",
        "Wrong password for the user",
        "name => 'Anna'",
        "login 'main' is ready",
        "def password(self) -> str:",
        "route /auth/token => controller",
        "password 'must be longer than 8 letters'",
        "The secret is \"not needed\" here",
    ]);
}

#[test]
fn codes_and_sessions_of_clients_are_hidden() {
    assert_redacted(&[
        (
            "{'backup_codes': ['48213377', '99213377'], 'otp_code': 482133}",
            "{'backup_codes': ['[PASSWORD]', '[PASSWORD]'], 'otp_code': [PASSWORD]}",
        ),
        ("security_code=482&x=1", "security_code=[PASSWORD]&x=1"),
        (
            "{'X-Openerp-Session-Id': 'abcdefghijklmnopqrst0123'}",
            "{'X-Openerp-Session-Id': '[SESSION]'}",
        ),
    ]);
    assert_unchanged(&["backup_codes: 10", "{'security_code': None}"]);
}

#[test]
fn a_quote_after_a_name_at_the_very_start_is_read() {
    assert_redacted(&[
        ("password\": \"x1y2z3\"", "password\": \"[PASSWORD]\""),
        ("password\"", "password\""),
    ]);
}
