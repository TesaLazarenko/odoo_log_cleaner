//! Messages of Odoo, links, headers and commands.

use super::{assert_redacted, assert_unchanged, redacted};
use crate::config::Settings;
use crate::masking::kind::Kind;
use crate::masking::mask::{Key, Mode};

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
