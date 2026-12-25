//! Tokens without the usual name of a field.

use super::{assert_redacted, assert_unchanged, redacted};

const TOKENS: [&str; 4] = [
    "3f9a1c77e2b84d06a5c1f7e29b0d4c68",
    "Zk3fQ9a1Xc77Pe2Lb84d06Ha5c1f7Re2",
    "945ee317-86d2-4967-907a-d403375bfd5e",
    "q8Zr-T4mX_1vLs9KdYw2-Bn7Hc5PjE3u_Ga6",
];

#[test]
fn random_words_are_hidden_without_a_name() {
    const PLACES: [&str; 14] = [
        "sending request with #",
        "response: #",
        "params: #",
        "#",
        "key=#",
        "headers={'X-Auth': '#'}",
        "токен: #",
        "Токен #",
        "GET /api/v1/#/orders HTTP/1.1",
        "POST /web/webhook/# HTTP/1.1",
        "Got new token #",
        "session # expired",
        "(#)",
        "line\\n#\\nline",
    ];
    for place in PLACES {
        for token in TOKENS {
            let text = place.replace('#', token);
            assert_eq!(
                redacted(&text).replace("[SESSION]", "[TOKEN]"),
                place.replace('#', "[TOKEN]")
            );
        }
    }
}

#[test]
fn short_tokens_are_hidden_after_a_name_without_a_sign() {
    assert_redacted(&[
        ("Token x7k2m9qa4b", "Token [TOKEN]"),
        (
            "access token x7k2m9qa4b received",
            "access token [TOKEN] received",
        ),
        ("api key x7k2m9qa4b", "api key [TOKEN]"),
        ("API key: x7k2m9qa4b", "API key: [TOKEN]"),
        ("Secret key = x7k2m9qa4b", "Secret key = [TOKEN]"),
        ("secret x7k2m9qa4b", "secret [TOKEN]"),
        ("session x7k2m9qa4b", "session [SESSION]"),
        (
            "POST /web/webhook/x7k2m9qa4b HTTP/1.1",
            "POST /web/webhook/[TOKEN] HTTP/1.1",
        ),
    ]);
}

#[test]
fn ordinary_words_after_a_name_stay() {
    assert_unchanged(&[
        "token expired",
        "token 12345678 of 20000000",
        "token version2 is used",
        "primary key x7k2m9qa4b",
        "session 2026-12-22 started",
        "api key account_move_2026",
        "secret for odoo19-prod",
    ]);
}

#[test]
fn identifiers_and_checksums_stay() {
    assert_unchanged(&[
        "'id': 'evt_a1m3KPEqzcK9RTgcVadK9dTb'",
        "[{'uuid': '0a48378ff7634dd6b79bc0f870d029c3', 'state': 'success'}]",
        "&id=evt_ui96faB04jl8La1rgUcDMJku&amount=320.00",
        "https://api.mollie.com/v2/payments/pi_ZJeoYjtbt0Jxk2Oyil6X (Caused by",
        "/filestore/odoo19/3f/3f9a1c77e2b84d06a5c1f7e29b0d4c6812345678",
        "ETag: \"3f9a1c77e2b84d06a5c1f7e29b0d4c68\"",
        "commit 3f9a1c77e2b84d06a5c1f7e29b0d4c6812345678",
        "merchantReference=3f9a1c77e2b84d06a5c1f7e2",
    ]);
}

#[test]
fn names_with_numbers_are_not_random() {
    assert_unchanged(&[
        "OAuth2AccessTokenMiddleware",
        "test_account_move_2026_reconcile_17_0_1_3",
        "odoo-addon-l10n-ua-base-17.0.1.0.3-py3-none-any",
        "2026-12-22-16-06-57-718901-backup",
        "123456789012345678901234567890",
        "0xffff8a3c2b10",
        "l10n_de_skr03_account_1200_partner_ledger",
    ]);
}

#[test]
fn a_secret_of_a_payment_is_not_an_identifier() {
    let text = "pi_ZJeoYjtbt0Jxk2Oyil6X_secret_Zk3fQ9a1Xc77Pe2Lb84d06Ha5c1f7";
    assert_eq!(redacted(text), "[TOKEN]");
}

#[test]
fn random_words_are_hidden_next_to_any_sign() {
    const HEX: &str = "3f9a1c77e2b84d06a5c1f7e29b0d4c68";
    const MIXED: &str = "Zk3fQ9a1Xc77Pe2Lb84d06Ha5c1f7Re2";
    const UUID: &str = "945ee317-86d2-4967-907a-d403375bfd5e";
    let cases = [
        ("cache:#", HEX, "cache:[TOKEN]"),
        ("Session ID: #", HEX, "Session ID: [TOKEN]"),
        ("'token_id': '#'", HEX, "'token_id': '[TOKEN]'"),
        ("secret_id=#", HEX, "secret_id=[TOKEN]"),
        ("/data/sess/Zk/#", MIXED, "/data/sess/Zk/[TOKEN]"),
        (r#"{"x": "\u0027#"}"#, MIXED, r#"{"x": "\u0027[TOKEN]"}"#),
        (r"text\x1b#", MIXED, r"text\x1b[TOKEN]"),
        ("cart-# is open", UUID, "[TOKEN] is open"),
        ("#_1 is open", UUID, "[TOKEN] is open"),
    ];
    for (place, token, expected) in cases {
        assert_eq!(redacted(&place.replace('#', token)), expected);
    }
}

#[test]
fn base64_is_hidden_as_a_whole() {
    assert_redacted(&[
        (
            "raw Zk3fQ9a1Xc77Pe2Lb84d+6Ha5c1f7Re2sT4uV= end",
            "raw [TOKEN] end",
        ),
        (
            "raw q8ZrT4mX1vLs9/dYw2Bn7+c5PjE3uGa6aB1cD2eF3== end",
            "raw [TOKEN] end",
        ),
        (
            "raw +xt9Pj9z9BSvbg2TVSDdTCFHc4YG8r9+xwIJ4M0F7lc= end",
            "raw [TOKEN] end",
        ),
    ]);
    assert_unchanged(&["/web/content/Report2026/Final3/A4/Q1/v2/x64/B2B/K8s.pdf"]);
}

#[test]
fn checked_shapes_keep_their_kinds() {
    assert_redacted(&[
        ("IBAN MT84MALT011000012345MTLCAST001S ok", "IBAN [IBAN] ok"),
        ("to 3f9a1c77e2b84d06a5c1f7e2@mail.example", "to [EMAIL]"),
    ]);
}

#[test]
fn names_of_classes_are_not_random() {
    assert_unchanged(&[
        "TestL10nArWebsiteSaleUi.test_01",
        "class L10nLatamDocumentType",
        "L10nUaAccountMoveXml",
    ]);
}

#[test]
fn punctuation_after_a_short_token_stays() {
    assert_redacted(&[
        ("Token x7k2m9qa4b: expired", "Token [TOKEN]: expired"),
        ("session x7k2m9qa4b.", "session [SESSION]."),
        ("session x7k2m9qa4b: closed", "session [SESSION]: closed"),
    ]);
}

#[test]
fn algorithms_and_times_after_a_name_stay() {
    assert_unchanged(&[
        "signature sha256WithRSAEncryption",
        "signature rsa2048sha256",
        "session 20261222T160502",
        "session 20261222T160502Z",
    ]);
}

#[test]
fn a_title_of_two_words_is_a_name() {
    assert_redacted(&[(r#"{"API key": "hunter2"}"#, r#"{"API key": "[TOKEN]"}"#)]);
    assert_unchanged(&[
        "('api key', 'Enter it')",
        "service key = config.service_key",
        "primary key: id",
    ]);
}
