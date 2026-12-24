//! Values that are recognised by their look.

use super::{assert_redacted, assert_unchanged, redacted};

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
fn keys_and_hashes_stand_alone() {
    let run = "aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA";
    for (text, mask) in [
        (format!("xkeysib-{run}-x9"), "[TOKEN]"),
        (format!("key-{run}"), "[TOKEN]"),
        (format!("access_token$production$ab12$cd{run}"), "[TOKEN]"),
        (format!("4247486217:AA{run}_x"), "[TOKEN]"),
        ("ASIA27O5RBUH7IRRG3EX".to_owned(), "[TOKEN]"),
        (
            "$1$t0EFtXtZ$itOKfz9Pch9RmpfkVzHVXU".to_owned(),
            "[PASSWORD]",
        ),
        (format!("$5$nHLBOtZe${run}"), "[PASSWORD]"),
        (format!("{{SSHA}}{run}=="), "[PASSWORD]"),
        (format!("scrypt:32768:8:1$ab12${run}"), "[PASSWORD]"),
        (
            format!("SCRAM-SHA-256$4096:{run}==${run}=:{run}="),
            "[PASSWORD]",
        ),
    ] {
        assert_eq!(
            redacted(&format!("got {text}, ok")),
            format!("got {mask}, ok")
        );
    }
    assert_redacted(&[(
        "GET https://x.example/a?sv=1&sig=CVx1U1Z6nCvRLhG47yoE%3D&x=1",
        "GET https://x.example/a?sv=1&sig=[TOKEN]&x=1",
    )]);
    assert_unchanged(&[
        "Asia/Ho_Chi_Minh_and_more_places",
        "asia-southeast1-docker.pkg.example",
        "key-value-storage-for-the-long-names",
        "00:AA:bb:cc:dd:ee",
        "SELECT $1$ and $5$ of 40",
    ]);
}
