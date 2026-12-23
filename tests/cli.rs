//! Runs the program on small sample logs. All values in the samples are made up.

mod common;

use std::fs;
use std::io::Read;
use std::process::{Command, Stdio};

use common::{LOGS, TestFolder, read_sample, sample};

#[test]
fn no_secret_survives_in_any_mode() {
    let folder = TestFolder::new("modes");
    let secrets = read_sample("secrets.txt");
    for mode in ["label", "redact", "same-length"] {
        for log in LOGS {
            let original = read_sample(log);
            assert!(secrets.lines().any(|secret| original.contains(secret)));
            let cleaned = folder.clean(log, &["--force", "--mode", mode]);
            for secret in secrets.lines() {
                assert!(!cleaned.contains(secret), "{log}, {mode}: {secret}");
            }
            assert_eq!(original.lines().count(), cleaned.lines().count());
        }
    }
}

#[test]
fn records_without_secrets_do_not_change() {
    let folder = TestFolder::new("identical");
    let original = read_sample("odoo17.log");
    let cleaned = folder.clean("odoo17.log", &[]);
    let secrets = read_sample("secrets.txt");
    let has_secret = |line: &str| secrets.lines().any(|secret| line.contains(secret));
    let pairs = original.lines().zip(cleaned.lines());
    let harmless: Vec<_> = pairs.filter(|(before, _)| !has_secret(before)).collect();
    assert!(harmless.len() >= 10, "{}", harmless.len());
    for (before, after) in harmless {
        assert_eq!(before, after);
    }
}

#[test]
fn a_text_without_secrets_is_copied_byte_for_byte() {
    let folder = TestFolder::new("plain-copy");
    let plain = "Just a text\r\nwithout secrets\tand without the last line break";
    let source = folder.write("plain.txt", plain);
    folder.expect(0, &["clean", &source, "-o", "copy.txt"]);
    assert_eq!(folder.read("copy.txt"), plain);
}

#[test]
fn same_length_mode_keeps_every_offset() {
    let folder = TestFolder::new("same-length");
    for log in LOGS {
        let original = read_sample(log);
        let cleaned = folder.clean(log, &["--mode", "same-length"]);
        let lengths = |text: &str| text.lines().map(str::len).collect::<Vec<_>>();
        assert_eq!(lengths(&original), lengths(&cleaned));
        folder.expect(0, &["check", log, "--against", &sample(log)]);
    }
}

#[test]
fn json_stays_valid() {
    let folder = TestFolder::new("json");
    for mode in ["label", "redact", "same-length"] {
        let cleaned = folder.clean("odoo20-json.log", &["--force", "--mode", mode]);
        for line in cleaned.lines() {
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(record["name"].as_str().unwrap().starts_with("odoo."));
        }
    }
}

#[test]
fn scan_names_the_rules_but_not_the_secrets() {
    let folder = TestFolder::new("scan");
    for log in LOGS {
        let report = folder.expect(1, &["scan", &sample(log)]);
        assert!(report.contains("place/link-token") || report.contains("field/token"));
        for secret in read_sample("secrets.txt").lines() {
            assert!(!report.contains(secret), "the report shows {secret}");
        }
    }
}

#[test]
fn check_accepts_a_cleaned_log() {
    let folder = TestFolder::new("check-cleaned");
    for log in LOGS {
        for mode in ["label", "redact"] {
            folder.clean(log, &["--force", "--mode", mode]);
            folder.expect(0, &["check", log]);
            folder.expect(0, &["check", log, "--against", &sample(log)]);
        }
    }
}

#[test]
fn check_refuses_the_original() {
    let folder = TestFolder::new("check-original");
    for log in LOGS {
        folder.expect(1, &["check", &sample(log)]);
    }
}

#[test]
fn a_bare_key_is_found_only_with_the_original() {
    let folder = TestFolder::new("returned");
    let mut cleaned = folder.clean("odoo17.log", &[]);
    cleaned.push_str("2026-12-22 16:06:00,000 27 INFO odoo17 odoo.x: k3yAb12Cd34Ef56Gh78 \n");
    let copy = folder.write("copy.log", &cleaned);
    folder.expect(0, &["check", &copy]);
    folder.expect(1, &["check", &copy, "--against", &sample("odoo17.log")]);
}

#[test]
fn check_sees_a_secret_left_at_its_place() {
    let folder = TestFolder::new("left");
    let original = read_sample("odoo17.log");
    let cleaned = folder.clean("odoo17.log", &["--mode", "same-length"]);
    let mut lines: Vec<&str> = cleaned.lines().collect();
    let secret = "'card_number': '4111111111111111'";
    let index = original.lines().position(|line| line.contains(secret));
    let index = index.unwrap();
    lines[index] = original.lines().nth(index).unwrap();
    folder.write("copy.log", &(lines.join("\n") + "\n"));
    let original = sample("odoo17.log");
    let report = folder.expect(1, &["check", "copy.log", "--against", &original, "--list"]);
    let place = format!("copy.log:{}: card ", index + 1);
    assert!(report.starts_with(&place), "{report}");
    assert_eq!(report.matches("copy.log:").count(), 2, "{report}");
}

#[test]
fn label_command_repeats_the_label_from_the_log() {
    let folder = TestFolder::new("label");
    let cleaned = folder.clean("odoo17.log", &["--key-file", "key"]);
    for (kind, value) in [
        ("email", "Anna.Koval@acme.example"),
        ("phone", "+38 067 123-45-67"),
        ("login", "crm-bot"),
        ("login", "anna.koval@acme.example"),
        ("token", "k3yAb12Cd34Ef56Gh78"),
        ("iban", "DE07 5221 8045 5429 1227 57"),
        ("ip", "198.51.100.137"),
    ] {
        let output = folder.run(&["label", kind, "--key-file", "key"], value);
        let label = String::from_utf8(output.stdout).unwrap();
        assert!(!label.trim().is_empty() && cleaned.contains(label.trim()));
    }
    let again = folder.clean("odoo17.log", &["--key-file", "key", "--force"]);
    assert_eq!(cleaned, again);
    assert_ne!(cleaned, folder.clean("odoo17.log", &["--force"]));

    let refused = folder.run(&["label", "password", "--key-file", "key"], "x");
    assert_eq!(refused.status.code(), Some(2));
    folder.expect(2, &["label", "email", "--key-file", "missing"]);
}

#[test]
fn damaged_keys_are_refused() {
    let folder = TestFolder::new("damaged-keys");
    let digits = "0123456789abcdef".repeat(4);
    for (code, key) in [
        (2, digits[1..].to_owned()),
        (2, digits.clone() + "0"),
        (2, digits.replacen('f', "g", 1)),
        (2, String::new()),
        (0, digits + "\n"),
    ] {
        folder.write("key", &key);
        folder.expect(code, &["label", "email", "--key-file", "key"]);
    }
}

#[test]
fn a_reader_that_stops_early_is_not_an_error() {
    let folder = TestFolder::new("early-reader");
    let log = folder.write("odoo.log", &read_sample("odoo17.log").repeat(1000));
    let mut child = Command::new(env!("CARGO_BIN_EXE_olc"))
        .args(["stream", &log])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = child.stdout.take().unwrap();
    output.read_exact(&mut [0; 10]).unwrap();
    drop(output);
    let result = child.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&result.stderr), "");
    assert_eq!(result.status.code(), Some(0));
}

#[test]
fn logs_of_one_name_are_not_written_over_each_other() {
    let folder = TestFolder::new("one-name");
    for name in ["d1", "d2", "out"] {
        fs::create_dir(folder.path.join(name)).unwrap();
    }
    let logs = ["d1/a.log", "d2/a.log"].map(|name| folder.write(name, "text\n"));
    let refusal = |output: &str| {
        let result = folder.run(&["clean", &logs[0], &logs[1], "-o", output], "");
        assert_eq!(result.status.code(), Some(2));
        String::from_utf8(result.stderr).unwrap()
    };
    assert!(refusal("out").contains("однакову назву"));
    assert_eq!(fs::read_dir(folder.path.join("out")).unwrap().count(), 0);
    assert!(refusal("missing").contains("наявною папкою"));
    assert!(!folder.path.join("missing").exists());
}

#[test]
fn originals_are_protected() {
    let folder = TestFolder::new("originals");
    let original = read_sample("odoo17.log");
    let log = folder.write("odoo.log", &original);
    folder.expect(2, &["clean", &log, "-o", &log, "--force"]);
    folder.expect(2, &["clean", &log, "-o", "./odoo.log", "--force"]);
    folder.write("busy.log", "important");
    folder.expect(2, &["clean", &log, "-o", "busy.log"]);
    assert_eq!(folder.read("busy.log"), "important");
    assert_eq!(folder.read("odoo.log"), original);

    folder.expect(0, &["clean", &log, "--in-place"]);
    assert_ne!(folder.read("odoo.log"), original);
    folder.expect(0, &["check", &log, "--against", &sample("odoo17.log")]);
    let names: Vec<_> = fs::read_dir(&folder.path).unwrap().collect();
    assert_eq!(names.len(), 2, "drafts are left: {names:?}");
}

#[test]
fn several_logs_share_the_labels() {
    let folder = TestFolder::new("several");
    fs::create_dir(folder.path.join("out")).unwrap();
    let logs = LOGS.map(sample);
    folder.expect(0, &["clean", &logs[0], &logs[1], &logs[2], "-o", "out"]);
    let label = |name: &str| {
        let text = folder.read(&format!("out/{name}"));
        let start = text.find("[EMAIL:").unwrap();
        text[start..start + 20].to_owned()
    };
    assert_eq!(label(LOGS[0]), label(LOGS[1]));
    assert_eq!(label(LOGS[0]), label(LOGS[2]));
}

#[test]
fn settings_change_the_rules() {
    let folder = TestFolder::new("settings");
    folder.write(
        "olc.toml",
        "mode = \"redact\"\ndisable = [\"ip\"]\nallow = [\"help@acme.example\"]\n\
        [[rule]]\nkind = \"contract\"\npattern = 'CN-(\\d{6})'\n\
        [[rule]]\nkind = \"contract\"\npattern = 'CUST-\\d{8}'\n\
        [[rule]]\nkind = \"token\"\nfield = \"x_partner_mark\"\n",
    );
    folder.write("values.txt", "Project Falcon\n");
    let log = folder.write(
        "odoo.log",
        "help@acme.example anna@acme.example 10.1.2.3 CN-123456 CUST-12345678 \
        x_partner_mark=abcdef1 Project Falcon\n",
    );
    let options = ["--known-values", "values.txt"];
    folder.expect(0, &[&["clean", &log, "-o", "a.log"], &options[..]].concat());
    assert_eq!(
        folder.read("a.log"),
        "help@acme.example [EMAIL] 10.1.2.3 CN-[CONTRACT] [CONTRACT] \
        x_partner_mark=[TOKEN] [CUSTOM]\n"
    );
    assert!(folder.expect(0, &["rules"]).contains("contract"));

    folder.write("olc.toml", "mod = \"redact\"\n");
    folder.expect(2, &["clean", &log, "-o", "b.log"]);
}

#[test]
fn inspect_describes_the_log() {
    let folder = TestFolder::new("inspect");
    for log in LOGS {
        let text = folder.expect(0, &["inspect", &sample(log)]);
        assert!(text.contains("/my/orders/"), "{text}");
        let json = folder.expect(0, &["inspect", &sample(log), "--json"]);
        let report: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(report.is_object());
        for secret in read_sample("secrets.txt").lines() {
            assert!(!text.contains(secret) && !json.contains(secret), "{secret}");
        }
    }
}

#[test]
fn an_empty_log_is_accepted() {
    let folder = TestFolder::new("empty");
    let empty = folder.write("empty.log", "");
    folder.expect(0, &["clean", &empty, "-o", "a.log"]);
    assert_eq!(folder.read("a.log"), "");
    folder.expect(0, &["scan", &empty]);
    folder.expect(0, &["inspect", &empty]);
}

#[test]
fn a_missing_log_is_an_error() {
    let folder = TestFolder::new("missing");
    folder.expect(2, &["scan", "missing.log"]);
}

#[test]
fn a_damaged_archive_is_an_error() {
    let folder = TestFolder::new("damaged-header");
    fs::write(folder.path.join("odoo.log.gz"), b"\x1f\x8b\x08\0rest").unwrap();
    folder.expect(2, &["clean", "odoo.log.gz", "-o", "b.log"]);
}

#[test]
fn bytes_that_are_not_text_are_kept() {
    let folder = TestFolder::new("binary");
    let bytes = b"2026-12-22 16:05:02,100 27 INFO x odoo.x: \xff\xfe\0 password=hunter2 \xc3\n";
    fs::write(folder.path.join("binary.log"), bytes).unwrap();
    folder.expect(0, &["clean", "binary.log", "-o", "c.log"]);
    let cleaned = fs::read(folder.path.join("c.log")).unwrap();
    let expected =
        b"2026-12-22 16:05:02,100 27 INFO x odoo.x: \xff\xfe\0 password=[PASSWORD] \xc3\n";
    assert_eq!(cleaned, expected);
}

#[test]
fn very_long_lines_are_cleaned() {
    let folder = TestFolder::new("long");
    let query = "password=hunter2&page=1 ".repeat(200_000);
    let json = format!("{{\"levelname\": \"INFO\", \"message\": \"{query}\"}}\n");
    let text = format!("2026-12-22 16:05:02,100 27 INFO x odoo.x: {query}\n");
    for (name, source) in [("a.json", json), ("a.log", text), ("a.txt", query.clone())] {
        let log = folder.write(name, &source);
        folder.expect(0, &["clean", &log, "-o", "clean.log", "--force"]);
        assert_eq!(
            folder.read("clean.log"),
            source.replace("hunter2", "[PASSWORD]")
        );
    }
}

#[test]
fn block_borders_and_threads_do_not_matter() {
    let folder = TestFolder::new("blocks");
    let record = read_sample("odoo20.log");
    let mut text = String::new();
    while text.len() < 5 << 20 {
        text.push_str(&record);
    }
    let log = folder.write("big.log", &text);
    let small = folder.clean("odoo20.log", &["--key-file", "key"]);
    for threads in ["1", "7"] {
        let options = ["--key-file", "key", "--force", "--threads", threads];
        folder.expect(0, &[&["clean", &log, "-o", "c.log"], &options[..]].concat());
        assert_eq!(
            folder.read("c.log"),
            small.repeat(text.len() / record.len())
        );
    }
}

const LOCAL_MONTH: [&str; 4] = ["--since", "2026-11-01", "--until", "2026-11-30"];

fn local_month_log() -> String {
    let record = |time: &str, name: &str| {
        format!(
            "{time} 27 ERROR db odoo.http: token={name}Secret12345\nTraceback of {name}:\n  \
            {name}@acme.example {name}Secret12345\n"
        )
    };
    [
        record("2026-10-31 21:59:59,999", "before"),
        record("2026-10-31 22:00:00,000", "first"),
        record("2026-11-30 21:59:59,999", "last"),
        record("2026-11-30 22:00:00,000", "after"),
    ]
    .concat()
}

fn stamps(text: &str) -> Vec<&str> {
    let starts = text.lines().filter(|line| line.starts_with("2026"));
    starts.map(|line| &line[..23]).collect()
}

const MONTH_IN_KYIV: [&str; 2] = ["2026-10-31 22:00:00,000", "2026-11-30 21:59:59,999"];

#[test]
fn a_local_month_is_cut_out_and_masked() {
    let folder = TestFolder::new("month");
    let source = folder.write("odoo.log", &local_month_log());
    let clean = [
        "clean",
        &source,
        "-o",
        "november.log",
        "--tz",
        "Europe/Kyiv",
    ];
    folder.expect(0, &[&clean[..], &LOCAL_MONTH].concat());
    let november = folder.read("november.log");
    assert_eq!(stamps(&november), MONTH_IN_KYIV);
    assert_eq!(november.lines().count(), 6);
    assert!(!november.contains("Secret12345") && !november.contains("@acme"));
    folder.expect(0, &["check", "november.log", "--against", &source]);
}

#[test]
fn the_time_zone_is_taken_from_the_settings() {
    let folder = TestFolder::new("month-settings");
    let source = folder.write("odoo.log", &local_month_log());
    folder.write("olc.toml", "tz = \"Europe/Kyiv\"\n");
    let shown = folder.expect(0, &[&["stream", &source], &LOCAL_MONTH[..]].concat());
    assert_eq!(stamps(&shown), MONTH_IN_KYIV);
}

#[test]
fn the_time_zone_option_is_stronger_than_the_settings() {
    let folder = TestFolder::new("month-option");
    let source = folder.write("odoo.log", &local_month_log());
    folder.write("olc.toml", "tz = \"Europe/Kyiv\"\n");
    let stream = ["stream", &source, "--tz", "UTC"];
    let shown = folder.expect(0, &[&stream[..], &LOCAL_MONTH].concat());
    assert_eq!(
        stamps(&shown),
        ["2026-11-30 21:59:59,999", "2026-11-30 22:00:00,000"]
    );
}

#[test]
fn a_wrong_or_useless_time_zone_is_refused() {
    let folder = TestFolder::new("month-refused");
    let source = folder.write("odoo.log", &local_month_log());
    let stream = ["stream", &source, "--tz"];
    folder.expect(2, &[&stream[..], &["Kyiv"], &LOCAL_MONTH].concat());
    folder.expect(2, &[&stream[..], &["Europe/Kyiv"]].concat());
}

#[test]
fn a_secret_explained_outside_the_period_is_masked() {
    let folder = TestFolder::new("outside");
    let record = |time: &str, text: &str| format!("{time},000 27 INFO db odoo.x: {text}\n");
    let several_blocks =
        |day: &str| record(&format!("{day} 10:00:00"), &"-".repeat(2000)).repeat(3200);
    let log = [
        record("2026-10-01 10:00:00", "api_key=k3yAb12Cd34Ef56Gh78"),
        several_blocks("2026-10-02"),
        record(
            "2026-11-05 10:00:00",
            "retry k3yAb12Cd34Ef56Gh78, z9Yx87Wv65Ut43Sr21",
        ),
        several_blocks("2026-12-02"),
        record("2026-12-03 10:00:00", "api_key=z9Yx87Wv65Ut43Sr21"),
    ]
    .concat();
    let source = folder.write("odoo.log", &log);
    let period = ["--since", "2026-11-01", "--until", "2026-11-30"];
    folder.expect(
        0,
        &[&["clean", &source, "-o", "part.log"], &period[..]].concat(),
    );
    let part = folder.read("part.log");
    assert!(
        part.lines().count() == 1 && part.matches("[TOKEN:").count() == 2,
        "{part}"
    );
    folder.expect(1, &[&["scan", &source], &period[..]].concat());
}

#[test]
fn json_lists_of_secrets_are_masked() {
    let folder = TestFolder::new("json-lists");
    let record = |extra: &str| {
        format!(
            "{{\"created\": 1797955502.1, \"levelname\": \"INFO\", \"name\": \"odoo.x\", \"process\": 27, \
            \"dbname\": \"db\", \"message\": \"text\", {extra}}}\n"
        )
    };
    let log = [
        record(r#""password": ["Qw7secretA", "Qw7secretB", "Qw7secretC"]"#),
        record(r#""password": [{"x": 1}, "Qw7secretD", 77123456]"#),
        record(r#""headers": [ [ "authorization", "Qw7secretE" ], ["host", "shop"] ]"#),
        record(r#""password": {"old": "Qw7secretF", "new": {"value": ["Qw7secretG"]}}"#),
        record(r#""tags": ["sale", "crm"]"#),
    ]
    .concat();
    let source = folder.write("odoo.log", &log);
    folder.expect(0, &["clean", &source, "-o", "clean.log", "--one-pass"]);
    let cleaned = folder.read("clean.log");
    assert!(
        !cleaned.contains("Qw7") && !cleaned.contains("77123456"),
        "{cleaned}"
    );
    assert!(cleaned.contains(r#"["host", "shop"]"#) && cleaned.contains(r#"["sale", "crm"]"#));
    for line in cleaned.lines() {
        assert!(
            serde_json::from_str::<serde_json::Value>(line).is_ok(),
            "{line}"
        );
    }
}
