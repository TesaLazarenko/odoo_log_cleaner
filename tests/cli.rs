//! Runs the program on small sample logs. All values in the samples are made up.

mod common;

use std::fs;

use common::{Folder, LOGS, read_sample, sample};

#[test]
fn no_secret_survives_in_any_mode() {
    let folder = Folder::new("modes");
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
    let folder = Folder::new("identical");
    let original = read_sample("odoo17.log");
    let cleaned = folder.clean("odoo17.log", &[]);
    for (before, after) in original.lines().zip(cleaned.lines()) {
        let is_masked = after.contains('[') && before != after;
        assert!(before == after || is_masked, "{before}\n{after}");
    }
    let harmless = original.lines().filter(|line| cleaned.contains(line));
    assert!(harmless.count() >= 10);

    let plain = "Just a text\r\nwithout secrets\tand without the last line break";
    let source = folder.write("plain.txt", plain);
    folder.expect(0, &["clean", &source, "-o", "copy.txt"]);
    assert_eq!(folder.read("copy.txt"), plain);
}

#[test]
fn same_length_mode_keeps_every_offset() {
    let folder = Folder::new("same-length");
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
    let folder = Folder::new("json");
    for mode in ["label", "redact", "same-length"] {
        let cleaned = folder.clean("odoo20-json.log", &["--force", "--mode", mode]);
        for line in cleaned.lines() {
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(record["name"].as_str().unwrap().starts_with("odoo."));
        }
    }
}

#[test]
fn scan_finds_and_check_approves() {
    let folder = Folder::new("scan");
    for log in LOGS {
        let report = folder.expect(1, &["scan", &sample(log)]);
        assert!(report.contains("place/link-token") || report.contains("field/token"));
        for secret in read_sample("secrets.txt").lines() {
            assert!(!report.contains(secret), "the report shows {secret}");
        }
        for mode in ["label", "redact"] {
            folder.clean(log, &["--force", "--mode", mode]);
            folder.expect(0, &["check", log]);
            folder.expect(0, &["check", log, "--against", &sample(log)]);
        }
        folder.expect(1, &["check", &sample(log)]);
    }
}

#[test]
fn check_sees_a_secret_that_returned() {
    let folder = Folder::new("returned");
    let mut cleaned = folder.clean("odoo17.log", &[]);
    cleaned.push_str("2026-12-22 16:06:00,000 27 INFO odoo17 odoo.x: k3yAb12Cd34Ef56Gh78 \n");
    let copy = folder.write("copy.log", &cleaned);
    // Without its field name the key is recognised only with the help of the original.
    folder.expect(0, &["check", &copy]);
    folder.expect(1, &["check", &copy, "--against", &sample("odoo17.log")]);
}

#[test]
fn label_command_repeats_the_label_from_the_log() {
    let folder = Folder::new("label");
    let cleaned = folder.clean("odoo17.log", &["--key-file", "key"]);
    for (kind, value) in [
        ("email", "Anna.Koval@acme.example"),
        ("phone", "+38 067 123-45-67"),
        ("login", "crm-bot"),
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
fn originals_are_protected() {
    let folder = Folder::new("originals");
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
    let names: Vec<_> = fs::read_dir(&folder.0).unwrap().collect();
    assert_eq!(names.len(), 2, "drafts are left: {names:?}");
}

#[test]
fn several_logs_share_the_labels() {
    let folder = Folder::new("several");
    fs::create_dir(folder.0.join("out")).unwrap();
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
    let folder = Folder::new("settings");
    folder.write(
        "olc.toml",
        "mode = \"redact\"\ndisable = [\"ip\"]\nallow = [\"help@acme.example\"]\n\
        [[rule]]\nkind = \"contract\"\npattern = 'CN-(\\d{6})'\n\
        [[rule]]\nkind = \"token\"\nfield = \"x_partner_mark\"\n",
    );
    folder.write("values.txt", "Project Falcon\n");
    let log = folder.write(
        "odoo.log",
        "help@acme.example anna@acme.example 10.1.2.3 CN-123456 x_partner_mark=abcdef1 \
        Project Falcon\n",
    );
    let options = ["--known-values", "values.txt"];
    folder.expect(0, &[&["clean", &log, "-o", "a.log"], &options[..]].concat());
    assert_eq!(
        folder.read("a.log"),
        "help@acme.example [EMAIL] 10.1.2.3 CN-[CONTRACT] x_partner_mark=[TOKEN] [CUSTOM]\n"
    );
    assert!(folder.expect(0, &["rules"]).contains("contract"));

    folder.write("olc.toml", "mod = \"redact\"\n");
    folder.expect(2, &["clean", &log, "-o", "b.log"]);
}

#[test]
fn inspect_describes_the_log() {
    let folder = Folder::new("inspect");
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
fn unusual_files_are_handled() {
    let folder = Folder::new("unusual");
    let empty = folder.write("empty.log", "");
    folder.expect(0, &["clean", &empty, "-o", "a.log"]);
    assert_eq!(folder.read("a.log"), "");
    folder.expect(0, &["scan", &empty]);
    folder.expect(0, &["inspect", &empty]);
    folder.expect(2, &["scan", "missing.log"]);

    fs::write(folder.0.join("odoo.log.gz"), b"\x1f\x8b\x08\0rest").unwrap();
    folder.expect(2, &["clean", "odoo.log.gz", "-o", "b.log"]);

    let bytes = b"2026-12-22 16:05:02,100 27 INFO x odoo.x: \xff\xfe\0 password=hunter2 \xc3\n";
    fs::write(folder.0.join("binary.log"), bytes).unwrap();
    folder.expect(0, &["clean", "binary.log", "-o", "c.log"]);
    let cleaned = fs::read(folder.0.join("c.log")).unwrap();
    let expected =
        b"2026-12-22 16:05:02,100 27 INFO x odoo.x: \xff\xfe\0 password=[PASSWORD] \xc3\n";
    assert_eq!(cleaned, expected);
}

#[test]
fn very_long_lines_are_cleaned() {
    let folder = Folder::new("long");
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
    let folder = Folder::new("blocks");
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

#[test]
fn a_local_month_is_cut_out_and_masked() {
    let folder = Folder::new("month");
    // The first and the last record of November in Kyiv and their neighbours, in UTC.
    let record = |time: &str, name: &str| {
        format!(
            "{time} 27 ERROR db odoo.http: token={name}Secret12345\nTraceback of {name}:\n  \
            {name}@acme.example {name}Secret12345\n"
        )
    };
    let log: String = [
        record("2026-10-31 21:59:59,999", "before"),
        record("2026-10-31 22:00:00,000", "first"),
        record("2026-11-30 21:59:59,999", "last"),
        record("2026-11-30 22:00:00,000", "after"),
    ]
    .concat();
    let source = folder.write("odoo.log", &log);
    let period = ["--since", "2026-11-01", "--until", "2026-11-30"];
    let zone = ["--tz", "Europe/Kyiv"];
    let clean = ["clean", &source, "-o", "november.log", "--force"];
    folder.expect(0, &[&clean[..], &period, &zone].concat());
    let november = folder.read("november.log");
    let stamps: Vec<&str> = november
        .lines()
        .step_by(3)
        .map(|line| &line[..23])
        .collect();
    assert_eq!(
        stamps,
        ["2026-10-31 22:00:00,000", "2026-11-30 21:59:59,999"]
    );
    assert_eq!(november.lines().count(), 6);
    assert!(!november.contains("Secret12345") && !november.contains("@acme"));
    folder.expect(0, &["check", "november.log", "--against", &source]);

    // The same from the settings; the option is stronger.
    folder.write("olc.toml", "tz = \"Europe/Kyiv\"\n");
    folder.expect(0, &[&clean[..], &period].concat());
    let count = |text: &str| text.lines().filter(|line| line.starts_with("2026")).count();
    assert_eq!(count(&folder.read("november.log")), 2);
    let stream = ["stream", &source];
    let shown = folder.expect(0, &[&stream[..], &period, &["--tz", "UTC"]].concat());
    assert!(shown.starts_with("2026-11-30 21:59:59,999") && count(&shown) == 2);

    folder.expect(2, &[&stream[..], &period, &["--tz", "Kyiv"]].concat());
    folder.expect(2, &[&stream[..], &zone].concat());
}

#[test]
fn a_secret_explained_outside_the_period_is_masked() {
    let folder = Folder::new("outside");
    let record = |time: &str, text: &str| format!("{time},000 27 INFO db odoo.x: {text}\n");
    // Blocks of 2 MiB: enough of them lie between the period and the records that explain the values.
    let filler = |day: &str| record(&format!("{day} 10:00:00"), &"-".repeat(2000)).repeat(3200);
    let log = [
        record("2026-10-01 10:00:00", "api_key=k3yAb12Cd34Ef56Gh78"),
        filler("2026-10-02"),
        record(
            "2026-11-05 10:00:00",
            "retry k3yAb12Cd34Ef56Gh78, z9Yx87Wv65Ut43Sr21",
        ),
        filler("2026-12-02"),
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
