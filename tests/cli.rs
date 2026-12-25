//! Runs the program on small sample logs. All values in the samples are made up.

mod common;

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, symlink};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use common::{LOGS, TestFolder, olc, read_sample, sample};
use flate2::Compression;
use flate2::write::GzEncoder;

#[test]
fn no_secret_survives_in_any_mode() {
    let folder = TestFolder::new("modes");
    let secrets = read_sample("secrets.txt");
    for mode in ["label", "redact", "padded-label", "same-length"] {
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
fn a_known_secret_is_hidden_with_the_random_word_inside_it() {
    const WORD: &str = "Zk3fQ9a1Xc77Pe2Lb84d06Ha5c1f7Re2";
    let folder = TestFolder::new("known-random");
    let log = [
        "password='pw!#$9'",
        "sent pw!#$9 end",
        "session_id=3f9a1c77e2b84d06a5c1f7e2",
        "got 3f9a1c77e2b84d06a5c1f7e2 end",
    ]
    .join("\n")
    .replace('#', WORD);
    let source = folder.write("known.txt", &log);
    folder.expect(0, &["clean", &source, "-o", "out.txt", "--mode", "redact"]);
    let expected = [
        "password='[PASSWORD]'",
        "sent [PASSWORD] end",
        "session_id=[SESSION]",
        "got [SESSION] end",
    ];
    assert_eq!(folder.read("out.txt"), expected.join("\n"));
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
fn modes_of_the_same_length_keep_every_offset() {
    let folder = TestFolder::new("same-length");
    for log in LOGS {
        for mode in ["padded-label", "same-length"] {
            let original = read_sample(log);
            let cleaned = folder.clean(log, &["--force", "--mode", mode]);
            let lengths = |text: &str| text.lines().map(str::len).collect::<Vec<_>>();
            assert_eq!(lengths(&original), lengths(&cleaned));
            folder.expect(0, &["check", log, "--against", &sample(log)]);
        }
    }
}

#[test]
fn json_stays_valid() {
    let folder = TestFolder::new("json");
    for mode in ["label", "redact", "padded-label", "same-length"] {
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
        for mode in ["label", "redact", "padded-label"] {
            folder.clean(log, &["--force", "--mode", mode]);
            folder.expect(0, &["check", log]);
            folder.expect(0, &["check", log, "--against", &sample(log)]);
        }
    }
}

#[test]
fn check_accepts_labels_of_custom_kinds() {
    let folder = TestFolder::new("check-custom");
    folder.write(
        "olc.toml",
        "[[rule]]\nkind = \"api_token\"\nfield = \"x_partner_secret\"\n\
        [[rule]]\nkind = \"secret_of_a_partner\"\nfield = \"x_other_secret\"\n",
    );
    let head = "2026-12-22 16:05:02,100 27 INFO db odoo.x:";
    let value = "Zq8Kx2Lm9Vb4Nc7Pw3Rt6Ys1Hd5Jf0";
    let lines = (7..value.len()).flat_map(|length| {
        let value = &value[..length];
        ["x_partner_secret", "x_other_secret"].map(|name| format!("{head} {name}={value} x\n"))
    });
    folder.write("odoo.log", &lines.collect::<String>());
    for mode in ["label", "padded-label"] {
        let options = ["-o", "clean.log", "--force", "--mode", mode];
        folder.expect(0, &[&["clean", "odoo.log"], &options[..]].concat());
        folder.expect(0, &["check", "clean.log"]);
        folder.expect(0, &["clean", "clean.log", "-o", "again.log", "--force"]);
        assert_eq!(folder.read("again.log"), folder.read("clean.log"));
    }
}

#[test]
fn a_label_is_whole_where_an_email_breaks_the_token() {
    let folder = TestFolder::new("broken-token");
    let head = "2026-12-22 16:05:02,100 27 DEBUG db odoo.addons.base.models.ir_mail_server:";
    let token = "Zq8Kx2Lm9Vb4Nc7Pw3Rt6Ys1Hd5Jf0Ga8Ue2IoXk4";
    for place in [2, 7, 25, 36] {
        let (start, rest) = token.split_at(place);
        let link =
            format!("http://acme.example/web/reset_password?db=3Dd&token=3D{start}=\\r\\n{rest}");
        let letter =
            format!("Content-Transfer-Encoding: quoted-printable\\r\\n\\r\\n[1] {link}\\r\\n");
        folder.write("odoo.log", &format!("{head} send: b'{letter}'\n"));
        let options = ["-o", "clean.log", "--force", "--mode", "padded-label"];
        folder.expect(0, &[&["clean", "odoo.log"], &options[..]].concat());
        folder.expect(0, &["check", "clean.log"]);
        let cleaned = folder.read("clean.log");
        assert_eq!(cleaned.len(), folder.read("odoo.log").len());
        let label = cleaned.split("token=3D").nth(1).unwrap();
        let label = label.split("=\\r\\n").next().unwrap();
        assert_eq!(label.len(), place);
        assert_eq!(label.ends_with(']'), place > 6, "{label}");
    }
}

#[test]
fn values_that_look_like_labels_are_hidden() {
    let folder = TestFolder::new("bracketed");
    let head = "2026-12-22 16:05:02,100 27 INFO db odoo.x:";
    let texts = [
        ("[TOKEN:123456] otp", "123456"),
        ("[TOKEN:9f8e7d6c5b] api", "9f8e7d6c5b"),
        ("[PHONE:0671234567] call", "0671234567"),
        ("[PHONE:380671234567] call", "380671234567"),
        ("[SESSION:9f8e7d6c] open", "9f8e7d6c"),
        ("password=[S:abc123] x", "abc123"),
        ("token=[TOKEN:123456789012] x", "123456789012"),
    ];
    let log = texts.map(|(text, _)| format!("{head} {text}\n")).concat();
    folder.write("odoo.log", &log);
    for mode in ["label", "redact", "padded-label"] {
        let options = ["-o", "clean.log", "--force", "--mode", mode];
        folder.expect(0, &[&["clean", "odoo.log"], &options[..]].concat());
        let cleaned = folder.read("clean.log");
        for (text, secret) in texts {
            assert!(!cleaned.contains(secret), "{mode}: {text}: {cleaned}");
        }
        folder.expect(0, &["check", "clean.log"]);
    }
}

#[test]
fn a_log_with_a_hidden_container_name_stays_readable() {
    let folder = TestFolder::new("hidden-container");
    folder.write("values.txt", "web\nshop\n");
    let head = "web-1  | 2026-12-22 16:05:02,100 27 INFO shop odoo.x:";
    folder.write("odoo.log", &format!("{head} one\n{head} two\n"));
    for mode in ["label", "redact", "padded-label", "same-length"] {
        let options = ["--known-values", "values.txt", "--force", "--mode", mode];
        folder.expect(
            0,
            &[&["clean", "odoo.log", "-o", "clean.log"], &options[..]].concat(),
        );
        assert!(!folder.read("clean.log").contains("web"), "{mode}");
        let since = ["--since", "2026-12-22", "--force"];
        folder.expect(
            0,
            &[&["clean", "clean.log", "-o", "part.log"], &since[..]].concat(),
        );
        assert_eq!(folder.read("part.log"), folder.read("clean.log"), "{mode}");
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
fn check_sees_a_secret_moved_by_masks_of_other_lengths() {
    let folder = TestFolder::new("moved");
    let key = "k3yAb12Cd34Ef56Gh78";
    let text = |first: &str, second: &str| {
        format!("x password={first} api_key={key} password={second} end\n")
    };
    let original = text("abcdefgh", "abcdefghijkl");
    let cleaned = text("[PASSWORD]", "[PASSWORD]");
    assert_eq!(original.len(), cleaned.len());
    folder.write("original.log", &original);
    folder.write("cleaned.log", &cleaned);
    folder.expect(1, &["check", "cleaned.log", "--against", "original.log"]);
}

#[test]
fn the_given_format_is_used_for_the_original_too() {
    let folder = TestFolder::new("format-of-original");
    let record = "{\"levelname\": \"INFO\", \"password\": [{\"x\": 1}, \"Qw7secretD\"]}\n";
    let text = "noise\n".repeat(1500) + record;
    folder.write("original.log", &text);
    folder.write("copy.log", &text);
    let arguments = [
        "check",
        "--format",
        "json",
        "copy.log",
        "--against",
        "original.log",
    ];
    folder.expect(1, &arguments);
}

#[test]
fn a_short_line_before_a_long_one_is_not_lost() {
    let folder = TestFolder::new("short-before-long");
    let text = format!("a\n{}\nlast line\n", "x ".repeat(1_500_000));
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(text.as_bytes()).unwrap();
    fs::write(folder.path_of("a.gz"), encoder.finish().unwrap()).unwrap();
    folder.expect(0, &["clean", "a.gz", "-o", "a.txt"]);
    let is_whole = folder.read("a.txt") == text;
    assert!(is_whole);
}

#[test]
fn the_chosen_number_of_slowest_requests_is_shown() {
    let folder = TestFolder::new("slowest");
    let request = |number: usize| {
        format!(
            "2026-12-22 16:05:02,100 27 INFO db werkzeug: 10.0.0.1 - - [22/Dec/2026 16:05:02] \
            \"GET /page HTTP/1.1\" 200 - 1 0.1 0.{number:03}\n"
        )
    };
    let log = folder.write("a.log", &(0..150).map(request).collect::<String>());
    let report = folder.expect(0, &["inspect", "--json", "--top", "120", &log]);
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["slowest"].as_array().unwrap().len(), 120);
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
    let mut child = olc()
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
fn a_rule_for_names_leaves_the_logger_of_a_json_record() {
    let folder = TestFolder::new("rule-for-name");
    folder.write("olc.toml", "[[rule]]\nkind = \"name\"\nfield = \"name\"\n");
    let record = |name: &str| {
        format!(
            "{{\"levelname\": \"INFO\", \"name\": \"odoo.x\", \"extra\": {{\"name\": \"{name}\"}}}}\n"
        )
    };
    folder.write("a.log", &record("Anna Smith"));
    let output = folder.expect(0, &["stream", "--mode", "redact", "a.log"]);
    assert_eq!(output, record("[NAME]"));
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

#[test]
fn own_values_are_hidden_in_short_numbers_of_json() {
    let folder = TestFolder::new("json-own-values");
    let record = |value: &str| {
        format!("{{\"levelname\": \"INFO\", \"message\": \"x\", \"order\": {value}}}\n")
    };
    let log = folder.write("a.log", &record("7421"));
    let known = folder.write("known.txt", "7421\n");
    let without = folder.expect(0, &["stream", &log]);
    assert_eq!(without, record("7421"));
    let options = ["stream", &log, "--known-values", &known, "--mode", "redact"];
    let masked = folder.expect(0, &options);
    assert!(!masked.contains("7421"), "{masked}");
    assert!(serde_json::from_str::<serde_json::Value>(&masked).is_ok());
}

#[test]
fn files_that_are_not_logs_are_refused() {
    let folder = TestFolder::new("not-logs");
    let utf16 = "password=hunter2\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes);
    for data in [
        b"BZh91AY&SY\x01password=hunter2\n".to_vec(),
        b"PK\x03\x04password=hunter2\n".to_vec(),
        utf16.collect(),
    ] {
        fs::write(folder.path.join("a.log"), &data).unwrap();
        folder.expect(2, &["clean", "a.log", "-o", "b.log"]);
        folder.expect(2, &["check", "a.log"]);
        folder.expect(2, &["scan", "a.log"]);
        assert_eq!(folder.expect(2, &["stream", "a.log"]), "");
        assert!(!folder.path.join("b.log").exists());
    }
}

#[test]
fn special_files_are_not_replaced() {
    let folder = TestFolder::new("special");
    let log = folder.write("a.log", "password=hunter2\n");
    let pipe = folder.path.join("pipe");
    let made = Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    folder.expect(2, &["clean", &log, "-o", "pipe", "--force"]);
    folder.expect(2, &["clean", &log, "-o", "pipe"]);
    assert!(fs::metadata(pipe).unwrap().file_type().is_fifo());
}

#[test]
fn the_result_is_written_behind_a_symbolic_link() {
    let folder = TestFolder::new("symlink");
    let log = folder.write("a.log", "password=hunter2\n");
    fs::create_dir(folder.path.join("store")).unwrap();
    folder.write("store/clean.log", "old\n");
    let link = folder.path.join("clean.log");
    symlink("store/clean.log", &link).unwrap();
    folder.expect(2, &["clean", &log, "-o", "clean.log"]);
    folder.expect(0, &["clean", &log, "-o", "clean.log", "--force"]);
    assert_eq!(folder.read("store/clean.log"), "password=[PASSWORD]\n");
    assert!(link.symlink_metadata().unwrap().is_symlink());
    symlink("missing", folder.path.join("broken.log")).unwrap();
    folder.expect(2, &["clean", &log, "-o", "broken.log", "--force"]);
}

#[test]
fn own_values_are_hidden_in_the_database_of_a_record() {
    let folder = TestFolder::new("own-database");
    let record = "2026-12-22 16:05:02,100 27 INFO acme_prod odoo.x: started\n";
    let log = folder.write("a.log", record);
    folder.write("names", "acme_prod\n");
    folder.write(
        "olc.toml",
        "[[rule]]\nkind = \"client\"\npattern = \"acme_[a-z]+\"\n",
    );
    folder.expect(0, &["clean", &log, "-o", "b.log"]);
    assert!(folder.read("b.log").contains("INFO [CLIENT:"));
    fs::remove_file(folder.path.join("olc.toml")).unwrap();
    folder.expect(1, &["check", "--known-values", "names", &log]);
    folder.expect(
        0,
        &["clean", &log, "-o", "c.log", "--known-values", "names"],
    );
    assert!(folder.read("c.log").contains("INFO [CUSTOM:"));
    folder.expect(0, &["check", "--known-values", "names", "c.log"]);
}

#[test]
fn two_results_do_not_go_to_one_file() {
    let folder = TestFolder::new("two-links");
    let logs = [
        folder.write("a.log", "one\n"),
        folder.write("b.log", "two\n"),
    ];
    fs::create_dir(folder.path.join("out")).unwrap();
    let store = folder.write("store.log", "old\n");
    symlink("../store.log", folder.path.join("out/a.log")).unwrap();
    symlink("../store.log", folder.path.join("out/b.log")).unwrap();
    folder.expect(2, &["clean", &logs[0], &logs[1], "-o", "out", "--force"]);
    assert_eq!(folder.read(&store), "old\n");
    fs::remove_file(folder.path.join("out/b.log")).unwrap();
    fs::remove_file(folder.path.join("out/a.log")).unwrap();
    symlink("b.log", folder.path.join("out/a.log")).unwrap();
    folder.expect(2, &["clean", &logs[1], &logs[0], "-o", "out", "--force"]);
}

#[test]
fn a_filter_does_not_shorten_the_original_silently() {
    let folder = TestFolder::new("in-place-filter");
    let original = read_sample("odoo17.log");
    let log = folder.write("odoo.log", &original);
    let options = ["clean", &log, "--in-place", "--level", "error"];
    let refused = folder.run(&options, "");
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--force"));
    assert_eq!(folder.read("odoo.log"), original);
    folder.expect(0, &[&options[..], &["--force"]].concat());
    assert!(folder.read("odoo.log").len() < original.len());
}

#[test]
fn own_files_are_not_replaced_with_a_log() {
    let folder = TestFolder::new("own-files");
    let log = folder.write("a.log", "password=hunter2\n");
    folder.write("names", "Falcon\n");
    folder.write("olc.toml", "mode = \"redact\"\n");
    folder.write("other.toml", "mode = \"redact\"\n");
    folder.expect(0, &["clean", &log, "-o", "b.log", "--key-file", "key"]);
    let key = folder.read("key");
    for (output, options) in [
        ("key", ["--key-file", "./key"]),
        ("new", ["--key-file", "./new"]),
        ("names", ["--known-values", "names"]),
        ("other.toml", ["--config", "other.toml"]),
        ("olc.toml", ["--mode", "label"]),
    ] {
        let arguments = [&["clean", &log, "-o", output, "--force"], &options[..]].concat();
        folder.expect(2, &arguments);
    }
    assert_eq!(folder.read("key"), key);
    assert_eq!(folder.read("names"), "Falcon\n");
    assert_eq!(folder.read("olc.toml"), "mode = \"redact\"\n");
    assert!(!folder.path.join("new").exists());
}

#[test]
fn all_results_are_checked_before_the_first_one_is_written() {
    let folder = TestFolder::new("checked-first");
    let logs = [
        folder.write("a.log", "one\n"),
        folder.write("b.log", "two\n"),
    ];
    fs::create_dir(folder.path.join("out")).unwrap();
    folder.write("out/b.log", "old\n");
    folder.expect(2, &["clean", &logs[0], &logs[1], "-o", "out"]);
    assert!(!folder.path.join("out/a.log").exists());
    assert_eq!(folder.read("out/b.log"), "old\n");
}

#[test]
fn a_lost_reader_is_not_an_answer() {
    let folder = TestFolder::new("lost-reader");
    let log = folder.write("a.log", &"password=hunter2\n".repeat(20_000));
    let code = |command: &str| {
        let mut child = olc()
            .args([command, &log])
            .args((command != "stream").then_some("--list"))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        child.wait().unwrap().code()
    };
    assert_eq!(code("check"), Some(2));
    assert_eq!(code("scan"), Some(2));
    assert_eq!(code("stream"), Some(0));
}

#[test]
fn settings_of_the_folder_are_never_used_or_lost_silently() {
    let folder = TestFolder::new("visible-settings");
    let log = folder.write("a.log", "password=hunter2\n");
    folder.write("olc.toml", "disable = [\"password\"]\n");
    let output = folder.run(&["stream", &log], "");
    assert_eq!(output.stdout, b"password=hunter2\n");
    assert!(String::from_utf8_lossy(&output.stderr).contains("olc.toml"));
    fs::remove_file(folder.path.join("olc.toml")).unwrap();
    symlink("missing.toml", folder.path.join("olc.toml")).unwrap();
    assert_eq!(folder.expect(2, &["stream", &log]), "");
}

#[test]
fn values_from_windows_are_hidden() {
    let folder = TestFolder::new("windows-values");
    let log = folder.write("a.log", "sent to Zebra-Kiosk-77 and Falcon\n");
    folder.write("names", "\u{feff}Zebra-Kiosk-77\r\nFalcon\r\n");
    let options = [
        "stream",
        "--mode",
        "redact",
        &log,
        "--known-values",
        "names",
    ];
    assert_eq!(
        folder.expect(0, &options),
        "sent to [CUSTOM] and [CUSTOM]\n"
    );
    for mark in [&b"\xff\xfe"[..], b""] {
        let text = "Falcon\r\n".encode_utf16().flat_map(u16::to_le_bytes);
        let data: Vec<u8> = mark.iter().copied().chain(text).collect();
        fs::write(folder.path.join("names"), data).unwrap();
        assert_eq!(folder.expect(2, &options), "");
    }
}

#[test]
fn a_mark_of_utf8_does_not_hide_the_first_record() {
    let folder = TestFolder::new("utf8-mark");
    for (log, prefix) in [
        ("odoo17.log", ""),
        ("odoo20-json.log", ""),
        ("odoo17.log", "odoo-1  | "),
    ] {
        let lines = read_sample(log).replace('\n', &format!("\n{prefix}"));
        let plain = folder.write("plain.log", &format!("{prefix}{lines}"));
        let marked = folder.write("marked.log", &format!("\u{feff}{prefix}{lines}"));
        let command = ["stream", "--mode", "redact", "--since", "2000-01-01"];
        let expected = folder.expect(0, &[&command[..], &[&plain]].concat());
        let result = folder.expect(0, &[&command[..], &[&marked]].concat());
        assert_eq!(result, format!("\u{feff}{expected}"));
        let inspected = |log: &str| {
            let json = folder.expect(0, &["inspect", "--json", log]);
            serde_json::from_str::<serde_json::Value>(&json).unwrap()["records"].clone()
        };
        assert_eq!(inspected(&marked), inspected(&plain));
    }
}

#[test]
fn text_of_the_log_does_not_control_the_terminal() {
    let folder = TestFolder::new("terminal");
    let record = "2026-12-22 16:05:02,100 27 ERROR db odoo.x: bad \u{1b}]0;x\u{7} \u{9b}2J end\n";
    let log = folder.write("a.log", record);
    let text = folder.expect(0, &["inspect", &log]);
    assert!(text.contains("end"), "{text}");
    let is_code = |letter: char| letter.is_control() && letter != '\n';
    assert!(!text.contains(is_code), "{text:?}");
}

#[test]
fn simultaneous_runs_share_one_new_key() {
    let folder = TestFolder::new("shared-key");
    for _ in 0..10 {
        let labels: Vec<String> = thread::scope(|scope| {
            let run = || folder.run(&["label", "email", "--key-file", "key"], "a@acme.example");
            let start = || folder.run(&["stream", "--key-file", "key"], "a@acme.example\n");
            let threads: Vec<_> = (0..8).map(|_| scope.spawn(start)).collect();
            let outputs = threads.into_iter().map(|thread| thread.join().unwrap());
            let mut labels: Vec<String> = outputs
                .map(|output| String::from_utf8(output.stdout).unwrap())
                .collect();
            labels.push(String::from_utf8(run().stdout).unwrap());
            labels
        });
        assert!(labels[0].starts_with("[EMAIL:"), "{labels:?}");
        assert!(labels.iter().all(|label| *label == labels[0]), "{labels:?}");
        fs::remove_file(folder.path.join("key")).unwrap();
        assert_eq!(fs::read_dir(&folder.path).unwrap().count(), 0);
    }
}

#[test]
fn an_interrupted_run_leaves_no_draft() {
    let folder = TestFolder::new("interrupted");
    let text = read_sample("odoo17.log");
    let log = folder.write("a.log", &text.repeat((64 << 20) / text.len()));
    let start = |program: &[&str]| {
        let mut child = Command::new(program[0])
            .args(&program[1..])
            .args(["clean", &log, "-o", "b.log", "--one-pass", "--threads", "1"])
            .current_dir(&folder.path)
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let has_draft = || {
            let mut files = fs::read_dir(&folder.path).unwrap();
            files.any(|file| {
                file.unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".olc-")
            })
        };
        while !has_draft() {
            assert_eq!(child.try_wait().unwrap(), None, "the run is over too early");
            thread::sleep(Duration::from_millis(5));
        }
        child
    };
    let program = env!("CARGO_BIN_EXE_olc");
    let mut stopped = start(&[program]);
    send("TERM", &stopped);
    assert_eq!(stopped.wait().unwrap().code(), None);
    assert_eq!(fs::read_dir(&folder.path).unwrap().count(), 1);
    let mut ignoring = start(&["nohup", program]);
    send("HUP", &ignoring);
    assert_eq!(ignoring.wait().unwrap().code(), Some(0));
    assert!(folder.path.join("b.log").exists());
}

fn send(signal: &str, child: &Child) {
    let id = child.id().to_string();
    let sent = Command::new("kill")
        .args([&format!("-{signal}"), &id])
        .status();
    assert!(sent.unwrap().success());
}
