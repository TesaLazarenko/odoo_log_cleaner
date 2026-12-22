//! Runs the program on small sample logs. All values in the samples are made up.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const LOGS: [&str; 3] = ["odoo17.log", "odoo20.log", "odoo20-json.log"];

/// An empty directory for the files of one test.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        if path.exists() {
            fs::remove_dir_all(&path).unwrap();
        }
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }

    fn write(&self, name: &str, text: &str) -> String {
        fs::write(self.0.join(name), text).unwrap();
        self.path(name)
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    /// Runs the program in this directory.
    fn run(&self, arguments: &[&str], input: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_olc"))
            .args(arguments)
            .current_dir(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // The program may finish without reading its input.
        let _ = stdin.write_all(input.as_bytes());
        drop(stdin);
        child.wait_with_output().unwrap()
    }

    /// Runs the program, checks the exit code and returns the standard output.
    fn expect(&self, code: i32, arguments: &[&str]) -> String {
        let output = self.run(arguments, "");
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{arguments:?}: {errors}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Cleans a sample into this directory and returns the result.
    fn clean(&self, log: &str, options: &[&str]) -> String {
        let source = sample(log);
        self.expect(0, &[&["clean", &source, "-o", log], options].concat());
        self.read(log)
    }
}

fn sample(name: &str) -> String {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    folder.join(name).to_str().unwrap().to_owned()
}

fn read_sample(name: &str) -> String {
    fs::read_to_string(sample(name)).unwrap()
}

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
