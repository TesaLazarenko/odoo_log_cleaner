//! Runs `olc stream` and the options that came with it: filters, archives, prefixes of lines.

mod common;

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

use common::{Folder, LOGS, read_sample, sample};
use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;

/// Much longer than the program needs to notice a silence or a rotation.
const LONG: Duration = Duration::from_secs(20);

/// The program that is still running.
struct Live {
    child: Child,
    lines: Receiver<String>,
}

impl Live {
    fn start(folder: &Folder, arguments: &[&str]) -> (Self, ChildStdin) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_olc"))
            .args(arguments)
            .current_dir(&folder.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let lines = read_lines(child.stdout.take().unwrap());
        (Self { child, lines }, stdin)
    }

    fn next(&self) -> String {
        self.lines.recv_timeout(LONG).unwrap()
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_lines(output: ChildStdout) -> Receiver<String> {
    let (sender, lines) = channel();
    thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            if sender.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    lines
}

fn record(second: usize, message: &str) -> String {
    format!("2026-12-22 16:05:{second:02},100 27 INFO db odoo.x: {message}\n")
}

fn append(folder: &Folder, name: &str, text: &str) {
    let path = folder.0.join(name);
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

fn gzip(text: &str) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(text.as_bytes()).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn two_passes_give_the_same_as_clean() {
    let folder = Folder::new("two-passes");
    for log in LOGS {
        let cleaned = folder.clean(log, &["--key-file", "key"]);
        let source = sample(log);
        let arguments = ["stream", "--two-pass", "--key-file", "key", &source];
        assert_eq!(folder.expect(0, &arguments), cleaned);
    }
}

#[test]
fn every_source_gives_the_same() {
    let folder = Folder::new("sources");
    for log in LOGS {
        let text = read_sample(log);
        let direct = folder.expect(0, &["stream", "--key-file", "key", &sample(log)]);
        let piped = folder.run(&["stream", "--key-file", "key"], &text);
        assert_eq!(String::from_utf8(piped.stdout).unwrap(), direct);
        fs::write(folder.0.join("a.gz"), gzip(&text)).unwrap();
        let packed = folder.expect(0, &["stream", "--key-file", "key", "a.gz"]);
        assert_eq!(packed, direct);
    }
}

#[test]
fn a_secret_is_hidden_after_it_was_seen() {
    let folder = Folder::new("learning");
    let secret = "Zx81mKq20vTr";
    let before = record(1, &format!("sent {secret}"));
    let text = [
        before.clone(),
        record(2, &format!("token={secret}")),
        record(3, &format!("got {secret}")),
    ]
    .concat();
    let log = folder.write("a.log", &text);
    let output = folder.expect(0, &["stream", "--mode", "redact", &log]);
    let expected = [before, record(2, "token=[TOKEN]"), record(3, "got [TOKEN]")];
    assert_eq!(output, expected.concat());
    let output = folder.expect(0, &["stream", "--mode", "redact", "--two-pass", &log]);
    assert!(!output.contains(secret));
}

#[test]
fn records_appear_without_waiting_for_the_next_one() {
    let folder = Folder::new("live");
    let (live, mut stdin) = Live::start(&folder, &["stream", "--mode", "redact"]);
    let mut send = |text: &str| stdin.write_all(text.as_bytes()).unwrap();
    send("starting\n");
    assert_eq!(live.next(), "starting");
    send(&record(1, "password=hunter2"));
    assert_eq!(live.next() + "\n", record(1, "password=[PASSWORD]"));
    send("  token=abcd1234efgh\n");
    assert_eq!(live.next(), "  token=[TOKEN]");
}

#[test]
fn rotation_does_not_lose_records() {
    let folder = Folder::new("rotation");
    folder.write("odoo.log", &record(1, "one"));
    let (live, _stdin) = Live::start(&folder, &["stream", "--follow", "odoo.log"]);
    assert_eq!(live.next() + "\n", record(1, "one"));

    // Renamed; one process still writes to the old file.
    fs::rename(folder.0.join("odoo.log"), folder.0.join("odoo.log.1")).unwrap();
    folder.write("odoo.log", &record(3, "three"));
    append(&folder, "odoo.log.1", &record(2, "two"));
    assert_eq!(live.next() + "\n", record(2, "two"));
    assert_eq!(live.next() + "\n", record(3, "three"));

    // Copied and truncated; the last record is only in the copy.
    let copy = [record(3, "three"), record(4, "four")].concat();
    folder.write("odoo.log.2", &copy);
    let log = File::options().write(true).open(folder.0.join("odoo.log"));
    log.unwrap().set_len(0).unwrap();
    append(&folder, "odoo.log", &record(5, "five"));
    assert_eq!(live.next() + "\n", record(4, "four"));
    assert_eq!(live.next() + "\n", record(5, "five"));
}

#[test]
fn archives_are_read_and_written() {
    let folder = Folder::new("archives");
    let log = "odoo20.log";
    let cleaned = folder.clean(log, &["--key-file", "key"]);
    fs::write(folder.0.join("a.log.gz"), gzip(&read_sample(log))).unwrap();
    let clean = |source: &str, target: &str| {
        folder.expect(0, &["clean", source, "-o", target, "--key-file", "key"]);
    };
    clean("a.log.gz", "a.log");
    assert_eq!(folder.read("a.log"), cleaned);
    clean("a.log.gz", "b.log.gz");
    folder.expect(0, &["check", "b.log.gz", "--against", "a.log.gz"]);
    folder.expect(1, &["scan", "a.log.gz"]);
    clean("b.log.gz", "c.log.zst");
    clean("c.log.zst", "c.log");
    assert_eq!(folder.read("c.log"), cleaned);

    folder.expect(0, &["clean", "--in-place", "a.log.gz", "--key-file", "key"]);
    let mut text = String::new();
    let file = File::open(folder.0.join("a.log.gz")).unwrap();
    MultiGzDecoder::new(file).read_to_string(&mut text).unwrap();
    assert_eq!(text, cleaned);

    fs::write(folder.0.join("empty.gz"), gzip("")).unwrap();
    clean("empty.gz", "none.gz");
    assert_eq!(folder.expect(0, &["stream", "none.gz"]), "");
    folder.expect(2, &["stream", "--follow", "a.log.gz"]);
}

#[test]
fn a_damaged_archive_leaves_no_result() {
    let folder = Folder::new("damaged");
    let mut archive = gzip(&read_sample("odoo20.log").repeat(200));
    archive.truncate(archive.len() / 2);
    fs::write(folder.0.join("a.log.gz"), archive).unwrap();
    folder.expect(2, &["clean", "a.log.gz", "-o", "b.log"]);
    folder.expect(2, &["stream", "a.log.gz"]);
    assert_eq!(fs::read_dir(&folder.0).unwrap().count(), 1);
}

#[test]
fn prefixes_of_docker_and_journald_are_understood() {
    let folder = Folder::new("prefixes");
    for log in LOGS {
        let cleaned = folder.clean(log, &["--key-file", "key", "--force"]);
        for prefix in [
            "odoo-1  | ",
            "2026-12-22T16:05:02.123456789Z ",
            "Dec 22 16:05:02 web odoo[27]: ",
        ] {
            let wrap = |text: &str| {
                let lines = text.lines().flat_map(|line| [prefix, line, "\n"]);
                lines.collect::<String>()
            };
            let source = folder.write("wrapped.log", &wrap(&read_sample(log)));
            let output = folder.expect(0, &["stream", "--two-pass", "--key-file", "key", &source]);
            assert_eq!(output, wrap(&cleaned), "{log}: {prefix}");
        }
    }
}

#[test]
fn filters_choose_whole_records() {
    let folder = Folder::new("filters");
    let error =
        "2026-12-22 16:07:00,100 28 ERROR shop odoo.http: Failed\nTraceback\n  token=abcd12345\n";
    let mail = "2026-12-22 16:08:00,100 28 INFO db odoo.addons.mail.x: To: a@b.example\n";
    let text = [&record(1, "one"), error, mail].concat();
    let log = folder.write("a.log", &text);
    let error = error.replace("abcd12345", "[TOKEN]");
    let mail = mail.replace("a@b.example", "[EMAIL]");
    for (options, expected) in [
        (&["--level", "warning"][..], error.as_str()),
        (&["--db", "shop,other"], &error),
        (&["--pid", "28", "--since", "2026-12-22 16:08"], &mail),
        (&["--until", "2026-12-22 16:05"], &record(1, "one")),
        (&["--logger", "odoo.addons.mail"], &mail),
        (&["--only", "mail,sql"], &mail),
        (&["--grep", r"TOKEN\]"], &error),
        (&["--grep", "abcd|a@b"], ""),
    ] {
        let arguments = [&["stream", "--mode", "redact", &log], options].concat();
        assert_eq!(folder.expect(0, &arguments), expected, "{options:?}");
        let arguments = ["clean", "--mode", "redact", &log, "--force", "-o", "b.log"];
        folder.expect(0, &[&arguments, options].concat());
        assert_eq!(folder.read("b.log"), expected, "{options:?}");
    }
    let found = folder.expect(1, &["scan", "--list", "--db", "shop", &log]);
    assert!(found.contains("a.log:4: token"), "{found}");
    folder.expect(0, &["scan", "--grep", "abcd", &log]);
    let stats = folder.expect(0, &["inspect", "--json", "--level", "error", &log]);
    assert!(stats.contains("\"records\":1"), "{stats}");
}

#[test]
fn filters_need_records() {
    let folder = Folder::new("no-records");
    let text = folder.write("a.txt", "just a text\n");
    folder.expect(2, &["stream", "--level", "error", &text]);
    folder.expect(2, &["clean", "--grep", "text", &text, "-o", "b.txt"]);
    let output = folder.run(&["stream", "--level", "error"], "just a text\n");
    assert_eq!((output.status.code(), output.stdout.len()), (Some(2), 0));
    folder.expect(2, &["stream", "--since", "soon", &text]);
    folder.expect(2, &["stream", "--two-pass", "-"]);
}

#[test]
fn a_time_range_is_found_in_a_large_log() {
    let folder = Folder::new("range");
    let filler = "x".repeat(3000);
    let line = |index: usize| {
        let (hour, minute, second) = (index / 3600, index / 60 % 60, index % 60);
        format!("2026-12-22 {hour:02}:{minute:02}:{second:02},000 2 INFO db odoo.x: {filler}\n")
    };
    let text: String = (0..7200).map(line).collect();
    let log = folder.write("a.log", &text);
    let chosen: String = (4000..=4100).map(line).collect();
    let range = [
        "--since",
        "2026-12-22 01:06:40",
        "--until",
        "2026-12-22 01:08:20",
    ];
    let output = folder.expect(0, &[&["stream", &log][..], &range].concat());
    assert_eq!(output, chosen);

    // The newest file is first, so the place cannot be found without reading everything.
    let mixed: String = (4000..7200).chain(0..4050).map(line).collect();
    let log = folder.write("b.log", &mixed);
    let output = folder.expect(0, &[&["stream", &log][..], &range].concat());
    let expected: String = (4000..=4100).chain(4000..4050).map(line).collect();
    assert_eq!(output, expected);
}
