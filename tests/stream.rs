//! Runs `olc stream` and the options that came with it: filters, archives, prefixes of lines.

mod common;

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::Duration;

use common::{LOGS, TestFolder, olc, read_sample, sample};
use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;

const TIMEOUT: Duration = Duration::from_secs(20);

struct Live {
    child: Child,
    lines: Receiver<String>,
}

impl Live {
    fn start(folder: &TestFolder, arguments: &[&str]) -> (Self, ChildStdin) {
        let mut child = olc()
            .args(arguments)
            .current_dir(&folder.path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let lines = read_lines(child.stdout.take().unwrap());
        (Self { child, lines }, stdin)
    }

    fn next(&self) -> String {
        self.lines.recv_timeout(TIMEOUT).unwrap()
    }

    fn next_lines(&self, count: usize) -> String {
        (0..count).map(|_| self.next() + "\n").collect()
    }

    /// Does the work while the program stands still, as it does when nobody reads its output.
    fn while_stopped(&self, work: impl FnOnce()) {
        let signal = |name: &str| {
            let process = self.child.id().to_string();
            let status = Command::new("kill").args([name, &process]).status();
            assert!(status.unwrap().success());
        };
        signal("-STOP");
        work();
        signal("-CONT");
    }

    fn assert_silent(&self) {
        let extra = self.lines.recv_timeout(Duration::from_millis(1500));
        assert_eq!(extra, Err(RecvTimeoutError::Timeout));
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

fn append(folder: &TestFolder, name: &str, text: &str) {
    let path = folder.path.join(name);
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
    let folder = TestFolder::new("two-passes");
    for log in LOGS {
        let cleaned = folder.clean(log, &["--key-file", "key"]);
        let source = sample(log);
        let arguments = ["stream", "--two-pass", "--key-file", "key", &source];
        assert_eq!(folder.expect(0, &arguments), cleaned);
    }
}

#[test]
fn every_source_gives_the_same() {
    let folder = TestFolder::new("sources");
    for log in LOGS {
        let text = read_sample(log);
        let direct = folder.expect(0, &["stream", "--key-file", "key", &sample(log)]);
        let piped = folder.run(&["stream", "--key-file", "key"], &text);
        assert_eq!(String::from_utf8(piped.stdout).unwrap(), direct);
        fs::write(folder.path.join("a.gz"), gzip(&text)).unwrap();
        let packed = folder.expect(0, &["stream", "--key-file", "key", "a.gz"]);
        assert_eq!(packed, direct);
    }
}

const SECRET: &str = "Zx81mKq20vTr";

fn redacted(text: &str) -> String {
    text.replace(SECRET, "[TOKEN]")
}

#[test]
fn a_secret_is_hidden_after_it_was_seen() {
    let folder = TestFolder::new("learning");
    let (live, mut stdin) = Live::start(&folder, &["stream", "--mode", "redact"]);
    let before = record(1, &format!("sent {SECRET}"));
    stdin.write_all(before.as_bytes()).unwrap();
    assert_eq!(live.next_lines(1), before);
    let after = record(2, &format!("token={SECRET}")) + &record(3, &format!("got {SECRET}"));
    stdin.write_all(after.as_bytes()).unwrap();
    assert_eq!(live.next_lines(2), redacted(&after));
    let log = folder.write("a.log", &(before + &after));
    let output = folder.expect(0, &["stream", "--two-pass", &log]);
    assert!(!output.contains(SECRET));
}

/// Puts the text into the lines of every program that may write the log.
fn wrapped(text: &str) -> Vec<String> {
    let wrap = |start: &str, end: &str| {
        let lines = text.lines().map(|line| format!("{start}{line}{end}\n"));
        lines.collect::<String>()
    };
    vec![
        text.to_owned(),
        wrap("odoo-1  | ", ""),
        wrap("2026-12-22T16:05:02.1Z stderr F ", ""),
        wrap("Dec 22 16:05:02 web odoo[27]: ", ""),
        wrap(
            "{\"log\":\"",
            "\\n\",\"stream\":\"stderr\",\"time\":\"2026-12-22T16:05:02.1Z\"}",
        ),
    ]
}

fn json_record(message: &str) -> String {
    format!("{{\"created\": 1797955502.1, \"levelname\": \"INFO\", \"message\": \"{message}\"}}\n")
}

#[test]
fn a_secret_is_hidden_before_the_place_that_gives_it_away() {
    let folder = TestFolder::new("same-moment");
    let messages = [format!("sent {SECRET}"), format!("token={SECRET}")];
    let text = record(1, &messages[0]) + &record(2, &messages[1]);
    let json: String = messages.iter().map(|text| json_record(text)).collect();
    for text in wrapped(&text).into_iter().chain([json]) {
        let log = folder.write("a.log", &text);
        let arguments = ["stream", "--mode", "redact"];
        let direct = folder.expect(0, &[&arguments[..], &[&log]].concat());
        assert_eq!(direct, redacted(&text));
        let piped = folder.run(&arguments, &text).stdout;
        assert_eq!(String::from_utf8(piped).unwrap(), redacted(&text));

        folder.write("odoo.log", "");
        let arguments = ["stream", "--mode", "redact", "--follow", "odoo.log"];
        let (live, _stdin) = Live::start(&folder, &arguments);
        append(&folder, "odoo.log", &text);
        assert_eq!(live.next_lines(2), redacted(&text));
    }
}

#[test]
fn secrets_of_skipped_records_are_hidden_later() {
    let folder = TestFolder::new("live-hidden");
    let old: String = (0..3000).map(long_record).collect();
    let secret = record(1, &format!("token={SECRET}")).replace("16:05", "00:00");
    folder.write("odoo.log", &(secret + &old));
    let error = |text: &str| record(3, text).replace("INFO", "ERROR");
    let arguments = [
        "stream",
        "--mode",
        "redact",
        "--follow",
        "--two-pass",
        "--since",
        "2026-12-22 16:00",
        "--level",
        "error",
        "odoo.log",
    ];
    let (live, _stdin) = Live::start(&folder, &arguments);
    let first = error(&format!("got {SECRET}"));
    append(&folder, "odoo.log", &first);
    assert_eq!(live.next_lines(1), redacted(&first));
    append(&folder, "odoo.log", &record(4, "token=Yw92nLr31wUs"));
    thread::sleep(Duration::from_millis(500));
    append(&folder, "odoo.log", &error("got Yw92nLr31wUs"));
    assert_eq!(live.next_lines(1), error("got [TOKEN]"));
}

#[test]
fn a_value_cut_between_two_reads_is_hidden() {
    let folder = TestFolder::new("cut-value");
    let text = record(1, &format!("token={SECRET}"));
    let json = json_record(&format!("token={SECRET}"));
    for text in wrapped(&text).into_iter().chain([json]) {
        folder.write("odoo.log", &text);
        let arguments = ["stream", "--mode", "redact", "--follow", "odoo.log"];
        let (live, _stdin) = Live::start(&folder, &arguments);
        assert_eq!(live.next_lines(1), redacted(&text));
        let place = text.find(SECRET).unwrap();
        for cut in [10, place + 1, place + 9, text.len() - 1] {
            let (start, end) = text.split_at(cut);
            append(&folder, "odoo.log", start);
            thread::sleep(Duration::from_millis(400));
            append(&folder, "odoo.log", end);
            assert_eq!(live.next_lines(1), redacted(&text));
        }
    }
}

#[test]
fn a_log_may_be_empty_and_disappear_for_a_while() {
    let folder = TestFolder::new("disappearing");
    folder.write("odoo.log", "");
    let (live, _stdin) = Live::start(&folder, &["stream", "--follow", "odoo.log"]);
    live.assert_silent();
    for number in 1..4 {
        append(&folder, "odoo.log", &record(number, "text"));
        assert_eq!(live.next_lines(1), record(number, "text"));
        fs::remove_file(folder.path.join("odoo.log")).unwrap();
        live.assert_silent();
        folder.write("odoo.log", "");
    }
}

#[test]
fn a_live_stream_ends_when_nobody_reads_it() {
    let folder = TestFolder::new("no-reader");
    folder.write("odoo.log", &record(1, "one"));
    let mut child = olc()
        .args(["stream", "--follow", "odoo.log"])
        .current_dir(&folder.path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    output.read_line(&mut String::new()).unwrap();
    drop(output);
    append(&folder, "odoo.log", &record(2, "two"));
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

#[test]
fn records_appear_without_waiting_for_the_next_one() {
    let folder = TestFolder::new("live");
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
fn the_prefix_is_found_after_the_start_even_if_the_format_is_given() {
    let folder = TestFolder::new("live-prefix");
    folder.write("odoo.log", "");
    let arguments = [
        "stream", "--follow", "--format", "text", "--level", "info", "odoo.log",
    ];
    let (live, _stdin) = Live::start(&folder, &arguments);
    let expected = format!("odoo-1  | {}", record(1, "one"));
    append(&folder, "odoo.log", &expected);
    assert_eq!(live.next() + "\n", expected);
}

#[test]
fn plain_text_from_a_pipe_is_whole() {
    let folder = TestFolder::new("plain-pipe");
    let lines = (0..20_000).map(|number| format!("line {number} {}\n", "x".repeat(number % 90)));
    let text: String = lines.collect();
    let output = folder.run(&["stream"], &text);
    assert!(output.stdout == text.as_bytes());
}

#[test]
fn json_records_with_nan_are_chosen_by_level() {
    let folder = TestFolder::new("json-nan");
    let record =
        "{\"created\": 1797955502.1, \"levelname\": \"ERROR\", \"message\": \"x\", \"y\": NaN}\n";
    folder.write("a.log", record);
    assert_eq!(
        folder.expect(0, &["stream", "--level", "error", "a.log"]),
        record
    );
}

#[test]
fn json_lines_cut_by_docker_are_whole_records() {
    let folder = TestFolder::new("cut-json");
    let line = |text: &str| {
        format!("{{\"log\":\"{text}\",\"stream\":\"stderr\",\"time\":\"2026-12-22T16:05:02Z\"}}\n")
    };
    let record = |first: &str, rest: &str| {
        let start =
            r#"{\"created\": 1797955502.1, \"levelname\": \"ERROR\", \"message\": \"a password="#;
        line(&format!("{start}{first}")) + &line(&format!(r#"{rest} z\"}}\n"#))
    };
    folder.write("a.log", &record("hunt", "er2longsecret").repeat(20_000));
    let output = folder.expect(
        0,
        &["stream", "--mode", "redact", "--level", "error", "a.log"],
    );
    let is_masked = output == record("[PASSWORD]", "").repeat(20_000);
    assert!(is_masked);
}

#[test]
fn renaming_the_log_does_not_lose_records() {
    let folder = TestFolder::new("rotation");
    folder.write("odoo.log", &record(1, "one"));
    let (live, _stdin) = Live::start(&folder, &["stream", "--follow", "odoo.log"]);
    assert_eq!(live.next() + "\n", record(1, "one"));

    fs::rename(folder.path.join("odoo.log"), folder.path.join("odoo.log.1")).unwrap();
    folder.write("odoo.log", &record(3, "three"));
    append(&folder, "odoo.log.1", &record(2, "two"));
    assert_eq!(live.next() + "\n", record(2, "two"));
    assert_eq!(live.next() + "\n", record(3, "three"));
}

#[test]
fn copying_and_truncating_the_log_does_not_lose_records() {
    let folder = TestFolder::new("truncation");
    folder.write("odoo.log", &record(1, "one"));
    let (live, _stdin) = Live::start(&folder, &["stream", "--follow", "odoo.log"]);
    assert_eq!(live.next() + "\n", record(1, "one"));

    let copy = [record(1, "one"), record(2, "only in the copy")].concat();
    folder.write("odoo.log.1", &copy);
    let log = File::options()
        .write(true)
        .open(folder.path.join("odoo.log"));
    log.unwrap().set_len(0).unwrap();
    append(&folder, "odoo.log", &record(3, "six"));
    assert_eq!(live.next() + "\n", record(2, "only in the copy"));
    assert_eq!(live.next() + "\n", record(3, "six"));
}

#[test]
fn a_log_may_become_json_after_rotation() {
    let folder = TestFolder::new("rotation-to-json");
    let json = |level: &str, text: &str| {
        format!(
            "{{\"created\": 1797955502.1, \"levelname\": \"{level}\", \"message\": \"{text}\"}}\n"
        )
    };
    let error = |text: &str| record(1, text).replace("INFO", "ERROR");
    folder.write("odoo.log", &error("one"));
    let arguments = ["stream", "--follow", "--level", "error", "odoo.log"];
    let (live, _stdin) = Live::start(&folder, &arguments);
    assert_eq!(live.next() + "\n", error("one"));

    let rotate = |number: usize, text: &str| {
        let old = folder.path.join(format!("odoo.log.{number}"));
        fs::rename(folder.path.join("odoo.log"), old).unwrap();
        folder.write("odoo.log", text);
    };
    rotate(1, &(json("INFO", "hidden") + &json("ERROR", "two")));
    assert_eq!(live.next() + "\n", json("ERROR", "two"));
    rotate(2, "");
    append(&folder, "odoo.log", &json("INFO", "hidden"));
    append(&folder, "odoo.log", &json("ERROR", "three"));
    assert_eq!(live.next() + "\n", json("ERROR", "three"));
    rotate(3, &(record(4, "hidden") + &error("four")));
    assert_eq!(live.next() + "\n", error("four"));
}

#[derive(Clone, Copy, Debug)]
enum Rotation {
    Renaming,
    Copying,
}

/// Moves the text of the log to another file, as `logrotate` does.
fn rotate(folder: &TestFolder, way: Rotation, name: &str) {
    let log = folder.path.join("odoo.log");
    let old = folder.path.join(name);
    match way {
        Rotation::Renaming => {
            fs::rename(&log, old).unwrap();
            fs::write(&log, "").unwrap();
        }
        Rotation::Copying => {
            fs::copy(&log, old).unwrap();
            let log = File::options().write(true).open(&log).unwrap();
            log.set_len(0).unwrap();
        }
    }
}

fn start_after_one_record(folder: &TestFolder) -> (Live, ChildStdin) {
    folder.write("odoo.log", &record(1, "one"));
    let (live, stdin) = Live::start(folder, &["stream", "--follow", "odoo.log"]);
    assert_eq!(live.next_lines(1), record(1, "one"));
    (live, stdin)
}

/// Writes the texts to the log and rotates it after each one but the last.
fn write_with_rotations(folder: &TestFolder, way: Rotation, texts: &[String]) {
    for (number, text) in texts.iter().enumerate() {
        if number > 0 {
            rotate(folder, way, "odoo.log.0");
            for old in (0..number).rev() {
                let name = |number: usize| folder.path_of(&format!("odoo.log.{number}"));
                fs::rename(name(old), name(old + 1)).unwrap();
            }
        }
        append(folder, "odoo.log", text);
    }
}

/// Every secret is mentioned, given away and mentioned again in the next record.
fn busy_text(number: usize) -> String {
    let (second, millis) = (number / 1000, number % 1000);
    let (minute, second) = (second / 60, second % 60);
    let start = format!("2026-12-22 16:{minute:02}:{second:02},{millis:03} 27 INFO db odoo.x:");
    let (own, old) = (busy_secret(number), busy_secret(number.saturating_sub(1)));
    format!("{start} {number} sent {own}\n{start} token={own}\n  after {old}\n")
}

fn busy_secret(number: usize) -> String {
    format!("Zx{number:06}Kq20v")
}

fn masked_busy_text(number: usize) -> String {
    let text = busy_text(number).replace(&busy_secret(number), "[TOKEN]");
    text.replace(&busy_secret(number.saturating_sub(1)), "[TOKEN]")
}

/// A write may be read in parts, so the first mention may be shown before its secret is known.
#[test]
fn a_busy_log_with_rotations_is_whole_and_masked() {
    let folder = TestFolder::new("busy");
    folder.write("odoo.log", &record(0, "one"));
    let arguments = ["stream", "--follow", "--mode", "redact", "odoo.log"];
    let (live, _stdin) = Live::start(&folder, &arguments);
    assert_eq!(live.next_lines(1), record(0, "one"));
    let (rotations, writes, texts_in_write) = (12, 200, 10);
    thread::scope(|scope| {
        scope.spawn(|| {
            for write in 0..rotations * writes {
                if write > 0 && write % writes == 0 {
                    let rotation = write / writes;
                    let way = [Rotation::Renaming, Rotation::Copying][rotation % 2];
                    rotate(&folder, way, &format!("odoo.log.{}", rotations - rotation));
                }
                let first = write * texts_in_write;
                let text: String = (first..first + texts_in_write).map(busy_text).collect();
                append(&folder, "odoo.log", &text);
                thread::sleep(Duration::from_millis(1));
            }
        });
        for number in 0..rotations * writes * texts_in_write {
            let first_mention = format!("sent {}", busy_secret(number));
            let shown = live.next_lines(3).replace(&first_mention, "sent [TOKEN]");
            assert_eq!(shown, masked_busy_text(number));
        }
    });
    live.assert_silent();
}

fn assert_nothing_is_lost(way: Rotation) {
    for rotations in 1..=3 {
        let folder = TestFolder::new(&format!("rotations-{way:?}-{rotations}"));
        let (live, _stdin) = start_after_one_record(&folder);
        let pair = |start: usize| record(start, "first") + &record(start + 1, "last");
        let texts: Vec<String> = (0..=rotations).map(|number| pair(2 + number * 4)).collect();
        live.while_stopped(|| write_with_rotations(&folder, way, &texts));
        assert_eq!(live.next_lines(texts.len() * 2), texts.concat());
        live.assert_silent();
    }
}

#[test]
fn several_renamings_during_a_pause_do_not_lose_records() {
    assert_nothing_is_lost(Rotation::Renaming);
}

#[test]
fn several_truncations_during_a_pause_do_not_lose_records() {
    assert_nothing_is_lost(Rotation::Copying);
}

#[test]
fn a_log_truncated_before_it_was_read_is_found_in_its_copy() {
    let folder = TestFolder::new("rotation-unread");
    let (live, _stdin) = start_after_one_record(&folder);
    rotate(&folder, Rotation::Copying, "odoo.log.1");
    live.assert_silent();
    live.while_stopped(|| {
        append(&folder, "odoo.log", &record(5, "two"));
        rotate(&folder, Rotation::Copying, "odoo.log.2");
        append(&folder, "odoo.log", &record(6, "three"));
    });
    assert_eq!(live.next_lines(2), record(5, "two") + &record(6, "three"));
    live.assert_silent();
}

#[test]
fn only_logs_of_the_same_name_and_time_are_read_after_rotation() {
    let folder = TestFolder::new("rotation-neighbours");
    let (live, _stdin) = start_after_one_record(&folder);
    live.while_stopped(|| {
        rotate(&folder, Rotation::Renaming, "odoo.log.3");
        append(
            &folder,
            "odoo.log",
            &(record(5, "two") + &record(6, "three")),
        );
        fs::write(folder.path.join("odoo.log.99"), record(5, "two")).unwrap();
        rotate(&folder, Rotation::Renaming, "odoo.log.1");
        append(&folder, "odoo.log", &record(9, "four"));
        folder.write("odoo-debug.log", &record(7, "another log"));
        folder.write("odoo.log.bak", &record(7, "saved by hand"));
        folder.write("odoo.log.7", &record(0, "older").replace("16:05", "15:05"));
        folder.write("odoo.log.8", &record(20, "newer than the log"));
    });
    let expected = record(5, "two") + &record(6, "three") + &record(9, "four");
    assert_eq!(live.next_lines(3), expected);
    live.assert_silent();
}

#[test]
fn every_name_of_an_old_log_is_known() {
    let names = [
        "odoo.log.2",
        "odoo.log-20261224",
        "odoo.2.log",
        "odoo-20261224.log",
        "odoo-2026-12-24.log",
    ];
    for name in names {
        let folder = TestFolder::new(&format!("rotation-name-{name}"));
        let (live, _stdin) = start_after_one_record(&folder);
        let json = "{\"created\": 1797955505.1, \"levelname\": \"INFO\", \"message\": \"two\"}\n";
        live.while_stopped(|| {
            rotate(&folder, Rotation::Copying, "odoo.log.9");
            append(&folder, "odoo.log", json);
            rotate(&folder, Rotation::Copying, name);
            append(&folder, "odoo.log", &record(9, "three"));
        });
        assert_eq!(live.next_lines(2), json.to_owned() + &record(9, "three"));
    }
}

#[test]
fn a_packed_log_between_rotations_is_named() {
    let folder = TestFolder::new("rotation-packed");
    folder.write("odoo.log", &record(1, "one"));
    let mut child = olc()
        .args(["stream", "--follow", "odoo.log"])
        .current_dir(&folder.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut errors = child.stderr.take().unwrap();
    let lines = read_lines(child.stdout.take().unwrap());
    let live = Live { child, lines };
    assert_eq!(live.next_lines(1), record(1, "one"));
    live.while_stopped(|| {
        rotate(&folder, Rotation::Renaming, "odoo.log.2");
        fs::write(folder.path.join("odoo.log.1.gz"), gzip(&record(5, "two"))).unwrap();
        append(&folder, "odoo.log", &record(9, "three"));
    });
    assert_eq!(live.next_lines(1), record(9, "three"));
    live.assert_silent();
    drop(live);
    let mut text = String::new();
    errors.read_to_string(&mut text).unwrap();
    assert_eq!(text.matches("odoo.log.1.gz").count(), 2, "{text}");
}

#[test]
fn a_new_format_is_shown_without_a_pause() {
    let folder = TestFolder::new("rotation-without-pause");
    folder.write("odoo.log", &record(1, "one"));
    let (live, _stdin) = Live::start(&folder, &["stream", "--follow", "odoo.log"]);
    assert_eq!(live.next() + "\n", record(1, "one"));
    fs::rename(folder.path.join("odoo.log"), folder.path.join("odoo.log.1")).unwrap();
    folder.write("odoo.log", "");
    let writes = 60;
    let shown_in_time = thread::scope(|scope| {
        scope.spawn(|| {
            for number in 0..writes {
                let text = format!("{{\"levelname\": \"INFO\", \"message\": \"{number}\"}}\n");
                append(&folder, "odoo.log", &text);
                thread::sleep(Duration::from_millis(50));
            }
        });
        thread::sleep(Duration::from_millis(2000));
        live.lines.try_iter().count()
    });
    assert!(shown_in_time > 0);
}

#[test]
fn the_late_rest_of_a_hidden_record_is_hidden() {
    let folder = TestFolder::new("late-rest");
    for (level, is_shown) in [("INFO", false), ("ERROR", true)] {
        let (live, mut stdin) = Live::start(&folder, &["stream", "--level", "error"]);
        let long = record(1, "long").replace("INFO", level) + &"  line of it\n".repeat(10_000);
        stdin.write_all(long.as_bytes()).unwrap();
        thread::sleep(Duration::from_secs(1));
        stdin.write_all(b"  late rest\n").unwrap();
        thread::sleep(Duration::from_secs(1));
        let last = record(2, "last").replace("INFO", "ERROR");
        stdin.write_all(last.as_bytes()).unwrap();
        drop(stdin);
        let lines: Vec<String> = live.lines.iter().collect();
        assert_eq!(
            lines.contains(&"  late rest".to_owned()),
            is_shown,
            "{level}"
        );
        assert_eq!(lines.len(), if is_shown { 10_003 } else { 1 });
    }
}

#[test]
fn slow_lines_before_the_first_record_are_counted_once() {
    let folder = TestFolder::new("slow-start");
    let (live, mut stdin) = Live::start(&folder, &["stream", "--level", "error"]);
    for number in 0..50 {
        writeln!(stdin, "db-1 | starting {number}").unwrap();
        thread::sleep(Duration::from_millis(250));
    }
    let last = "odoo-1 | ".to_owned() + &record(1, "boom").replace("INFO", "ERROR");
    stdin.write_all(last.as_bytes()).unwrap();
    drop(stdin);
    let lines: Vec<String> = live.lines.iter().collect();
    assert_eq!(lines, [last.trim_end()]);
}

#[test]
fn text_of_a_new_file_does_not_belong_to_the_old_record() {
    let folder = TestFolder::new("banner");
    let error = |text: &str| record(1, text).replace("INFO", "ERROR");
    folder.write("odoo.log", &error("one"));
    let arguments = ["stream", "--follow", "--level", "error", "odoo.log"];
    let (live, _stdin) = Live::start(&folder, &arguments);
    assert_eq!(live.next() + "\n", error("one"));
    fs::rename(folder.path.join("odoo.log"), folder.path.join("odoo.log.1")).unwrap();
    folder.write(
        "odoo.log",
        &("banner text\n".to_owned() + &record(2, "x") + &error("two")),
    );
    assert_eq!(live.next() + "\n", error("two"));
}

#[test]
fn archives_are_read_and_written() {
    let folder = TestFolder::new("archives");
    let log = "odoo20.log";
    let cleaned = folder.clean(log, &["--key-file", "key"]);
    fs::write(folder.path.join("a.log.gz"), gzip(&read_sample(log))).unwrap();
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
}

#[test]
fn an_archive_is_replaced_in_place() {
    let folder = TestFolder::new("archive-in-place");
    let log = "odoo20.log";
    let cleaned = folder.clean(log, &["--key-file", "key"]);
    fs::write(folder.path.join("a.log.gz"), gzip(&read_sample(log))).unwrap();
    folder.expect(0, &["clean", "--in-place", "a.log.gz", "--key-file", "key"]);
    let mut text = String::new();
    let file = File::open(folder.path.join("a.log.gz")).unwrap();
    MultiGzDecoder::new(file).read_to_string(&mut text).unwrap();
    assert_eq!(text, cleaned);
}

#[test]
fn an_empty_archive_stays_readable() {
    let folder = TestFolder::new("empty-archive");
    fs::write(folder.path.join("empty.gz"), gzip("")).unwrap();
    folder.expect(0, &["clean", "empty.gz", "-o", "none.gz"]);
    assert_eq!(folder.expect(0, &["stream", "none.gz"]), "");
}

#[test]
fn an_archive_cannot_be_followed() {
    let folder = TestFolder::new("followed-archive");
    fs::write(folder.path.join("a.log.gz"), gzip(&record(1, "one"))).unwrap();
    folder.expect(2, &["stream", "--follow", "a.log.gz"]);
}

#[test]
fn a_damaged_archive_leaves_no_result() {
    let folder = TestFolder::new("damaged");
    let mut archive = gzip(&read_sample("odoo20.log").repeat(200));
    archive.truncate(archive.len() / 2);
    fs::write(folder.path.join("a.log.gz"), archive).unwrap();
    folder.expect(2, &["clean", "a.log.gz", "-o", "b.log"]);
    folder.expect(2, &["stream", "a.log.gz"]);
    assert_eq!(fs::read_dir(&folder.path).unwrap().count(), 1);
}

#[test]
fn prefixes_of_docker_and_journald_are_understood() {
    let folder = TestFolder::new("prefixes");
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
    let folder = TestFolder::new("filters");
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
fn json_records_are_chosen_by_process_and_level() {
    let folder = TestFolder::new("json-filters");
    let log = sample("odoo20-json.log");
    let count = |options: &[&str]| {
        let output = folder.expect(0, &[&["stream", &log], options].concat());
        output.lines().count()
    };
    assert_eq!(count(&["--pid", "27"]), 3);
    assert_eq!(count(&["--pid", "28"]), 0);
    assert_eq!(count(&["--level", "info"]), 3);
    assert_eq!(count(&["--level", "error"]), 0);
}

#[test]
fn secrets_are_learnt_from_hidden_records() {
    let folder = TestFolder::new("hidden");
    let error = record(2, &format!("got {SECRET}")).replace("INFO", "ERROR");
    let text = record(1, &format!("token={SECRET}")) + &error;
    let log = folder.write("a.log", &text);
    let output = folder.expect(0, &["stream", "--mode", "redact", "--level", "error", &log]);
    assert_eq!(output, redacted(&error));
}

#[test]
fn filters_need_records() {
    let folder = TestFolder::new("no-records");
    let text = folder.write("a.txt", "just a text\n");
    folder.expect(2, &["stream", "--level", "error", &text]);
    folder.expect(2, &["clean", "--grep", "text", &text, "-o", "b.txt"]);
    let output = folder.run(&["stream", "--level", "error"], "just a text\n");
    assert_eq!((output.status.code(), output.stdout.len()), (Some(2), 0));
}

#[test]
fn a_wrong_time_is_refused() {
    let folder = TestFolder::new("wrong-time");
    let log = folder.write("a.log", &record(1, "one"));
    folder.expect(0, &["stream", "--since", "2026-12-22", &log]);
    folder.expect(2, &["stream", "--since", "soon", &log]);
}

#[test]
fn standard_input_cannot_be_read_twice() {
    let folder = TestFolder::new("two-pass-input");
    folder.expect(0, &["stream", "-"]);
    folder.expect(2, &["stream", "--two-pass", "-"]);
}

#[test]
fn records_are_looked_for_in_the_first_thousand_lines() {
    let folder = TestFolder::new("late-record");
    let run = |noise: usize| {
        let text = "noise\n".repeat(noise) + &record(1, "one");
        let output = folder.run(&["stream", "--level", "info"], &text);
        let shown = String::from_utf8(output.stdout).unwrap();
        (output.status.code(), shown)
    };
    assert_eq!(run(999), (Some(0), record(1, "one")));
    assert_eq!(run(1000), (Some(2), String::new()));
}

#[test]
fn lines_shown_before_the_first_record_count_to_the_thousand() {
    let folder = TestFolder::new("late-live-record");
    let start = |noise: usize| {
        let (live, mut stdin) = Live::start(&folder, &["stream", "--level", "info"]);
        stdin.write_all("noise\n".repeat(noise).as_bytes()).unwrap();
        (live, stdin)
    };
    let (live, mut stdin) = start(999);
    thread::sleep(Duration::from_secs(1));
    stdin.write_all(record(1, "one").as_bytes()).unwrap();
    assert_eq!(live.next() + "\n", record(1, "one"));

    let (mut live, _stdin) = start(1000);
    let refused = live.lines.recv_timeout(TIMEOUT);
    assert_eq!(refused, Err(RecvTimeoutError::Disconnected));
    assert_eq!(live.child.wait().unwrap().code(), Some(2));
}

const RANGE: [&str; 4] = [
    "--since",
    "2026-12-22 01:06:40",
    "--until",
    "2026-12-22 01:08:20",
];

fn long_record(index: usize) -> String {
    let (hour, minute, second) = (index / 3600, index / 60 % 60, index % 60);
    let filler = "x".repeat(3000);
    format!("2026-12-22 {hour:02}:{minute:02}:{second:02},000 2 INFO db odoo.x: {filler}\n")
}

#[test]
fn a_time_range_is_found_in_a_large_log() {
    let folder = TestFolder::new("range");
    let text: String = (0..7200).map(long_record).collect();
    let log = folder.write("a.log", &text);
    let output = folder.expect(0, &[&["stream", &log][..], &RANGE].concat());
    let expected: String = (4000..=4100).map(long_record).collect();
    assert_eq!(output, expected);
}

#[test]
fn a_time_range_is_found_in_a_log_out_of_order() {
    let folder = TestFolder::new("range-out-of-order");
    let newest_first: String = (4000..7200).chain(0..4050).map(long_record).collect();
    let log = folder.write("a.log", &newest_first);
    let output = folder.expect(0, &[&["stream", &log][..], &RANGE].concat());
    let expected: String = (4000..=4100).chain(4000..4050).map(long_record).collect();
    assert_eq!(output, expected);
}

#[test]
fn a_time_range_is_found_in_every_part_of_a_glued_log() {
    let folder = TestFolder::new("range-glued");
    let part: String = (3000..5000).map(long_record).collect();
    let log = folder.write("a.log", &part.repeat(4));
    let chosen: String = (4000..=4100).map(long_record).collect();
    let output = folder.expect(0, &[&["stream", &log][..], &RANGE].concat());
    assert_eq!(output, chosen.repeat(4));
}

/// Tells what the commands show for the range and what a look at every record gives.
fn assert_range(folder: &TestFolder, records: &[String], is_chosen: impl Fn(&str) -> bool) {
    let log = folder.write("a.log", &records.concat());
    let chosen = records.iter().filter(|record| is_chosen(record));
    let expected: String = chosen.map(String::as_str).collect();
    let output = folder.expect(0, &[&["stream", &log][..], &RANGE].concat());
    assert!(output == expected, "stream");
    let arguments = ["clean", "--one-pass", "--force", "-o", "b.log", &log];
    folder.expect(0, &[&arguments[..], &RANGE].concat());
    assert!(folder.read("b.log") == expected, "clean");
}

fn is_in_range(record: &str) -> bool {
    let stamp = record.get(..19).unwrap();
    (RANGE[1]..=RANGE[3]).contains(&stamp)
}

/// About 700 records fill one block of the file.
#[test]
fn a_short_piece_of_another_time_is_found_in_any_place() {
    let folder = TestFolder::new("range-piece");
    for place in [1, 350, 680, 690, 691, 692, 693, 700, 1000, 2999] {
        let mut records: Vec<String> = (10_000..13_000).map(long_record).collect();
        records.splice(place..place, (4000..4010).map(long_record));
        assert_range(&folder, &records, is_in_range);
    }
}

#[test]
fn a_short_piece_of_another_time_is_found_in_json() {
    let folder = TestFolder::new("range-json");
    let filler = "x".repeat(3000);
    let json = |second: usize| {
        let created = 1_797_897_600 + second;
        format!(
            "{{\"created\": {created}.5, \"levelname\": \"INFO\", \"message\": \"{filler}\"}}\n"
        )
    };
    let mut records: Vec<String> = (10_000..12_000).map(json).collect();
    records.splice(1000..1000, (4000..4010).map(json));
    let first = "{\"created\": 17979016";
    assert_range(&folder, &records, |record| record.starts_with(first));
}

#[test]
fn long_records_at_the_edges_of_a_range_are_whole() {
    let folder = TestFolder::new("range-edges");
    let middle = "long line\n".repeat(700_000);
    let mut records: Vec<String> = (3000..5000).map(long_record).collect();
    for edge in [4000, 4100] {
        records[edge - 3000].push_str(&middle);
    }
    assert_range(&folder, &records, is_in_range);
}

#[test]
fn a_range_without_records_is_empty() {
    let folder = TestFolder::new("range-empty");
    let records: Vec<String> = (0..3000).chain(5000..8000).map(long_record).collect();
    assert_range(&folder, &records, is_in_range);
}

#[test]
fn a_live_log_is_not_read_whole_for_its_last_minutes() {
    let folder = TestFolder::new("range-live");
    let text: String = (0..14_000).map(long_record).collect();
    folder.write("a.log", &text);
    let arguments = [
        "stream",
        "--follow",
        "--since",
        "2026-12-22 03:53:18",
        "a.log",
    ];
    let (live, _stdin) = Live::start(&folder, &arguments);
    assert_eq!(
        live.next_lines(2),
        long_record(13_998) + &long_record(13_999)
    );
    let counts = fs::read_to_string(format!("/proc/{}/io", live.child.id())).unwrap();
    let count = counts.lines().find_map(|line| line.strip_prefix("rchar: "));
    let count: usize = count.unwrap().parse().unwrap();
    assert!(count < text.len() / 2, "{count} of {}", text.len());
}

/// Every log is made of pieces of random times; the numbers come from a simple generator.
#[test]
fn a_range_of_glued_logs_is_the_same_as_a_look_at_every_record() {
    let folder = TestFolder::new("range-random");
    let mut state = 2026_usize;
    let mut random = |limit: usize| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345) % (1 << 31);
        (state >> 8) % limit
    };
    for _ in 0..60 {
        let mut records = Vec::new();
        for _ in 0..=random(5) {
            let length = [3, 40, 900][random(3)];
            let start = 3500 + random(1000);
            records.extend((start..start + length).map(long_record));
        }
        if random(5) == 0 {
            let place = random(records.len());
            records[place].push_str(&"long line\n".repeat(400_000));
        }
        assert_range(&folder, &records, is_in_range);
    }
}

#[test]
fn a_time_range_is_found_behind_a_record_of_many_blocks() {
    let folder = TestFolder::new("range-long");
    let middle = "long line\n".repeat(700_000);
    let text = long_record(3999) + &middle + &(4000..6000).map(long_record).collect::<String>();
    let log = folder.write("a.log", &text);
    let output = folder.expect(0, &[&["stream", &log][..], &RANGE].concat());
    let expected: String = (4000..=4100).map(long_record).collect();
    assert_eq!(output, expected);
}
