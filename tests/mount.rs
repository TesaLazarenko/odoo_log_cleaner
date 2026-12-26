//! Runs `olc mount` with the real kernel. Without `/dev/fuse` only the refusals can be checked.
#![cfg(target_os = "linux")]

mod common;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use common::{LOGS, TestFolder, olc, read_sample, sample};

const RECORD: &str = "2026-12-22 16:05:02,100 27 INFO db odoo.x: password=hunter2\n";
const MASKED: &str = "2026-12-22 16:05:02,100 27 INFO db odoo.x: password=*******\n";
const NEW: &str = "Newpass2025y";
/// Longer than the pause of the learner and the silence after which a record counts as complete.
const LEARNING: Duration = Duration::from_millis(500);

fn has_fuse() -> bool {
    let is_found = Path::new("/dev/fuse").exists();
    if !is_found {
        eprintln!("skipped: there is no /dev/fuse");
    }
    is_found
}

struct Mount<'a> {
    folder: &'a TestFolder,
}

impl<'a> Mount<'a> {
    fn new(folder: &'a TestFolder, arguments: &[&str]) -> Option<Self> {
        if !has_fuse() {
            return None;
        }
        let output = folder.expect(0, &[&["mount"], arguments].concat());
        assert!(output.starts_with("view/"), "{output}");
        Some(Self { folder })
    }

    fn unmount(self) {
        self.folder.expect(0, &["unmount", "view"]);
        assert_eq!(
            fs::read_dir(self.folder.path_of("view")).unwrap().count(),
            0
        );
        std::mem::forget(self);
    }
}

impl Drop for Mount<'_> {
    fn drop(&mut self) {
        self.folder.run(&["unmount", "view"], "");
    }
}

fn wait_for(path: &str, text: &str) {
    for _ in 0..500 {
        if fs::read_to_string(path).is_ok_and(|found| found == text) {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("{path}: {:?}", fs::read_to_string(path));
}

fn record(text: &str) -> String {
    format!("2026-12-22 16:05:02,100 27 INFO db odoo.x: {text}\n")
}

fn append(path: &str, text: &str) {
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

#[test]
fn the_view_is_the_cleaned_log() {
    let folder = TestFolder::new("mount-view");
    let logs = LOGS.map(sample);
    let mut arguments: Vec<&str> = logs.iter().map(String::as_str).collect();
    arguments.extend(["view", "--two-pass", "--key-file", "key"]);
    let Some(mount) = Mount::new(&folder, &arguments) else {
        return;
    };
    assert_eq!(fs::read_dir(folder.path_of("view")).unwrap().count(), 3);
    fs::create_dir_all(folder.path_of("all")).unwrap();
    let names = logs.each_ref().map(String::as_str);
    let clean_all_together = ["--mode", "padded-label", "--key-file", "key", "-o", "all"];
    folder.expect(0, &[&["clean"], &names[..], &clean_all_together].concat());
    for log in LOGS {
        let expected = folder.read(&format!("all/{log}"));
        assert_eq!(folder.read(&format!("view/{log}")), expected);
        assert_eq!(expected.len(), read_sample(log).len());
        let mut file = File::open(folder.path_of(&format!("view/{log}"))).unwrap();
        for place in [expected.len() / 2, 10, expected.len() - 20] {
            let mut part = [0; 20];
            file.seek(SeekFrom::Start(place as u64)).unwrap();
            file.read_exact(&mut part).unwrap();
            assert_eq!(part, expected.as_bytes()[place..place + 20]);
        }
    }
    mount.unmount();
}

#[test]
fn the_view_shows_labels_or_made_up_values() {
    let token = "Zq8Kx2Lm9Vb4Nc7Pw3Rt6Ys1Hd5Jf0Ga8Ue2Io";
    let record =
        |value: &str| format!("2026-12-22 16:05:02,100 27 INFO db odoo.x: token={value}\n");
    let folder = TestFolder::new("mount-mode");
    folder.write("odoo.log", &record(token));
    for (mode, has_label) in [(None, true), (Some("same-length"), false)] {
        let mut arguments = vec!["odoo.log", "view"];
        arguments.extend(mode.map(|mode| ["--mode", mode]).into_iter().flatten());
        let Some(mount) = Mount::new(&folder, &arguments) else {
            return;
        };
        thread::sleep(Duration::from_millis(400));
        let shown = folder.read("view/odoo.log");
        assert_eq!(shown.len(), record(token).len());
        assert!(!shown.contains(token), "{shown}");
        assert_eq!(shown.contains("token=[TOKEN:"), has_label, "{shown}");
        mount.unmount();
    }
}

#[test]
fn a_live_log_grows_and_rotates() {
    let folder = TestFolder::new("mount-live");
    let log = folder.write("odoo.log", RECORD);
    let Some(mount) = Mount::new(&folder, &["odoo.log", "view"]) else {
        return;
    };
    let view = folder.path_of("view/odoo.log");
    wait_for(&view, MASKED);
    let mut file = OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(RECORD.as_bytes()).unwrap();
    wait_for(&view, &MASKED.repeat(2));
    fs::rename(&log, folder.path_of("odoo.log.1")).unwrap();
    fs::write(&log, RECORD.repeat(3)).unwrap();
    wait_for(&view, &MASKED.repeat(3));
    mount.unmount();
}

#[test]
fn a_new_secret_is_hidden_also_in_older_records() {
    let folder = TestFolder::new("mount-new-secret");
    let mention = record(&format!("sent {NEW}"));
    let log = folder.write("odoo.log", &mention);
    let Some(mount) = Mount::new(&folder, &["odoo.log", "view"]) else {
        return;
    };
    wait_for(&folder.path_of("view/odoo.log"), &mention);
    let news = record(&format!("{{'password': '{NEW}'}}")) + &record(&format!("again {NEW}"));
    append(&log, &news);
    assert!(!folder.read("view/odoo.log").contains(NEW));
    thread::sleep(LEARNING);
    let shown = folder.read("view/odoo.log");
    assert!(!shown.contains(NEW), "{shown}");
    assert_eq!(shown.len(), mention.len() + news.len());
    mount.unmount();
}

#[test]
fn secrets_are_learned_through_rotations_while_nobody_reads() {
    let folder = TestFolder::new("mount-unread");
    let log = folder.write("odoo.log", RECORD);
    let Some(mount) = Mount::new(&folder, &["odoo.log", "view"]) else {
        return;
    };
    let secret = |number: usize| format!("Newpass{number:04}y");
    for number in 0..3 {
        append(&log, &record(&format!("password={}", secret(number))));
        fs::rename(&log, folder.path_of(&format!("odoo.log.{number}"))).unwrap();
        fs::write(&log, record(&format!("rotation {number}"))).unwrap();
        thread::sleep(LEARNING);
    }
    append(&log, &record(&format!("password={}", secret(3))));
    fs::copy(&log, folder.path_of("odoo.log.3")).unwrap();
    fs::write(&log, "").unwrap();
    thread::sleep(LEARNING);
    let mentions: String = (0..4).map(|number| secret(number) + " ").collect();
    append(&log, &record(&mentions));
    thread::sleep(LEARNING);
    let shown = folder.read("view/odoo.log");
    assert_eq!(shown.len(), record(&mentions).len());
    assert!(!shown.contains("Newpass"), "{shown}");
    mount.unmount();
}

#[test]
fn a_file_opened_before_rotation_hides_the_secrets_of_the_new_one() {
    let folder = TestFolder::new("mount-opened");
    let mention = record(&format!("sent {NEW}"));
    let log = folder.write("odoo.log", &mention);
    let Some(mount) = Mount::new(&folder, &["odoo.log", "view"]) else {
        return;
    };
    let view = folder.path_of("view/odoo.log");
    wait_for(&view, &mention);
    let mut file = File::open(&view).unwrap();
    fs::rename(&log, folder.path_of("odoo.log.1")).unwrap();
    fs::write(&log, record(&format!("password={NEW}"))).unwrap();
    let mut shown = String::new();
    file.read_to_string(&mut shown).unwrap();
    assert_eq!(shown.len(), mention.len());
    assert!(!shown.contains(NEW), "{shown}");
    drop(file);
    mount.unmount();
}

#[test]
fn several_logs_share_the_dictionary() {
    let folder = TestFolder::new("mount-shared");
    let one = folder.write("one.log", RECORD);
    let mention = record(&format!("sent {NEW}"));
    folder.write("two.log", &mention);
    let Some(mount) = Mount::new(&folder, &["one.log", "two.log", "view"]) else {
        return;
    };
    wait_for(&folder.path_of("view/two.log"), &mention);
    append(&one, &record(&format!("password={NEW}")));
    let shown = folder.read("view/two.log");
    assert_eq!(shown.len(), mention.len());
    assert!(!shown.contains(NEW), "{shown}");
    mount.unmount();
}

/// An ordinary user may lack the permission for it, and then must be told where to get it.
#[test]
fn everyone_may_read_the_view_only_if_it_is_allowed() {
    if !has_fuse() {
        return;
    }
    let folder = TestFolder::new("mount-access");
    folder.write("odoo.log", RECORD);
    let mode = |name: &str| {
        let data = fs::metadata(folder.path_of(name)).unwrap();
        data.permissions().mode() & 0o777
    };
    let mount = Mount::new(&folder, &["odoo.log", "view"]).unwrap();
    assert_eq!((mode("view"), mode("view/odoo.log")), (0o500, 0o400));
    mount.unmount();
    let output = folder.run(&["mount", "--allow-other", "odoo.log", "view"], "");
    if output.status.success() {
        let mount = Mount { folder: &folder };
        assert_eq!((mode("view"), mode("view/odoo.log")), (0o555, 0o444));
        mount.unmount();
    } else {
        let shown = String::from_utf8_lossy(&output.stderr);
        assert!(shown.contains("user_allow_other"), "{shown}");
        assert!(shown.contains("/etc/fuse.conf"), "{shown}");
        assert!(shown.contains("--allow-other"), "{shown}");
    }
}

#[test]
fn the_view_cannot_be_changed() {
    let folder = TestFolder::new("mount-locked");
    folder.write("odoo.log", RECORD);
    let Some(mount) = Mount::new(&folder, &["odoo.log", "view"]) else {
        return;
    };
    let view = folder.path_of("view/odoo.log");
    assert!(OpenOptions::new().write(true).open(&view).is_err());
    assert!(fs::remove_file(&view).is_err());
    assert!(fs::write(folder.path_of("view/new"), "text").is_err());
    mount.unmount();
}

#[test]
fn a_folder_cannot_be_mounted_twice() {
    let folder = TestFolder::new("mount-twice");
    folder.write("odoo.log", RECORD);
    let Some(mount) = Mount::new(&folder, &["odoo.log", "view"]) else {
        return;
    };
    folder.expect(2, &["mount", "odoo.log", "view"]);
    mount.unmount();
}

#[test]
fn an_opened_file_prevents_unmounting() {
    let folder = TestFolder::new("mount-busy");
    folder.write("odoo.log", RECORD);
    let Some(mount) = Mount::new(&folder, &["odoo.log", "view"]) else {
        return;
    };
    let file = File::open(folder.path_of("view/odoo.log")).unwrap();
    folder.expect(2, &["unmount", "view"]);
    drop(file);
    mount.unmount();
}

#[test]
fn a_signal_unmounts_the_folder() {
    if !has_fuse() {
        return;
    }
    let folder = TestFolder::new("mount-signal");
    folder.write("odoo.log", RECORD);
    let child = olc()
        .args(["mount", "--foreground", "odoo.log", "view"])
        .current_dir(&folder.path)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mount = Mount { folder: &folder };
    wait_for(&folder.path_of("view/odoo.log"), MASKED);
    let id = child.id().to_string();
    let result = Command::new("kill").args(["-TERM", &id]).status();
    assert!(result.unwrap().success());
    let output = child.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).contains("--two-pass"));
    assert_eq!(fs::read_dir(folder.path_of("view")).unwrap().count(), 0);
    std::mem::forget(mount);
}

#[test]
fn unmount_refuses_a_folder_without_a_log() {
    let folder = TestFolder::new("unmount-refusal");
    let output = folder.run(&["unmount", "."], "");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("olc mount"));
}

#[test]
fn mount_refuses_a_folder_with_files() {
    if !has_fuse() {
        return;
    }
    let folder = TestFolder::new("mount-refusal");
    folder.write("odoo.log", RECORD);
    let output = folder.run(&["mount", "odoo.log", "."], "");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("не порожня"));
    assert!(!output.stderr.contains(&0));
}

#[test]
fn a_refused_mount_leaves_no_folder() {
    if !has_fuse() {
        return;
    }
    let folder = TestFolder::new("mount-missing-log");
    folder.expect(2, &["mount", "missing.log", "view"]);
    assert!(!Path::new(&folder.path_of("view")).exists());
}

#[test]
fn mount_without_fuse_says_so() {
    if Path::new("/dev/fuse").exists() {
        return;
    }
    let folder = TestFolder::new("mount-without-fuse");
    folder.write("odoo.log", RECORD);
    let output = folder.run(&["mount", "odoo.log", "view"], "");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("/dev/fuse"));
}
