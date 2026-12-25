//! Runs `olc mount` with the real kernel. Without `/dev/fuse` only the refusals can be checked.
#![cfg(target_os = "linux")]

mod common;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use common::{LOGS, TestFolder, olc, read_sample, sample};

const RECORD: &str = "2026-12-22 16:05:02,100 27 INFO db odoo.x: password=hunter2\n";
const MASKED: &str = "2026-12-22 16:05:02,100 27 INFO db odoo.x: password=*******\n";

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
