//! Runs `olc mount` with the real kernel. Without `/dev/fuse` only the refusals can be checked.
#![cfg(target_os = "linux")]

mod common;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::thread;
use std::time::Duration;

use common::{Folder, LOGS, read_sample, sample};

const RECORD: &str = "2026-12-22 16:05:02,100 27 INFO db odoo.x: password=hunter2\n";
const MASKED: &str = "2026-12-22 16:05:02,100 27 INFO db odoo.x: password=*******\n";

/// Mounts something and unmounts it in the end even if the test fails.
struct Mount<'a> {
    folder: &'a Folder,
}

impl<'a> Mount<'a> {
    /// Returns `None` if this machine cannot mount.
    fn new(folder: &'a Folder, arguments: &[&str]) -> Option<Self> {
        if !Path::new("/dev/fuse").exists() {
            eprintln!("skipped: there is no /dev/fuse");
            return None;
        }
        let output = folder.expect(0, &[&["mount"], arguments].concat());
        assert!(output.starts_with("view/"), "{output}");
        Some(Self { folder })
    }

    fn unmount(self) {
        self.folder.expect(0, &["unmount", "view"]);
        assert_eq!(fs::read_dir(self.folder.path("view")).unwrap().count(), 0);
        std::mem::forget(self);
    }
}

impl Drop for Mount<'_> {
    fn drop(&mut self) {
        self.folder.run(&["unmount", "view"], "");
    }
}

/// Waits until the file has this text.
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
    let folder = Folder::new("mount-view");
    let logs = LOGS.map(sample);
    let mut arguments: Vec<&str> = logs.iter().map(String::as_str).collect();
    arguments.extend(["view", "--two-pass", "--key-file", "key"]);
    let Some(mount) = Mount::new(&folder, &arguments) else {
        return;
    };
    assert_eq!(fs::read_dir(folder.path("view")).unwrap().count(), 3);
    // The dictionary is made of all the logs together.
    fs::create_dir_all(folder.path("all")).unwrap();
    let names = logs.each_ref().map(String::as_str);
    let options = ["--mode", "same-length", "--key-file", "key", "-o", "all"];
    folder.expect(0, &[&["clean"], &names[..], &options].concat());
    for log in LOGS {
        let expected = folder.read(&format!("all/{log}"));
        assert_eq!(folder.read(&format!("view/{log}")), expected);
        assert_eq!(expected.len(), read_sample(log).len());
        let mut file = File::open(folder.path(&format!("view/{log}"))).unwrap();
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
fn a_live_log_grows_and_rotates() {
    let folder = Folder::new("mount-live");
    let log = folder.write("odoo.log", RECORD);
    let Some(mount) = Mount::new(&folder, &["odoo.log", "view"]) else {
        return;
    };
    let view = folder.path("view/odoo.log");
    wait_for(&view, MASKED);
    let mut file = OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(RECORD.as_bytes()).unwrap();
    wait_for(&view, &MASKED.repeat(2));
    fs::rename(&log, folder.path("odoo.log.1")).unwrap();
    fs::write(&log, RECORD.repeat(3)).unwrap();
    wait_for(&view, &MASKED.repeat(3));
    mount.unmount();
}

#[test]
fn the_view_cannot_be_changed() {
    let folder = Folder::new("mount-locked");
    folder.write("odoo.log", RECORD);
    let Some(mount) = Mount::new(&folder, &["odoo.log", "view"]) else {
        return;
    };
    let view = folder.path("view/odoo.log");
    assert!(OpenOptions::new().write(true).open(&view).is_err());
    assert!(fs::remove_file(&view).is_err());
    assert!(fs::write(folder.path("view/new"), "text").is_err());
    // The place is taken, and an opened file keeps it.
    folder.expect(2, &["mount", "odoo.log", "view"]);
    let file = File::open(&view).unwrap();
    folder.expect(2, &["unmount", "view"]);
    drop(file);
    mount.unmount();
}

#[test]
fn refusals_are_explained() {
    let folder = Folder::new("mount-refusals");
    folder.write("odoo.log", RECORD);
    let output = folder.run(&["unmount", "."], "");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("olc mount"));
    // The directory is not empty.
    let output = folder.run(&["mount", "odoo.log", "."], "");
    assert_eq!(output.status.code(), Some(2));
    assert!(!output.stderr.is_empty() && !output.stderr.contains(&0));
}
