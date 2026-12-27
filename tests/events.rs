//! Checks the server events and the accounts of `olc inspect`.

mod common;

use common::{LOGS, TestFolder, read_sample, sample};
use serde_json::{Value, json};

const VERSIONS: [&str; 4] = ["17", "18", "19", "20"];
/// The keys of JSON that need whole periods of the log.
const EVENT_KEYS: [&str; 4] = [
    "starts",
    "stops",
    "over_time_limit",
    "over_time_limit_routes",
];
const TITLES: [&str; 3] = ["Події сервера", "Запуски сервера", "Завдання cron"];

fn text(folder: &TestFolder, arguments: &[&str]) -> String {
    folder.expect(0, &[&["inspect"], arguments].concat())
}

fn json_of(folder: &TestFolder, arguments: &[&str]) -> Value {
    let text = text(folder, &[&["--json"], arguments].concat());
    serde_json::from_str(&text).unwrap()
}

/// Returns the report without the description of the file.
fn tables(report: &str) -> &str {
    report.split_once("\n\n").unwrap().1
}

/// Returns the report without what depends on the format of the file.
fn numbers(mut report: Value) -> Value {
    let own = report.as_object_mut().unwrap();
    for key in ["file", "bytes", "format"] {
        own.remove(key);
    }
    report
}

fn line(second: u32, rest: &str) -> String {
    let (minutes, seconds) = (second / 60, second % 60);
    format!("2026-12-01 10:{minutes:02}:{seconds:02},000 1 INFO {rest}\n")
}

fn server(second: u32, message: &str) -> String {
    line(second, &format!("shop odoo.service.server: {message}"))
}

fn listen(second: u32) -> String {
    server(second, "HTTP service (werkzeug) running on host:8069")
}

fn stop(second: u32) -> String {
    server(second, "Initiating shutdown")
}

fn login(second: u32, database: &str, message: &str) -> String {
    let logger = "odoo.addons.base.models.res_users";
    line(second, &format!("{database} {logger}: {message}"))
}

/// Returns the seconds since 1970 for a time of the day of the samples, December 26, 2026.
fn created(time: &str) -> f64 {
    let parts = time.split([':', ',']);
    let parts: Vec<u32> = parts.map(|part| part.parse().unwrap()).collect();
    let [hours, minutes, seconds, thousandths] = parts[..] else {
        panic!("{time}");
    };
    let whole = 1_798_243_200 + hours * 3600 + minutes * 60 + seconds;
    f64::from(whole) + f64::from(thousandths) / 1000.0
}

/// The record of Odoo as the field `--log-format json` of Odoo 20 writes it.
fn as_json(log: &str) -> String {
    let mut records: Vec<Vec<&str>> = Vec::new();
    for line in log.lines() {
        if line.starts_with("2026-") {
            records.push(line.splitn(7, ' ').collect());
        } else {
            records.push(vec![line]);
        }
    }
    let mut rows: Vec<Value> = Vec::new();
    for parts in records {
        if let [day, time, pid, level, database, logger, message] = parts[..] {
            rows.push(json!({
                "created": created(time),
                "date": format!("{day} {time}"),
                "dbname": database,
                "levelname": level,
                "message": message,
                "name": logger.trim_end_matches(':'),
                "process": pid.parse::<u32>().unwrap(),
            }));
        } else {
            let row = rows.last_mut().unwrap();
            let message = row["message"].as_str().unwrap().to_owned();
            row["message"] = format!("{message}\n{}", parts[0]).into();
        }
    }
    let lines: Vec<String> = rows.iter().map(Value::to_string).collect();
    lines.join("\n") + "\n"
}

#[test]
fn real_events_are_reported() {
    let folder = TestFolder::new("events-real");
    for version in VERSIONS {
        let name = format!("events{version}");
        let log = format!("{name}.log");
        folder.write(&log, &read_sample(&log));
        let options = [&log, "--accounts"];
        for language in ["uk", "en"] {
            let own = ["--details", "--lang", language];
            let shown = text(&folder, &[&options[..], &own].concat());
            assert_eq!(shown, read_sample(&format!("{name}.{language}.txt")));
        }
        let expected: Value = serde_json::from_str(&read_sample(&format!("{name}.json"))).unwrap();
        assert_eq!(json_of(&folder, &options), expected);
    }
}

#[test]
fn threads_do_not_change_events() {
    let folder = TestFolder::new("events-threads");
    let filler = server(1, &"x".repeat(1000)).repeat(2300);
    let failed = login(
        1,
        "shop",
        "Login failed for db:shop login:anna from 10.0.0.1",
    );
    let success = login(
        1,
        "shop",
        "Login successful for db:shop login:anna from 10.0.0.1",
    );
    let mut log = listen(0);
    for _ in 0..4 {
        log += &[&failed, &filler, &success, &stop(2), &filler, &listen(5)]
            .map(String::as_str)
            .concat();
    }
    folder.write("a.log", &log);
    let options = ["a.log", "--accounts", "--details"];
    let one = text(&folder, &[&options[..], &["--threads", "1"]].concat());
    let many = text(&folder, &[&options[..], &["--threads", "8"]].concat());
    assert_eq!(one, many);
    let report = json_of(&folder, &["a.log", "--accounts"]);
    assert_eq!(report["events"][0]["count"], 5);
    let own = &report["accounts"]["list"][0];
    assert_eq!((&own["successful"], &own["failed"]), (&json!(4), &json!(4)));
}

/// Records at the borders of blocks belong to one block only.
#[test]
fn logins_are_counted_once() {
    let folder = TestFolder::new("events-borders");
    let count = 60_000;
    let success = login(
        1,
        "shop",
        "Login successful for db:shop login:anna from 10.0.0.1",
    );
    folder.write("a.log", &success.repeat(count));
    let accounts = &json_of(&folder, &["a.log", "--accounts"])["accounts"];
    assert_eq!(accounts["list"][0]["successful"], count);
}

#[test]
fn parts_of_a_log_are_merged() {
    let folder = TestFolder::new("events-parts");
    for version in VERSIONS {
        let log = read_sample(&format!("events{version}.log"));
        let whole = folder.write("whole.log", &log);
        let expected = text(&folder, &[&whole, "--details", "--accounts"]);
        for sign in ["HTTP service", "Login successful", "timeout after"] {
            let place = log.rfind(sign).unwrap();
            let place = log[..place].rfind('\n').unwrap() + 1;
            folder.write("b.log", &log[..place]);
            folder.write("a.log", &log[place..]);
            let merged = ["a.log", "b.log", "--merge", "--details", "--accounts"];
            let shown = text(&folder, &merged);
            assert_eq!(tables(&shown), tables(&expected), "{version}: {sign}");
        }
    }
}

#[test]
fn filters_leave_only_events_of_their_records() {
    let folder = TestFolder::new("events-filters");
    let log = sample("events18.log");
    for filter in [
        ["--db", "e18"],
        ["--level", "error"],
        ["--pid", "1"],
        ["--logger", "odoo.service"],
        ["--only", "rpc"],
    ] {
        let report = json_of(&folder, &[&[log.as_str()][..], &filter].concat());
        for key in EVENT_KEYS {
            assert_eq!(report[key], Value::Null, "{filter:?}: {key}");
        }
        let shown = text(
            &folder,
            &[&[log.as_str(), "--details"][..], &filter].concat(),
        );
        for title in ["запуски", "зупинка", "сервер перезапустився", "процес"]
        {
            assert!(!shown.contains(&format!("  {title} ")), "{title}: {shown}");
        }
    }
    let since = ["--since", "2026-12-26 19:30"];
    let report = json_of(&folder, &[&[log.as_str()][..], &since].concat());
    assert_eq!(report["starts"].as_array().unwrap().len(), 3);
    let endpoint = [&log, "--endpoint", "GET /web/login"];
    let shown = text(&folder, &endpoint);
    assert!(shown.contains("GET /web/login\n"), "{shown}");
    assert!(TITLES.iter().all(|title| !shown.contains(title)), "{shown}");
    let report = json_of(&folder, &endpoint);
    for key in EVENT_KEYS.iter().chain(&["events", "jobs", "job_names"]) {
        assert_eq!(report[key], Value::Null, "{key}");
    }
}

#[test]
fn a_log_without_events_has_no_new_tables() {
    let folder = TestFolder::new("events-none");
    let request = "shop werkzeug: 10.0.0.1 - - [x] \"GET /a HTTP/1.1\" 200 - 1 0.1 0.2";
    folder.write("a.log", &line(1, request));
    let shown = text(&folder, &["a.log", "--details"]);
    assert!(TITLES.iter().all(|title| !shown.contains(title)), "{shown}");
    let report = json_of(&folder, &["a.log"]);
    for key in ["events", "starts", "stops", "over_time_limit", "jobs"] {
        assert_eq!(report[key], json!([]), "{key}");
    }
    assert_eq!(report["accounts"], Value::Null);
}

#[test]
fn the_format_does_not_change_events() {
    let folder = TestFolder::new("events-formats");
    let log = read_sample("events20.log");
    folder.write("plain.log", &log);
    let expected = numbers(json_of(&folder, &["plain.log", "--accounts"]));
    let coloured = |level: &str| format!(" \u{1b}[1;32m\u{1b}[1;49m{level}\u{1b}[0m ");
    let mut colours = log.clone();
    for level in ["INFO", "WARNING", "ERROR", "CRITICAL"] {
        colours = colours.replace(&format!(" {level} "), &coloured(level));
    }
    let compose = "web-1  | ".to_owned() + &log.trim_end().replace('\n', "\nweb-1  | ") + "\n";
    for (name, other) in [
        ("colours.log", colours),
        ("compose.log", compose),
        ("json.log", as_json(&log)),
    ] {
        folder.write(name, &other);
        let found = numbers(json_of(&folder, &[name, "--accounts"]));
        assert_eq!(found, expected, "{name}");
    }
}

#[test]
fn long_tables_are_cut() {
    let folder = TestFolder::new("events-top");
    let log = sample("events18.log");
    let options = [&log, "--top", "2", "--accounts"];
    let shown = text(&folder, &[&options[..], &["--details"]].concat());
    for expected in [
        "… раніших: 3",
        "… інших облікових записів: 2",
        "… раніших: 9",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
    let report = json_of(&folder, &options);
    assert_eq!(report["events"][0]["count"], 5);
    assert_eq!(report["starts"].as_array().unwrap().len(), 2);
    let accounts = &report["accounts"];
    assert_eq!(accounts["count"], 4);
    for key in ["list", "last_logins", "passwords"] {
        assert_eq!(accounts[key].as_array().unwrap().len(), 2, "{key}");
    }
}

#[test]
fn events_have_no_secrets() {
    let folder = TestFolder::new("events-secrets");
    let token = "945ee317-86d2-4967-907a-d403375bfd5e";
    let stacks = format!(
        "shop odoo.tools.misc: \n# Thread: <Thread(x)> (db:shop) (uid:4) \
        (url:http://a.example/my/orders/6?access_token={token}) (qc:3 qt:0.002 pt:59.552)"
    );
    let job = "shop odoo.addons.base.models.ir_cron: Job 'Send to anna@acme.example' (6) starting";
    let log = [
        listen(0),
        server(
            9,
            "Thread <Thread(odoo.service.http.request.1, started 1)> virtual real time limit (59/15s) reached.",
        ),
        server(
            9,
            "Dumping stacktrace of limit exceeding threads before reloading",
        ),
        line(9, &stacks),
        line(9, job),
    ];
    folder.write("a.log", &log.concat());
    for option in ["--details", "--json"] {
        let shown = text(&folder, &["a.log", option]);
        assert!(shown.contains("/my/orders/{id}"), "{shown}");
        assert!(shown.contains("Send to"), "{shown}");
        assert!(
            !shown.contains(token) && !shown.contains("anna@"),
            "{shown}"
        );
    }
}

#[test]
fn logins_are_shown_only_on_request() {
    let folder = TestFolder::new("accounts-hidden");
    for version in VERSIONS {
        let log = sample(&format!("events{version}.log"));
        for option in ["--details", "--json"] {
            let hidden = text(&folder, &[&log, option]);
            for name in ["anna@", "bob@", "kate o'neil", "Anna-pass-1"] {
                assert!(!hidden.contains(name), "{version}: {name}");
            }
            let shown = text(&folder, &[&log, option, "--accounts"]);
            assert!(shown.contains("anna@acme.example"));
            assert!(!shown.contains("Anna-pass-1"), "{version}");
        }
        let without = text(&folder, &[&log, "--details"]);
        let with = text(&folder, &[&log, "--details", "--accounts"]);
        let (without, hint) = without.rsplit_once("\n\n").unwrap();
        assert!(with.starts_with(without) && with.ends_with(hint));
    }
}

#[test]
fn accounts_do_not_control_the_terminal() {
    let folder = TestFolder::new("accounts-codes");
    let red = "\u{1b}[31m";
    let log = [
        format!("Login successful for db:shop login:anna{red} from 10.0.0.1{red}"),
        format!("Password reset email sent for user <anna{red}> to <anna@acme.example>"),
    ];
    let signup = line(
        1,
        &format!("shop odoo.addons.auth_signup.models.res_users: {}", log[1]),
    );
    folder.write("a.log", &(login(1, "shop", &log[0]) + &signup));
    let shown = text(&folder, &["a.log", "--accounts"]);
    assert!(shown.contains("10.0.0.1[31m  anna[31m\n"), "{shown}");
    assert!(!shown.contains('\u{1b}'), "{shown}");
}

#[test]
fn accounts_of_several_databases_are_told_apart() {
    let folder = TestFolder::new("accounts-databases");
    let success = |database| {
        let text = format!("Login successful for db:{database} login:anna from 10.0.0.1");
        login(1, database, &text)
    };
    folder.write("a.log", &success("shop"));
    folder.write("b.log", &success("crm"));
    let one = text(&folder, &["a.log", "--accounts"]);
    assert!(
        one.contains("    anna\n") && !one.contains("shop: anna"),
        "{one}"
    );
    let both = text(&folder, &["a.log", "b.log", "--merge", "--accounts"]);
    assert!(
        both.contains("    shop: anna\n") && both.contains("    crm: anna\n"),
        "{both}"
    );
    folder.write("c.log", &(success("shop") + &success("crm")));
    let report = json_of(&folder, &["c.log", "--accounts", "--db", "crm"]);
    assert_eq!(report["accounts"]["count"], 1);
    assert_eq!(report["accounts"]["list"][0]["database"], "crm");
}

/// Odoo 19 and 20 do not write the database of a login by API.
#[test]
fn logins_by_api_get_the_only_database() {
    let folder = TestFolder::new("accounts-api");
    let api = login(1, "?", "Login successful for login:anna from n/a");
    folder.write("a.log", &(api.clone() + &listen(2)));
    let report = json_of(&folder, &["a.log", "--accounts"]);
    let own = &report["accounts"]["list"][0];
    assert_eq!(own["database"], "shop");
    assert_eq!((&own["by_api"], &own["addresses"]), (&json!(1), &json!(0)));
    folder.write("b.log", &api);
    let report = json_of(&folder, &["b.log", "--accounts"]);
    assert_eq!(report["accounts"]["list"][0]["database"], Value::Null);
}

#[test]
fn unknown_names_are_only_counted() {
    let folder = TestFolder::new("accounts-failed");
    let failed = login(
        1,
        "shop",
        "Login failed for db:shop login:Secret-1 from 10.0.0.1",
    );
    folder.write("a.log", &failed.repeat(3));
    let shown = text(&folder, &["a.log", "--accounts"]);
    assert!(
        shown.contains("з іншими логінами: 3") && !shown.contains("Secret"),
        "{shown}"
    );
    let accounts = &json_of(&folder, &["a.log", "--accounts"])["accounts"];
    assert_eq!(
        (&accounts["count"], &accounts["other_failed"]),
        (&json!(0), &json!(3))
    );
    let shown = text(&folder, &["a.log", "--accounts", "--level", "warning"]);
    assert!(shown.contains("у цих записах входів немає"), "{shown}");
    folder.write("b.log", &listen(1));
    let shown = text(&folder, &["b.log", "--accounts"]);
    assert!(shown.contains("у цих записах входів немає"), "{shown}");
}

#[test]
fn a_cleaned_log_keeps_the_numbers_of_accounts() {
    let folder = TestFolder::new("accounts-clean");
    for version in VERSIONS {
        let name = format!("events{version}.log");
        let whole = json_of(&folder, &[&sample(&name), "--accounts"]);
        folder.clean(&name, &[]);
        let cleaned = json_of(&folder, &[&name, "--accounts"]);
        for key in ["count", "blocked", "passwords_changed", "reset_emails"] {
            assert_eq!(
                whole["accounts"][key], cleaned["accounts"][key],
                "{version}: {key}"
            );
        }
        assert_eq!(whole["events"], cleaned["events"], "{version}");
        assert_eq!(whole["starts"], cleaned["starts"], "{version}");
    }
}

#[test]
fn accounts_do_not_go_with_an_endpoint() {
    let folder = TestFolder::new("accounts-endpoint");
    for log in LOGS {
        let arguments = ["inspect", &sample(log), "--accounts", "--endpoint", "/web"];
        folder.expect(2, &arguments);
    }
}

/// A failure in one log belongs to an account that is known only from the other one.
#[test]
fn failures_before_the_first_login_are_kept() {
    let folder = TestFolder::new("accounts-parts");
    let failed = login(
        1,
        "shop",
        "Login failed for db:shop login:anna from 10.0.0.1",
    );
    let success = login(
        2,
        "shop",
        "Login successful for db:shop login:anna from 10.0.0.1",
    );
    folder.write("a.log", &success);
    folder.write("b.log", &failed);
    let report = json_of(&folder, &["a.log", "b.log", "--merge", "--accounts"]);
    assert_eq!(report["accounts"]["list"][0]["failed"], 1);
    assert_eq!(report["accounts"]["other_failed"], 0);
}

#[test]
fn blocked_attempts_are_seen_without_logins() {
    let folder = TestFolder::new("accounts-blocked");
    for version in VERSIONS {
        let log = sample(&format!("events{version}.log"));
        let shown = text(&folder, &[&log, "--accounts", "--level", "warning"]);
        assert!(shown.contains("Облікові записи: 0."), "{shown}");
        assert!(shown.contains("після багатьох невдалих: 3\n"), "{shown}");
    }
}

#[test]
fn rows_over_the_limit_are_counted() {
    let folder = TestFolder::new("events-rest");
    let stacks = ["/a", "/b", "/c"].map(|path| {
        format!("\n# Thread: <Thread(x)> (db:shop) (uid:4) (url:http://a.example{path}) (qc:3 qt:0.5 pt:59.5)")
    });
    let job = |database: &str, name: &str, length: u32| {
        let logger = "odoo.addons.base.models.ir_cron";
        line(
            20,
            &format!("{database} {logger}: Job done: `{name}` ({length}.000s)."),
        )
    };
    let log = [
        listen(0),
        server(
            9,
            "Thread <Thread(odoo.service.http.request.1, started 1)> virtual real time limit (59/15s) reached.",
        ),
        server(
            9,
            "Dumping stacktrace of limit exceeding threads before reloading",
        ),
        line(9, &format!("shop odoo.tools.misc: {}", stacks.concat())),
        job("shop", "Send", 3),
        job("crm", "Send", 2),
        job("crm", "Clean", 1),
    ];
    folder.write("a.log", &log.concat());
    let shown = text(&folder, &["a.log", "--details", "--top", "2"]);
    for expected in [
        "  shop: Send\n",
        "  crm: Send\n",
        "інших завдань: 1\n",
        "інших адрес: 1\n",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
    let report = json_of(&folder, &["a.log", "--top", "2"]);
    assert_eq!(report["job_names"], 3);
    assert_eq!(report["over_time_limit_routes"], 3);
    assert_eq!(report["jobs"].as_array().unwrap().len(), 2);
}
