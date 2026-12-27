//! Checks the statistics of `olc inspect`.

mod common;

use std::fs;
use std::io::Write;

use common::{LOGS, TestFolder, read_sample, sample};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};

struct Record<'a> {
    /// The day and the time in December of 2026.
    time: &'a str,
    level: &'a str,
    database: &'a str,
    message: &'a str,
}

fn record(record: &Record<'_>) -> String {
    let Record {
        time,
        level,
        database,
        message,
    } = record;
    let logger = if message.contains("HTTP/1.1") {
        "werkzeug"
    } else {
        "odoo.addons.sale.models.x"
    };
    format!("2026-12-{time},000 1 {level} {database} {logger}: {message}\n")
}

/// A request of the database `shop`; the end is `200 - 1 0.1 0.2`.
fn request(time: &str, target: &str, end: &str) -> String {
    record(&Record {
        time,
        level: "INFO",
        database: "shop",
        message: &format!("10.0.0.1 - - [x] \"GET {target} HTTP/1.1\" {end}"),
    })
}

fn problem(time: &str, level: &str, message: &str) -> String {
    record(&Record {
        time,
        level,
        database: "shop",
        message,
    })
}

fn report(folder: &TestFolder, arguments: &[&str]) -> String {
    let text = folder.expect(0, &[&["inspect"], arguments].concat());
    text.replace('\u{a0}', " ")
}

fn json_of(folder: &TestFolder, arguments: &[&str]) -> Value {
    let text = folder.expect(0, &[&["inspect", "--json"], arguments].concat());
    serde_json::from_str(&text).unwrap()
}

fn routes(report: &Value) -> Vec<&str> {
    let routes = report["routes"].as_array().unwrap().iter();
    routes
        .map(|route| route["route"].as_str().unwrap())
        .collect()
}

#[test]
fn threads_do_not_change_the_report() {
    let folder = TestFolder::new("inspect-threads");
    let part: String = LOGS[..2].iter().map(|log| read_sample(log)).collect();
    folder.write("a.log", &part.repeat(5_000_000 / part.len()));
    for options in [
        &["a.log", "--details", "--per", "hour"][..],
        &["a.log", "--json"],
    ] {
        let shown = |threads| report(&folder, &[options, &["--threads", threads]].concat());
        assert_eq!(shown("1"), shown("8"));
    }
}

#[test]
fn merged_logs_give_the_numbers_of_one() {
    let folder = TestFolder::new("inspect-merge");
    let parts = [read_sample("odoo17.log"), read_sample("odoo20.log")];
    folder.write("a.log", &parts[0]);
    folder.write("whole.log", &parts.concat());
    let archive = fs::File::create(folder.path_of("b.log.gz")).unwrap();
    let mut archive = GzEncoder::new(archive, Compression::fast());
    archive.write_all(parts[1].as_bytes()).unwrap();
    archive.finish().unwrap();
    let numbers = |files: &[&str]| {
        let mut report = json_of(&folder, &[files, &["--merge", "--per", "day"]].concat());
        assert_eq!(report["files"], json!(files));
        assert!(report.get("file").is_none());
        let fields = report.as_object_mut().unwrap();
        for own in ["files", "bytes", "format"] {
            fields.remove(own);
        }
        report
    };
    let whole = numbers(&["whole.log"]);
    assert_eq!(numbers(&["a.log", "b.log.gz"]), whole);
    assert_eq!(numbers(&["b.log.gz", "a.log"]), whole);
    let shown = report(&folder, &["a.log", "b.log.gz", "--merge"]);
    assert!(shown.starts_with("a.log\nb.log.gz\n  Формат:"), "{shown}");
    let formats = "текстовий лог Odoo 17–19; текстовий лог Odoo 20\n";
    assert!(shown.contains(formats), "{shown}");
    let separate = report(&folder, &["a.log", "whole.log"]);
    assert_eq!(separate.matches("Докладніше").count(), 1);
}

#[test]
fn a_log_without_selected_records_does_not_change_the_format() {
    let folder = TestFolder::new("inspect-merge-filter");
    folder.write("old.log", &request("01 10:00:00", "/a", "200 - 1 0.1 0.2"));
    folder.write("new.log", &request("05 10:00:00", "/a", "200 - 1 0.1 0.2"));
    let options = ["old.log", "new.log", "--merge", "--since", "2026-12-04"];
    let shown = report(&folder, &options);
    assert!(
        shown.contains("Формат:    текстовий лог Odoo 17–19\n"),
        "{shown}"
    );
}

#[test]
fn the_old_keys_of_json_keep_their_types() {
    let folder = TestFolder::new("inspect-keys");
    for log in LOGS {
        let report = json_of(&folder, &[&sample(log)]);
        for key in ["file", "format", "first", "last"] {
            assert!(report[key].is_string(), "{key}");
        }
        for key in ["bytes", "records", "processes"] {
            assert!(report[key].is_u64(), "{key}");
        }
        for key in [
            "databases",
            "logins",
            "levels",
            "topics",
            "loggers",
            "errors",
            "statuses",
        ] {
            assert!(report[key].is_object(), "{key}");
        }
        let (route, slow) = (&report["routes"][0], &report["slowest"][0]);
        assert!(route["count"].is_u64() && route["mean_seconds"].is_f64());
        assert!(slow["route"].is_string() && slow["seconds"].is_f64());
        assert_eq!(report["periods"], Value::Null);
    }
}

#[test]
fn times_in_json_have_no_tails() {
    let folder = TestFolder::new("inspect-tails");
    let log = request("01 10:00:00", "/a", "200 - 1 0.049 0.766");
    folder.write("a.log", &log);
    let text = folder.expect(0, &["inspect", "--json", "a.log"]);
    assert!(text.contains("\"max_seconds\":0.815,"), "{text}");
}

#[test]
fn a_filter_may_leave_no_requests() {
    let folder = TestFolder::new("inspect-no-requests");
    let log = [
        request("01 10:00:00", "/a", "200 - 1 0.1 0.2"),
        problem("01 10:00:00", "WARNING", "Careful"),
        problem("01 11:00:00", "ERROR", "Bad"),
        problem("04 11:00:00", "CRITICAL", "Worst"),
    ];
    folder.write("a.log", &log.concat());
    let shown = report(&folder, &["a.log", "--level", "warning"]);
    for expected in [
        "версію не визначено: запити не відібрано\n",
        "\nЗапити: серед відібраних записів їх немає\n",
        "\nПомилки: 2, типів: 2\n",
        "  sale.models.x: Bad\n",
        "  CRITICAL sale.models.x: Worst\n",
        "\nПопередження: 1, типів: 1\n",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
    assert!(!shown.contains("Ендпоінти"), "{shown}");
    let shown = report(&folder, &["a.log", "--level", "error", "--per", "day"]);
    assert!(shown.contains("… без відібраних записів: 2\n"), "{shown}");
    let shown = report(&folder, &["a.log", "--level", "error", "--db", "none"]);
    assert!(shown.contains("записів 0\n\nЗапити: серед"), "{shown}");
    let lines: Vec<String> = log[1..].iter().map(ToString::to_string).collect();
    folder.write("b.log", &lines.concat());
    let shown = report(&folder, &["b.log"]);
    let expected = "Запити: немає; Odoo пише їх на рівні INFO";
    assert!(shown.contains(expected), "{shown}");
}

#[test]
fn endpoints_are_ordered() {
    let folder = TestFolder::new("inspect-order");
    let many = |target, count, end| request("01 10:00:00", target, end).repeat(count);
    let log = [
        many("/often", 30, "200 - 1 0.0 0.010"),
        many("/long", 1, "200 - 1 0.0 5.0"),
        many("/slow", 20, "200 - 1 0.0 1.0"),
        many("/equal", 20, "200 - 1 0.0 1.0"),
        many("/unknown", 40, "200 - - - -"),
    ];
    folder.write("a.log", &log.concat());
    for (order, expected) in [
        ("count", ["/unknown", "/often", "/equal", "/slow", "/long"]),
        ("total", ["/equal", "/slow", "/long", "/often", "/unknown"]),
        ("p95", ["/equal", "/slow", "/often", "/long", "/unknown"]),
        ("max", ["/long", "/equal", "/slow", "/often", "/unknown"]),
    ] {
        let report = json_of(&folder, &["a.log", "--sort", order]);
        let expected = expected.map(|path| format!("GET {path}"));
        assert_eq!(routes(&report), expected, "{order}");
    }
    let shown = report(&folder, &["a.log", "--top", "1"]);
    assert!(shown.contains("Запити: 111, без часу: 40\n"), "{shown}");
    assert!(shown.contains("інших ендпоінтів: 4\n"), "{shown}");
}

#[test]
fn endpoints_are_ordered_by_time_where_it_is_known() {
    let folder = TestFolder::new("inspect-default-order");
    let often = |end| request("01 10:00:00", "/often", end).repeat(3);
    let long = |end| request("01 10:00:00", "/long", end);
    let (short_time, long_time, no_time) = ("200 - 1 0.0 0.010", "200 - 1 0.0 5.0", "200 - - - -");
    folder.write("timed.log", &(often(short_time) + &long(long_time)));
    folder.write("untimed.log", &(often(no_time) + &long(no_time)));
    let timed = json_of(&folder, &["timed.log"]);
    assert_eq!(routes(&timed), ["GET /long", "GET /often"]);
    let untimed = json_of(&folder, &["untimed.log"]);
    assert_eq!(routes(&untimed), ["GET /often", "GET /long"]);
    let shown = report(&folder, &["untimed.log"]);
    assert!(shown.contains("за кількістю запитів"), "{shown}");
}

#[test]
fn endpoints_with_errors_are_counted() {
    let folder = TestFolder::new("inspect-failures");
    let many = |target, count, status| {
        request("01 10:00:00", target, &format!("{status} - 1 0.1 0.2")).repeat(count)
    };
    let log = [
        many("/good", 9, "200"),
        many("/moved", 9, "303"),
        many("/websocket", 9, "101"),
        many("/hidden", 5, "404"),
        many("/hidden", 2, "200"),
        many("/broken", 1, "500"),
        many("/broken", 1, "403"),
        many("/worse", 2, "502"),
    ];
    folder.write("a.log", &log.concat());
    folder.write("good.log", &log[..3].concat());
    let failures = |arguments: &[&str]| json_of(&folder, arguments)["failures"].clone();
    let row = |name: &str, count, server, client| {
        json!({
            "route": format!("GET {name}"),
            "count": count,
            "server_errors": server,
            "client_errors": client,
        })
    };
    let expected = json!([
        row("/worse", 2, 2, 0),
        row("/broken", 2, 1, 1),
        row("/hidden", 7, 0, 5),
    ]);
    assert_eq!(failures(&["a.log"]), expected);
    assert_eq!(failures(&["good.log"]), json!([]));
    let cut = json_of(&folder, &["a.log", "--top", "1"]);
    assert_eq!(cut["failures"], json!([expected[0]]));
    assert_eq!(cut["failure_routes"], 3);
    let title = "Ендпоінти, які відповіли помилкою";
    let shown = report(&folder, &["a.log", "--details", "--top", "1"]);
    let (_, table) = shown.split_once(title).unwrap();
    let rows: Vec<Vec<&str>> = table
        .lines()
        .skip(1)
        .take(3)
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(rows[0], ["запитів", "5xx", "4xx"]);
    assert_eq!(rows[1], ["2", "2", "0", "GET", "/worse"]);
    assert_eq!(rows[2][..3], ["9", "1", "6"]);
    assert!(table.contains("… інших ендпоінтів: 2\n"), "{table}");
    assert!(!report(&folder, &["a.log"]).contains(title));
    assert!(!report(&folder, &["good.log", "--details"]).contains(title));
}

#[test]
fn an_endpoint_is_chosen_by_its_whole_name() {
    let folder = TestFolder::new("inspect-endpoint");
    let log = [
        request("01 10:00:00", "/shop", "200 - 1 0.1 0.2"),
        request("01 10:00:00", "/shop/cart", "200 - 1 0.1 0.2"),
        request("01 10:00:00", "/my/orders/15", "200 - 1 0.1 0.2"),
        request("01 10:00:00", "/call_kw#sale.order.read", "200 - 1 0.1 0.2"),
        request(
            "01 10:00:00",
            "/web/image?model=res.users&field=avatar_128&id=7",
            "200 - 1 0.1 0.2",
        ),
        problem("01 11:00:00", "ERROR", "Bad"),
    ];
    folder.write("a.log", &log.concat());
    for name in [
        "GET /shop",
        "GET /my/orders/{id}",
        "GET /call_kw#sale.order.read",
        "GET /web/image?model=res.users&field=avatar_128",
    ] {
        let report = json_of(&folder, &["a.log", "--endpoint", name]);
        assert_eq!(report["records"], 1, "{name}");
        assert_eq!(routes(&report), [name]);
    }
    let shown = report(&folder, &["a.log", "--endpoint", "GET /sho"]);
    assert!(
        shown.contains("серед відібраних записів їх немає"),
        "{shown}"
    );
    folder.write("plain.txt", "no records\n");
    folder.expect(2, &["inspect", "plain.txt", "--endpoint", "GET /shop"]);
    folder.expect(0, &["inspect", "plain.txt", "--per", "day"]);
}

#[test]
fn periods_have_gaps_and_zeros() {
    let folder = TestFolder::new("inspect-periods");
    let log = [
        request("01 10:00:00", "/a", "200 - 1 0.1 0.2"),
        request("01 11:00:00", "/b", "200 - 1 0.1 0.2"),
        problem("02 11:00:00", "WARNING", "Careful"),
        request("08 23:30:00", "/a", "200 - 1 0.1 0.2"),
    ];
    folder.write("a.log", &log.concat());
    let shown = report(&folder, &["a.log", "--per", "day", "--top", "1"]);
    for expected in [
        "За днями, UTC, час у секундах\n",
        "\n  … без записів: 5\n",
        "\n  ~ записи покривають",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
    let rows: Vec<String> = shown
        .lines()
        .filter(|line| line.contains("2026-12-02 ~") || line.contains("2026-12-01 ~"))
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    let expected = [
        "2026-12-01 ~ 2 0.300 – 0.300 33% 0 0",
        "2026-12-02 ~ 0 – – – – 1 0",
        "2026-12-01 ~ 1 1",
        "2026-12-02 ~ 0 0",
    ];
    assert_eq!(rows, expected);
    let starts = |options: &[&str]| -> Vec<String> {
        let report = json_of(&folder, &[&["a.log"], options].concat());
        let periods = report["periods"]["list"].as_array().unwrap().clone();
        let start = |period: &Value| period["start"].as_str().unwrap().to_owned();
        periods.iter().map(start).collect()
    };
    assert_eq!(starts(&["--per", "day"]).len(), 3);
    let kyiv = starts(&["--per", "week", "--tz", "Europe/Kyiv"]);
    let expected = ["2026-11-30T00:00:00+02:00", "2026-12-07T00:00:00+02:00"];
    assert_eq!(kyiv, expected);
    assert_eq!(starts(&["--per", "month"]), ["2026-12-01T00:00:00+00:00"]);
    let shown = report(&folder, &["a.log", "--per", "month"]);
    assert!(shown.contains("\n  2026-12 ~ "), "{shown}");
}

#[test]
fn the_zone_is_that_of_the_whole_report() {
    let folder = TestFolder::new("inspect-zone");
    folder.write("a.log", &problem("01 23:00:00", "ERROR", "Bad"));
    folder.write("olc.toml", "tz = \"Europe/Kyiv\"\n");
    for (options, period, last) in [
        (
            &["a.log"][..],
            "2026-12-02 01:00:00, Europe/Kyiv\n",
            "12-02 01:00",
        ),
        (
            &["a.log", "--tz", "Asia/Tokyo"],
            "2026-12-02 08:00:00, Asia/Tokyo\n",
            "12-02 08:00",
        ),
    ] {
        let shown = report(&folder, options);
        assert!(shown.contains(period) && shown.contains(last), "{shown}");
    }
    let report = json_of(&folder, &["a.log"]);
    assert_eq!(report["first"], "2026-12-01 23:00:00,000");
    let clean = ["clean", "a.log", "-o", "b.log", "--tz", "Asia/Tokyo"];
    folder.expect(2, &clean);
}

#[test]
fn databases_are_compared() {
    let folder = TestFolder::new("inspect-databases");
    let line = |database: &str| {
        record(&Record {
            time: "01 10:00:00",
            level: "INFO",
            database,
            message: "Hi",
        })
    };
    let mut log: String = (10..26)
        .map(|number| line(&format!("db{number}")))
        .collect();
    log.push_str(&(line("None") + &line("?")));
    folder.write("a.log", &log);
    let shown = report(&folder, &["a.log"]);
    assert!(shown.contains(", db19, … ще 6\n"), "{shown}");
    assert!(shown.contains("  … інших баз: 6\n"), "{shown}");
    let last = shown.lines().find(|line| line.ends_with("(без бази)"));
    assert!(last.unwrap().trim_start().starts_with("2 "), "{shown}");
    let report = json_of(&folder, &["a.log"]);
    assert_eq!(report["databases"].as_object().unwrap().len(), 16);
    let rows = report["by_database"].as_array().unwrap();
    assert_eq!((rows.len(), &rows[10]["database"]), (11, &Value::Null));
}

#[test]
fn connections_and_repeated_lines_are_not_requests() {
    let folder = TestFolder::new("inspect-connections");
    let log = [
        request("01 10:00:00", "/websocket", "101 - 5 0.01 3599.8"),
        problem(
            "01 10:00:00",
            "DEBUG",
            "[100] x - - [d] \"GET /a HTTP/1.1\" 100 - 1 0.1 0.2",
        ),
    ];
    folder.write("a.log", &log.concat());
    let shown = report(&folder, &["a.log"]);
    let expected = "\nЗапити: 0, з'єднань WebSocket: 1\n  Коди відповіді: 101 – 1\n";
    assert!(shown.contains(expected), "{shown}");
    assert!(!shown.contains("Ендпоінти"), "{shown}");
}

#[test]
fn types_over_the_limit_are_counted_together() {
    let folder = TestFolder::new("inspect-limit");
    let letters = |number: u32| -> String {
        let digits = number.to_string().into_bytes().into_iter();
        digits.map(|digit| char::from(digit + 49)).collect()
    };
    let line = |number| problem("01 10:00:00", "ERROR", &format!("Bad {}", letters(number)));
    folder.write("a.log", &(0..100_500).map(line).collect::<String>());
    let shown = report(&folder, &["a.log"]);
    let title = "Помилки: 100 500, типів: понад 100 000\n";
    assert!(shown.contains(title), "{shown}");
    let rest = "  100 490  … інших типів: понад 99 990\n";
    assert!(shown.contains(rest), "{shown}");
}

#[test]
fn the_report_has_no_secrets() {
    let folder = TestFolder::new("inspect-secrets");
    let name = "/web/image/res.partner/7/avatar_128/Some%20Client";
    let extra = [
        request("22 16:05:00", name, "200 - 1 0.1 0.2"),
        problem(
            "22 16:05:00",
            "WARNING",
            "Webhook call failed: 401 for url: http://mock:8080/hooks/shopkey/",
        ),
    ];
    for log in LOGS {
        let own = if log.contains("json") {
            ""
        } else {
            &extra.concat()
        };
        folder.write("a.log", &(read_sample(log) + own));
        for options in [
            &["--details", "--per", "hour", "--top", "1000"][..],
            &["--json", "--per", "hour", "--top", "1000"],
        ] {
            let shown = report(&folder, &[&["a.log"], options].concat());
            for secret in read_sample("secrets.txt").lines() {
                assert!(!shown.contains(secret), "{secret}");
            }
            assert!(!shown.contains("Client") && !shown.contains("shopkey"));
        }
    }
}

#[test]
fn small_logs_are_described() {
    let folder = TestFolder::new("inspect-small");
    folder.write("empty.log", "");
    let shown = report(&folder, &["empty.log", "--per", "day"]);
    assert!(shown.ends_with("записів 0\n"), "{shown}");
    let empty = json_of(&folder, &["empty.log"]);
    assert_eq!(empty["requests"]["count"], 0);
    assert_eq!(empty["requests"]["all"]["total_seconds"], Value::Null);
    assert_eq!((&empty["first"], &empty["last"]), (&json!(""), &json!("")));
    folder.write("one.log", &request("01 10:00:00", "/a", "200 - 1 0.1 0.2"));
    let shown = report(&folder, &["one.log", "--details"]);
    let row =
        "    1        1    100%   33%        1    0.300   0.300       –       –   0.300  GET /a\n";
    assert!(shown.contains(row), "{shown}");
}
