use flight_recorder::{FlightConfig, FlightMode, FlightWriter, Manifest};
use flight_sql::{FlightIndex, FlightSqlError, QueryOptions};
use serde_json::json;
use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

fn bundle(store: &Path, events: usize, truncated_tail: bool) -> PathBuf {
    let mut config = FlightConfig::for_app("example", "1.0");
    config.mode = FlightMode::Metadata;
    let writer = FlightWriter::open(store, config);
    let path = writer.path().unwrap().to_owned();
    writer.finish(0).unwrap();
    let mut log = BufWriter::new(File::create(path.join("events.jsonl")).unwrap());
    for seq in 1..=events {
        let cause = if seq > 1 {
            (seq - 1).to_string()
        } else {
            "null".to_owned()
        };
        let (name, severity, errors) = if seq == 3 {
            (
                "sample.failed",
                "error",
                r#"[{"kind":"timeout","code":12}]"#,
            )
        } else {
            ("sample.step", "info", "[]")
        };
        writeln!(
            log,
            r#"{{"seq":{seq},"ts_ms":{seq},"cause_seq":{cause},"span_id":{},"event_name":"{name}","severity":"{severity}","attrs":{{"turn_id":"one"}},"effects":[],"notices":[],"errors":{errors},"blob_refs":[],"request_id":"call"}}"#,
            (seq - 1) / 4 + 1
        )
        .unwrap();
    }
    if truncated_tail {
        write!(log, "{{\"seq\":").unwrap();
    }
    log.flush().unwrap();
    path
}

fn open(path: PathBuf) -> Result<(Manifest, PathBuf), flight_recorder::FlightError> {
    let manifest = Manifest::read(&path)?;
    Ok((manifest, path))
}

#[test]
fn queries_events_spans_errors_and_rejects_writes() {
    let store = tempfile::tempdir().unwrap();
    let path = bundle(store.path(), 650, true);
    let log = path.join("events.jsonl");
    let before = fs::read(&log).unwrap();
    let entries = fs::read_dir(store.path()).unwrap().count();
    let mut db = FlightIndex::build([open(path)], &[store.path().into()]).unwrap();
    let options = QueryOptions::default();
    let result = db
        .query(
            "SELECT app_name, event_count, truncated_tail FROM flights",
            options,
        )
        .unwrap();
    assert_eq!(result.rows, [vec![json!("example"), json!(650), json!(1)]]);
    let result = db
        .query(
            "SELECT event_count, first_seq, last_seq FROM spans WHERE span_id = 1",
            options,
        )
        .unwrap();
    assert_eq!(result.rows, [vec![json!(4), json!(1), json!(4)]]);
    let result = db
        .query(
            "SELECT errors.seq, kind, json_extract(detail, '$.code'), events.request_id
         FROM errors JOIN events USING (flight_id, seq)",
            options,
        )
        .unwrap();
    assert_eq!(
        result.rows,
        [vec![json!(3), json!("timeout"), json!(12), json!("call")]]
    );
    let result = db
        .query(
            "WITH RECURSIVE ancestors(seq) AS (
             VALUES (3) UNION ALL
             SELECT e.cause_seq FROM events e JOIN ancestors a ON e.seq = a.seq
             WHERE e.cause_seq IS NOT NULL
         ) SELECT seq FROM ancestors ORDER BY seq",
            options,
        )
        .unwrap();
    assert_eq!(
        result.rows,
        [vec![json!(1)], vec![json!(2)], vec![json!(3)]]
    );

    let result = db
        .query(
            "SELECT seq FROM events ORDER BY seq; -- one statement",
            options,
        )
        .unwrap();
    assert_eq!(result.rows.len(), 500);
    assert!(result.truncated);
    let result = db
        .query(
            "SELECT 'ok' AS value UNION ALL SELECT replace(hex(zeroblob(40000)), '0', 'é')",
            options,
        )
        .unwrap();
    assert_eq!(result.rows, [vec![json!("ok")]]);
    assert!(result.truncated);
    assert!(serde_json::to_vec(&result).unwrap().len() <= 65_536);
    let result = db
        .query(
            "SELECT printf('%100s', 'a') FROM events",
            QueryOptions {
                max_bytes: 512,
                ..options
            },
        )
        .unwrap();
    assert!(result.truncated && !result.rows.is_empty());
    assert!(serde_json::to_vec(&result).unwrap().len() <= 512);
    assert!(matches!(
        db.query(
            "SELECT 1",
            QueryOptions {
                limit: 2001,
                ..options
            }
        ),
        Err(FlightSqlError::InvalidQuery(_))
    ));

    assert!(matches!(
        db.query(
            "WITH RECURSIVE runaway(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM runaway)
         SELECT max(x) FROM runaway",
            QueryOptions {
                timeout: Duration::from_millis(50),
                ..options
            },
        ),
        Err(FlightSqlError::Timeout)
    ));
    for statement in [
        "INSERT INTO events (flight_id, seq) VALUES ('forbidden',1)",
        "UPDATE events SET severity = 'fatal'",
        "DELETE FROM events",
        "DROP TABLE events",
        "ATTACH DATABASE ':memory:' AS forbidden",
        "PRAGMA writable_schema = ON",
        "SELECT * FROM pragma_table_info('events')",
        "SELECT load_extension('x')",
        "SELECT 1; SELECT 2",
        "SELECT 1\0; DROP TABLE events",
    ] {
        let error = db.query(statement, options).unwrap_err();
        assert!(
            matches!(error, FlightSqlError::InvalidQuery(_)),
            "{statement}: {error}"
        );
    }
    let count = db.query("SELECT count(*) FROM events", options).unwrap();
    assert_eq!(count.rows, [vec![json!(650)]]);
    assert_eq!(fs::read(log).unwrap(), before);
    assert_eq!(fs::read_dir(store.path()).unwrap().count(), entries);
}

#[test]
#[ignore = "release timing verification"]
fn indexes_100k_events_within_budget() {
    let store = tempfile::tempdir().unwrap();
    let path = bundle(store.path(), 100_000, false);
    let start = Instant::now();
    let mut db = FlightIndex::build([open(path)], &[store.path().into()]).unwrap();
    let elapsed = start.elapsed();
    eprintln!(
        "Indexed 100,000 events in {:.1} ms",
        elapsed.as_secs_f64() * 1000.0
    );
    let result = db
        .query("SELECT count(*) FROM events", QueryOptions::default())
        .unwrap();
    assert_eq!(result.rows, [vec![json!(100_000)]]);
    assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
}
