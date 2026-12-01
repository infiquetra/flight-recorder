use crate::FlightSqlError;
use flight_recorder::{
    BundleFiles, EventRecord, FlightError, FlightMode, Manifest, Severity, query::EventBatches,
};
use rusqlite::{
    Connection, Statement, params,
    types::{ToSql, ToSqlOutput, Value},
};
use serde::Serialize;
use std::{borrow::Cow, collections::BTreeMap, sync::mpsc, thread};

const SCHEMA: &str = "
    CREATE TABLE flights (
        flight_id TEXT PRIMARY KEY, app_name TEXT NOT NULL, app_version TEXT NOT NULL,
        parent_flight_id TEXT, seat TEXT, command TEXT NOT NULL, mode TEXT NOT NULL,
        started_at_ms NOT NULL, ended_at_ms, exit_code INTEGER, pinned INTEGER NOT NULL,
        pin_reasons TEXT NOT NULL, event_count INTEGER NOT NULL, dropped_events NOT NULL,
        first_error_seq, marks TEXT NOT NULL, truncated_tail INTEGER NOT NULL
    );
    CREATE TABLE events (
        flight_id TEXT NOT NULL, seq NOT NULL, ts_ms NOT NULL, cause_seq,
        span_id, request_id TEXT, event_name TEXT NOT NULL, severity TEXT NOT NULL,
        attrs TEXT NOT NULL, effects TEXT NOT NULL, notices TEXT NOT NULL, errors TEXT NOT NULL,
        blob_refs TEXT NOT NULL
    );
    CREATE TABLE spans (
        flight_id TEXT NOT NULL, span_id NOT NULL, first_seq NOT NULL,
        last_seq NOT NULL, started_at_ms NOT NULL, ended_at_ms NOT NULL,
        event_count INTEGER NOT NULL, PRIMARY KEY (flight_id, span_id)
    ) WITHOUT ROWID;
    CREATE TABLE errors (
        flight_id TEXT NOT NULL, seq NOT NULL, error_index INTEGER NOT NULL,
        severity TEXT NOT NULL, kind TEXT, message TEXT, detail TEXT,
        PRIMARY KEY (flight_id, seq, error_index)
    ) WITHOUT ROWID;
";

const INDEXES: &str = "
    CREATE INDEX events_name ON events (flight_id, event_name);
    CREATE INDEX events_severity ON events (flight_id, severity);
    CREATE INDEX events_span ON events (flight_id, span_id) WHERE span_id IS NOT NULL;
    CREATE INDEX events_request ON events (flight_id, request_id) WHERE request_id IS NOT NULL;
    CREATE INDEX events_cause ON events (flight_id, cause_seq) WHERE cause_seq IS NOT NULL;
";

// The untyped numeric columns preserve exact decimal text outside SQLite's signed range.
struct Unsigned(u64);

impl ToSql for Unsigned {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Owned(match i64::try_from(self.0) {
            Ok(value) => Value::Integer(value),
            Err(_) => Value::Text(self.0.to_string()),
        }))
    }
}

struct Span {
    first_seq: u64,
    last_seq: u64,
    started_at_ms: u64,
    ended_at_ms: u64,
    event_count: i64,
}

impl Span {
    fn extend(&mut self, event: &EventRecord) {
        self.first_seq = self.first_seq.min(event.seq);
        self.last_seq = self.last_seq.max(event.seq);
        self.started_at_ms = self.started_at_ms.min(event.ts_ms);
        self.ended_at_ms = self.ended_at_ms.max(event.ts_ms);
        self.event_count += 1;
    }
}

pub(super) fn populate<S: BundleFiles>(
    connection: &mut Connection,
    bundles: impl IntoIterator<Item = Result<(Manifest, S), FlightError>>,
) -> Result<(), FlightSqlError> {
    connection.execute_batch(
        "PRAGMA page_size = 8192; PRAGMA journal_mode = OFF;
         PRAGMA synchronous = OFF; PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -65536; PRAGMA locking_mode = EXCLUSIVE;",
    )?;
    let transaction = connection.transaction()?;
    transaction.execute_batch(SCHEMA)?;
    {
        let mut flight = transaction.prepare(
            "INSERT INTO flights VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        )?;
        let mut event = transaction
            .prepare("INSERT INTO events VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)")?;
        let mut span = transaction.prepare("INSERT INTO spans VALUES (?1,?2,?3,?4,?5,?6,?7)")?;
        let mut error = transaction.prepare("INSERT INTO errors VALUES (?1,?2,?3,?4,?5,?6,?7)")?;
        for bundle in bundles {
            let (m, files) = bundle?;
            let (rollup, truncated_tail) = ingest(
                EventBatches::open(&files)?,
                &mut event,
                &mut error,
                &m.flight_id,
            )?;
            let mode = match m.mode {
                FlightMode::Off => "off",
                FlightMode::Metadata => "metadata",
                FlightMode::Full => "full",
            };
            flight.execute(params![
                m.flight_id,
                m.app_name,
                m.app_version,
                m.parent_flight_id,
                m.seat,
                m.command,
                mode,
                Unsigned(m.started_at_ms),
                m.ended_at_ms.map(Unsigned),
                m.exit_code,
                m.pinned,
                serde_json::to_string(&m.pin_reasons)?,
                rollup.event_count,
                Unsigned(m.dropped_events),
                m.first_error_seq.map(Unsigned),
                serde_json::to_string(&m.marks)?,
                truncated_tail,
            ])?;
            for (id, entry) in rollup.spans {
                span.execute(params![
                    m.flight_id,
                    Unsigned(id),
                    Unsigned(entry.first_seq),
                    Unsigned(entry.last_seq),
                    Unsigned(entry.started_at_ms),
                    Unsigned(entry.ended_at_ms),
                    entry.event_count,
                ])?;
            }
        }
    }
    transaction.execute_batch(INDEXES)?;
    transaction.commit()?;
    Ok(())
}

fn ingest(
    mut batches: EventBatches,
    event: &mut Statement<'_>,
    errors: &mut Statement<'_>,
    flight_id: &str,
) -> Result<(Rollup, bool), FlightSqlError> {
    thread::scope(|scope| {
        // The producer decodes the next batch while SQLite inserts the previous one.
        let (send, receive) = mpsc::sync_channel(1);
        let reader = thread::Builder::new()
            .name("flight-index-reader".into())
            .spawn_scoped(scope, move || -> Result<bool, FlightError> {
                for batch in &mut batches {
                    if send.send(batch?).is_err() {
                        return Ok(false);
                    }
                }
                Ok(batches.truncated_tail())
            })
            .map_err(FlightError::Io)?;
        let loaded = insert_batches(event, errors, flight_id, receive);
        let tail = reader
            .join()
            .map_err(|_| FlightError::Invalid("flight index reader stopped"));
        Ok((loaded?, tail??))
    })
}

#[derive(Default)]
struct Rollup {
    event_count: i64,
    spans: BTreeMap<u64, Span>,
}

fn insert_batches(
    event: &mut Statement<'_>,
    errors: &mut Statement<'_>,
    flight_id: &str,
    batches: mpsc::Receiver<Vec<EventRecord>>,
) -> Result<Rollup, FlightSqlError> {
    let mut rollup = Rollup::default();
    event.raw_bind_parameter(1, flight_id)?;
    for batch in batches {
        rollup.event_count += batch.len() as i64;
        let mut previous = None;
        for row in &batch {
            insert_event(event, row, previous)?;
            previous = Some(row);
            if let Some(id) = row.span_id {
                rollup
                    .spans
                    .entry(id)
                    .or_insert(Span {
                        first_seq: row.seq,
                        last_seq: row.seq,
                        started_at_ms: row.ts_ms,
                        ended_at_ms: row.ts_ms,
                        event_count: 0,
                    })
                    .extend(row);
            }
            insert_errors(errors, flight_id, row, severity_name(row.severity))?;
        }
    }
    Ok(rollup)
}

fn insert_event(
    statement: &mut Statement<'_>,
    row: &EventRecord,
    previous: Option<&EventRecord>,
) -> Result<(), FlightSqlError> {
    statement.raw_bind_parameter(2, Unsigned(row.seq))?;
    statement.raw_bind_parameter(3, Unsigned(row.ts_ms))?;
    statement.raw_bind_parameter(4, row.cause_seq.map(Unsigned))?;
    // SQLite retains bindings across execution, so consecutive repeated fields need no copy.
    if previous.is_none_or(|old| old.span_id != row.span_id) {
        statement.raw_bind_parameter(5, row.span_id.map(Unsigned))?;
    }
    if previous.is_none_or(|old| old.request_id != row.request_id) {
        statement.raw_bind_parameter(6, &row.request_id)?;
    }
    if previous.is_none_or(|old| old.event_name != row.event_name) {
        statement.raw_bind_parameter(7, &row.event_name)?;
    }
    if previous.is_none_or(|old| old.severity != row.severity) {
        statement.raw_bind_parameter(8, severity_name(row.severity))?;
    }
    if previous.is_none_or(|old| old.attrs != row.attrs) {
        statement.raw_bind_parameter(9, serde_json::to_string(&row.attrs)?)?;
    }
    if previous.is_none_or(|old| old.effects != row.effects) {
        statement.raw_bind_parameter(10, array_json(&row.effects)?)?;
    }
    if previous.is_none_or(|old| old.notices != row.notices) {
        statement.raw_bind_parameter(11, array_json(&row.notices)?)?;
    }
    if previous.is_none_or(|old| old.errors != row.errors) {
        statement.raw_bind_parameter(12, array_json(&row.errors)?)?;
    }
    if previous.is_none_or(|old| old.blob_refs != row.blob_refs) {
        statement.raw_bind_parameter(13, array_json(&row.blob_refs)?)?;
    }
    statement.raw_execute()?;
    Ok(())
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Trace => "trace",
        Severity::Debug => "debug",
        Severity::Info => "info",
        Severity::Warn => "warn",
        Severity::Error => "error",
        Severity::Fatal => "fatal",
    }
}

fn insert_errors(
    errors: &mut Statement<'_>,
    flight_id: &str,
    row: &EventRecord,
    severity: &str,
) -> Result<(), FlightSqlError> {
    let seq = Unsigned(row.seq);
    let error_kind = row
        .attrs
        .get("error_kind")
        .and_then(serde_json::Value::as_str);
    let error_message = row.attrs.get("message").and_then(serde_json::Value::as_str);
    for (index, detail) in row.errors.iter().enumerate() {
        errors.execute(params![
            flight_id,
            seq,
            index as i64,
            severity,
            detail
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .or(error_kind),
            detail
                .get("message")
                .and_then(serde_json::Value::as_str)
                .or(detail.as_str())
                .or(error_message),
            serde_json::to_string(detail)?,
        ])?;
    }
    if row.errors.is_empty()
        && (error_kind.is_some() || matches!(row.severity, Severity::Error | Severity::Fatal))
    {
        errors.execute(params![
            flight_id,
            seq,
            0,
            severity,
            error_kind,
            error_message,
            Option::<&str>::None
        ])?;
    }
    Ok(())
}

fn array_json<T: Serialize>(items: &[T]) -> Result<Cow<'_, str>, serde_json::Error> {
    if items.is_empty() {
        Ok(Cow::Borrowed("[]"))
    } else {
        Ok(Cow::Owned(serde_json::to_string(items)?))
    }
}
