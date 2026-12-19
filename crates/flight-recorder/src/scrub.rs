//! Portable exports of a locally recorded flight.

use crate::{BundleFiles, EventRecord, FlightError, Manifest, ScreenSnapshot, blobs, redact};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Write},
    path::Path,
};

#[derive(Serialize)]
struct Archive<M, E> {
    archive_version: u32,
    scrub_content: bool,
    truncated_tail: bool,
    manifest: M,
    events: E,
    #[serde(flatten)]
    attachments: Option<Attachments>,
}

#[derive(Serialize)]
struct Attachments {
    blobs: BTreeMap<String, String>,
    snapshots: BTreeMap<u64, ScreenSnapshot>,
    terminal_cast: Vec<Value>,
}

/// Write a gzip-compressed JSON archive. The structural form never opens attachment files.
pub fn write_bundle(
    source: &Path,
    manifest: &Manifest,
    events: &[EventRecord],
    truncated_tail: bool,
    scrub_content: bool,
    allowlist: &ScrubAllowlist,
    output: impl Write,
) -> Result<(), FlightError> {
    let mut gzip = GzEncoder::new(output, Compression::default());
    if scrub_content {
        serde_json::to_writer(
            &mut gzip,
            &Archive {
                archive_version: 1,
                scrub_content,
                truncated_tail,
                manifest: scrub_manifest(manifest),
                events: events
                    .iter()
                    .map(|event| scrub_event(event, allowlist))
                    .collect::<Vec<_>>(),
                attachments: None,
            },
        )?;
    } else {
        regular_file(&source.join("terminal.cast"))?;
        let (terminal_cast, cast_truncated) = crate::query::cast_rows(source)?;
        let attachments = read_attachments(source, events, terminal_cast)?;
        serde_json::to_writer(
            &mut gzip,
            &Archive {
                archive_version: 1,
                scrub_content,
                truncated_tail: truncated_tail || cast_truncated,
                manifest: redact::redact_json_value(&serde_json::to_value(manifest)?),
                events: events
                    .iter()
                    .map(|event| {
                        serde_json::to_value(event).map(|value| redact::redact_json_value(&value))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                attachments: Some(attachments),
            },
        )?;
    }
    gzip.finish()?.flush()?;
    Ok(())
}

/// Project a recording without reading the bundle directory or any attachment.
pub fn scrub_recording(recording: &crate::query::Recording, list: &ScrubAllowlist) -> Value {
    json!({
        "manifest": scrub_manifest(&recording.manifest),
        "events": recording.events.iter().map(|event| scrub_event(event, list)).collect::<Vec<_>>(),
        "truncated_tail": recording.truncated_tail,
    })
}

/// Structural metadata shared by archive writers and exporters.
pub fn scrub_manifest(manifest: &Manifest) -> Value {
    json!({
        "schema_version": manifest.schema_version,
        "flight_id": crate::bundle::valid_id(&manifest.flight_id).then_some(&manifest.flight_id),
        "parent_flight_id": manifest.parent_flight_id.as_ref().filter(|id| crate::bundle::valid_id(id)),
        "mode": manifest.mode,
        "started_at_ms": manifest.started_at_ms,
        "ended_at_ms": manifest.ended_at_ms,
        "terminal": manifest.terminal,
        "exit_code": manifest.exit_code,
        "pinned": manifest.pinned,
        "pin_reasons": manifest.pin_reasons,
        "dropped_events": manifest.dropped_events,
        "event_count": manifest.event_count,
        "first_error_seq": manifest.first_error_seq,
        "marks": manifest.marks,
    })
}

/// Retain structural fields and hash request identifiers for correlation.
pub fn scrub_event(event: &EventRecord, list: &ScrubAllowlist) -> Value {
    let mut attrs = numbers(
        &event.attrs,
        &[
            "cols",
            "rows",
            "col",
            "row",
            "len_after",
            "duration_ms",
            "span_ms",
            "chunk_count",
            "byte_count",
            "bytes",
            "count",
            "dropped_count",
            "snapshot_seq",
            "exit_code",
            "http_status",
            "stdout_bytes",
            "stderr_bytes",
            "stdout_total_bytes",
            "stderr_total_bytes",
            "generation",
        ],
    );
    crate::event::snapshot_attrs(&event.attrs, &mut attrs);
    if allowed_value(attrs.get("snapshot_kind"), &list.snapshot_kinds).is_none() {
        attrs.remove("snapshot_kind");
    }
    if event.event_name == "wire.http.response"
        && let Some(status) = event.attrs.get("status").filter(|v| v.is_u64())
    {
        attrs.insert("status".into(), status.clone());
    }
    for (key, allowed) in [
        ("action", &list.actions),
        ("message_kind", &list.message_kinds),
        ("overlay", &list.overlays),
        ("error_kind", &list.error_kinds),
        ("role", &list.roles),
        ("kind", &list.kinds),
        ("outcome", &list.outcomes),
        ("level", &list.levels),
        ("signal", &list.signals),
    ] {
        if let Some(value) = allowed_value(event.attrs.get(key), allowed) {
            attrs.insert(key.to_owned(), value.into());
        }
    }
    for key in [
        "incognito",
        "unexpected",
        "stdout_truncated",
        "stderr_truncated",
    ] {
        if let Some(value) = event.attrs.get(key).and_then(Value::as_bool) {
            attrs.insert(key.to_owned(), value.into());
        }
    }
    let reasons = match event.event_name.as_str() {
        "screen.keyframe" => Some(&list.screen_reasons),
        "wire.ws.disconnect" => Some(&list.disconnect_reasons),
        "proc.stop" => Some(&list.stop_reasons),
        _ => None,
    };
    if let Some(value) = reasons.and_then(|set| allowed_value(event.attrs.get("reason"), set)) {
        attrs.insert("reason".into(), value.into());
    }
    let effects: Vec<_> = event
        .effects
        .iter()
        .filter_map(|value| allowed_value(Some(value), &list.effect_kinds))
        .collect();
    let errors: Vec<_> = event
        .errors
        .iter()
        .map(|error| scrub_error(error, list))
        .collect();
    if event
        .attrs
        .get("backtrace")
        .is_some_and(|value| !value.is_null())
    {
        attrs.insert("has_backtrace".into(), true.into());
    }
    if event.event_name == "runtime.panic"
        && let Some(location) = event
            .attrs
            .get("location")
            .and_then(Value::as_str)
            .and_then(location_numbers)
    {
        attrs.insert("location".into(), location);
    }
    json!({
        "seq": event.seq,
        "ts_ms": event.ts_ms,
        "cause_seq": event.cause_seq,
        "span_id": event.span_id,
        "event_name": list.event_name(event),
        "severity": event.severity,
        "request_id": event.request_id.as_ref().map(|id| blobs::digest(id.as_bytes())),
        "attrs": attrs,
        "effects": effects,
        "errors": errors,
    })
}

fn location_numbers(location: &str) -> Option<Value> {
    let mut fields = location.rsplitn(3, ':');
    let column = fields.next()?.parse::<u32>().ok()?;
    let line = fields.next()?.parse::<u32>().ok()?;
    fields.next()?;
    Some(json!({"line":line,"column":column}))
}

fn scrub_error(error: &Value, list: &ScrubAllowlist) -> Map<String, Value> {
    let mut out = numbers(error, &["code", "status", "line", "column", "span_id"]);
    if let Some(kind) = allowed_value(error.get("kind"), &list.error_kinds) {
        out.insert("kind".into(), kind.into());
    }
    if let Some(stack) = error.get("stack").and_then(Value::as_array) {
        let frames: Vec<_> = stack
            .iter()
            .map(|frame| numbers(frame, &["line", "column"]))
            .collect();
        out.insert("stack".into(), json!(frames));
    }
    out
}

fn numbers(input: &Value, keys: &[&str]) -> Map<String, Value> {
    keys.iter()
        .filter_map(|&key| {
            let value = input
                .get(key)
                .filter(|value| value.is_u64() || value.is_i64())?;
            Some((key.to_owned(), value.clone()))
        })
        .collect()
}

fn allowed_value<'a>(value: Option<&'a Value>, allowed: &BTreeSet<String>) -> Option<&'a str> {
    value?.as_str().filter(|s| allowed.contains(*s))
}

/// Exact names that may appear in structural exports. Register application constants only.
#[derive(Clone, Debug, Default)]
pub struct ScrubAllowlist {
    event_names: BTreeSet<String>,
    screen_reasons: BTreeSet<String>,
    snapshot_kinds: BTreeSet<String>,
    overlays: BTreeSet<String>,
    actions: BTreeSet<String>,
    message_kinds: BTreeSet<String>,
    effect_kinds: BTreeSet<String>,
    roles: BTreeSet<String>,
    kinds: BTreeSet<String>,
    outcomes: BTreeSet<String>,
    levels: BTreeSet<String>,
    signals: BTreeSet<String>,
    error_kinds: BTreeSet<String>,
    disconnect_reasons: BTreeSet<String>,
    stop_reasons: BTreeSet<String>,
}

macro_rules! vocabularies {
    ($($builder:ident => $field:ident),+ $(,)?) => {
        $(
            pub fn $builder(mut self, names: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
                self.$field.extend(names.into_iter().map(|name| name.as_ref().to_owned()));
                self
            }
        )+

        /// Union each vocabulary with the corresponding names from another allowlist.
        pub fn extend(&mut self, other: &Self) {
            $(self.$field.extend(other.$field.iter().cloned());)+
        }
    };
}

impl ScrubAllowlist {
    vocabularies! {
        with_event_names => event_names,
        with_screen_reasons => screen_reasons,
        with_snapshot_kinds => snapshot_kinds,
        with_overlays => overlays,
        with_actions => actions,
        with_message_kinds => message_kinds,
        with_effect_kinds => effect_kinds,
        with_roles => roles,
        with_kinds => kinds,
        with_outcomes => outcomes,
        with_levels => levels,
        with_signals => signals,
        with_error_kinds => error_kinds,
        with_disconnect_reasons => disconnect_reasons,
        with_stop_reasons => stop_reasons,
    }

    /// Universal recorder, input, and transport vocabulary. Application categories start empty.
    pub fn core() -> Self {
        Self::default()
            .with_event_names(EVENT_NAMES)
            .with_snapshot_kinds(crate::event::SNAPSHOT_KINDS)
            .with_screen_reasons(["startup", "resize", "notice", "error", "mark"])
            .with_error_kinds(ERROR_KINDS)
            .with_roles(["foreground"])
            .with_kinds(["press", "repeat", "release", "masked_char"])
            .with_outcomes(["matched", "chord", "unbound", "swallowed"])
            .with_levels(["info", "warn", "error"])
            .with_signals(["SIGTERM", "SIGKILL"])
            .with_disconnect_reasons(["heartbeat_timeout"])
            .with_stop_reasons([
                "normal_exit",
                "timeout",
                "shutdown",
                "byte_cap",
                "drop",
                "start_race",
            ])
    }

    pub(crate) fn event_name<'a>(&self, event: &'a EventRecord) -> &'a str {
        if self.event_names.contains(&event.event_name) {
            &event.event_name
        } else {
            "unknown"
        }
    }

    pub(crate) fn known_screen_reason(&self, reason: &str) -> bool {
        self.screen_reasons.contains(reason)
    }
}

// Read-side event fields are open strings even when the runtime originally wrote constants.
const EVENT_NAMES: &[&str] = &[
    "input.key",
    "input.masked",
    "input.paste",
    "input.mouse",
    "input.resize",
    "invocation.started",
    "screen.keyframe",
    "user.mark",
    "wire.ws.inbound",
    "wire.ws.outbound",
    "wire.ws.disconnect",
    "wire.http.request",
    "wire.http.response",
    "wire.acp.inbound",
    "wire.acp.outbound",
    "proc.spawn",
    "proc.stop",
    "proc.exit",
    "runtime.panic",
    "flight.dropped",
    "start",
    "finish",
    "non_zero_exit",
    "panic",
    "unexpected_disconnect",
    "parse_error",
    "dropped",
    "subprocess_crash",
    "mark",
    "masked_char",
];

const ERROR_KINDS: &[&str] = &[
    "http",
    "http_status",
    "websocket",
    "transport",
    "decode",
    "parse_error",
    "rpc",
    "io",
    "timeout",
    "panic",
    "disconnect",
    "unexpected_disconnect",
    "subprocess_crash",
    "non_zero_exit",
    "error",
    "fatal",
    "unavailable",
    "connection_closed",
    "protocol_error",
];

fn read_attachments(
    source: &Path,
    events: &[EventRecord],
    terminal_cast: Vec<Value>,
) -> Result<Attachments, FlightError> {
    let mut blobs = BTreeMap::new();
    let mut snapshots = BTreeMap::new();
    for event in events {
        for digest in &event.blob_refs {
            if !blobs.contains_key(digest) {
                let bytes = read_blob(source, digest)?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| FlightError::Invalid("flight blob is not UTF-8"))?;
                let unchanged = match serde_json::from_str::<Value>(&text) {
                    Ok(json) => redact::redact_json_value(&json) == json,
                    Err(_) => redact::redact_text(&text) == text,
                };
                if !unchanged {
                    return Err(FlightError::Invalid(
                        "flight blob fails redaction verification",
                    ));
                }
                blobs.insert(digest.clone(), text);
            }
        }
        if let Some(snapshot) = read_snapshot(source, event.seq)? {
            snapshots.insert(event.seq, snapshot);
        }
    }
    Ok(Attachments {
        blobs,
        snapshots,
        terminal_cast: terminal_cast
            .iter()
            .map(redact::redact_json_value)
            .collect(),
    })
}

pub fn read_blob(
    source: &(impl BundleFiles + ?Sized),
    digest: &str,
) -> Result<Vec<u8>, FlightError> {
    Ok(read_blob_range(source, digest, 0, usize::MAX)?.bytes)
}

/// Verify the entire attachment, retaining only the requested bytes.
pub fn read_blob_range(
    source: &(impl BundleFiles + ?Sized),
    digest: &str,
    offset: u64,
    limit: usize,
) -> Result<blobs::BlobRange, FlightError> {
    blobs::read_range(source, Path::new("blobs"), digest, offset, limit)
}

pub fn read_snapshot(
    source: &(impl BundleFiles + ?Sized),
    seq: u64,
) -> Result<Option<ScreenSnapshot>, FlightError> {
    let file = match source.open_file(&Path::new("snapshots").join(format!("{seq}.json.gz"))) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let snapshot: ScreenSnapshot = serde_json::from_reader(GzDecoder::new(file))?;
    Ok(Some(snapshot.scrub()))
}

fn regular_file(path: &Path) -> Result<bool, FlightError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
        Ok(_) => Err(FlightError::Invalid(
            "flight attachment is not a regular file",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FlightConfig, Severity};

    #[test]
    fn recording_projection_matches_structural_archive_without_attachments() {
        let temp = tempfile::tempdir().unwrap();
        let mut recording = crate::query::Recording {
            dir: temp.path().join("absent"),
            manifest: Manifest::new("a".repeat(32), &FlightConfig::default()),
            events: vec![],
            truncated_tail: true,
        };
        for (seq, name) in [(1, "unregistered"), (2, "screen.keyframe")] {
            let mut input = crate::Event::new(name);
            input.request_id = Some("same request".into());
            input.attrs = json!({"snapshot_kind":"invalid","node_count":1,"note":"private"});
            let mut row = crate::FlightRedactor::event(input, crate::FlightMode::Full).record;
            row.seq = seq;
            row.blob_refs.push("absent".into());
            recording.events.push(row);
        }
        let list = ScrubAllowlist::core();
        let mut output = Vec::new();
        write_bundle(
            &recording.dir,
            &recording.manifest,
            &recording.events,
            true,
            true,
            &list,
            &mut output,
        )
        .unwrap();
        let mut archive: Value = serde_json::from_reader(GzDecoder::new(&output[..])).unwrap();
        archive.as_object_mut().unwrap().remove("archive_version");
        archive.as_object_mut().unwrap().remove("scrub_content");
        let projection = scrub_recording(&recording, &list);
        assert_eq!(projection, archive);
        let events = &projection["events"];
        assert_eq!(events[0]["event_name"], "unknown");
        assert_eq!(events[1]["attrs"], json!({"node_count":1}));
        assert_eq!(events[0]["request_id"], events[1]["request_id"]);
        assert_eq!(events[0]["request_id"], blobs::digest(b"same request"));
        assert_eq!(projection["truncated_tail"], true);
        assert!(!recording.dir.exists());
    }

    #[test]
    fn snapshot_exports_require_core_kinds_and_unsigned_counters() {
        let mut input = crate::Event::new("screen.keyframe");
        input.attrs =
            json!({"snapshot_kind":"sim_state","tick":42,"node_count":3,"blob_refs":["fake"]});
        let mut event = crate::FlightRedactor::event(input, crate::FlightMode::Full).record;
        event.blob_refs.push("absent".into());
        let mut list = ScrubAllowlist::default().with_snapshot_kinds(["private"]);
        assert_eq!(
            scrub_event(&event, &list)["attrs"],
            json!({"tick":42,"node_count":3})
        );
        list.extend(&ScrubAllowlist::core());
        for kind in crate::event::SNAPSHOT_KINDS {
            event.attrs["snapshot_kind"] = kind.into();
            let projected = scrub_event(&event, &list);
            assert_eq!(
                projected["attrs"],
                json!({"snapshot_kind":kind,"tick":42,"node_count":3})
            );
            assert!(projected.get("blob_refs").is_none());
        }
        for value in [json!("1"), json!(-1), json!(1.5), json!({"text":1})] {
            event.attrs = json!({"snapshot_kind":"private","tick":value,"node_count":value});
            assert_eq!(scrub_event(&event, &list)["attrs"], json!({}));
        }
    }

    #[test]
    fn scrub_uses_exact_values_and_never_reads_content_attachments() {
        let dir = tempfile::tempdir().unwrap();
        let mut manifest = Manifest::new("a".repeat(32), &FlightConfig::default());
        manifest.seat = Some("private-seat".into());
        let event = EventRecord {
            seq: 2,
            ts_ms: 500,
            cause_seq: Some(1),
            span_id: Some(42),
            event_name: "singleWordPrivateText".into(),
            severity: Severity::Error,
            attrs: json!({"overlay":"private-overlay","action":"submit","cols":80,
                "message_kind":"message.complete", "rows":"nested private prose",
                "body":{"text":"private workspace text"}}),
            effects: vec![json!("commit_cells"), json!("privateEffect")],
            notices: vec![json!("privateNotice")],
            errors: vec![
                json!({"kind":"timeout","message":"privateError", "code":400,
                "stack":[{"line":12,"column":9,"file":"privateFile"}]}),
            ],
            blob_refs: vec!["absent attachment".into()],
            request_id: Some("privateRequest".into()),
        };
        let mut output = Vec::new();
        let list = ScrubAllowlist::core()
            .with_actions(["submit"])
            .with_message_kinds(["message.complete"])
            .with_effect_kinds(["commit_cells"]);
        write_bundle(
            dir.path(),
            &manifest,
            &[event],
            true,
            true,
            &list,
            &mut output,
        )
        .unwrap();
        let archive: Value = serde_json::from_reader(GzDecoder::new(&output[..])).unwrap();
        let row = &archive["events"][0];
        assert_eq!(row["event_name"], "unknown");
        assert_eq!(
            row["attrs"],
            json!({"action":"submit", "cols":80,"message_kind":"message.complete"})
        );
        assert_eq!(row["cause_seq"], 1);
        assert_eq!(row["span_id"], 42);
        assert_eq!(row["effects"], json!(["commit_cells"]));
        assert_eq!(
            row["errors"][0],
            json!({"kind":"timeout", "code":400,"stack":[{"line":12,"column":9}]})
        );
        assert_eq!(row["request_id"], blobs::digest(b"privateRequest"));
        assert_eq!(archive["truncated_tail"], true);
        assert!(!archive.to_string().to_lowercase().contains("private"));
        assert!(archive.get("blobs").is_none());
    }

    #[test]
    fn panic_location_keeps_coordinates_and_drops_the_path() {
        assert_eq!(
            location_numbers("private.rs:12:9"),
            Some(json!({"line":12,"column":9}))
        );
        assert_eq!(location_numbers("private.rs"), None);
    }
}
