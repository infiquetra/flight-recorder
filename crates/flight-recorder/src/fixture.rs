//! Compile a selected flight window into offline regression inputs and assertions.

use crate::{
    EventRecord, FlightError, Geometry, Manifest, ScreenSnapshot, ScrubAllowlist, bundle, redact,
    scrub,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
    path::Path,
};

#[derive(Debug, Serialize)]
pub struct FixtureReport {
    pub event_count: usize,
    pub frame_count: usize,
    pub step_count: usize,
    pub screen_count: usize,
    pub unavailable_websocket_frames: Vec<u64>,
    pub unsupported_transports: Vec<UnsupportedTransport>,
}

#[derive(Debug, Serialize)]
pub struct UnsupportedTransport {
    pub transport: &'static str,
    pub reason: &'static str,
    pub sequences: Vec<u64>,
}

/// One redacted WebSocket frame, in capture order.
#[derive(Debug, Serialize)]
pub struct RecordedFrame {
    pub seq: usize,
    pub t_ms: u64,
    pub generation: u64,
    pub direction: &'static str,
    pub frame: Value,
}

/// Inputs and screen expectations for a replay, plus the frames referenced by its steps.
pub struct FixturePlan {
    pub script: Value,
    pub frames: Vec<RecordedFrame>,
}

/// Add application-specific replay artifacts before the completed directory is published.
pub trait FixtureHarness {
    fn emit(&self, plan: &FixturePlan, staging_dir: &Path) -> Result<(), FlightError>;
}

pub struct GenericFixtureHarness;

impl FixtureHarness for GenericFixtureHarness {
    fn emit(&self, _plan: &FixturePlan, _staging_dir: &Path) -> Result<(), FlightError> {
        Ok(())
    }
}

/// Create one owner-only file in the staging directory, without overwriting existing files.
pub fn write_private_file(dir: &Path, rel_name: &str, bytes: &[u8]) -> Result<(), FlightError> {
    if rel_name.contains(['/', '\\']) || Path::new(rel_name).file_name() != Some(rel_name.as_ref())
    {
        return Err(FlightError::Invalid("expected a single fixture filename"));
    }
    let mut file = bundle::new_file(&dir.join(rel_name))?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

/// Write ordered driver inputs, screen checkpoints and any harness files as one directory.
/// The caller supplies the selected events in record order.
pub fn compile(
    source: &Path,
    manifest: &Manifest,
    events: &[EventRecord],
    output: &Path,
    allowlist: &ScrubAllowlist,
    harness: &dyn FixtureHarness,
) -> Result<FixtureReport, FlightError> {
    let mut steps = Vec::new();
    let mut frames = Vec::new();
    let mut screens = BTreeMap::new();
    let mut generations = BTreeMap::new();
    let mut unavailable = Vec::new();
    let mut unsupported: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    let start_ms = events
        .first()
        .map_or(manifest.started_at_ms, |event| event.ts_ms);
    let mut last_ms = 0;
    for event in events {
        let seq = event.seq;
        last_ms = last_ms.max(event.ts_ms.saturating_sub(start_ms));
        if let Some(step) = input_step(event) {
            steps.push(step);
        }
        let direction = match event.event_name.as_str() {
            "wire.ws.inbound" => Some("in"),
            "wire.ws.outbound" => Some("out"),
            "wire.http.request" | "wire.http.response" => {
                unsupported.entry("http").or_default().push(seq);
                None
            }
            "wire.acp.inbound" | "wire.acp.outbound" => {
                unsupported.entry("acp").or_default().push(seq);
                None
            }
            _ => None,
        };
        if let Some(direction) = direction {
            let frame = recorded_frame(source, event)?;
            let frame_seq = frames.len() + 1;
            if frame.is_null() {
                unavailable.push(seq);
            } else {
                steps.push(json!({"seq":seq,"kind":"websocket","direction":direction,"frame_seq":frame_seq}));
            }
            let next_generation = generations.len() as u64 + 1;
            let generation = event
                .attrs
                .get("generation")
                .and_then(Value::as_u64)
                .filter(|&generation| generation > 0)
                .unwrap_or_else(|| {
                    let role = event
                        .attrs
                        .get("role")
                        .and_then(Value::as_str)
                        .unwrap_or("foreground");
                    let connection = event
                        .attrs
                        .get("conn_id")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    *generations
                        .entry((role, connection))
                        .or_insert(next_generation)
                });
            frames.push(RecordedFrame {
                seq: frame_seq,
                t_ms: last_ms,
                generation,
                direction,
                frame,
            });
        }
        let snapshot_seq = event
            .attrs
            .get("snapshot_seq")
            .and_then(Value::as_u64)
            .unwrap_or(seq);
        if let Some(screen) = scrub::read_snapshot(source, snapshot_seq)? {
            if screen.cols == 0 || screen.rows == 0 {
                return Err(FlightError::Invalid("invalid fixture screen geometry"));
            }
            screens.insert(snapshot_seq, fixture_screen(screen, allowlist));
            steps.push(json!({"seq":seq,"kind":"screen","snapshot_seq":snapshot_seq}));
        }
    }
    let report = FixtureReport {
        event_count: events.len(),
        frame_count: frames.len() - unavailable.len(),
        step_count: steps.len(),
        screen_count: screens.len(),
        unavailable_websocket_frames: unavailable,
        unsupported_transports: unsupported
            .into_iter()
            .map(|(transport, sequences)| UnsupportedTransport {
                transport,
                reason: "fixture replay supports WebSocket frames only",
                sequences,
            })
            .collect(),
    };
    let first_screen = steps
        .iter()
        .find(|step| step["kind"] == "screen" || step["kind"] == "resize")
        .and_then(|step| step.get("snapshot_seq"))
        .and_then(Value::as_u64)
        .and_then(|seq| screens.get(&seq));
    let initial_terminal = first_screen.and_then(geometry).unwrap_or(manifest.terminal);
    if initial_terminal.cols == 0 || initial_terminal.rows == 0 {
        return Err(FlightError::Invalid("invalid fixture initial geometry"));
    }
    let script = json!({
        "version": 1,
        "initial_terminal": initial_terminal,
        "steps": steps,
        "screens": screens,
        "unsupported_transports": report.unsupported_transports,
        "unavailable_websocket_frames": report.unavailable_websocket_frames,
    });

    let plan = FixturePlan { script, frames };
    let parent = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    bundle::private_dir(parent, true)?;
    let staging = parent.join(format!(".fixture-{}", bundle::random_id()?));
    bundle::private_dir(&staging, false)?;
    let result = (|| {
        let mut file = bundle::new_file(&staging.join("steps.json"))?;
        serde_json::to_writer_pretty(&mut file, &plan.script)?;
        file.write_all(b"\n")?;
        file.flush()?;
        drop(file);
        harness.emit(&plan, &staging)?;
        fs::rename(&staging, output)?;
        Ok(report)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(staging);
    }
    result
}

fn recorded_frame(source: &Path, event: &EventRecord) -> Result<Value, FlightError> {
    let mut frame = event.attrs.get("frame").cloned().unwrap_or(Value::Null);
    if frame.is_null()
        && let Some(digest) = event.blob_refs.first()
    {
        match scrub::read_blob(source, digest) {
            Ok(bytes) => frame = serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            Err(FlightError::Io(error)) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    if let Some(text) = frame.as_str() {
        frame = serde_json::from_str(text).unwrap_or(Value::Null);
    }
    Ok(if frame.is_object() || frame.is_array() {
        redact::redact_json_value(&frame)
    } else {
        Value::Null
    })
}

fn input_step(event: &EventRecord) -> Option<Value> {
    let seq = event.seq;
    let attrs = &event.attrs;
    let optional_text = |key: &str| {
        attrs
            .get(key)
            .and_then(Value::as_str)
            .map(redact::redact_text)
    };
    Some(match event.event_name.as_str() {
        "input.key" => json!({"seq":seq,"kind":"key","key":optional_text("key")?,
            "modifiers":optional_text("modifiers"),"key_kind":optional_text("kind")}),
        "input.masked" | "masked_char" => {
            json!({"seq":seq,"kind":"masked","len_after":attrs.get("len_after")?.as_u64()?})
        }
        "input.paste" => {
            let incognito = attrs
                .get("incognito")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let text = if incognito {
                None
            } else {
                optional_text("text")
            };
            json!({"seq":seq,"kind":"paste","bytes":attrs.get("bytes").and_then(Value::as_u64),"incognito":incognito,"text":text})
        }
        "input.mouse" => json!({"seq":seq,"kind":"mouse","mouse_kind":optional_text("kind")?,
            "col":attrs.get("col")?.as_u64()?,"row":attrs.get("row")?.as_u64()?}),
        "input.resize" => {
            let size = geometry(attrs)?;
            json!({"seq":seq,"kind":"resize","cols":size.cols,"rows":size.rows})
        }
        _ => return None,
    })
}

fn geometry(value: &Value) -> Option<Geometry> {
    let dimension = |key| {
        u16::try_from(value.get(key)?.as_u64()?)
            .ok()
            .filter(|&n| n > 0)
    };
    Some(Geometry {
        cols: dimension("cols")?,
        rows: dimension("rows")?,
    })
}

fn fixture_screen(snapshot: ScreenSnapshot, allowlist: &ScrubAllowlist) -> Value {
    let known = allowlist.known_screen_reason(&snapshot.reason);
    json!({"cols":snapshot.cols,"rows":snapshot.rows,
        "reason":if known { snapshot.reason.as_str() } else { "unknown" },
        "lines":snapshot.lines})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FlightConfig, FlightRedactor, Severity, blobs};

    fn event(seq: u64, name: &str, attrs: Value) -> EventRecord {
        EventRecord {
            seq,
            ts_ms: 100 + seq,
            cause_seq: None,
            span_id: None,
            event_name: name.into(),
            severity: Severity::Info,
            request_id: None,
            attrs,
            effects: vec![],
            errors: vec![],
            notices: vec![],
            blob_refs: vec![],
        }
    }

    #[test]
    fn fixture_preserves_ordered_steps_blob_frames_and_real_screen_expectations() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("flight");
        fs::create_dir_all(source.join("blobs")).unwrap();
        fs::create_dir(source.join("snapshots")).unwrap();
        let screen = ScreenSnapshot {
            cols: 40,
            rows: 12,
            reason: "resize".into(),
            lines: vec!["Captured line".into()],
            styles: Vec::new(),
        };
        screen.save(&source.join("snapshots/7.json.gz")).unwrap();
        let manifest = Manifest::new("a".repeat(32), &FlightConfig::default());
        let mut blob_frame = event(4, "wire.ws.inbound", json!({"conn_id":"primary"}));
        let frame = json!({"jsonrpc":"2.0","id":2,"result":{"api_key":"private credential"}});
        let digest =
            blobs::store(&source.join("blobs"), &FlightRedactor::json_blob(&frame)).unwrap();
        blob_frame.blob_refs.push(digest);
        let events = [
            event(
                1,
                "input.key",
                json!({"key":"Enter","kind":"press","modifiers":"NONE"}),
            ),
            event(
                2,
                "input.paste",
                json!({"text":"incognito content", "bytes":17,"incognito":true}),
            ),
            event(
                3,
                "wire.ws.outbound",
                json!({"conn_id":"primary","frame":{"jsonrpc":"2.0","id":2,"method":"identify"}}),
            ),
            blob_frame,
            event(5, "wire.ws.inbound", json!({})),
            event(6, "input.resize", json!({"cols":40,"rows":12})),
            event(7, "screen.keyframe", json!({})),
            event(
                8,
                "wire.http.response",
                json!({"status":403,"body":"private reply"}),
            ),
        ];
        let output = dir.path().join("first");
        struct Frames;
        impl FixtureHarness for Frames {
            fn emit(&self, plan: &FixturePlan, dir: &Path) -> Result<(), FlightError> {
                assert_eq!(plan.frames.len(), 3);
                assert_eq!(plan.frames[0].direction, "out");
                assert_eq!(plan.frames[1].direction, "in");
                assert_eq!(plan.frames[0].generation, plan.frames[1].generation);
                assert_eq!(plan.frames[1].frame["result"]["api_key"], "[redacted]");
                assert!(plan.frames[2].frame.is_null());
                write_private_file(dir, "frames.json", &serde_json::to_vec(&plan.frames)?)
            }
        }
        let list = ScrubAllowlist::core();
        let report = compile(&source, &manifest, &events, &output, &list, &Frames).unwrap();
        assert_eq!(report.frame_count, 2);
        assert_eq!(report.unavailable_websocket_frames, [5]);
        assert_eq!(report.unsupported_transports[0].transport, "http");
        assert_eq!(report.unsupported_transports[0].sequences, [8]);
        let steps: Value =
            serde_json::from_reader(fs::File::open(output.join("steps.json")).unwrap()).unwrap();
        assert_eq!(steps["steps"][0]["key"], "Enter");
        assert_eq!(steps["steps"][1]["text"], Value::Null);
        assert_eq!(
            steps["steps"][4],
            json!({"seq":6,"kind":"resize","cols":40,"rows":12})
        );
        assert_eq!(steps["screens"]["7"]["lines"], json!(["Captured line"]));
        let wire = fs::read_to_string(output.join("frames.json")).unwrap();
        assert!(wire.contains("[redacted]"));
        assert!(!wire.contains("private credential"));
        let second = dir.path().join("again");
        compile(&source, &manifest, &events, &second, &list, &Frames).unwrap();
        for file in ["frames.json", "steps.json"] {
            assert_eq!(
                fs::read(output.join(file)).unwrap(),
                fs::read(second.join(file)).unwrap()
            );
        }
        assert!(compile(&source, &manifest, &events, &output, &list, &Frames).is_err());
        assert_eq!(
            wire,
            fs::read_to_string(output.join("frames.json")).unwrap()
        );
    }
}
