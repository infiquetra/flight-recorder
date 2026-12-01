//! Export flight timing and correlations as Chrome Trace events.

use crate::{EventRecord, Manifest, blobs, scrub};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
struct Lane {
    pid: u32,
    tid: u32,
    name: &'static str,
}

impl Lane {
    fn for_event(event: &EventRecord) -> Self {
        let role = event.attrs.get("role").and_then(Value::as_str);
        let (pid, tid, name) = match event.event_name.split('.').next() {
            Some("input" | "screen") => (1, 1, "Terminal"),
            Some("app" | "turn") => (1, 2, "Application"),
            Some("wire") if event.event_name.starts_with("wire.http.") => (2, 1, "HTTP"),
            Some("wire") if event.event_name.starts_with("wire.acp.") => {
                (2, 2, "Agent Client Protocol")
            }
            Some("wire") => match role {
                Some("side") => (2, 4, "WebSocket side"),
                Some("fleet") => (2, 5, "WebSocket fleet"),
                Some("peek") => (2, 6, "WebSocket peek"),
                _ => (2, 3, "WebSocket foreground"),
            },
            Some("proc") => match role {
                Some("status_command") => (3, 1, "Status command"),
                Some("git") => (3, 2, "Git"),
                Some("editor") => (3, 3, "Editor"),
                Some("voice") => (3, 4, "Voice"),
                Some("acp") => (3, 5, "Agent Client Protocol"),
                _ => (3, 6, "Other subprocess"),
            },
            _ => (1, 3, "Flight recorder"),
        };
        Self { pid, tid, name }
    }
}

struct Point<'a> {
    event: &'a EventRecord,
    lane: Lane,
    ts: u64,
}

/// Generate a trace in microseconds relative to flight start.
pub fn trace(
    manifest: &Manifest,
    events: &[EventRecord],
    allowlist: &scrub::ScrubAllowlist,
) -> Value {
    let mut output = Vec::new();
    let mut processes = BTreeSet::new();
    let mut lanes = BTreeSet::new();
    let mut points = Vec::with_capacity(events.len());
    let mut next_ts = 0;
    for event in events {
        let lane = Lane::for_event(event);
        if processes.insert(lane.pid) {
            let app = if manifest.app_name.eq_ignore_ascii_case("talaria") {
                "Talaria"
            } else {
                &manifest.app_name
            };
            let name = match lane.pid {
                2 => format!("{app} transports"),
                3 => format!("{app} subprocesses"),
                _ => app.to_owned(),
            };
            output.push(
                json!({"ph":"M","name":"process_name","pid":lane.pid,"tid":0,"args":{"name":name}}),
            );
        }
        if lanes.insert((lane.pid, lane.tid)) {
            output.push(json!({"ph":"M","name":"thread_name","pid":lane.pid,"tid":lane.tid,"args":{"name":lane.name}}));
        }
        // Use record order to break millisecond ties and tolerate wall-clock rollback.
        let ts = next_ts.max(micros(event.ts_ms.saturating_sub(manifest.started_at_ms)));
        next_ts = ts.saturating_add(1);
        points.push(Point { event, lane, ts });
    }

    let mut by_seq = BTreeMap::<u64, usize>::new();
    let mut last_request = BTreeMap::new();
    let mut flows = Vec::new();
    let mut flow_at = vec![Vec::new(); points.len()];
    for (index, point) in points.iter().enumerate() {
        let event = point.event;
        let cause = event.cause_seq.and_then(|seq| by_seq.get(&seq).copied());
        let request = event
            .request_id
            .as_deref()
            .and_then(|id| last_request.insert(id, index));
        for (name, origin) in [("cause_seq", cause), ("request_id", request)] {
            if let Some(origin) = origin {
                let id = flows.len() + 1;
                flows.push((name, origin, index));
                flow_at[origin].push((id, "s"));
                flow_at[index].push((id, "f"));
            }
        }
        by_seq.insert(event.seq, index);
    }

    for (index, point) in points.iter().enumerate() {
        let Point { event, lane, ts } = point;
        let name = allowlist.event_name(event);
        let mut args = json!({
            "seq": event.seq,
            "cause_seq": event.cause_seq,
            "span_id": event.span_id,
            "severity": event.severity,
            "request_id": event.request_id.as_ref().map(|id| blobs::digest(id.as_bytes())),
        });
        for key in ["http_status", "status", "exit_code", "cols", "rows"] {
            if let Some(value) = event.attrs.get(key).filter(|v| v.is_i64() || v.is_u64()) {
                args[key] = value.clone();
            }
        }
        if let Some(duration) = event
            .attrs
            .get("duration_ms")
            .or_else(|| event.attrs.get("span_ms"))
            .and_then(Value::as_u64)
            .filter(|&d| d > 0)
        {
            let duration = micros(duration);
            // The runtime records measured durations at completion. An instant marks the
            // completion itself so the flow can attach even when measured work overlaps.
            output.push(
                json!({"ph":"X","name":format!("{name} duration"),"cat":lane.name,
                "pid":lane.pid,"tid":lane.tid,"ts":ts.saturating_sub(duration),"dur":duration,
                "args":{"seq":event.seq}}),
            );
        }
        output.push(json!({"ph":"i","name":name,"cat":lane.name,"pid":lane.pid,
            "tid":lane.tid,"ts":ts,"s":"t","args":args}));
        for &(id, phase) in &flow_at[index] {
            let (name, from, to) = flows[id - 1];
            output.push(json!({"ph":phase,"name":name,"cat":"causal","id":id,
                "pid":lane.pid,"tid":lane.tid,"ts":ts,"bp":"e",
                "args":{"from_seq":points[from].event.seq,"to_seq":points[to].event.seq}}));
        }
    }
    // Stable order keeps each instant before its flows at the same timestamp.
    output.sort_by_key(|value| value.get("ts").and_then(Value::as_u64));
    json!({"traceEvents":output})
}

// Perfetto stores trace timestamps as signed nanoseconds internally.
fn micros(milliseconds: u64) -> u64 {
    milliseconds.min(9_223_372_036_854).saturating_mul(1_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FlightConfig, Severity};

    fn event(seq: u64, name: &str, ts_ms: u64, cause_seq: Option<u64>) -> EventRecord {
        EventRecord {
            seq,
            event_name: name.into(),
            ts_ms,
            cause_seq,
            span_id: None,
            severity: Severity::Info,
            request_id: None,
            attrs: json!({}),
            effects: vec![],
            errors: vec![],
            notices: vec![],
            blob_refs: vec![],
        }
    }

    #[test]
    fn duration_and_flows_join_recorded_events_across_lanes() {
        let mut manifest = Manifest::new("b".repeat(32), &FlightConfig::default());
        manifest.started_at_ms = 100;
        let input = event(1, "input.key", 110, None);
        let mut request = event(2, "wire.http.request", 120, Some(1));
        request.request_id = Some("private request identifier".into());
        let mut response = event(3, "wire.http.response", 127, None);
        response.request_id.clone_from(&request.request_id);
        response.attrs = json!({"status": 401, "duration_ms": 7, "body":"private response"});
        let notice = event(4, "app.notice", 123, Some(3));
        let trace = trace(
            &manifest,
            &[input, request, response, notice],
            &scrub::ScrubAllowlist::core(),
        );
        let rows = trace["traceEvents"].as_array().unwrap();
        let duration = rows.iter().find(|row| row["ph"] == "X").unwrap();
        assert_eq!(duration["ts"], 20_000);
        assert_eq!(duration["dur"], 7_000);
        assert_eq!(rows.iter().filter(|row| row["ph"] == "s").count(), 3);
        assert_eq!(rows.iter().filter(|row| row["ph"] == "f").count(), 3);
        let begin = rows
            .iter()
            .find(|row| row["ph"] == "s" && row["name"] == "request_id")
            .unwrap();
        let end = rows
            .iter()
            .find(|row| row["ph"] == "f" && row["name"] == "request_id")
            .unwrap();
        assert_eq!(begin["id"], end["id"]);
        assert_eq!(end["args"], json!({"from_seq": 2, "to_seq": 3}));
        assert_eq!(end["bp"], "e");
        let notice = rows
            .iter()
            .find(|row| row["ph"] == "i" && row["args"]["seq"] == 4)
            .unwrap();
        assert_eq!(notice["ts"], 27_001);
        assert!(!trace.to_string().contains("private"));
    }
}
