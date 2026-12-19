//! OpenTelemetry Protocol log and trace export over HTTP.

use crate::{
    ExportError, ExportPrivacy,
    transport::{self, Ack, Delivery},
};
use flight_recorder::{ScrubAllowlist, query::Recording};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub struct Config {
    pub endpoint: String,
    /// Complete authorization value, including its scheme, or no authentication.
    pub authorization: Option<String>,
    pub recording_secrets: Vec<String>,
}
masked_config!();

fn attributes(row: &Value) -> Vec<Value> {
    row.as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| !v.is_null())
        .map(|(key, value)| {
            let name = if key == "flight.truncated_tail" {
                key.clone()
            } else {
                format!("flight.{key}")
            };
            let encoded = match value {
                Value::Bool(b) => json!({"boolValue":b}),
                Value::Number(n) if n.is_i64() => json!({"intValue":n.to_string()}),
                Value::String(s) => json!({"stringValue":s}),
                _ => json!({"stringValue":value.to_string()}),
            };
            json!({"key":name,"value":encoded})
        })
        .collect()
}

fn nanos(ms: u64) -> Result<String, ExportError> {
    ms.checked_mul(1_000_000)
        .map(|n| n.to_string())
        .ok_or(ExportError::InvalidRecording)
}

fn severity(level: &Value) -> u8 {
    match level.as_str() {
        Some("trace") => 1,
        Some("debug") => 5,
        Some("info") => 9,
        Some("warn") => 13,
        Some("error") => 17,
        Some("fatal") => 21,
        _ => 0,
    }
}

pub fn export(
    recording: &Recording,
    config: &Config,
    privacy: ExportPrivacy,
    list: &ScrubAllowlist,
) -> Result<(), ExportError> {
    let url = transport::endpoint(&config.endpoint, false)?;
    let mut forbidden = config.recording_secrets.clone();
    let mut header = None;
    if let Some(value) = &config.authorization {
        let (scheme, token) = value.split_once(' ').ok_or(ExportError::InvalidConfig)?;
        if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(ExportError::InvalidConfig);
        }
        transport::validate_key(token)?;
        forbidden.extend([value.clone(), token.to_owned()]);
        header = Some(value.clone());
    }
    let mut delivery = Delivery::new(url, header, forbidden);
    let rows = transport::project(recording, privacy, list)?;
    let mut logs = Vec::new();
    let mut spans = Vec::new();
    let mut seen = BTreeSet::new();
    for row in &rows {
        let seq = row["seq"].as_u64().ok_or(ExportError::InvalidRecording)?;
        let start = row["ts_ms"].as_u64().ok_or(ExportError::InvalidRecording)?;
        let end = start
            .checked_add(row["attrs"]["duration_ms"].as_u64().unwrap_or(0))
            .ok_or(ExportError::InvalidRecording)?;
        // One synthetic interval per event. The original application span
        // remains an attribute, including when multiple events share it.
        let span_id = format!("{seq:016x}");
        let attributes = attributes(row);
        let time = nanos(start)?;
        logs.push(json!({
            "timeUnixNano":time, "severityNumber":severity(&row["severity"]),
            "severityText":row["severity"], "body":{"stringValue":row["event_name"]},
            "traceId":row["flight_id"], "spanId":span_id, "attributes":attributes
        }));
        let mut span = json!({
            "traceId":row["flight_id"], "spanId":span_id, "name":row["event_name"],
            "kind":1, "startTimeUnixNano":time, "endTimeUnixNano":nanos(end)?, "attributes":attributes
        });
        if let Some(parent) = row["cause_seq"].as_u64().filter(|id| seen.contains(id)) {
            span["parentSpanId"] = format!("{parent:016x}").into();
        }
        seen.insert(seq);
        spans.push(span);
    }
    for body in transport::batches(&logs, 0, |items| {
        json!({
            "resourceLogs":[{"scopeLogs":[{"scope":{"name":"flight-recorder"},"logRecords":items}]}]
        })
    })? {
        delivery.queue("/v1/logs", Ack::Logs, body)?;
    }
    for body in transport::batches(&spans, 0, |items| {
        json!({
            "resourceSpans":[{"scopeSpans":[{"scope":{"name":"flight-recorder"},"spans":items}]}]
        })
    })? {
        delivery.queue("/v1/traces", Ack::Traces, body)?;
    }
    delivery.send()
}
