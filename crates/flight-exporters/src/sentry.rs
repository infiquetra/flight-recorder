//! Sentry transactions and pinned error envelopes.
use crate::{
    ExportError, ExportPrivacy,
    transport::{self, Ack, Delivery},
};
use flight_recorder::{FlightRedactor, ScrubAllowlist, query::Recording};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub struct Config {
    /// Public-key data source name, with a numeric project identifier.
    pub dsn: String,
    pub recording_secrets: Vec<String>,
}
masked_config!();

fn id(flight: &Value, kind: &str, seq: &Value) -> String {
    FlightRedactor::json_blob(&json!([flight, kind, seq])).digest()[..32].to_owned()
}

fn seconds(ms: &Value) -> f64 {
    ms.as_u64().unwrap_or_default() as f64 / 1000.0
}

fn queue(
    delivery: &mut Delivery,
    path: &str,
    kind: &str,
    payload: Vec<u8>,
) -> Result<(), ExportError> {
    let event: Value =
        serde_json::from_slice(&payload).map_err(|_| ExportError::InvalidRecording)?;
    let id = event["event_id"]
        .as_str()
        .ok_or(ExportError::InvalidRecording)?;
    let mut frame = transport::encode(&json!({"event_id":id}))?;
    frame.push(b'\n');
    frame.extend(transport::encode(
        &json!({"type":kind,"length":payload.len()}),
    )?);
    frame.push(b'\n');
    frame.extend(payload);
    frame.push(b'\n');
    delivery.queue(path, Ack::Envelope(id.to_owned()), frame)
}

pub(super) fn verify(text: &str, id: &str, forbidden: &[String]) -> Result<(), ExportError> {
    use ExportError::RedactionViolation;
    transport::scan(text, forbidden)?;
    let mut lines = text.split_terminator('\n');
    let (Some(header), Some(item), Some(body), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return Err(RedactionViolation);
    };
    for line in [header, item, body] {
        transport::scan_json(line, forbidden)?;
    }
    let parse = |s: &str| serde_json::from_str::<Value>(s).map_err(|_| RedactionViolation);
    let item = parse(item)?;
    if !text.ends_with('\n')
        || parse(header)?["event_id"] != id
        || parse(body)?["event_id"] != id
        || !matches!(item["type"].as_str(), Some("transaction" | "event"))
        || item["length"] != body.len()
    {
        return Err(RedactionViolation);
    }
    Ok(())
}

fn breadcrumbs(row: &Value, prior: &BTreeMap<u64, &Value>) -> Vec<Value> {
    let mut crumbs = Vec::new();
    let mut next = row["cause_seq"].as_u64();
    while let Some(parent) = next.and_then(|s| prior.get(&s)) {
        crumbs.push(json!({"timestamp":seconds(&parent["ts_ms"]), "category":"flight",
            "message":parent["event_name"], "data":{"seq":parent["seq"],"span_id":parent["span_id"]}}));
        if crumbs.len() == 32 {
            break;
        }
        next = parent["cause_seq"].as_u64();
    }
    crumbs.reverse();
    crumbs
}

pub fn export(
    recording: &Recording,
    config: &Config,
    privacy: ExportPrivacy,
    list: &ScrubAllowlist,
) -> Result<(), ExportError> {
    let mut base = transport::endpoint(&config.dsn, true)?;
    let key = base.username().to_owned();
    transport::validate_key(&key)?;
    base.set_username("")
        .map_err(|_| ExportError::InvalidConfig)?;
    let (prefix, project) = base
        .path()
        .trim_end_matches('/')
        .rsplit_once('/')
        .ok_or(ExportError::InvalidConfig)?;
    if project.is_empty() || !project.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ExportError::InvalidConfig);
    }
    let path = format!("/api/{project}/envelope/");
    let prefix = prefix.to_owned();
    base.set_path(&prefix);
    let mut forbidden = config.recording_secrets.clone();
    forbidden.extend([config.dsn.clone(), key.clone()]);
    let auth = format!("Sentry sentry_version=7, sentry_key={key}");
    let mut delivery = Delivery::new(base, Some(auth), forbidden);
    let rows = transport::project(recording, privacy, list)?;
    let Some(first) = rows.first() else {
        return Ok(());
    };
    let flight = &first["flight_id"];
    let mut spans = Vec::new();
    let mut prior = BTreeMap::new();
    for row in &rows {
        let seq = row["seq"].as_u64().ok_or(ExportError::InvalidRecording)?;
        let timestamp = seconds(&row["ts_ms"]);
        let span = format!("{seq:016x}");
        spans.push(json!({"trace_id":flight,"span_id":span,"op":"flight.event",
            "description":row["event_name"],"start_timestamp":timestamp,"timestamp":timestamp,"data":row}));
        if recording.manifest.pinned
            && (matches!(row["severity"].as_str(), Some("error" | "fatal"))
                || matches!(row["event_name"].as_str(), Some("runtime.panic" | "panic")))
        {
            let event = json!({
                "event_id":id(flight,"event",&row["seq"]), "timestamp":timestamp,
                "level":row["severity"],"message":row["event_name"],"platform":"other",
                "contexts":{"trace":{"trace_id":flight,"span_id":span,"op":"flight.event"}},
                "breadcrumbs":{"values":breadcrumbs(row,&prior)}, "extra":row
            });
            queue(&mut delivery, &path, "event", transport::encode(&event)?)?;
        }
        prior.insert(seq, row);
    }
    let start = seconds(&first["ts_ms"]);
    let end = rows
        .iter()
        .map(|r| seconds(&r["ts_ms"]))
        .fold(start, f64::max);
    // Reserve space for the two framing lines and the final newline.
    for payload in transport::batches(&spans, 128, |items| {
        let event_id = id(
            flight,
            "transaction",
            items.first().map_or(&Value::Null, |s| &s["data"]["seq"]),
        );
        json!({"event_id":event_id, "type":"transaction", "transaction":"flight",
            "transaction_info":{"source":"custom"},"platform":"other",
            "start_timestamp":start,"timestamp":end,
            "contexts":{"trace":{"trace_id":flight,"span_id":&event_id[..16],"op":"flight"}},
            "extra":{"flight_id":flight,"flight.truncated_tail":first["flight.truncated_tail"],"pin_reasons":first["pin_reasons"]},
            "spans":items})
    })? {
        queue(&mut delivery, &path, "transaction", payload)?;
    }
    delivery.send()
}
