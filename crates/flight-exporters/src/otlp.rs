//! OpenTelemetry Protocol log and trace export over HTTP.

use crate::{
    ExportError, ExportPrivacy,
    transport::{self, Ack, Delivery},
};
use flight_recorder::{ScrubAllowlist, query::Recording};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr},
};

pub struct Config {
    pub endpoint: String,
    /// Complete authorization value, including its scheme, or no authentication.
    pub authorization: Option<String>,
    pub recording_secrets: Vec<String>,
}
masked_config!();

/// The signals that [`export_with_options`] sends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OtlpSignals {
    /// Logs to `/v1/logs`, then traces to `/v1/traces`.
    #[default]
    TracesAndLogs,
    /// Traces alone, for receivers that have no logs endpoint.
    TracesOnly,
}

/// Choices beyond [`Config`]. The default matches [`export`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub signals: OtlpSignals,
    /// OTLP resource attributes. Only the keys listed in the format
    /// specification are accepted, and every value is checked before the first
    /// connection.
    pub resource_attributes: BTreeMap<String, String>,
}

impl Options {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_signals(mut self, signals: OtlpSignals) -> Self {
        self.signals = signals;
        self
    }

    /// Set one resource attribute, replacing any earlier value for the key.
    #[must_use]
    pub fn with_resource_attribute(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.resource_attributes.insert(key.into(), value.into());
        self
    }

    /// Set several resource attributes on top of those already present.
    #[must_use]
    pub fn with_resource_attributes<K: Into<String>, V: Into<String>>(
        mut self,
        attributes: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        self.resource_attributes.extend(
            attributes
                .into_iter()
                .map(|(key, value)| (key.into(), value.into())),
        );
        self
    }
}

const RESOURCE_KEYS: [&str; 9] = [
    "herdr.issue_ref",
    "herdr.plan_id",
    "herdr.seat",
    "herdr.workspace_id",
    "langfuse.environment",
    "langfuse.session.id",
    "langfuse.tags",
    "service.name",
    "service.version",
];
const MAX_RESOURCE_VALUE_BYTES: usize = 1024;

/// Attributes are checked in sorted key order. For each one the key and the
/// shape of the value are judged before its content, so a value that breaks
/// both kinds of rule reports `InvalidConfig`.
fn validate(
    attributes: &BTreeMap<String, String>,
    forbidden: &[String],
) -> Result<(), ExportError> {
    for (key, value) in attributes {
        if !RESOURCE_KEYS.contains(&key.as_str())
            || value.is_empty()
            || value.len() > MAX_RESOURCE_VALUE_BYTES
            || value.bytes().any(|b| b.is_ascii_control())
        {
            return Err(ExportError::InvalidConfig);
        }
        if has_path_marker(value) || has_internal_ipv4(value) || has_internal_ipv6(value) {
            return Err(ExportError::RedactionViolation);
        }
        transport::scan(value, forbidden)?;
    }
    Ok(())
}

fn has_path_marker(value: &str) -> bool {
    let bytes = value.as_bytes();
    // A drive prefix is a lone letter before a colon, unlike `env:test`.
    value.contains(['/', '\\', '~'])
        || value.contains("..")
        || bytes.windows(2).enumerate().any(|(i, pair)| {
            pair[0].is_ascii_alphabetic()
                && pair[1] == b':'
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        })
}

fn internal_v4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

fn internal_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || ip.to_ipv4_mapped().is_some_and(internal_v4)
}

/// Find four dotted decimal numbers anywhere in the value. Zero padding is read
/// as decimal.
fn has_internal_ipv4(value: &str) -> bool {
    value
        .split(|c: char| c != '.' && !c.is_ascii_digit())
        .any(|run| {
            let octets: Vec<Option<u8>> = run
                .split('.')
                .map(|part| part.parse().ok().filter(|_| part.len() <= 3))
                .collect();
            octets.windows(4).any(|four| {
                matches!(four, &[Some(a), Some(b), Some(c), Some(d)]
                    if internal_v4(Ipv4Addr::new(a, b, c, d)))
            })
        })
}

/// An address may sit inside a longer value, so try every substring that neither
/// starts nor ends partway through a run of hexadecimal digits.
fn has_internal_ipv6(value: &str) -> bool {
    let bytes = value.as_bytes();
    let edge = |i: usize| bytes.get(i).is_none_or(|b| !b.is_ascii_hexdigit());
    (0..bytes.len())
        .filter(|&start| start == 0 || edge(start - 1))
        .any(|start| {
            // 45 bytes is the longest textual IPv6 address.
            (start + 2..=bytes.len().min(start + 45))
                .filter(|&end| edge(end))
                .any(|end| {
                    value
                        .get(start..end)
                        .and_then(|text| text.parse().ok())
                        .is_some_and(internal_v6)
                })
        })
}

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

/// Send logs and traces with no resource attributes.
pub fn export(
    recording: &Recording,
    config: &Config,
    privacy: ExportPrivacy,
    list: &ScrubAllowlist,
) -> Result<(), ExportError> {
    export_with_options(recording, config, &Options::default(), privacy, list)
}

/// Send the signals and resource attributes chosen in `options`.
pub fn export_with_options(
    recording: &Recording,
    config: &Config,
    options: &Options,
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
    // Before any batching, so a recording with no events is checked as well.
    validate(&options.resource_attributes, &forbidden)?;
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
        // W3C trace identifiers are lowercase. Bundle lookups compare the
        // recorded spelling exactly, so that travels as an attribute.
        let flight_id = row["flight_id"]
            .as_str()
            .ok_or(ExportError::InvalidRecording)?;
        let trace_id = flight_id.to_ascii_lowercase();
        let mut attributes = attributes(row);
        attributes.push(json!({"key":"flight.bundle_id","value":{"stringValue":flight_id}}));
        let time = nanos(start)?;
        logs.push(json!({
            "timeUnixNano":time, "severityNumber":severity(&row["severity"]),
            "severityText":row["severity"], "body":{"stringValue":row["event_name"]},
            "traceId":trace_id, "spanId":span_id, "attributes":attributes
        }));
        let mut span = json!({
            "traceId":trace_id, "spanId":span_id, "name":row["event_name"],
            "kind":1, "startTimeUnixNano":time, "endTimeUnixNano":nanos(end)?, "attributes":attributes
        });
        if let Some(parent) = row["cause_seq"].as_u64().filter(|id| seen.contains(id)) {
            span["parentSpanId"] = format!("{parent:016x}").into();
        }
        seen.insert(seq);
        spans.push(span);
    }
    let resource: Vec<Value> = options
        .resource_attributes
        .iter()
        .map(|(key, value)| json!({"key":key,"value":{"stringValue":value}}))
        .collect();
    // Left out when empty, which keeps the shape receivers already accept.
    let with_resource = |mut entry: Value| {
        if !resource.is_empty() {
            entry["resource"] = json!({"attributes":resource});
        }
        entry
    };
    if options.signals == OtlpSignals::TracesAndLogs {
        for body in transport::batches(&logs, 0, |items| {
            json!({"resourceLogs":[with_resource(json!({
                "scopeLogs":[{"scope":{"name":"flight-recorder"},"logRecords":items}]
            }))]})
        })? {
            delivery.queue("/v1/logs", Ack::Logs, body)?;
        }
    }
    for body in transport::batches(&spans, 0, |items| {
        json!({"resourceSpans":[with_resource(json!({
            "scopeSpans":[{"scope":{"name":"flight-recorder"},"spans":items}]
        }))]})
    })? {
        delivery.queue("/v1/traces", Ack::Traces, body)?;
    }
    delivery.send()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ExportError::{InvalidConfig, InvalidRecording, RedactionViolation};
    use flight_recorder::{
        Event, FlightConfig, FlightMode, FlightRedactor, FlightWriter, Manifest,
    };
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
    };

    fn recording() -> Recording {
        let temp = tempfile::tempdir().unwrap();
        let writer = FlightWriter::open(temp.path(), FlightConfig::default());
        let dir = writer.path().unwrap();
        writer
            .enqueue(FlightRedactor::event(Event::new("start"), FlightMode::Full))
            .unwrap();
        writer.finish(0).unwrap();
        Recording::open(dir.to_path_buf(), Manifest::read(dir).unwrap()).unwrap()
    }

    fn config(addr: SocketAddr) -> Config {
        Config {
            endpoint: format!("http://{addr}"),
            authorization: Some(format!("Bearer {}", "o".repeat(32))),
            recording_secrets: vec![["opaque", "recording", "literal"].join("-")],
        }
    }

    /// Fail on any pending connection, including a silent one, except a probe.
    #[track_caller]
    fn assert_no_connection(listener: &TcpListener) {
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let mut first = String::new();
                    let _ = BufReader::new(stream).read_line(&mut first);
                    assert!(first.starts_with("GET "), "connection accepted: {first:?}");
                }
                Err(error) => {
                    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
                    return;
                }
            }
        }
    }

    /// Run one export against a loopback receiver and return what it was sent.
    fn sent(
        run: impl FnOnce(&Config) -> Result<(), ExportError>,
    ) -> (Result<(), ExportError>, Vec<(String, String)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(&stream);
                let mut first = String::new();
                if reader.read_line(&mut first).unwrap() == 0 {
                    break;
                }
                // Some development hosts probe every new loopback listener
                // with a `GET`, which the exporter never sends.
                if first.starts_with("GET ") {
                    continue;
                }
                let mut len = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("content-length: ") {
                        len = value.trim_end().parse().unwrap();
                    }
                }
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let path = first.split(' ').nth(1).unwrap().to_owned();
                requests.push((path, String::from_utf8(body).unwrap()));
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .unwrap();
            }
            requests
        });
        let result = run(&config(addr));
        drop(TcpStream::connect(addr).unwrap());
        (result, server.join().unwrap())
    }

    fn send(recording: &Recording, options: &Options) -> Vec<(String, String)> {
        let (result, requests) = sent(|config| {
            export_with_options(
                recording,
                config,
                options,
                ExportPrivacy::default(),
                &ScrubAllowlist::core(),
            )
        });
        result.unwrap();
        requests
    }

    fn records(body: &str) -> Value {
        let body: Value = serde_json::from_str(body).unwrap();
        body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .or_else(|| body["resourceSpans"][0]["scopeSpans"][0]["spans"].as_array())
            .unwrap()
            .clone()
            .into()
    }

    fn check(key: &str, value: &str) -> Result<(), ExportError> {
        let forbidden = [["opaque", "recording", "literal"].join("-")];
        validate(
            &Options::new()
                .with_resource_attribute(key, value)
                .resource_attributes,
            &forbidden,
        )
    }

    fn v4(octets: [u8; 4]) -> String {
        octets.map(|o| o.to_string()).join(".")
    }

    #[test]
    fn default_options_keep_the_existing_signals_and_payload_shape() {
        assert_eq!(Options::new(), Options::default());
        assert_eq!(Options::new().signals, OtlpSignals::TracesAndLogs);
        assert!(Options::new().resource_attributes.is_empty());
        let recording = recording();
        let (result, plain) = sent(|config| {
            export(
                &recording,
                config,
                ExportPrivacy::default(),
                &ScrubAllowlist::core(),
            )
        });
        result.unwrap();
        assert_eq!(plain, send(&recording, &Options::default()));
        let paths: Vec<_> = plain.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(paths, ["/v1/logs", "/v1/traces"]);
        for (_, body) in &plain {
            assert!(!body.contains(r#""resource":"#));
        }
    }

    #[test]
    fn traces_only_queues_only_traces() {
        let requests = send(
            &recording(),
            &Options::new().with_signals(OtlpSignals::TracesOnly),
        );
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].0, "/v1/traces");
    }

    #[test]
    fn trace_ids_are_lowercase_and_the_bundle_id_keeps_its_case() {
        let mut recording = recording();
        let original = "0123456789ABCDEF".repeat(2);
        recording.manifest.flight_id = original.clone();
        let requests = send(&recording, &Options::default());
        assert_eq!(requests.len(), 2);
        for (_, body) in requests {
            let record = &records(&body)[0];
            assert_eq!(record["traceId"], original.to_ascii_lowercase());
            assert!(
                record["attributes"]
                    .as_array()
                    .unwrap()
                    .contains(&json!({"key":"flight.bundle_id","value":{"stringValue":original}}))
            );
        }
    }

    #[test]
    fn an_all_zero_flight_id_is_an_invalid_recording() {
        let mut recording = recording();
        recording.manifest.flight_id = "0".repeat(32);
        let (result, requests) = sent(|config| {
            export(
                &recording,
                config,
                ExportPrivacy::default(),
                &ScrubAllowlist::core(),
            )
        });
        assert_eq!(result, Err(InvalidRecording));
        assert!(requests.is_empty());
    }

    #[test]
    fn allowlisted_attributes_are_sorted_on_both_signals() {
        let keys = [
            "service.version",
            "service.name",
            "langfuse.tags",
            "langfuse.session.id",
            "langfuse.environment",
            "herdr.workspace_id",
            "herdr.seat",
            "herdr.plan_id",
            "herdr.issue_ref",
        ];
        let options = Options::new().with_resource_attributes(keys.map(|key| (key, "value")));
        let mut sorted = keys;
        sorted.sort_unstable();
        let expected: Value = sorted
            .map(|key| json!({"key":key,"value":{"stringValue":"value"}}))
            .to_vec()
            .into();
        let requests = send(&recording(), &options);
        assert_eq!(requests.len(), 2);
        for ((_, body), envelope) in requests.iter().zip(["resourceLogs", "resourceSpans"]) {
            let body: Value = serde_json::from_str(body).unwrap();
            assert_eq!(body[envelope][0]["resource"]["attributes"], expected);
        }
    }

    #[test]
    fn values_hold_between_one_and_1024_bytes() {
        assert_eq!(check("herdr.seat", ""), Err(InvalidConfig));
        assert_eq!(check("herdr.seat", "x"), Ok(()));
        assert_eq!(check("herdr.seat", &"x".repeat(1024)), Ok(()));
        assert_eq!(check("herdr.seat", &"x".repeat(1025)), Err(InvalidConfig));
        // The limit counts bytes, not characters.
        assert_eq!(check("herdr.seat", &"é".repeat(512)), Ok(()));
        assert_eq!(check("herdr.seat", &"é".repeat(513)), Err(InvalidConfig));
        let longest = "x".repeat(1024);
        let options = Options::new().with_resource_attribute("herdr.seat", &longest);
        assert!(send(&recording(), &options)[1].1.contains(&longest));
    }

    #[test]
    fn unknown_keys_and_control_characters_are_invalid_config() {
        for key in ["", "service", "Service.Name", "herdr.pane", "flight.seq"] {
            assert_eq!(check(key, "value"), Err(InvalidConfig), "{key}");
        }
        for control in ['\0', '\t', '\n', '\r', '\u{1b}', '\u{7f}'] {
            let value = format!("a{control}b");
            assert_eq!(check("herdr.seat", &value), Err(InvalidConfig));
        }
    }

    #[test]
    fn paths_are_redaction_violations() {
        for value in [
            ["", "tmp"].join("/"),
            ["owner", "repo#1"].join("/"),
            ["a", "b"].join("\\"),
            ".".repeat(2),
            format!("x{}y", ".".repeat(2)),
            ["D", ""].join(":"),
            ["c", "temp"].join(":"),
            format!("dir={}", ["C", "temp"].join(":")),
            ["~", "notes"].concat(),
        ] {
            assert_eq!(
                check("herdr.seat", &value),
                Err(RedactionViolation),
                "{value}"
            );
        }
    }

    #[test]
    fn internal_addresses_are_redaction_violations_anywhere_in_a_value() {
        let mut addresses: Vec<String> = [
            [10, 0, 0, 0],
            [10, 255, 255, 255],
            [172, 16, 0, 1],
            [172, 31, 255, 254],
            [192, 168, 0, 1],
            [127, 0, 0, 1],
            [127, 255, 0, 9],
            [169, 254, 0, 1],
        ]
        .into_iter()
        .map(v4)
        .collect();
        addresses.extend(
            [
                vec!["", "", "1"],
                vec!["0", "0", "0", "0", "0", "0", "0", "1"],
                vec!["fc00", "", ""],
                vec!["FD12", "3456", "", "1"],
                vec!["fe80", "", "1"],
                vec!["febf", "", "1"],
            ]
            .map(|groups| groups.join(":")),
        );
        for mapped in [[10, 0, 0, 1], [127, 0, 0, 1], [169, 254, 1, 1]] {
            addresses.push(["", "", "ffff", &v4(mapped)].join(":"));
        }
        addresses.push(["", "", "ffff", "c0a8", "1"].join(":"));
        // A zero-padded spelling is still the same private address.
        addresses.push(["010", "000", "000", "001"].join("."));
        for address in addresses {
            for value in [
                address.clone(),
                format!("{address}."),
                format!("peer {address} up"),
                format!("peer={address},fleet"),
                format!("node:{address}"),
                format!("[{address}]:4318"),
                format!("{address}%eth0"),
            ] {
                assert_eq!(
                    check("herdr.seat", &value),
                    Err(RedactionViolation),
                    "{value}"
                );
            }
        }
        let with_port = format!("{}:4318", v4([10, 1, 2, 3]));
        assert_eq!(check("herdr.seat", &with_port), Err(RedactionViolation));
    }

    #[test]
    fn credentials_are_redaction_violations() {
        for value in [
            format!("sk-{}", "a".repeat(32)),
            format!("ghp_{}", "b".repeat(36)),
            format!("Bearer {}", "c".repeat(32)),
            format!("tag,{}", ["opaque", "recording", "literal"].join("-")),
        ] {
            assert_eq!(check("langfuse.tags", &value), Err(RedactionViolation));
        }
    }

    #[test]
    fn ordinary_values_are_accepted() {
        for value in [
            "0.2.0",
            "1.98.1",
            "flight-recorder#12",
            "fleet,telemetry",
            "env:personal",
            "Builder seat 1 (wave 2)",
            "2026-12-22T10:20:30Z",
            "std::fmt",
            "8.8.8.8",
            "172.15.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "2001:db8::1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
            "aa:bb:cc:dd:ee:ff",
        ] {
            assert_eq!(check("langfuse.tags", value), Ok(()), "{value}");
        }
    }

    #[test]
    fn shape_rules_come_first_and_keys_are_checked_in_sorted_order() {
        let path = ["", "tmp"].join("/");
        // Unknown key, bad shape and private content in one attribute.
        assert_eq!(check("herdr.pane", &path), Err(InvalidConfig));
        assert_eq!(
            check("herdr.seat", &format!("{path}\n")),
            Err(InvalidConfig)
        );
        assert_eq!(check("herdr.seat", &path.repeat(300)), Err(InvalidConfig));
        // Across attributes the first key in sorted order decides.
        for (first, second, expected) in [
            (path.as_str(), "", RedactionViolation),
            ("", path.as_str(), InvalidConfig),
        ] {
            let options = Options::new()
                .with_resource_attribute("service.name", second)
                .with_resource_attribute("herdr.seat", first);
            assert_eq!(validate(&options.resource_attributes, &[]), Err(expected));
        }
    }

    #[test]
    fn bad_attributes_fail_without_events_and_before_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let config = config(listener.local_addr().unwrap());
        let mut recording = recording();
        recording.events.clear();
        for (value, expected) in [
            (String::new(), InvalidConfig),
            (["", "tmp"].join("/"), RedactionViolation),
            (v4([10, 0, 0, 1]), RedactionViolation),
            ("o".repeat(32), RedactionViolation),
        ] {
            let options = Options::new().with_resource_attribute("herdr.seat", value);
            let result = export_with_options(
                &recording,
                &config,
                &options,
                ExportPrivacy::default(),
                &ScrubAllowlist::core(),
            );
            assert_eq!(result, Err(expected));
            assert_no_connection(&listener);
        }
    }
}
