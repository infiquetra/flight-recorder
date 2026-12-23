#![cfg(all(
    feature = "export-otlp",
    feature = "export-sentry",
    feature = "export-posthog"
))]

use flight_exporters::{ExportError, ExportPrivacy, otlp, posthog, sentry};
use flight_recorder::{
    Event, FlightConfig, FlightMode, FlightRedactor, FlightWriter, Manifest, PinReason,
    ScrubAllowlist, query::Recording, redact, scrub,
};
use proptest::prelude::*;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

struct Captured {
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

/// Some development hosts send `GET /` to every new loopback listener. The
/// exporters only send `POST`, so such a request is never theirs.
fn is_port_probe(first_line: &str) -> bool {
    first_line.starts_with("GET ")
}

/// Status line, content type and body of one canned response.
type Reply = (&'static str, &'static str, String);

fn serve(listener: TcpListener, reply: impl Fn(&Captured) -> Reply) -> Vec<Captured> {
    let mut requests = Vec::new();
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        let mut first = String::new();
        if reader.read_line(&mut first).unwrap() == 0 {
            break;
        }
        if is_port_probe(&first) {
            continue;
        }
        let path = first
            .strip_prefix("POST ")
            .unwrap()
            .strip_suffix(" HTTP/1.1\r\n")
            .unwrap()
            .to_owned();
        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.trim_end().split_once(": ").unwrap();
            assert!(
                headers
                    .insert(name.to_lowercase(), value.to_owned())
                    .is_none()
            );
        }
        let len: usize = headers["content-length"].parse().unwrap();
        assert!(len <= redact::MAX_EMBEDDED_JSON_BYTES);
        let mut bytes = vec![0; len];
        reader.read_exact(&mut bytes).unwrap();
        let request = Captured {
            path,
            headers,
            body: String::from_utf8(bytes).unwrap(),
        };
        let (status, content_type, response) = reply(&request);
        requests.push(request);
        write!(stream,"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",response.len()).unwrap();
    }
    requests
}

fn success(request: &Captured) -> Value {
    match request.path.as_str() {
        "/batch/" => json!({"status":1}),
        "/prefix/api/42/envelope/" => {
            let header: Value = serde_json::from_str(request.body.lines().next().unwrap()).unwrap();
            json!({"id":header["event_id"]})
        }
        _ => json!({}),
    }
}

fn json_reply(body: Value) -> Reply {
    ("200 OK", "application/json", body.to_string())
}

fn capture<T>(
    reply: fn(&Captured) -> Value,
    run: impl FnOnce(SocketAddr) -> T,
) -> (T, Vec<Captured>) {
    capture_replies(move |request| json_reply(reply(request)), run)
}

fn capture_replies<T>(
    reply: impl Fn(&Captured) -> Reply + Send + 'static,
    run: impl FnOnce(SocketAddr) -> T,
) -> (T, Vec<Captured>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || serve(listener, reply));
    let result = run(addr);
    // Wake the blocking listener after the synchronous export, including on errors.
    drop(TcpStream::connect(addr).unwrap());
    (result, server.join().unwrap())
}

fn secrets(suffix: &str) -> Vec<String> {
    let private_key = [
        "-----BEGIN ",
        "PRIVATE KEY-----\n",
        suffix,
        "\n-----END ",
        "PRIVATE KEY-----",
    ]
    .concat();
    vec![
        format!("sk-{suffix}"),
        format!("ghp_{suffix}"),
        format!("{}{}", ["AK", "IA"].concat(), "A".repeat(16)),
        format!("Bearer {suffix}"),
        format!("eyJ{suffix}.{suffix}.{suffix}"),
        private_key,
        format!("code{suffix}"),
        format!("state{suffix}"),
        suffix.to_owned(),
    ]
}

fn recording(seeds: &[String]) -> Recording {
    let temp = tempfile::tempdir().unwrap();
    let writer = FlightWriter::open(temp.path(), FlightConfig::default());
    let dir = writer.path().unwrap();
    let mut event = Event::new("start");
    event.attrs = json!({"count":4,"note":"visible λ","samples":&seeds[..6],
        "callback":format!("https://example.invalid/?code={}&state={}",seeds[6],seeds[7])});
    event.request_id = Some("same-correlation".into());
    event.span_id = Some(52);
    let blob = FlightRedactor::blob("attachment-only");
    writer
        .enqueue(FlightRedactor::event(event, FlightMode::Full).with_blob(blob))
        .unwrap();
    writer
        .enqueue(FlightRedactor::masked_input(
            redact::MaskedInputRecord::new(13),
            FlightMode::Full,
        ))
        .unwrap();
    let mut panic = Event::trigger(PinReason::Panic);
    panic.request_id = Some("same-correlation".into());
    panic.span_id = Some(52);
    panic.cause_seq = Some(1);
    writer
        .enqueue(FlightRedactor::event(panic, FlightMode::Full))
        .unwrap();
    writer.finish(0).unwrap();
    let file = dir.join("events.jsonl");
    fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap()
        .write_all(b"{\"partial\":")
        .unwrap();
    let mut recording = Recording::open(dir.to_path_buf(), Manifest::read(dir).unwrap()).unwrap();
    assert!(recording.truncated_tail && recording.manifest.pinned);
    assert_eq!(recording.events.len(), 3);
    // A persisted row from an older producer must still pass through redaction.
    recording.events[0].attrs["older"] = json!({"text":seeds[0], "password":seeds[8]});
    recording.events[0].attrs["fractions"] =
        json!((1..=100).map(|i| 1.0 / f64::from(i)).collect::<Vec<_>>());
    recording.events[0].attrs["local_path"] = json!(dir);
    assert!(recording.events[0].attrs.to_string().contains(&seeds[0]));
    fs::write(file, "broken\n{}\n").unwrap();
    assert!(Recording::open(dir.to_path_buf(), Manifest::read(dir).unwrap()).is_err());
    recording
}

fn configs(addr: SocketAddr, seeds: &[String]) -> (otlp::Config, sentry::Config, posthog::Config) {
    let endpoint = format!("http://{addr}");
    (
        otlp::Config {
            endpoint: endpoint.clone(),
            authorization: Some(format!("Bearer {}", "o".repeat(32))),
            recording_secrets: seeds.to_vec(),
        },
        sentry::Config {
            dsn: format!("http://{}@{addr}/prefix/42", "b".repeat(32)),
            recording_secrets: seeds.to_vec(),
        },
        posthog::Config {
            endpoint,
            api_key: format!("phc_{}", "p".repeat(32)),
            recording_secrets: seeds.to_vec(),
        },
    )
}

fn clean(text: &str, seeds: &[String]) {
    assert!(redact::scan_for_secrets(text).is_empty());
    assert!(redact::scan_literals(text, seeds).is_empty());
}

fn valid_id(id: &Value, width: usize) {
    let id = id.as_str().unwrap();
    assert_eq!(id.len(), width);
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()) && id.bytes().any(|b| b != b'0'));
}

fn attributes(record: &Value) -> BTreeMap<&str, &Value> {
    record["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["key"].as_str().unwrap(), &v["value"]))
        .collect()
}

fn check_otlp(logs: &Value, spans: &Value, flight: &str, request_id: &Value) {
    let logs = logs["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        .as_array()
        .unwrap();
    let spans = spans["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!((logs.len(), spans.len()), (3, 3));
    for (i, (log, span)) in logs.iter().zip(spans).enumerate() {
        assert_eq!(log["traceId"], flight);
        valid_id(&log["traceId"], 32);
        valid_id(&log["spanId"], 16);
        assert_eq!(log["traceId"], span["traceId"]);
        assert_eq!(log["spanId"], span["spanId"]);
        assert!(log["severityNumber"].is_u64() && span["kind"].is_u64());
        assert_eq!(log["timeUnixNano"], span["startTimeUnixNano"]);
        assert!(
            span["endTimeUnixNano"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .is_ok()
        );
        let attrs = attributes(log);
        assert_eq!(attrs, attributes(span));
        assert_eq!(attrs["flight.seq"]["intValue"], (i + 1).to_string());
        assert_eq!(attrs["flight.truncated_tail"]["boolValue"], true);
        assert_eq!(attrs["flight.pin_reasons"]["stringValue"], r#"["panic"]"#);
        if i != 1 {
            assert_eq!(&attrs["flight.request_id"]["stringValue"], request_id);
            assert_eq!(attrs["flight.span_id"]["intValue"], "52");
        }
    }
    assert_ne!(spans[0]["spanId"], spans[2]["spanId"]);
    assert_eq!(spans[2]["parentSpanId"], spans[0]["spanId"]);
    assert_eq!(attributes(&logs[2])["flight.cause_seq"]["intValue"], "1");
    assert_eq!(logs[2]["severityText"], "error");
    assert_eq!(logs[2]["severityNumber"], 17);
    assert_eq!(logs[1]["body"]["stringValue"], "masked_char");
}

fn check_row(row: &Value, flight: &str, hash: &Value) {
    assert_eq!(row["flight_id"], flight);
    assert_eq!(row["seq"], 3);
    assert_eq!(row["cause_seq"], 1);
    assert_eq!(row["span_id"], 52);
    assert_eq!(&row["request_id"], hash);
    assert_eq!(row["severity"], "error");
    assert_eq!(row["pin_reasons"], json!(["panic"]));
    assert_eq!(row["flight.truncated_tail"], true);
}

fn check_wire(suffix: &str, privacy: ExportPrivacy) {
    let seeds = secrets(suffix);
    let bundle = recording(&seeds);
    let list = ScrubAllowlist::core();
    let hash = &scrub::scrub_event(&bundle.events[0], &list)["request_id"];
    valid_id(hash, 64);
    let flight = &bundle.manifest.flight_id;
    let mut forbidden = seeds.clone();
    forbidden.extend([
        "same-correlation".into(),
        "attachment-only".into(),
        bundle.dir.to_string_lossy().into_owned(),
        "o".repeat(32),
        "b".repeat(32),
        format!("phc_{}", "p".repeat(32)),
    ]);
    let (result, requests) = capture(success, |addr| {
        let (o, s, p) = configs(addr, &seeds);
        clean(&format!("{o:?} {o} {s:?} {s} {p:?} {p}"), &forbidden);
        assert!(!format!("{s:?} {s}").contains(&s.dsn));
        otlp::export(&bundle, &o, privacy, &list)?;
        sentry::export(&bundle, &s, privacy, &list)?;
        posthog::export(&bundle, &p, privacy, &list)
    });
    result.unwrap();
    assert_eq!(requests.len(), 5);
    let mut logs = Value::Null;
    let mut traces = Value::Null;
    let mut envelopes = BTreeMap::new();
    for mut request in requests {
        let path = request.path.as_str();
        clean(path, &forbidden);
        let content_type = request.headers["content-type"].clone();
        if path.starts_with("/v1/") {
            assert_eq!(
                request.headers.remove("authorization").unwrap(),
                format!("Bearer {}", "o".repeat(32))
            );
        } else if path == "/prefix/api/42/envelope/" {
            assert_eq!(
                request.headers.remove("x-sentry-auth").unwrap(),
                format!("Sentry sentry_version=7, sentry_key={}", "b".repeat(32))
            );
        }
        clean(
            &serde_json::to_string(&request.headers).unwrap(),
            &forbidden,
        );
        assert_eq!(request.headers.len(), 4);
        assert!(!request.body.contains("same-correlation"));
        if path != "/batch/" {
            clean(&request.body, &forbidden);
        }
        if path != "/prefix/api/42/envelope/" {
            assert_eq!(content_type, "application/json");
        }
        match path {
            "/v1/logs" => logs = serde_json::from_str(&request.body).unwrap(),
            "/v1/traces" => traces = serde_json::from_str(&request.body).unwrap(),
            "/prefix/api/42/envelope/" => {
                assert_eq!(content_type, "application/x-sentry-envelope");
                assert!(request.body.ends_with('\n'));
                let lines: Vec<_> = request.body.lines().collect();
                assert_eq!(lines.len(), 3);
                let decoded: Vec<Value> = lines
                    .iter()
                    .map(|line| {
                        clean(line, &forbidden);
                        serde_json::from_str(line).unwrap()
                    })
                    .collect();
                valid_id(&decoded[0]["event_id"], 32);
                assert_eq!(decoded[0]["event_id"], decoded[2]["event_id"]);
                assert_eq!(decoded[1]["length"], lines[2].len());
                assert!(
                    envelopes
                        .insert(
                            decoded[1]["type"].as_str().unwrap().to_owned(),
                            decoded[2].clone()
                        )
                        .is_none()
                );
            }
            "/batch/" => {
                let mut wire: Value = serde_json::from_str(&request.body).unwrap();
                assert_eq!(wire.to_string(), request.body);
                assert_eq!(wire.as_object().unwrap().len(), 2);
                assert_eq!(wire["api_key"], format!("phc_{}", "p".repeat(32)));
                clean(&wire["batch"].to_string(), &forbidden);
                wire["api_key"] = redact::REDACTED.into();
                clean(&wire.to_string(), &forbidden);
                let batch = wire["batch"].as_array().unwrap();
                assert_eq!(batch.len(), 3);
                assert_eq!(batch[0]["event"], "start");
                assert_eq!(batch[1]["event"], "masked_char");
                assert_eq!(batch[1]["properties"]["attrs"]["len_after"], 13);
                for event in batch {
                    assert_eq!(event["properties"]["distinct_id"], *flight);
                }
                check_row(&batch[2]["properties"], flight, hash);
            }
            _ => panic!("unrecognized route"),
        }
    }
    check_otlp(&logs, &traces, flight, hash);
    let transaction = &envelopes["transaction"];
    let event = &envelopes["event"];
    assert_eq!(transaction["type"], "transaction");
    assert_ne!(event["event_id"], transaction["event_id"]);
    assert_eq!(transaction["spans"].as_array().unwrap().len(), 3);
    assert_eq!(transaction["contexts"]["trace"]["trace_id"], *flight);
    assert_eq!(event["breadcrumbs"]["values"][0]["data"]["seq"], 1);
    check_row(&event["extra"], flight, hash);
    check_row(&transaction["spans"][2]["data"], flight, hash);
    for data in [logs, traces, transaction.clone()] {
        assert_eq!(
            data.to_string().contains("visible λ"),
            privacy == ExportPrivacy::RedactedFull
        );
    }
}

#[test]
fn crash_recording_survives_all_three_protocols_in_both_privacy_modes() {
    assert_eq!(ExportPrivacy::default(), ExportPrivacy::Structural);
    for privacy in [ExportPrivacy::Structural, ExportPrivacy::RedactedFull] {
        check_wire(&"a".repeat(35), privacy);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 8, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn generated_credentials_stay_out_of_telemetry(suffix in "[a-zA-Z0-9]{32,48}",full in any::<bool>()) {
        check_wire(&suffix, if full {ExportPrivacy::RedactedFull} else {ExportPrivacy::Structural});
    }
}

#[test]
fn misplaced_credentials_and_oversized_items_never_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let seeds = secrets(&"j".repeat(36));
    let mut bundle = recording(&seeds);
    let (o, s, p) = configs(listener.local_addr().unwrap(), &seeds);
    let list = ScrubAllowlist::core();
    let full = ExportPrivacy::RedactedFull;
    for (index, literal) in [
        "o".repeat(32),
        "b".repeat(32),
        p.api_key.clone(),
        seeds[8].clone(),
        "x".repeat(redact::MAX_EMBEDDED_JSON_BYTES + 1),
    ]
    .into_iter()
    .enumerate()
    {
        bundle.events[2].attrs["unexpected"] = literal.into();
        let result = match index {
            0 => otlp::export(&bundle, &o, full, &list),
            1 => sentry::export(&bundle, &s, full, &list),
            _ => posthog::export(&bundle, &p, full, &list),
        };
        assert_eq!(result, Err(ExportError::RedactionViolation));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn partial_rejection_and_invalid_acknowledgements_are_errors() {
    let seeds = secrets(&"z".repeat(35));
    let bundle = recording(&seeds);
    let list = ScrubAllowlist::core();
    let (result, requests) = capture(
        |_| json!({"partialSuccess":{"rejectedLogRecords":"1"}}),
        |addr| {
            let mut config = configs(addr, &seeds).0;
            config.authorization = None;
            otlp::export(&bundle, &config, ExportPrivacy::default(), &list)
        },
    );
    assert_eq!(result, Err(ExportError::PartialRejection));
    assert_eq!(requests.len(), 1);
    assert!(!requests[0].headers.contains_key("authorization"));
    let (_, requests) = capture(
        |_| json!({"error":"rejected"}),
        |addr| {
            let (o, s, p) = configs(addr, &seeds);
            for result in [
                otlp::export(&bundle, &o, ExportPrivacy::default(), &list),
                sentry::export(&bundle, &s, ExportPrivacy::default(), &list),
                posthog::export(&bundle, &p, ExportPrivacy::default(), &list),
            ] {
                assert_eq!(result, Err(ExportError::Rejected));
            }
        },
    );
    assert_eq!(requests.len(), 3);
    for error in [
        ExportError::InvalidConfig,
        ExportError::InvalidRecording,
        ExportError::RedactionViolation,
        ExportError::Transport,
        ExportError::Rejected,
        ExportError::PartialRejection,
    ] {
        let text = format!("{error:?} {error}");
        assert!(text.contains(redact::REDACTED));
        clean(&text, &seeds);
        assert!(std::error::Error::source(&error).is_none());
    }
}

fn records(body: &Value) -> &[Value] {
    body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        .as_array()
        .or_else(|| body["resourceSpans"][0]["scopeSpans"][0]["spans"].as_array())
        .unwrap()
}

/// A listener that counts connections without serving them.
fn silent_listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(addr.port() > 0);
    (listener, addr)
}

/// Fail on any pending connection, including a silent one, except a port probe.
#[track_caller]
fn assert_no_connection(listener: &TcpListener) {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut first = String::new();
                let _ = BufReader::new(stream).read_line(&mut first);
                assert!(is_port_probe(&first), "connection accepted: {first:?}");
            }
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
                return;
            }
        }
    }
}

#[test]
fn otlp_lowercases_32_hex_flight_id_into_w3c_trace_id_and_rejects_all_zeros() {
    let seeds = secrets(&"t".repeat(35));
    let mut bundle = recording(&seeds);
    let list = ScrubAllowlist::core();
    let original = "0123456789ABCDEF".repeat(2);
    let lowercase = original.to_ascii_lowercase();
    bundle.manifest.flight_id = original.clone();
    for privacy in [ExportPrivacy::Structural, ExportPrivacy::RedactedFull] {
        let (result, requests) = capture(success, |addr| {
            otlp::export(&bundle, &configs(addr, &seeds).0, privacy, &list)
        });
        result.unwrap();
        assert_eq!(requests.len(), 2);
        let mut span_ids = Vec::new();
        for request in &requests {
            let body: Value = serde_json::from_str(&request.body).unwrap();
            let records = records(&body);
            assert_eq!(records.len(), 3);
            for record in records {
                assert_eq!(record["traceId"], lowercase);
                let attrs = attributes(record);
                assert_eq!(attrs["flight.bundle_id"]["stringValue"], original);
                assert_eq!(attrs["flight.flight_id"]["stringValue"], original);
            }
            span_ids.push(
                records
                    .iter()
                    .map(|record| record["spanId"].clone())
                    .collect::<Vec<_>>(),
            );
        }
        assert_eq!(span_ids[0], span_ids[1]);
    }

    bundle.manifest.flight_id = "0".repeat(32);
    let (listener, addr) = silent_listener();
    for privacy in [ExportPrivacy::Structural, ExportPrivacy::RedactedFull] {
        assert_eq!(
            otlp::export(&bundle, &configs(addr, &seeds).0, privacy, &list),
            Err(ExportError::InvalidRecording)
        );
        assert_no_connection(&listener);
    }
}

const TRACES_PATH: &str = "/api/public/otel/v1/traces";

/// The nine allowlisted resource keys in sorted order, with ordinary values.
fn resource() -> [(&'static str, &'static str); 9] {
    [
        ("herdr.issue_ref", "flight-recorder#12"),
        ("herdr.plan_id", "router-telemetry"),
        ("herdr.seat", "builder-1"),
        ("herdr.workspace_id", "ws-401"),
        ("langfuse.environment", "personal"),
        ("langfuse.session.id", "session-401"),
        ("langfuse.tags", "fleet,telemetry"),
        ("service.name", "flight-recorder"),
        ("service.version", "0.2.0"),
    ]
}

fn traces_only() -> otlp::Options {
    otlp::Options::new()
        .with_signals(otlp::OtlpSignals::TracesOnly)
        .with_resource_attributes(resource())
}

/// The response shape captured from a Langfuse 4.35.0 host with an empty
/// envelope: JSON on the traces path and no logs endpoint.
fn langfuse(request: &Captured) -> Reply {
    if request.path == TRACES_PATH {
        json_reply(json!({}))
    } else {
        (
            "404 Not Found",
            "text/html; charset=utf-8",
            "<!DOCTYPE html><html><body>404</body></html>".into(),
        )
    }
}

fn langfuse_config(addr: SocketAddr, seeds: &[String]) -> otlp::Config {
    let mut config = configs(addr, seeds).0;
    config.endpoint.push_str("/api/public/otel");
    config
}

#[test]
fn otlp_traces_only_skips_logs_and_attaches_allowlisted_resource_attributes() {
    let seeds = secrets(&"q".repeat(35));
    let mut bundle = recording(&seeds);
    let original = "ABCDEF0123456789".repeat(2);
    bundle.manifest.flight_id = original.clone();
    let list = ScrubAllowlist::core();
    let expected: Vec<Value> = resource()
        .iter()
        .map(|(key, value)| json!({"key":key,"value":{"stringValue":value}}))
        .collect();
    // Insertion order must not reach the wire.
    let mut reversed = resource();
    reversed.reverse();
    let options = otlp::Options::new()
        .with_signals(otlp::OtlpSignals::TracesOnly)
        .with_resource_attributes(reversed);
    for privacy in [ExportPrivacy::Structural, ExportPrivacy::RedactedFull] {
        let (result, requests) = capture_replies(langfuse, |addr| {
            let config = langfuse_config(addr, &seeds);
            otlp::export_with_options(&bundle, &config, &options, privacy, &list)
        });
        result.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, TRACES_PATH);
        let body: Value = serde_json::from_str(&requests[0].body).unwrap();
        assert_eq!(body.as_object().unwrap().len(), 1);
        assert_eq!(body["resourceSpans"].as_array().unwrap().len(), 1);
        assert_eq!(
            body["resourceSpans"][0]["resource"],
            json!({"attributes":expected})
        );
        let spans = records(&body);
        assert_eq!(spans.len(), 3);
        for span in spans {
            assert_eq!(span["traceId"], original.to_ascii_lowercase());
            assert_eq!(
                attributes(span)["flight.bundle_id"]["stringValue"],
                original
            );
        }
    }

    // The default signals need a logs endpoint, which this receiver lacks.
    let (result, requests) = capture_replies(langfuse, |addr| {
        let config = langfuse_config(addr, &seeds);
        otlp::export(&bundle, &config, ExportPrivacy::default(), &list)
    });
    // A non-success status is reported by the HTTP client as a transport error.
    assert_eq!(result, Err(ExportError::Transport));
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/api/public/otel/v1/logs");

    for (reply, expected) in [
        (r#"{"partialSuccess":{"rejectedSpans":0}}"#, Ok(())),
        (
            r#"{"partialSuccess":{"rejectedSpans":1}}"#,
            Err(ExportError::PartialRejection),
        ),
        (
            r#"{"partialSuccess":{"rejectedSpans":"1"}}"#,
            Err(ExportError::PartialRejection),
        ),
        (r#"{"partialSuccess":"#, Err(ExportError::Rejected)),
        (r#"{"unexpected":true}"#, Err(ExportError::Rejected)),
        (
            r#"{"partialSuccess":{},"unexpected":true}"#,
            Err(ExportError::Rejected),
        ),
        (
            r#"{"partialSuccess":{"rejectedLogRecords":0}}"#,
            Err(ExportError::Rejected),
        ),
    ] {
        let (result, requests) = capture_replies(
            move |_| ("200 OK", "application/json", reply.to_owned()),
            |addr| {
                let config = langfuse_config(addr, &seeds);
                otlp::export_with_options(
                    &bundle,
                    &config,
                    &options,
                    ExportPrivacy::default(),
                    &list,
                )
            },
        );
        assert_eq!(result, expected, "{reply}");
        assert_eq!(requests.len(), 1);
    }
}

/// Values that must be refused, built at run time so the sources hold no
/// private paths, addresses or credential shapes.
fn refused_attributes(seeds: &[String]) -> Vec<(&'static str, String, ExportError)> {
    use ExportError::{InvalidConfig, RedactionViolation};
    let v4 = |octets: [u8; 4]| octets.map(|o| o.to_string()).join(".");
    let v6 = |groups: &[&str]| groups.join(":");
    let mut cases = vec![
        ("service.instance.id", "one".into(), InvalidConfig),
        ("herdr.seat", String::new(), InvalidConfig),
        ("herdr.seat", "x".repeat(1025), InvalidConfig),
        ("herdr.seat", ["builder", "1"].join("\n"), InvalidConfig),
    ];
    let private = [
        ["", "Users", "example", "project"].join("/"),
        ["work", "project"].join("\\"),
        ["..", ""].concat(),
        ["C", "work"].join(":"),
        ["~", "project"].concat(),
        v4([10, 1, 2, 3]),
        format!("collector {}:4318", v4([172, 16, 0, 9])),
        format!("peer={},fleet", v4([192, 168, 1, 20])),
        v4([127, 0, 0, 1]),
        format!("zone-{}", v4([169, 254, 10, 1])),
        v6(&["", "", "1"]),
        format!("[{}]:4318", v6(&["fd00", "", "1"])),
        format!("node:{}", v6(&["fe80", "", "1"])),
        v6(&["", "", "ffff", &v4([10, 0, 0, 1])]),
        v6(&["", "", "ffff", "a00", "1"]),
    ];
    cases.extend(
        private
            .into_iter()
            .map(|value| ("herdr.workspace_id", value, RedactionViolation)),
    );
    // Every seeded credential without a newline, then the destination's own.
    let credential = "o".repeat(32);
    cases.extend(
        seeds[..5]
            .iter()
            .chain([&seeds[8], &credential, &format!("Bearer {credential}")])
            .map(|secret| {
                (
                    "langfuse.tags",
                    format!("fleet,{secret}"),
                    RedactionViolation,
                )
            }),
    );
    cases
}

#[test]
fn otlp_rejects_secret_or_local_path_in_resource_attributes_before_socket_connect() {
    let seeds = secrets(&"r".repeat(35));
    let bundle = recording(&seeds);
    let mut empty = recording(&seeds);
    empty.events.clear();
    let list = ScrubAllowlist::core();
    let (listener, addr) = silent_listener();
    let config = configs(addr, &seeds).0;
    let signals = [
        otlp::OtlpSignals::TracesAndLogs,
        otlp::OtlpSignals::TracesOnly,
    ];
    let privacies = [ExportPrivacy::Structural, ExportPrivacy::RedactedFull];
    for (key, value, error) in refused_attributes(&seeds) {
        // A clean attribute that sorts first does not let a later one through.
        let options = otlp::Options::new()
            .with_resource_attribute("herdr.issue_ref", "flight-recorder#12")
            .with_resource_attribute(key, value);
        for signals in signals {
            let options = options.clone().with_signals(signals);
            for privacy in privacies {
                for recording in [&bundle, &empty] {
                    let result =
                        otlp::export_with_options(recording, &config, &options, privacy, &list);
                    assert_eq!(result, Err(error), "{key}");
                    let text = format!("{error:?} {error}");
                    assert!(text.contains(redact::REDACTED));
                    assert_no_connection(&listener);
                }
            }
        }
    }

    // Enough events for several batches, with one marker in the last of them.
    let mut large = recording(&seeds);
    let template = serde_json::to_value(&large.events[2]).unwrap();
    large.events = (1..=2000)
        .map(|seq| {
            let mut row = template.clone();
            row["seq"] = seq.into();
            row["cause_seq"] = Value::Null;
            serde_json::from_value(row).unwrap()
        })
        .collect();
    large.events.last_mut().unwrap().ts_ms = 4_242_424_242_424;
    let marker = "4242424242424".to_owned();
    for signals in signals {
        let options = traces_only().with_signals(signals);
        for privacy in privacies {
            // Without the marker configured the same recording is sent whole,
            // so only the last batch of each signal can trip the check below.
            let (result, requests) = capture(success, |addr| {
                let config = configs(addr, &seeds).0;
                otlp::export_with_options(&large, &config, &options, privacy, &list)
            });
            result.unwrap();
            let traces: Vec<_> = requests.iter().filter(|r| r.path == "/v1/traces").collect();
            assert!(traces.len() > 1);
            assert!(!requests[0].body.contains(&marker));
            assert!(requests.last().unwrap().body.contains(&marker));

            let mut marked = configs(addr, &seeds).0;
            marked.recording_secrets.push(marker.clone());
            assert_eq!(
                otlp::export_with_options(&large, &marked, &options, privacy, &list),
                Err(ExportError::RedactionViolation)
            );
            assert_no_connection(&listener);
        }
    }

    // Positive control: the listener used above does count a real export.
    listener.set_nonblocking(false).unwrap();
    let server =
        std::thread::spawn(move || serve(listener, |request| json_reply(success(request))));
    let result = otlp::export_with_options(
        &bundle,
        &config,
        &traces_only(),
        ExportPrivacy::default(),
        &list,
    );
    drop(TcpStream::connect(addr).unwrap());
    let requests = server.join().unwrap();
    result.unwrap();
    assert_eq!(requests.len(), 1);
}

#[test]
fn otlp_accepts_basic_and_bearer_auth_while_redacting_credentials_from_payload() {
    let seeds = secrets(&"s".repeat(35));
    let bundle = recording(&seeds);
    let list = ScrubAllowlist::core();
    let (listener, addr) = silent_listener();
    let privacies = [ExportPrivacy::Structural, ExportPrivacy::RedactedFull];
    let basic = ["cHVibGlj", "OnNlY3JldA=="].concat();
    let bearer = "o".repeat(32);
    for (scheme, token) in [("Basic", basic), ("Bearer", bearer)] {
        let authorization = format!("{scheme} {token}");
        for privacy in privacies {
            let (result, requests) = capture(success, |addr| {
                let mut config = configs(addr, &seeds).0;
                config.authorization = Some(authorization.clone());
                otlp::export_with_options(&bundle, &config, &traces_only(), privacy, &list)
            });
            result.unwrap();
            assert_eq!(requests.len(), 1);
            let mut headers = requests[0].headers.clone();
            assert_eq!(headers.remove("authorization").unwrap(), authorization);
            assert!(!serde_json::to_string(&headers).unwrap().contains(&token));
            assert!(!requests[0].path.contains(&token));
            assert!(!requests[0].body.contains(&token));
        }

        let mut config = configs(addr, &seeds).0;
        config.authorization = Some(authorization.clone());
        let refused =
            |recording: &Recording, config: &otlp::Config, options: &otlp::Options, privacy| {
                assert_eq!(
                    otlp::export_with_options(recording, config, options, privacy, &list),
                    Err(ExportError::RedactionViolation)
                );
                assert_no_connection(&listener);
            };
        for privacy in privacies {
            // URL.
            let mut leaking = configs(addr, &seeds).0;
            leaking.authorization = Some(authorization.clone());
            leaking.endpoint.push_str(&format!("/{token}"));
            refused(&bundle, &leaking, &traces_only(), privacy);

            // Ordinary header: a credential equal to the product in `user-agent`.
            let mut leaking = configs(addr, &seeds).0;
            leaking.authorization = Some(format!("{scheme} flight-exporters"));
            refused(&bundle, &leaking, &traces_only(), privacy);

            // Span: a credential equal to the identifier every span carries.
            let mut leaking = configs(addr, &seeds).0;
            leaking.authorization = Some(format!("{scheme} {}", bundle.manifest.flight_id));
            refused(&bundle, &leaking, &traces_only(), privacy);

            // Resource attribute.
            for value in [&token, &authorization] {
                let options = traces_only().with_resource_attribute("herdr.seat", value);
                refused(&bundle, &config, &options, privacy);
            }
        }
        // Span content, which only the full projection carries.
        let mut leaking = recording(&seeds);
        leaking.events[2].attrs["unexpected"] = token.clone().into();
        refused(
            &leaking,
            &config,
            &traces_only(),
            ExportPrivacy::RedactedFull,
        );
    }
}
