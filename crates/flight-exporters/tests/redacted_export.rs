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

fn serve(listener: TcpListener, reply: fn(&Captured) -> Value) -> Vec<Captured> {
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
        let response = reply(&request).to_string();
        requests.push(request);
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",response.len()).unwrap();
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

fn capture<T>(
    reply: fn(&Captured) -> Value,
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
