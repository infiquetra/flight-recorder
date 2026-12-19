//! Follow one captured flight through both readers and every exporter.

use flight_exporters::{ExportPrivacy, otlp, posthog, sentry};
use flight_ffi::{FlightFfiStatus, FlightRecorderHandle};
use flight_recorder::{
    FlightMode, FlightRedactor, Manifest, PinReason, ScrubAllowlist, Severity,
    query::{self, Recording},
    redact, scrub,
};
use flight_snapshots::{
    AxTreeSnapshot, DomNode, DomTreeSnapshot, NodeFlag, NodeRole, SimStateSnapshot, SnapshotLimits,
    TreeNode, decode_snapshot,
};
use flight_sql::{FlightIndex, QueryOptions};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    time::Duration,
};

const REQUEST: &str = "correlation-λ";
const NOTE: &str = "visible in full mode";
const ATTACHMENT: &str = "local attachment only";

fn clean(text: &str, forbidden: &[String]) {
    assert!(redact::scan_for_secrets(text).is_empty());
    assert!(redact::scan_literals(text, forbidden).is_empty());
}

fn record(root: &Path, secrets: &[String; 6]) -> [u64; 7] {
    let [token, key, masked, payment, code, state] = secrets;
    assert_eq!(fs::read_dir(root).unwrap().count(), 0);
    let mode = FlightMode::Full;
    let mut handle = FlightRecorderHandle::open(root, mode).unwrap();
    let first = handle
        .enqueue_json(
            "wire.http.request",
            &json!({
                "span_id":52, "request_id":REQUEST, "attrs":{"text":token,"note":NOTE,"count":7},
                "json_blob":{"api_key":key,"label":ATTACHMENT}
            })
            .to_string(),
        )
        .unwrap();
    let input = handle.masked_input(masked.chars().count()).unwrap();
    let linked = handle
        .enqueue_json(
            "wire.http.response",
            &json!({
                "cause_seq":first, "span_id":52, "request_id":REQUEST, "severity":"error",
                "pin":"user_mark", "attrs":{"status":500}
            })
            .to_string(),
        )
        .unwrap();

    let ax = AxTreeSnapshot {
        nodes: vec![
            TreeNode {
                role: NodeRole::Window,
                label: Some("Panel λ".into()),
                ..Default::default()
            },
            TreeNode {
                parent: Some(0),
                role: NodeRole::TextBox,
                flags: [NodeFlag::Masked].into(),
                label: Some(masked.clone()),
                value: Some(masked.clone()),
                ..Default::default()
            },
        ],
    };
    let dom = DomTreeSnapshot {
        nodes: vec![
            DomNode {
                node: TreeNode {
                    role: NodeRole::Link,
                    url: Some(format!("https://example.invalid/path?code={code}#fragment")),
                    ..Default::default()
                },
                ..Default::default()
            },
            DomNode {
                node: TreeNode {
                    parent: Some(0),
                    role: NodeRole::Input,
                    value: Some(payment.clone()),
                    label: Some(payment.clone()),
                    ..Default::default()
                },
                autocomplete: "billing cc-number".into(),
                ..Default::default()
            },
        ],
    };
    let sim = SimStateSnapshot {
        tick: 42,
        frame: 9,
        entities: [("actor".into(), json!({"position":[3,4],"token":state}))].into(),
        metrics: [("speed".into(), json!(3.5))].into(),
    };
    let mut enqueue = |event| handle.enqueue_redacted(event).unwrap();
    let ax_seq = enqueue(
        ax.clone()
            .into_event(mode, SnapshotLimits::default())
            .unwrap(),
    );
    let duplicate = enqueue(ax.into_event(mode, SnapshotLimits::default()).unwrap());
    let dom_seq = enqueue(dom.into_event(mode, SnapshotLimits::default()).unwrap());
    let sim_seq = enqueue(sim.into_event(mode, SnapshotLimits::default()).unwrap());
    assert_eq!(handle.flush(5000), FlightFfiStatus::Ok);
    assert_eq!(handle.finish(0), FlightFfiStatus::Ok);
    [first, input, linked, ax_seq, duplicate, dom_seq, sim_seq]
}

fn attachment(recording: &Recording, index: usize, secrets: &[String]) -> (Vec<u8>, Value) {
    let [digest] = recording.events[index].blob_refs.as_slice() else {
        panic!("expected a single attachment")
    };
    let bytes = scrub::read_blob(&recording.dir, digest).unwrap();
    clean(str::from_utf8(&bytes).unwrap(), secrets);
    let blob: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(&FlightRedactor::json_blob(&blob).digest(), digest);
    (bytes, blob)
}

fn check_bundle(recording: &Recording, seqs: [u64; 7], secrets: &[String; 6]) -> Vec<(u64, Value)> {
    let dir = &recording.dir;
    let manifest = &recording.manifest;
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.mode, FlightMode::Full);
    assert_eq!(manifest.event_count, 7);
    assert_eq!(manifest.first_error_seq, Some(seqs[2]));
    assert!(manifest.pinned && !recording.truncated_tail);
    assert_eq!(manifest.pin_reasons, [PinReason::UserMark]);
    clean(
        &fs::read_to_string(dir.join("manifest.json")).unwrap(),
        secrets,
    );
    let rows = fs::read_to_string(dir.join("events.jsonl")).unwrap();
    clean(&rows, secrets);
    for row in rows.lines() {
        clean(row, secrets);
    }
    let events = &recording.events;
    assert_eq!(events.iter().map(|e| e.seq).collect::<Vec<_>>(), seqs);
    let (first, input, linked) = (&events[0], &events[1], &events[2]);
    assert_eq!(first.event_name, "wire.http.request");
    assert_eq!(first.attrs["text"], redact::REDACTED);
    assert_eq!(first.attrs["note"], NOTE);
    assert_eq!(input.event_name, "masked_char");
    assert_eq!(input.attrs, json!({"len_after":secrets[2].chars().count()}));
    assert_eq!(linked.event_name, "wire.http.response");
    assert_eq!(linked.cause_seq, Some(first.seq));
    assert_eq!(linked.severity, Severity::Error);
    for event in [first, linked] {
        assert_eq!(event.span_id, Some(52));
        assert_eq!(event.request_id.as_deref(), Some(REQUEST));
    }
    assert!(input.blob_refs.is_empty() && linked.blob_refs.is_empty());

    let (_, blob) = attachment(recording, 0, secrets);
    assert_eq!(blob, json!({"api_key":redact::REDACTED,"label":ATTACHMENT}));
    assert_eq!(events[3].blob_refs, events[4].blob_refs);
    let digests: BTreeSet<_> = events.iter().flat_map(|e| &e.blob_refs).collect();
    assert_eq!(digests.len(), 4);
    assert_eq!(fs::read_dir(dir.join("blobs")).unwrap().count(), 4);

    let mut snapshots = Vec::new();
    for (index, kind) in [
        (3, "ax_tree"),
        (4, "ax_tree"),
        (5, "dom_tree"),
        (6, "sim_state"),
    ] {
        let event = &events[index];
        let (bytes, blob) = attachment(recording, index, secrets);
        assert_eq!(event.event_name, "screen.keyframe");
        assert_eq!(event.attrs["snapshot_kind"], kind);
        assert_eq!(event.attrs["node_count"], 2);
        assert_eq!(
            serde_json::to_value(decode_snapshot(&bytes).unwrap()).unwrap(),
            blob
        );
        assert_eq!(blob["snapshot_kind"], kind);
        assert_eq!(blob["node_count"], 2);
        assert_eq!(blob["omitted_nodes"], 0);
        assert_eq!(blob["truncated"], false);
        let items = &blob["items"];
        if kind == "sim_state" {
            assert_eq!(event.attrs["tick"], 42);
            assert_eq!(blob["tick"], 42);
            assert_eq!(blob["frame"], 9);
            assert_eq!(
                blob["state_hash"],
                FlightRedactor::json_blob(items).digest()
            );
            assert_eq!(
                items,
                &json!([
                    {"kind":"entity","key":"actor","value":{"position":[3,4],"token":redact::REDACTED}},
                    {"kind":"metric","key":"speed","value":3.5}
                ])
            );
        } else {
            let (flag, value) = if kind == "ax_tree" {
                assert_eq!(items[0]["label"], "Panel λ");
                ("masked", &secrets[2])
            } else {
                assert_eq!(items[0]["url"], "https://example.invalid/path");
                ("payment", &secrets[3])
            };
            let protected = &items[1];
            assert_eq!(protected["parent"], 0);
            assert_eq!(protected["flags"], json!([flag]));
            assert_eq!(protected["value_len"], value.chars().count());
            assert!(protected.get("value").is_none() && protected.get("label").is_none());
        }
        snapshots.push((event.seq, blob));
    }
    snapshots
}

fn check_index(root: &Path, recording: &Recording, secrets: &[String]) {
    let root = root.to_owned();
    let dir = &recording.dir;
    let manifest = Manifest::read(dir).unwrap();
    let mut index =
        FlightIndex::build([Ok((manifest, dir.clone()))], std::slice::from_ref(&root)).unwrap();
    let rows = index
        .query(
            "SELECT seq, event_name, attrs, blob_refs FROM events ORDER BY seq",
            QueryOptions::default(),
        )
        .unwrap()
        .rows;
    assert_eq!(rows.len(), recording.events.len());
    clean(&serde_json::to_string(&rows).unwrap(), secrets);
    for (row, event) in rows.iter().zip(&recording.events) {
        assert_eq!(row[0], event.seq);
        assert_eq!(row[1], event.event_name);
        assert_eq!(parse(row[2].as_str().unwrap()), event.attrs);
        assert_eq!(parse(row[3].as_str().unwrap()), json!(event.blob_refs));
    }
}

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn check_tools(
    root: &Path,
    recording: &Recording,
    snapshots: Vec<(u64, Value)>,
    secrets: &[String],
) {
    let flight = &recording.manifest.flight_id;
    let mut input = String::new();
    let mut expected = Vec::new();
    let mut call = |name: &str, args: Value, result: Option<Value>| {
        let request = json!({"jsonrpc":"2.0","id":expected.len(),"method":"tools/call",
            "params":{"name":name,"arguments":args}});
        input.push_str(&request.to_string());
        input.push('\n');
        expected.push(result);
    };
    call("flight_bundle_summary", json!({"flight_id":flight}), None);
    for (seq, blob) in snapshots {
        for offset in 0..2 {
            let mut page = blob.clone();
            page["flight_id"] = json!(flight);
            page["seq"] = seq.into();
            page["offset"] = json!(offset);
            page["items"] = json!([blob["items"][offset]]);
            page["next_offset"] = json!((offset == 0).then_some(1));
            page["truncated"] = (offset == 0).into();
            let limit = page.to_string().len();
            let args = json!({"flight_id":flight,"seq":seq,"offset":offset,"max_bytes":limit});
            call("flight_get_snapshot", args.clone(), Some(page));
            // One byte less must fail rather than splitting the next item.
            let mut short = args;
            short["max_bytes"] = (limit - 1).into();
            call("flight_get_snapshot", short, None);
        }
    }
    let mut output = Vec::new();
    flight_mcp::serve([root.to_owned()], input.as_bytes(), &mut output).unwrap();
    let output = String::from_utf8(output).unwrap();
    clean(&output, secrets);
    assert_eq!(output.lines().count(), expected.len());
    for (id, (line, page)) in output.lines().zip(expected).enumerate() {
        let reply = parse(line);
        assert_eq!(reply["id"], id);
        if id != 0 && page.is_none() {
            assert_eq!(reply["error"]["code"], -32602);
            continue;
        }
        let result = &reply["result"];
        assert_ne!(result["isError"], true);
        let content = &result["structuredContent"];
        assert_eq!(
            &parse(result["content"][0]["text"].as_str().unwrap()),
            content
        );
        assert_eq!(content["flight_id"], *flight);
        if let Some(page) = page {
            assert_eq!(content, &page);
        } else {
            assert_eq!(content["mode"], json!(FlightMode::Full));
            assert_eq!(content["event_count"], 7);
            assert_eq!(content["first_error_seq"], recording.events[2].seq);
            assert_eq!(content["pinned"], true);
            assert_eq!(content["active"], false);
        }
    }
}

struct Request {
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

// Each export waits for its acknowledgement. Keep accepting until the caller
// closes an empty connection so an extra delivery also reaches the assertions.
fn capture(listener: TcpListener) -> Vec<Request> {
    let mut requests = Vec::new();
    for socket in listener.incoming() {
        let mut socket = socket.unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&socket);
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 {
            break;
        }
        let path = line
            .strip_prefix("POST ")
            .unwrap()
            .strip_suffix(" HTTP/1.1\r\n")
            .unwrap()
            .to_owned();
        let mut headers = BTreeMap::new();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (key, value) = line.strip_suffix("\r\n").unwrap().split_once(": ").unwrap();
            assert!(
                headers
                    .insert(key.to_ascii_lowercase(), value.to_owned())
                    .is_none()
            );
        }
        let size = headers["content-length"].parse().unwrap();
        assert!(size <= redact::MAX_EMBEDDED_JSON_BYTES);
        let mut bytes = vec![0; size];
        reader.read_exact(&mut bytes).unwrap();
        let body = String::from_utf8(bytes).unwrap();
        let reply = match path.as_str() {
            "/v1/logs" | "/v1/traces" => json!({}),
            "/api/42/envelope/" => json!({"id":parse(body.lines().next().unwrap())["event_id"]}),
            "/batch/" => json!({"status":1}),
            _ => panic!("unexpected export route"),
        }
        .to_string();
        requests.push(Request {
            path,
            headers,
            body,
        });
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        )
        .unwrap();
    }
    requests
}

fn sentry_item(body: &str, forbidden: &[String]) -> (String, Value) {
    clean(body, forbidden);
    let lines: Vec<_> = body.strip_suffix('\n').unwrap().split('\n').collect();
    let [header, item, payload] = lines.as_slice() else {
        panic!("expected one framed item")
    };
    for line in &lines {
        clean(line, forbidden);
    }
    let item = parse(item);
    assert_eq!(item["length"], payload.len());
    let payload = parse(payload);
    assert_eq!(parse(header)["event_id"], payload["event_id"]);
    let id = payload["event_id"].as_str().unwrap();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
    let kind = item["type"].as_str().unwrap();
    assert!(matches!(kind, "event" | "transaction"));
    (kind.to_owned(), payload)
}

fn posthog_batch(body: &str, write_key: &str, forbidden: &[String]) -> Value {
    let mut wire = parse(body);
    assert_eq!(wire.to_string(), body); // rejects duplicate keys
    assert_eq!(wire.as_object().unwrap().len(), 2);
    assert_eq!(wire["api_key"], write_key);
    assert!(wire["batch"].is_array());
    clean(&wire["batch"].to_string(), forbidden);
    // Only the verified top-level slot is exempt from scanning.
    wire["api_key"] = redact::REDACTED.into();
    clean(&wire.to_string(), forbidden);
    wire["batch"].take()
}

fn check_exports(recording: &Recording, privacy: ExportPrivacy, secrets: &[String]) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}");
    let token = "o".repeat(32);
    let key = "b".repeat(32);
    let write_key = format!("phc_{}", "p".repeat(32));
    let dsn = format!("http://{key}@{addr}/42");
    let mut forbidden = secrets.to_vec();
    forbidden.extend([
        token.clone(),
        key.clone(),
        dsn.clone(),
        write_key.clone(),
        REQUEST.into(),
        ATTACHMENT.into(),
        "Panel λ".into(),
        recording.dir.to_string_lossy().into_owned(),
    ]);
    if privacy == ExportPrivacy::Structural {
        forbidden.push(NOTE.into());
    }

    let list = ScrubAllowlist::core();
    let server = std::thread::spawn(move || capture(listener));
    let results = [
        otlp::export(
            recording,
            &otlp::Config {
                endpoint: endpoint.clone(),
                authorization: Some(format!("Bearer {token}")),
                recording_secrets: secrets.to_vec(),
            },
            privacy,
            &list,
        ),
        sentry::export(
            recording,
            &sentry::Config {
                dsn,
                recording_secrets: secrets.to_vec(),
            },
            privacy,
            &list,
        ),
        posthog::export(
            recording,
            &posthog::Config {
                endpoint,
                api_key: write_key.clone(),
                recording_secrets: secrets.to_vec(),
            },
            privacy,
            &list,
        ),
    ];
    drop(TcpStream::connect(addr).unwrap());
    let requests = server.join().unwrap();
    assert_eq!(results, [Ok(()); 3]);
    assert_eq!(requests.len(), 5);

    let mut messages = BTreeMap::new();
    for Request {
        path,
        mut headers,
        body,
    } in requests
    {
        clean(&path, &forbidden);
        assert_eq!(headers["host"], addr.to_string());
        let sentry = path == "/api/42/envelope/";
        if sentry {
            assert_eq!(
                headers.remove("x-sentry-auth").unwrap(),
                format!("Sentry sentry_version=7, sentry_key={key}")
            );
            assert_eq!(headers["content-type"], "application/x-sentry-envelope");
        } else {
            assert_eq!(headers["content-type"], "application/json");
            if path.starts_with("/v1/") {
                assert_eq!(
                    headers.remove("authorization").unwrap(),
                    format!("Bearer {token}")
                );
            }
        }
        assert_eq!(
            headers.keys().map(String::as_str).collect::<Vec<_>>(),
            ["content-length", "content-type", "host", "user-agent"]
        );
        clean(&serde_json::to_string(&headers).unwrap(), &forbidden);

        assert!(redact::scan_literals(&body, secrets).is_empty());
        let (name, payload) = if sentry {
            sentry_item(&body, &forbidden)
        } else if path == "/batch/" {
            (path, posthog_batch(&body, &write_key, &forbidden))
        } else {
            clean(&body, &forbidden);
            (path, parse(&body))
        };
        assert!(messages.insert(name, payload).is_none());
    }
    check_telemetry(recording, privacy, &messages);
}

fn check_telemetry(
    recording: &Recording,
    privacy: ExportPrivacy,
    messages: &BTreeMap<String, Value>,
) {
    let flight = &recording.manifest.flight_id;
    let logs = &messages["/v1/logs"]["resourceLogs"][0]["scopeLogs"][0];
    let spans = &messages["/v1/traces"]["resourceSpans"][0]["scopeSpans"][0];
    assert_eq!(logs["scope"]["name"], "flight-recorder");
    assert_eq!(spans["scope"]["name"], "flight-recorder");
    let logs = logs["logRecords"].as_array().unwrap();
    let spans = spans["spans"].as_array().unwrap();
    let transaction = &messages["transaction"];
    let error = &messages["event"];
    assert_eq!(transaction["type"], "transaction");
    assert_ne!(transaction["event_id"], error["event_id"]);
    for envelope in [transaction, error] {
        assert_eq!(envelope["contexts"]["trace"]["trace_id"], *flight);
    }
    let sentry = transaction["spans"].as_array().unwrap();
    let batch = messages["/batch/"].as_array().unwrap();
    for rows in [logs, spans, sentry, batch] {
        assert_eq!(rows.len(), recording.events.len());
    }
    let list = ScrubAllowlist::core();
    let full = privacy == ExportPrivacy::RedactedFull;
    for (i, source) in recording.events.iter().enumerate() {
        let name = &source.event_name;
        let id = format!("{:016x}", source.seq);
        let log = &logs[i];
        let span = &spans[i];
        for value in [log, span] {
            assert_eq!(value["traceId"], *flight);
            assert_eq!(value["spanId"], id);
        }
        assert_eq!(span["name"], *name);
        assert_eq!(span["kind"], 1);
        assert_eq!(log["body"]["stringValue"], *name);
        assert_eq!(log["severityText"], json!(source.severity));
        assert_eq!(log["timeUnixNano"], (source.ts_ms * 1_000_000).to_string());
        assert_eq!(span["startTimeUnixNano"], log["timeUnixNano"]);
        assert_eq!(span["attributes"], log["attributes"]);
        let attrs = log["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|attr| (attr["key"].as_str().unwrap(), &attr["value"]))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(attrs["flight.flight_id"]["stringValue"], *flight);
        assert_eq!(attrs["flight.seq"]["intValue"], source.seq.to_string());
        assert_eq!(attrs["flight.truncated_tail"]["boolValue"], false);
        assert_eq!(
            attrs["flight.pin_reasons"]["stringValue"],
            r#"["user_mark"]"#
        );
        assert_eq!(attrs["flight.severity"]["stringValue"], log["severityText"]);
        assert_eq!(attrs.contains_key("flight.content"), full);

        // Compare every projected field, including snapshot kind and counts,
        // across the two destinations that carry native JSON properties.
        let row = &sentry[i]["data"];
        assert_eq!(sentry[i]["trace_id"], *flight);
        assert_eq!(sentry[i]["span_id"], id);
        assert_eq!(sentry[i]["description"], *name);
        assert_eq!(row["flight_id"], *flight);
        assert_eq!(row["seq"], source.seq);
        assert_eq!(row["cause_seq"], json!(source.cause_seq));
        assert_eq!(row["span_id"], json!(source.span_id));
        assert_eq!(row["severity"], json!(source.severity));
        assert_eq!(row["flight.truncated_tail"], false);
        assert_eq!(row["pin_reasons"], json!(["user_mark"]));
        for (key, value) in scrub::scrub_event(source, &list).as_object().unwrap() {
            assert_eq!(row.get(key), Some(value));
        }
        assert_eq!(
            parse(attrs["flight.attrs"]["stringValue"].as_str().unwrap()),
            row["attrs"]
        );
        assert_eq!(row.get("content").is_some(), full);
        if full {
            assert_eq!(
                parse(attrs["flight.content"]["stringValue"].as_str().unwrap()),
                row["content"]
            );
            assert_eq!(row["content"]["attrs"], source.attrs);
        }
        if name == "screen.keyframe" {
            assert_eq!(row["attrs"]["snapshot_kind"], source.attrs["snapshot_kind"]);
            assert_eq!(row["attrs"]["node_count"], 2);
        }
        if source.request_id.is_some() {
            let hash = FlightRedactor::blob(REQUEST).digest();
            assert_eq!(row["request_id"], hash);
            assert_eq!(attrs["flight.request_id"]["stringValue"], hash);
            assert_eq!(attrs["flight.span_id"]["intValue"], "52");
        }
        let mut properties = row.clone();
        properties["distinct_id"] = json!(flight);
        assert_eq!(batch[i], json!({"event":name,"properties":properties}));
    }
    assert_eq!(logs[2]["severityNumber"], 17);
    assert_eq!(spans[2]["parentSpanId"], spans[0]["spanId"]);
    assert!(logs[2]["attributes"].as_array().unwrap().contains(&json!({
        "key":"flight.cause_seq","value":{"intValue":recording.events[0].seq.to_string()}
    })));
    assert_eq!(error["level"], "error");
    assert_eq!(error["contexts"]["trace"]["span_id"], sentry[2]["span_id"]);
    assert_eq!(error["extra"], sentry[2]["data"]);
    assert_eq!(
        error["breadcrumbs"]["values"][0]["data"]["seq"],
        recording.events[0].seq
    );
}

#[test]
fn one_full_flight_reaches_both_readers_and_all_exporters() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let secrets = [
        format!("sk-{}", "x".repeat(32)),
        format!("ghp_{}", "y".repeat(36)),
        ["masked", "λ"].join("-"),
        ["withheld", "payment"].join("-"),
        ["private", "query"].join("-"),
        ["internal", "state"].join("-"),
    ];
    let seqs = record(&root, &secrets);
    assert_eq!(seqs, [1, 2, 3, 4, 5, 6, 7]);
    let flights = query::flights(&root).unwrap();
    assert_eq!(flights.len(), 1);
    let dir = root.join(&flights[0].flight_id);
    let dirs: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir())
        .collect();
    assert_eq!(dirs, std::slice::from_ref(&dir));
    let recording = Recording::open(dir.clone(), Manifest::read(&dir).unwrap()).unwrap();
    assert_eq!(recording.manifest.flight_id, flights[0].flight_id);
    let snapshots = check_bundle(&recording, seqs, &secrets);
    check_index(&root, &recording, &secrets);
    check_tools(&root, &recording, snapshots, &secrets);
    assert_eq!(ExportPrivacy::default(), ExportPrivacy::Structural);
    for privacy in [ExportPrivacy::default(), ExportPrivacy::RedactedFull] {
        check_exports(&recording, privacy, &secrets);
    }
}
