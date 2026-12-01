use flight_recorder::{
    CellStyle, Event, FlightConfig, FlightMode, FlightRedactor, FlightWriter, ScreenSnapshot,
    Severity,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

struct Probe {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    id: u64,
}

impl Probe {
    fn start(args: &mut Command) -> Self {
        let mut child = args
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut server = Self {
            child,
            input,
            output,
            id: 0,
        };
        let hello = server.request(
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"}
            }),
        );
        assert_eq!(hello["result"]["protocolVersion"], "2025-11-25");
        server.write(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        server
    }

    fn write(&mut self, line: &str) {
        let input = self.input.as_mut().unwrap();
        writeln!(input, "{line}").unwrap();
        input.flush().unwrap();
    }

    fn read(&mut self) -> Value {
        let mut line = String::new();
        assert_ne!(
            self.output.read_line(&mut line).unwrap(),
            0,
            "server closed stdout"
        );
        serde_json::from_str(&line).unwrap()
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.write(
            &json!({"jsonrpc":"2.0", "id":self.id, "method":method, "params":params}).to_string(),
        );
        let reply = self.read();
        assert_eq!(reply["id"], self.id);
        assert_eq!(reply["jsonrpc"], "2.0");
        reply
    }

    fn tool(&mut self, name: &str, args: Value) -> Value {
        self.request("tools/call", json!({"name":name, "arguments":args}))
    }

    fn call(&mut self, name: &str, args: Value) -> Value {
        let reply = self.tool(name, args);
        assert!(reply.get("error").is_none(), "{reply}");
        assert_ne!(reply["result"]["isError"], true, "{reply}");
        let plain: Value =
            serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(plain, reply["result"]["structuredContent"]);
        plain
    }

    fn error(&mut self, name: &str, args: Value) {
        let reply = self.tool(name, args);
        assert!(
            reply["error"]["code"] == -32602 || reply["result"]["isError"] == true,
            "{reply}"
        );
        assert!(!reply.to_string().contains("outside-marker"));
    }

    fn finish(mut self) {
        self.input.take();
        let mut line = String::new();
        assert_eq!(self.output.read_line(&mut line).unwrap(), 0, "{line}");
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn bundle(store: &Path, app: &str, started_at_ms: u64, legacy: bool) -> (PathBuf, String, String) {
    let mut config = FlightConfig::for_app(app, if legacy { "0.9.5" } else { "1.0" });
    config.mode = FlightMode::Full;
    let writer = FlightWriter::open(store, config);
    let path = writer.path().unwrap().to_owned();
    let id = writer.id().unwrap().to_owned();
    let blob = FlightRedactor::blob("known content");
    let digest = blob.digest();
    let snapshot = ScreenSnapshot {
        cols: 20,
        rows: 2,
        reason: "keyframe".into(),
        lines: vec!["known screen".into(), "é".repeat(128)],
        styles: vec![CellStyle {
            col: 0,
            row: 0,
            width: 3,
            bold: true,
            background: [0; 3],
            foreground: [255; 3],
        }],
    };
    let first = FlightRedactor::event(Event::new("wire.start"), FlightMode::Full)
        .with_blob(blob)
        .with_snapshot(snapshot);
    assert_eq!(writer.enqueue(first), Some(1));
    let mut event = Event::new("wire.failed");
    event.severity = Severity::Error;
    event.cause_seq = Some(1);
    event.errors = vec![json!({"kind":"timeout"})];
    assert_eq!(
        writer.enqueue(FlightRedactor::event(event, FlightMode::Full)),
        Some(2)
    );
    writer.finish(0).unwrap();
    let manifest = path.join("manifest.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    value["started_at_ms"] = json!(started_at_ms);
    if legacy {
        let fields = value.as_object_mut().unwrap();
        fields.remove("app_name");
        let version = fields.remove("app_version").unwrap();
        fields.insert("talaria_version".into(), version);
    }
    fs::write(manifest, serde_json::to_vec(&value).unwrap()).unwrap();
    (path, id, digest)
}

#[test]
fn serves_readonly_tools_and_blocks_path_traversal() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let current_store = root.join("current");
    let legacy_store = root.join("legacy");
    let missing_store = root.join("missing");
    let (current, current_id, current_digest) = bundle(&current_store, "example", 20, false);
    let (legacy, legacy_id, legacy_digest) = bundle(&legacy_store, "talaria", 10, true);
    let entries = fs::read_dir(&current_store).unwrap().count();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_flight-mcp"));
    cmd.env("TMPDIR", &current_store);
    for store in [&current_store, &legacy_store, &missing_store] {
        cmd.arg("--flight-dir").arg(store);
    }
    let mut server = Probe::start(&mut cmd);
    let list = server.request("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "flight_list_bundles",
            "flight_bundle_summary",
            "flight_causal_slice",
            "flight_query_sql",
            "flight_get_snapshot",
            "flight_get_blob",
        ]
    );
    assert!(
        tools
            .iter()
            .all(|tool| tool["annotations"]["readOnlyHint"] == true)
    );
    let listed = server.call("flight_list_bundles", json!({}));
    assert_eq!(listed["flights"][0]["flight_id"], current_id);
    assert_eq!(listed["flights"][1]["flight_id"], legacy_id);
    let filtered = server.call(
        "flight_list_bundles",
        json!({"app_name":"talaria","limit":1}),
    );
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["flights"][0]["flight_id"], legacy_id);
    assert_eq!(
        server.call("flight_bundle_summary", json!({}))["flight_id"],
        current_id
    );
    for (id, app, version, digest) in [
        (&current_id, "example", "1.0", &current_digest),
        (&legacy_id, "talaria", "0.9.5", &legacy_digest),
    ] {
        let summary = server.call("flight_bundle_summary", json!({"flight_id":id}));
        assert_eq!(summary["event_count"], 2);
        assert_eq!(summary["app_name"], app);
        assert_eq!(summary["app_version"], version);
        let causal = server.call(
            "flight_causal_slice",
            json!({
                "flight_id":id, "anchor":"error", "from_seq":1, "to_seq":2,
            }),
        );
        assert_eq!(causal["events"][0]["seq"], 2);
        assert_eq!(causal["events"][1]["seq"], 1);
        let query = server.call(
            "flight_query_sql",
            json!({
                "flight_id":id, "sql":"SELECT event_name FROM events ORDER BY seq", "limit":1,
            }),
        );
        assert_eq!(query["rows"], json!([["wire.start"]]));
        assert_eq!(query["truncated"], true);
        let snapshot = server.call("flight_get_snapshot", json!({"flight_id":id, "seq":1}));
        assert_eq!(snapshot["lines"][0], "known screen");
        assert!(snapshot.get("styles").is_none());
        let styled = server.call(
            "flight_get_snapshot",
            json!({"flight_id":id, "seq":1, "include_styles":true}),
        );
        assert_eq!(styled["styles"][0]["bold"], true);
        let bounded = server.call(
            "flight_get_snapshot",
            json!({"flight_id":id, "seq":1, "max_bytes":200}),
        );
        assert_eq!(bounded["truncated"], true);
        assert!(bounded.to_string().len() <= 200);
        let blob = server.call(
            "flight_get_blob",
            json!({"flight_id":id, "digest":digest, "offset":6, "max_bytes":4}),
        );
        assert_eq!(blob["encoding"], "hex");
        assert_eq!(
            hex::decode(blob["data"].as_str().unwrap()).unwrap(),
            b"cont"
        );
        assert_eq!(blob["truncated"], true);
    }
    let combined = server.call(
        "flight_query_sql",
        json!({
            "flight_id":"*", "sql":"SELECT app_name FROM flights ORDER BY started_at_ms"
        }),
    );
    assert_eq!(combined["rows"], json!([["talaria"], ["example"]]));
    assert_eq!(fs::read_dir(&current_store).unwrap().count(), entries);
    assert!(!missing_store.exists());

    for id in ["../outside", "z0123456789abcdef0123456789abcde"] {
        server.error("flight_bundle_summary", json!({"flight_id":id}));
    }
    server.error(
        "flight_query_sql",
        json!({"sql":"UPDATE flights SET pinned=1"}),
    );
    server.error(
        "flight_query_sql",
        json!({"sql":"SELECT 1", "max_bytes":262_145}),
    );
    server.error(
        "flight_get_snapshot",
        json!({"flight_id":current_id, "seq":1, "max_bytes":262_145}),
    );
    server.error(
        "flight_get_blob",
        json!({"flight_id":current_id, "digest":current_digest, "max_bytes":65_537}),
    );
    server.error(
        "flight_get_blob",
        json!({"flight_id":current_id, "digest":"../outside"}),
    );

    let mismatched = current.join("blobs").join(&current_digest);
    let original = fs::read(&mismatched).unwrap();
    fs::write(&mismatched, "outside-marker").unwrap();
    server.error(
        "flight_get_blob",
        json!({"flight_id":current_id, "digest":current_digest}),
    );
    fs::write(&mismatched, original).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let alias = "f".repeat(32);
        symlink(&legacy, current_store.join(&alias)).unwrap();
        server.error("flight_bundle_summary", json!({"flight_id":alias}));
        let outside = temp.path().join("outside");
        fs::write(&outside, "outside-marker").unwrap();
        for (path, tool, args) in [
            (
                current.join("snapshots/1.json.gz"),
                "flight_get_snapshot",
                json!({"flight_id":current_id,"seq":1}),
            ),
            (
                mismatched,
                "flight_get_blob",
                json!({"flight_id":current_id,"digest":current_digest}),
            ),
            (
                legacy.join("events.jsonl"),
                "flight_query_sql",
                json!({"flight_id":legacy_id,"sql":"SELECT * FROM events"}),
            ),
        ] {
            fs::remove_file(&path).unwrap();
            symlink(&outside, path).unwrap();
            server.error(tool, args);
        }
        server.error("flight_causal_slice", json!({"flight_id":current_id}));
    }

    server.write(r#"{"broken""#);
    assert_eq!(server.read()["error"]["code"], -32700);
    assert_eq!(
        server.request("tools/call", json!([]))["error"]["code"],
        -32602
    );
    assert_eq!(server.request("ping", json!({}))["result"], json!({}));
    server.finish();

    let mut fallback = Command::new(env!("CARGO_BIN_EXE_flight-mcp"));
    fallback.env(
        "FLIGHT_RECORDER_DIR",
        std::env::join_paths([&current_store, &legacy_store]).unwrap(),
    );
    let mut fallback = Probe::start(&mut fallback);
    assert_eq!(fallback.call("flight_list_bundles", json!({}))["total"], 2);
    fallback.finish();
}
