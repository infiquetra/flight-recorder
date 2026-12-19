use flight_recorder::{
    CellStyle, Event, FlightConfig, FlightMode, FlightRedactor, FlightWriter, ScreenSnapshot,
    Severity,
};
use flight_snapshots::{
    AxTreeSnapshot, DomNode, DomTreeSnapshot, MAX_SNAPSHOT_BYTES, NodeRole, SimStateSnapshot,
    SnapshotLimits, TreeNode,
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
        assert_eq!(snapshot.as_object().unwrap().len(), 7);
        for field in [
            "flight_id",
            "seq",
            "cols",
            "rows",
            "reason",
            "lines",
            "truncated",
        ] {
            assert!(snapshot.get(field).is_some());
        }
        server.error(
            "flight_get_snapshot",
            json!({"flight_id":id, "seq":1, "offset":1}),
        );
        let styled = server.call(
            "flight_get_snapshot",
            json!({"flight_id":id, "seq":1, "include_styles":true}),
        );
        assert_eq!(styled["styles"][0]["bold"], true);
        assert_eq!(styled.as_object().unwrap().len(), 8);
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

fn snapshot_server(root: &Path) -> Probe {
    Probe::start(
        Command::new(env!("CARGO_BIN_EXE_flight-mcp"))
            .arg("--flight-dir")
            .arg(root),
    )
}

#[test]
fn structured_pages_fit_exactly_and_index_uses_existing_columns() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let writer = FlightWriter::open(&root, FlightConfig::default());
    let id = writer.id().unwrap();
    let nodes = (0usize..12)
        .map(|index| TreeNode {
            parent: index.checked_sub(1),
            role: NodeRole::Button,
            label: Some(format!("é \"next\"\n{index}")),
            ..TreeNode::default()
        })
        .collect();
    let ax = AxTreeSnapshot { nodes };
    let dom = DomTreeSnapshot {
        nodes: vec![DomNode::default(); 3],
    };
    let sim = SimStateSnapshot {
        tick: u64::MAX,
        frame: 11,
        entities: [("position".into(), json!([2, 5]))].into(),
        metrics: [("speed".into(), json!(4))].into(),
    };
    let limits = SnapshotLimits::default();
    writer
        .enqueue(ax.into_event(FlightMode::Full, limits).unwrap())
        .unwrap();
    writer
        .enqueue(
            dom.into_event(
                FlightMode::Full,
                SnapshotLimits {
                    max_nodes: 2,
                    ..limits
                },
            )
            .unwrap(),
        )
        .unwrap();
    writer
        .enqueue(sim.into_event(FlightMode::Full, limits).unwrap())
        .unwrap();
    writer.finish(0).unwrap();
    let mut server = snapshot_server(&root);
    let tools = server.request("tools/list", json!({}));
    assert_eq!(
        tools["result"]["tools"][4]["inputSchema"]["properties"]["offset"],
        json!({"type":"integer","minimum":0,"default":0})
    );
    let indexed = server.call(
        "flight_query_sql",
        json!({"flight_id":id,
        "sql":"SELECT seq, event_name, attrs, blob_refs FROM events ORDER BY seq"}),
    );
    let name = "flight_get_snapshot";
    for (i, kind) in ["ax_tree", "dom_tree", "sim_state"].into_iter().enumerate() {
        let seq = i + 1;
        let row = &indexed["rows"][i];
        assert_eq!(row[0], seq);
        assert_eq!(row[1], "screen.keyframe");
        let attrs: Value = serde_json::from_str(row[2].as_str().unwrap()).unwrap();
        let refs: Vec<String> = serde_json::from_str(row[3].as_str().unwrap()).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].len(), 64);
        let result = server.call(
            name,
            json!({"flight_id":id,"seq":seq,"include_styles":true}),
        );
        assert_eq!(result["snapshot_kind"], kind);
        assert_eq!(result["snapshot_kind"], attrs["snapshot_kind"]);
        assert_eq!(result["node_count"], attrs["node_count"]);
        assert_eq!(result["offset"], 0);
        assert_eq!(result["next_offset"], Value::Null);
        assert!(result.get("styles").is_none());
        assert_eq!(result["truncated"], kind == "dom_tree");
        assert_eq!(result["omitted_nodes"], usize::from(kind == "dom_tree"));
        if kind == "sim_state" {
            assert_eq!(result["tick"], u64::MAX);
            assert_eq!(result["frame"], 11);
            assert_eq!(
                result["state_hash"],
                FlightRedactor::json_blob(&result["items"]).digest()
            );
        } else {
            for field in ["tick", "frame", "state_hash"] {
                assert!(result.get(field).is_none());
            }
        }
        let size = serde_json::to_vec(&result).unwrap().len();
        let exact = server.call(name, json!({"flight_id":id,"seq":seq,"max_bytes":size}));
        assert_eq!(exact, result);
        let shorter = server.call(name, json!({"flight_id":id,"seq":seq,"max_bytes":size-1}));
        assert!(serde_json::to_vec(&shorter).unwrap().len() < size);
        let end = result["items"].as_array().unwrap().len();
        assert_eq!(shorter["next_offset"], end - 1);
        assert_eq!(shorter["truncated"], true);
        let last = server.call(name, json!({"flight_id":id,"seq":seq,"offset":end-1}));
        assert_eq!(last["items"], json!([result["items"][end - 1]]));
        assert_eq!(last["next_offset"], Value::Null);
        assert_eq!(last["truncated"], result["truncated"]);
        let empty = server.call(name, json!({"flight_id":id,"seq":seq,"offset":end}));
        assert_eq!(empty["items"], json!([]));
        assert_eq!(empty["next_offset"], Value::Null);
        let bytes = empty.to_string().len();
        let error = server.tool(
            name,
            json!({"flight_id":id,"seq":seq,"offset":end,"max_bytes":bytes-1}),
        );
        assert_eq!(
            error["error"]["message"],
            "max_bytes cannot hold snapshot metadata"
        );
        let mut one = result;
        one["items"].as_array_mut().unwrap().truncate(1);
        one["truncated"] = true.into();
        one["next_offset"] = 1.into();
        let budget = one.to_string().len();
        assert_eq!(
            server.call(name, json!({"flight_id":id,"seq":seq,"max_bytes":budget})),
            one
        );
        let error = server.tool(name, json!({"flight_id":id,"seq":seq,"max_bytes":budget-1}));
        assert_eq!(
            error["error"]["message"],
            "max_bytes cannot hold one snapshot item"
        );
        server.error(name, json!({"flight_id":id,"seq":seq,"offset":end+1}));
    }
    for extra in [
        json!({"offset":-1}),
        json!({"digest":"abc"}),
        json!({"max_bytes":0}),
        json!({"max_bytes":262145}),
    ] {
        let mut args = extra;
        args["flight_id"] = id.into();
        args["seq"] = 1.into();
        server.error(name, args);
    }
    server.finish();
}

#[test]
fn structured_reads_require_one_valid_committed_link_and_verified_content() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let writer = FlightWriter::open(&root, FlightConfig::default());
    let dir = writer.path().unwrap();
    let id = writer.id().unwrap();
    let limits = SnapshotLimits::default();
    let snapshot = AxTreeSnapshot {
        nodes: vec![TreeNode::default()],
    };
    writer
        .enqueue(
            snapshot
                .clone()
                .into_event(FlightMode::Full, limits)
                .unwrap(),
        )
        .unwrap();
    writer.finish(0).unwrap();
    let metadata = FlightWriter::open(
        &root,
        FlightConfig {
            mode: FlightMode::Metadata,
            ..FlightConfig::default()
        },
    );
    metadata
        .enqueue(snapshot.into_event(FlightMode::Metadata, limits).unwrap())
        .unwrap();
    metadata.finish(0).unwrap();
    let mut server = snapshot_server(&root);
    let name = "flight_get_snapshot";
    let args = json!({"flight_id":id,"seq":1});
    let error = |server: &mut Probe, args: &Value, message: &str| {
        let reply = server.tool(name, args.clone());
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        assert_eq!(reply["result"]["content"][0]["text"], message);
    };
    error(
        &mut server,
        &json!({"flight_id":metadata.id().unwrap(),"seq":1}),
        "snapshot not found",
    );
    error(
        &mut server,
        &json!({"flight_id":id,"seq":2}),
        "snapshot not found",
    );
    let events = dir.join("events.jsonl");
    let line = fs::read_to_string(&events).unwrap();
    let row: Value = serde_json::from_str(&line).unwrap();
    let digest = row["blob_refs"][0].as_str().unwrap();
    let invalid = "invalid structured snapshot";
    for (pointer, value) in [
        ("/blob_refs", json!([digest, digest])),
        ("/blob_refs", json!([])),
        ("/blob_refs", json!(["../outside"])),
        ("/blob_refs", json!(["A".repeat(64)])),
        ("/attrs/node_count", json!(2)),
        ("/attrs/snapshot_kind", json!("dom_tree")),
        ("/event_name", json!("mark")),
    ] {
        let mut changed = row.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        fs::write(&events, format!("{changed}\n")).unwrap();
        error(&mut server, &args, invalid);
    }
    let mut extra_tick = row.clone();
    extra_tick["attrs"]["tick"] = json!(1);
    fs::write(&events, format!("{extra_tick}\n")).unwrap();
    error(&mut server, &args, invalid);
    fs::write(&events, line.repeat(2)).unwrap();
    error(&mut server, &args, invalid);
    fs::write(&events, format!("{line}{}", line.trim_end())).unwrap();
    assert_eq!(server.call(name, args.clone())["snapshot_kind"], "ax_tree");
    let oversized = FlightRedactor::blob(&"x".repeat(MAX_SNAPSHOT_BYTES + 1));
    let mut changed = row.clone();
    let large_digest = flight_recorder::blobs::store(&dir.join("blobs"), &oversized).unwrap();
    changed["blob_refs"] = json!([large_digest]);
    fs::write(&events, format!("{changed}\n")).unwrap();
    error(&mut server, &args, invalid);
    fs::write(&events, line).unwrap();
    let screen = dir.join("snapshots/1.json.gz");
    fs::write(&screen, "corrupt").unwrap();
    server.error(name, args.clone());
    fs::remove_file(screen).unwrap();
    let path = dir.join("blobs").join(digest);
    fs::write(&path, "corrupt").unwrap();
    error(&mut server, &args, invalid);
    fs::remove_file(&path).unwrap();
    error(&mut server, &args, invalid);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(dir.join("events.jsonl"), path).unwrap();
        error(&mut server, &args, invalid);
    }
    server.finish();
}
