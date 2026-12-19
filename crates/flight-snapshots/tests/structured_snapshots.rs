use flight_recorder::{
    Event, FlightConfig, FlightMode, FlightRedactor, FlightWriter, RedactedEvent,
    query::EventBatches,
    redact::{REDACTED, scan_for_secrets, scan_literals},
    scrub,
};
use flight_snapshots::{
    AxTreeSnapshot, DomNode, DomTreeSnapshot, MAX_SNAPSHOT_BYTES, NodeFlag, NodeRole,
    SimStateSnapshot, SnapshotLimits, TreeNode, decode_snapshot,
};
use serde_json::{Value, json};
use std::{fs, path::Path};

fn rows(path: &Path) -> Vec<flight_recorder::EventRecord> {
    EventBatches::open(path)
        .unwrap()
        .flat_map(Result::unwrap)
        .collect()
}

fn capture(event: RedactedEvent) -> Value {
    let temp = tempfile::tempdir().unwrap();
    let writer = FlightWriter::open(temp.path(), FlightConfig::default());
    let dir = writer.path().unwrap();
    assert_eq!(writer.enqueue(event), Some(1));
    writer.finish(0).unwrap();
    let events = rows(dir);
    let event = &events[0];
    assert_eq!(event.event_name, "screen.keyframe");
    assert_eq!(event.blob_refs.len(), 1);
    let bytes = scrub::read_blob(dir, &event.blob_refs[0]).unwrap();
    assert!(bytes.len() <= MAX_SNAPSHOT_BYTES);
    let envelope = decode_snapshot(&bytes).unwrap();
    let value = serde_json::to_value(envelope).unwrap();
    assert_eq!(event.attrs["snapshot_kind"], value["snapshot_kind"]);
    assert_eq!(event.attrs["node_count"], value["node_count"]);
    assert_eq!(event.attrs.get("tick"), value.get("tick"));
    value
}

fn tree(nodes: Vec<TreeNode>, limits: SnapshotLimits) -> Value {
    capture(
        AxTreeSnapshot { nodes }
            .into_event(FlightMode::Full, limits)
            .unwrap(),
    )
}

#[test]
fn accessibility_withholds_protected_subtrees_and_deduplicates() {
    let token = format!("sk-{}", "a".repeat(27));
    let private = format!("{}{}", "unmarked", "é");
    let mut nodes = vec![TreeNode {
        role: NodeRole::Window,
        label: Some(token.clone()),
        value: Some(token.clone()),
        ..TreeNode::default()
    }];
    for flag in [
        NodeFlag::Masked,
        NodeFlag::Password,
        NodeFlag::Secure,
        NodeFlag::Secret,
        NodeFlag::Payment,
    ] {
        let parent = nodes.len();
        nodes.push(TreeNode {
            parent: Some(0),
            role: NodeRole::TextBox,
            bounds: [1, 2, 80, 20],
            flags: [flag, NodeFlag::Focused].into(),
            label: Some(private.clone()),
            value: Some(private.clone()),
            url: Some(format!("https://example.invalid/{private}")),
            ..TreeNode::default()
        });
        nodes.push(TreeNode {
            parent: Some(parent),
            label: Some(private.clone()),
            ..TreeNode::default()
        });
        nodes.push(TreeNode {
            parent: Some(parent + 1),
            value: Some(private.clone()),
            ..TreeNode::default()
        });
    }
    let next = nodes.len();
    nodes.push(TreeNode {
        parent: Some(0),
        role: NodeRole::Group,
        ..TreeNode::default()
    });
    nodes.push(TreeNode {
        parent: Some(next),
        role: NodeRole::Button,
        ..TreeNode::default()
    });
    let snapshot = AxTreeSnapshot { nodes };
    let temp = tempfile::tempdir().unwrap();
    let writer = FlightWriter::open(temp.path(), FlightConfig::default());
    let dir = writer.path().unwrap();
    for seq in [1, 2] {
        let event = snapshot
            .clone()
            .into_event(FlightMode::Full, SnapshotLimits::default())
            .unwrap();
        assert_eq!(writer.enqueue(event), Some(seq));
    }
    writer.finish(0).unwrap();
    let events = rows(dir);
    assert_eq!(
        events[0].attrs,
        json!({"snapshot_kind":"ax_tree","node_count":8})
    );
    assert_eq!(events[0].blob_refs, events[1].blob_refs);
    assert_eq!(fs::read_dir(dir.join("blobs")).unwrap().count(), 1);
    assert!(scrub::read_snapshot(dir, 1).unwrap().is_none());
    let bytes = scrub::read_blob(dir, &events[0].blob_refs[0]).unwrap();
    let snapshot = serde_json::to_value(decode_snapshot(&bytes).unwrap()).unwrap();
    assert_eq!(snapshot["truncated"], true);
    assert_eq!(snapshot["omitted_nodes"], 10);
    let items = snapshot["items"].as_array().unwrap();
    assert_eq!(items[0]["label"], REDACTED);
    assert_eq!(items[0]["value"], REDACTED);
    for item in &items[1..6] {
        assert_eq!(item["bounds"], json!([1, 2, 80, 20]));
        assert_eq!(item["role"], "textbox");
        assert_eq!(item["value_len"], private.chars().count());
        assert_eq!(item["flags"].as_array().unwrap().len(), 2);
        assert!(
            item.get("label").is_none() && item.get("value").is_none() && item.get("url").is_none()
        );
    }
    assert_eq!(items[7]["parent"], 6);
    for data in [
        bytes,
        fs::read(dir.join("events.jsonl")).unwrap(),
        fs::read(dir.join("manifest.json")).unwrap(),
    ] {
        let text = std::str::from_utf8(&data).unwrap();
        assert!(scan_for_secrets(text).is_empty());
        assert!(scan_literals(text, &[private.clone(), token.clone()]).is_empty());
    }
}

#[test]
fn document_hints_are_case_insensitive_and_urls_lose_sensitive_parts() {
    let private = ["never", "persist"].concat();
    let mut nodes = vec![DomNode {
        node: TreeNode {
            role: NodeRole::Main,
            ..TreeNode::default()
        },
        ..DomNode::default()
    }];
    for (input, hint) in [
        ("PassWord", ""),
        ("text", "section-one CURRENT-password"),
        ("", "new-password"),
        ("", "one-TIME-code"),
        ("", "billing CC-number"),
        ("", "cc-exp-year"),
    ] {
        nodes.push(DomNode {
            input_type: input.into(),
            autocomplete: hint.into(),
            node: TreeNode {
                parent: Some(0),
                role: NodeRole::Input,
                label: Some(private.clone()),
                value: Some(private.clone()),
                ..TreeNode::default()
            },
        });
    }
    let user_info = format!("{private}:{private}");
    nodes.push(DomNode {
        node: TreeNode {
            role: NodeRole::Link,
            parent: Some(0),
            bounds: [2, 5, 8, 9],
            url: Some(format!(
                "https://{user_info}@example.invalid/path?x={private}#{private}"
            )),
            flags: [NodeFlag::Interactive].into(),
            ..TreeNode::default()
        },
        ..DomNode::default()
    });
    nodes.push(DomNode {
        node: TreeNode {
            url: Some(format!("https:///example.invalid/{private}")),
            ..TreeNode::default()
        },
        ..DomNode::default()
    });
    let snapshot = capture(
        DomTreeSnapshot { nodes }
            .into_event(FlightMode::Full, SnapshotLimits::default())
            .unwrap(),
    );
    assert_eq!(snapshot["snapshot_kind"], "dom_tree");
    assert_eq!(snapshot["items"][0]["role"], "main");
    for index in 1..=6 {
        assert_eq!(snapshot["items"][index]["value_len"], private.len());
    }
    assert_eq!(
        snapshot["items"][7],
        json!({"parent":0, "role":"link","bounds":[2,5,8,9],
        "flags":["interactive"],"url":"https://example.invalid/path"})
    );
    assert!(snapshot["items"][8].get("url").is_none());
    assert!(!snapshot.to_string().contains(&private));
}

fn simulation() -> SimStateSnapshot {
    let private = ["local", "only"].concat();
    SimStateSnapshot {
        tick: 42,
        frame: 9,
        entities: [
            (
                "z".into(),
                json!({"position":{"y":1,"x":2},"token":private}),
            ),
            ("api_key".into(), json!(private)),
        ]
        .into(),
        metrics: [("speed".into(), json!(3.5)), ("a".into(), json!(1))].into(),
    }
}

#[test]
fn simulation_hash_covers_sorted_redacted_retained_items_only() {
    for count in [3, 4] {
        let limits = SnapshotLimits {
            max_nodes: count,
            ..SnapshotLimits::default()
        };
        let snapshot = capture(simulation().into_event(FlightMode::Full, limits).unwrap());
        let expected = json!([
            {"kind":"entity","key":"api_key","value":REDACTED},
            {"kind":"entity","key":"z","value":{"position":{"x":2,"y":1},"token":REDACTED}},
            {"kind":"metric","key":"a","value":1}, {"kind":"metric","key":"speed","value":3.5}
        ]);
        let items = json!(&expected.as_array().unwrap()[..count]);
        assert_eq!(snapshot["items"], items);
        assert_eq!(
            snapshot["state_hash"],
            FlightRedactor::json_blob(&items).digest()
        );
        assert_eq!(snapshot["tick"], 42);
        assert_eq!(snapshot["frame"], 9);
        assert_eq!(snapshot["omitted_nodes"], 4 - count);
        let mut forged = snapshot.clone();
        forged["items"][0]["value"] = json!(["local", "only"].concat());
        forged["state_hash"] = FlightRedactor::json_blob(&forged["items"]).digest().into();
        assert!(decode_snapshot(&serde_json::to_vec(&forged).unwrap()).is_err());
        forged = snapshot;
        forged["frame"] = Value::Null;
        assert!(decode_snapshot(&serde_json::to_vec(&forged).unwrap()).is_err());
    }
}

#[test]
fn simulation_fractional_values_round_trip_without_changing_the_hash() {
    let values: Vec<f64> = (1..=100).map(|i| 1.0 / f64::from(i)).collect();
    let state = SimStateSnapshot {
        metrics: [("samples".into(), json!(values))].into(),
        ..SimStateSnapshot::default()
    };
    let snapshot = capture(
        state
            .into_event(FlightMode::Full, SnapshotLimits::default())
            .unwrap(),
    );
    assert_eq!(snapshot["items"][0]["value"], json!(values));
    let mut forged = snapshot;
    forged["state_hash"] = json!("0".repeat(64));
    assert!(decode_snapshot(&serde_json::to_vec(&forged).unwrap()).is_err());
}

#[test]
fn metadata_never_enqueues_blobs_and_filters_untrusted_attributes() {
    let temp = tempfile::tempdir().unwrap();
    let writer = FlightWriter::open(
        temp.path(),
        FlightConfig {
            mode: FlightMode::Metadata,
            ..FlightConfig::default()
        },
    );
    let dir = writer.path().unwrap();
    for mode in [FlightMode::Metadata, FlightMode::Full] {
        let event = simulation()
            .into_event(mode, SnapshotLimits::default())
            .unwrap();
        writer.enqueue(event).unwrap();
        let mut event = Event::new("screen.keyframe");
        event.attrs =
            json!({"snapshot_kind":"AX_TREE","node_count":-1,"tick":1.5,"blob_refs":["fake"]});
        writer.enqueue(FlightRedactor::event(event, mode)).unwrap();
    }
    writer.finish(0).unwrap();
    let events = rows(dir);
    assert_eq!(events.len(), 4);
    for pair in events.as_chunks::<2>().0 {
        assert_eq!(
            pair[0].attrs,
            json!({"snapshot_kind":"sim_state","node_count":4,"tick":42})
        );
        assert_eq!(pair[1].attrs, json!({}));
        assert!(pair.iter().all(|row| row.blob_refs.is_empty()));
    }
    assert!(!dir.join("blobs").exists());
}

#[test]
fn limits_bound_depth_count_and_encoded_bytes_without_recursive_trees() {
    for (max_nodes, max_depth) in [(0, 1), (1, 0), (2049, 1), (1, 65)] {
        let limits = SnapshotLimits {
            max_nodes,
            max_depth,
        };
        assert!(
            AxTreeSnapshot::default()
                .into_event(FlightMode::Full, limits)
                .is_err()
        );
    }
    let chain = (0usize..20_000)
        .map(|index| TreeNode {
            parent: index.checked_sub(1),
            ..TreeNode::default()
        })
        .collect();
    let deep = tree(chain, SnapshotLimits::default());
    assert_eq!(deep["node_count"], 64);
    assert_eq!(deep["omitted_nodes"], 20_000 - 64);
    let wide = tree(vec![TreeNode::default(); 2049], SnapshotLimits::default());
    assert_eq!(wide["node_count"], 2048);
    assert_eq!(wide["omitted_nodes"], 1);
    let large = tree(
        vec![
            TreeNode {
                label: Some("é".repeat(180_000)),
                ..TreeNode::default()
            };
            3
        ],
        SnapshotLimits::default(),
    );
    assert_eq!(large["node_count"], 2);
    assert_eq!(large["omitted_nodes"], 1);
    let mut state = simulation();
    state
        .metrics
        .insert("b".into(), json!("x".repeat(MAX_SNAPSHOT_BYTES - 110)));
    let snapshot = capture(
        state
            .into_event(FlightMode::Full, SnapshotLimits::default())
            .unwrap(),
    );
    assert_eq!(snapshot["node_count"], 3);
    assert_eq!(snapshot["omitted_nodes"], 2);
    assert_eq!(
        snapshot["state_hash"],
        FlightRedactor::json_blob(&snapshot["items"]).digest()
    );
}

#[test]
fn decoder_checks_topology_shape_and_withholding() {
    let valid = json!({"snapshot_kind":"ax_tree","node_count":1,"truncated":false,"omitted_nodes":0,
        "items":[{"parent":null,"role":"button","label":"Continue","bounds":[0,0,80,20],"flags":[]}]});
    assert!(decode_snapshot(&serde_json::to_vec(&valid).unwrap()).is_ok());
    for (field, value) in [
        ("parent", json!(0)),
        ("role", json!("unknown-role")),
        ("flags", json!(["masked"])),
        ("url", json!("https://example.invalid/path?q=text")),
        ("extra", json!(false)),
    ] {
        let mut invalid = valid.clone();
        invalid["items"][0][field] = value;
        assert!(
            decode_snapshot(&serde_json::to_vec(&invalid).unwrap()).is_err(),
            "{field}"
        );
    }
    let mut invalid = valid;
    invalid["items"][0]["flags"] = json!(["secure"]);
    invalid["items"][0].as_object_mut().unwrap().remove("label");
    invalid["items"]
        .as_array_mut()
        .unwrap()
        .push(json!({"parent":0,"role":"text","bounds":[0,0,0,0],"flags":[]}));
    invalid["node_count"] = json!(2);
    assert!(decode_snapshot(&serde_json::to_vec(&invalid).unwrap()).is_err());
    assert!(decode_snapshot(&vec![b' '; MAX_SNAPSHOT_BYTES + 1]).is_err());
}
