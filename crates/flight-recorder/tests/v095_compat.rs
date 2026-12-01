use flate2::read::GzDecoder;
use flight_recorder::{
    EventRecord, FlightConfig, FlightError, Manifest, ScrubAllowlist, fixture, perfetto, query,
    scrub,
};
use serde_json::{Value, json};
use std::{fs, path::Path};

fn legacy_manifest() -> Value {
    json!({
        "schema_version":1, "flight_id":"0123456789abcdef0123456789abcdef",
        "command":"chat", "mode":"full", "started_at_ms":10, "talaria_version":"0.9.5",
        "terminal":{"cols":80,"rows":24}, "pinned":false, "pin_reasons":[],
        "dropped_events":0, "event_count":3, "marks":[]
    })
}

fn event(seq: u64, name: &str) -> EventRecord {
    serde_json::from_value(json!({
        "seq":seq,"ts_ms":10+seq,"event_name":name,"severity":"info",
        "attrs":{"overlay":"picker","action":"choose","message_kind":"chosen","body":"private note"},
        "effects":["ack","private note"],"errors":[],"notices":[],"blob_refs":[]
    })).unwrap()
}

#[test]
fn reads_talaria_v095_manifest_and_scrubs_with_custom_allowlist() {
    let tmp = tempfile::tempdir().unwrap();
    let old = legacy_manifest();
    let dir = tmp.path().join(old["flight_id"].as_str().unwrap());
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("manifest.json"), old.to_string()).unwrap();
    let mut manifest = Manifest::read(&dir).unwrap();
    assert_eq!(
        (&*manifest.app_name, &*manifest.app_version),
        ("talaria", "0.9.5")
    );
    let new = serde_json::to_value(&manifest).unwrap();
    assert_eq!(new["app_version"], "0.9.5");
    assert_eq!(new["app_name"], "talaria");
    assert!(new.get("talaria_version").is_none());
    let (_, rows) = query::list(tmp.path(), 1).unwrap();
    assert!(rows[0].get("app_name").is_none());
    assert!(serde_json::to_vec(&rows[0]).unwrap().len() <= 384);
    let events = [
        event(1, "menu.chosen"),
        event(2, "wire.http.request"),
        event(3, "proc.spawn"),
    ];
    let core = ScrubAllowlist::core();
    let app_names = ScrubAllowlist::default()
        .with_event_names(["menu.chosen"])
        .with_overlays(["picker"])
        .with_actions(["choose"])
        .with_message_kinds(["chosen"])
        .with_effect_kinds(["ack"]);
    let mut custom = core.clone();
    custom.extend(&app_names);
    for (list, attrs, effects, name) in [
        (&core, json!({}), json!([]), "unknown"),
        (
            &custom,
            json!({"overlay":"picker","action":"choose","message_kind":"chosen"}),
            json!(["ack"]),
            "menu.chosen",
        ),
    ] {
        let mut archive = Vec::new();
        scrub::write_bundle(&dir, &manifest, &events, false, true, list, &mut archive).unwrap();
        let value: Value = serde_json::from_reader(GzDecoder::new(archive.as_slice())).unwrap();
        let first = &value["events"][0];
        assert_eq!(first["event_name"], name);
        assert_eq!(first["attrs"], attrs);
        assert_eq!(first["effects"], effects);
        assert_eq!(value["events"][1]["event_name"], "wire.http.request");
        assert!(!value.to_string().contains("private note"));
        let trace = perfetto::trace(&manifest, &events, list);
        assert!(
            trace["traceEvents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["ph"] == "i" && r["name"] == name)
        );
    }
    for (app, label) in [("tAlArIa", "Talaria"), ("Example", "Example")] {
        manifest.app_name = app.to_owned();
        let trace = perfetto::trace(&manifest, &events, &core);
        let labels: Vec<_> = trace["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["name"] == "process_name")
            .map(|r| r["args"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            labels,
            [
                label.to_owned(),
                format!("{label} transports"),
                format!("{label} subprocesses")
            ]
        );
    }
    let defaults = FlightConfig::default();
    assert_eq!(
        (
            defaults.app_name.as_str(),
            defaults.app_version.as_str(),
            defaults.command.as_str()
        ),
        ("flight-recorder", env!("CARGO_PKG_VERSION"), "app")
    );
    let app = FlightConfig::for_app("Example", "1.2.3");
    assert_eq!(
        (app.app_name.as_str(), app.app_version.as_str()),
        ("Example", "1.2.3")
    );
    let mut invalid = old;
    invalid["schema_version"] = 2.into();
    fs::write(dir.join("manifest.json"), invalid.to_string()).unwrap();
    assert!(matches!(Manifest::read(&dir), Err(FlightError::Invalid(_))));
    fs::write(dir.join("manifest.json"), b"{").unwrap();
    assert!(matches!(Manifest::read(&dir), Err(FlightError::Invalid(_))));
}

struct Harness {
    fail: bool,
}

#[test]
fn large_log_preserves_order_and_recovers_only_the_final_incomplete_row() {
    use std::io::{BufWriter, Write};
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("events.jsonl");
    let mut file = BufWriter::new(fs::File::create(&log).unwrap());
    let mut row = event(1, "input.key");
    row.attrs["body"] = "x".repeat(2048).into();
    for seq in 1..=5000 {
        row.seq = seq;
        serde_json::to_writer(&mut file, &row).unwrap();
        file.write_all(b"\n").unwrap();
    }
    let open = || {
        query::Recording::open(
            tmp.path().to_owned(),
            serde_json::from_value(legacy_manifest()).unwrap(),
        )
    };
    file.write_all(b"{").unwrap();
    file.flush().unwrap();
    let recovered = open().unwrap();
    assert!(recovered.truncated_tail);
    assert_eq!(recovered.events.len(), 5000);
    assert!(
        recovered
            .events
            .iter()
            .zip(1..)
            .all(|(e, seq)| e.seq == seq)
    );
    file.write_all(b"\n").unwrap();
    file.flush().unwrap();
    assert!(open().unwrap().truncated_tail);
    file.write_all(b"{}\n").unwrap();
    file.flush().unwrap();
    assert!(open().is_err());
}

impl fixture::FixtureHarness for Harness {
    fn emit(&self, plan: &fixture::FixturePlan, dir: &Path) -> Result<(), FlightError> {
        assert_eq!(plan.script["version"], 1);
        assert!(dir.join("steps.json").is_file());
        fixture::write_private_file(dir, "extra.txt", b"example")?;
        if self.fail {
            return Err(FlightError::Invalid("fixture failed"));
        }
        Ok(())
    }
}

#[test]
fn fixture_harness_publishes_all_files_or_rolls_back() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let manifest = serde_json::from_value(legacy_manifest()).unwrap();
    let list = ScrubAllowlist::core();
    let generic = root.join("generic");
    fixture::compile(
        root,
        &manifest,
        &[],
        &generic,
        &list,
        &fixture::GenericFixtureHarness,
    )
    .unwrap();
    assert_eq!(fs::read_dir(&generic).unwrap().count(), 1);
    assert!(generic.join("steps.json").is_file());
    let custom = root.join("custom");
    fixture::compile(
        root,
        &manifest,
        &[],
        &custom,
        &list,
        &Harness { fail: false },
    )
    .unwrap();
    assert_eq!(fs::read(custom.join("extra.txt")).unwrap(), b"example");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&custom).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(custom.join("extra.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let failed = root.join("failed");
    assert!(
        fixture::compile(
            root,
            &manifest,
            &[],
            &failed,
            &list,
            &Harness { fail: true }
        )
        .is_err()
    );
    assert!(!failed.exists());
    assert!(
        fixture::compile(
            root,
            &manifest,
            &[],
            &custom,
            &list,
            &Harness { fail: true }
        )
        .is_err()
    );
    assert_eq!(fs::read(custom.join("extra.txt")).unwrap(), b"example");
    assert_eq!(fs::read_dir(root).unwrap().count(), 2);
    for name in ["", ".", "..", "../escaped", "/absolute", "x/y", r"x\y"] {
        assert!(
            fixture::write_private_file(&custom, name, b"example").is_err(),
            "{name}"
        );
    }
}
