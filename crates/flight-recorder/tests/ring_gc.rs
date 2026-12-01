use flight_recorder::{FlightConfig, FlightWriter, Manifest, RingPolicy, ring};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn finished_flight(root: &Path) -> PathBuf {
    let writer = FlightWriter::open(root, FlightConfig::default());
    let dir = writer.path().unwrap().to_owned();
    writer.finish(0).unwrap();
    dir
}

#[test]
fn interrupted_flights_are_evicted_by_age_or_size_after_the_lock_is_released() {
    for age_limit in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let dir = finished_flight(root.path());
        let mut manifest = Manifest::read(&dir).unwrap();
        manifest.ended_at_ms = None;
        manifest.exit_code = None;
        let mut policy = RingPolicy::default();
        if age_limit {
            manifest.started_at_ms = 0;
        } else {
            policy.max_bytes = 0;
        }
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        assert_eq!(ring::cleanup(root.path(), policy).unwrap().evicted, 1);
        assert!(!dir.exists());
    }
}

#[test]
fn unreadable_or_invalid_manifest_does_not_block_retention_on_finish() {
    let root = tempfile::tempdir().unwrap();
    let corrupt = finished_flight(root.path());
    let unreadable = finished_flight(root.path());
    let wrong_id = finished_flight(root.path());
    let other_manifest = fs::read(corrupt.join("manifest.json")).unwrap();
    fs::write(wrong_id.join("manifest.json"), other_manifest).unwrap();
    fs::write(corrupt.join("manifest.json"), b"{").unwrap();
    fs::remove_file(unreadable.join("manifest.json")).unwrap();
    fs::create_dir(unreadable.join("manifest.json")).unwrap();
    let peer = FlightWriter::open(
        root.path(),
        FlightConfig {
            ring: RingPolicy {
                max_bytes: 0,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let peer_dir = peer.path().unwrap().to_owned();
    assert_eq!(peer.finish(0).unwrap().evicted, 1);
    assert!(!peer_dir.exists());
    for dir in [corrupt, unreadable, wrong_id] {
        assert!(dir.exists());
    }
}

#[test]
fn concurrent_active_flight_is_never_evicted_by_peer_cleanup() {
    let root = tempfile::tempdir().unwrap();
    let active = FlightWriter::open(root.path(), FlightConfig::default());
    let active_path = active.path().unwrap().to_owned();
    // Model the interval between publishing the final manifest and releasing the lock.
    let manifest_path = active_path.join("manifest.json");
    let mut manifest = flight_recorder::Manifest::read(&active_path).unwrap();
    manifest.ended_at_ms = Some(manifest.started_at_ms);
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let peer = FlightWriter::open(root.path(), FlightConfig::default());
    let peer_path = peer.path().unwrap().to_owned();
    peer.finish(0).unwrap();
    let policy = RingPolicy {
        max_bytes: 0,
        ..Default::default()
    };
    ring::cleanup(root.path(), policy).unwrap();
    assert!(active_path.is_dir());
    assert!(!peer_path.exists());
    active.finish(0).unwrap();
    ring::cleanup(root.path(), policy).unwrap();
    assert!(!active_path.exists());
}

#[test]
fn pinned_flights_warn_and_oldest_clean_flight_is_removed_first() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let mut paths = Vec::new();
    for code in [1, 0, 0] {
        let writer = FlightWriter::open(root, FlightConfig::default());
        paths.push(writer.path().unwrap().to_owned());
        writer.finish(code).unwrap();
    }
    let mut oldest = flight_recorder::Manifest::read(&paths[1]).unwrap();
    oldest.started_at_ms = 0;
    std::fs::write(
        paths[1].join("manifest.json"),
        serde_json::to_vec(&oldest).unwrap(),
    )
    .unwrap();
    let report = ring::cleanup(
        root,
        RingPolicy {
            max_pinned_bytes: 0,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.evicted, 1);
    assert!(report.warning.is_some());
    assert!(paths[0].is_dir() && !paths[1].exists() && paths[2].is_dir());
}
