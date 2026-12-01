use flight_recorder::{FlightRedactor, blobs};

#[test]
fn identical_payloads_deduplicate_by_sha256_digest() {
    let dir = tempfile::tempdir().unwrap();
    let payload = FlightRedactor::blob("abc");
    let digest = blobs::store(dir.path(), &payload).unwrap();
    assert_eq!(
        digest,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(blobs::store(dir.path(), &payload).unwrap(), digest);
    assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    assert_eq!(blobs::read(dir.path(), &digest).unwrap(), b"abc");
    std::fs::write(dir.path().join(&digest), "corrupt").unwrap();
    assert!(blobs::read(dir.path(), &digest).is_err());
    assert!(blobs::store(dir.path(), &payload).is_err());
    assert!(blobs::read(dir.path(), "../manifest.json").is_err());
}
