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

#[test]
fn partial_reads_verify_the_whole_attachment() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("blobs");
    std::fs::create_dir(&dir).unwrap();
    let text = "abcdefgh".repeat(8192);
    let payload = FlightRedactor::blob(&text);
    let digest = blobs::store(&dir, &payload).unwrap();
    let read = |offset| flight_recorder::scrub::read_blob_range(root.path(), &digest, offset, 7);
    let page = read(16382).unwrap();
    assert_eq!(page.bytes, text.as_bytes()[16382..16389]);
    assert_eq!(page.total_bytes, text.len() as u64);
    assert!(read(page.total_bytes).unwrap().bytes.is_empty());
    assert!(read(page.total_bytes + 1).is_err());
    let mut changed = text.into_bytes();
    changed[0] = b'!';
    std::fs::write(dir.join(digest.clone()), changed).unwrap();
    assert!(read(16382).is_err());
}
