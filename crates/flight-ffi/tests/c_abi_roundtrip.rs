use flight_ffi::{FlightFfiStatus as Status, *};
use flight_recorder::{FlightMode, Manifest, PinReason, Severity, blobs, query, redact};
use flight_sql::{FlightIndex, QueryOptions};
use serde_json::{Value, json};
use std::{ffi::CStr, fs, path::Path, ptr};

#[expect(unsafe_code)]
fn last_error() -> String {
    // SAFETY: Copy the borrowed, terminated message on the same thread immediately.
    unsafe { CStr::from_ptr(flight_ffi_last_error()) }
        .to_str()
        .unwrap()
        .to_owned()
}

#[expect(unsafe_code)]
fn open(root: &Path, mode: i32) -> *mut FlightRecorderHandle {
    let bytes = root.to_str().unwrap().as_bytes();
    let mut handle = ptr::null_mut();
    // SAFETY: The path stays live during open. The local output is exclusive.
    let status = unsafe { flight_ffi_open(bytes.as_ptr(), bytes.len(), mode, &mut handle) };
    assert_eq!(status, Status::Ok);
    assert!(!handle.is_null());
    assert_eq!(last_error(), "");
    handle
}

fn verify_readers(root: &Path, dir: &Path, manifest: &Manifest) {
    let mut index = FlightIndex::build(
        [Ok((Manifest::read(dir).unwrap(), dir.to_owned()))],
        &[root.to_owned()],
    )
    .unwrap();
    let rows = index
        .query(
            "SELECT seq, event_name, cause_seq, span_id FROM events ORDER BY seq",
            QueryOptions::default(),
        )
        .unwrap()
        .rows;
    assert_eq!(
        json!(rows),
        json!([
            [1, "step.start", null, null],
            [2, "masked_char", null, null],
            [3, "step.failed", 1, 47]
        ])
    );
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"flight_bundle_summary","arguments":{"flight_id":manifest.flight_id}
    }});
    let mut output = Vec::new();
    flight_mcp::serve(
        [root.to_owned()],
        format!("{request}\n").as_bytes(),
        &mut output,
    )
    .unwrap();
    let response: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(response["id"], 1);
    assert_ne!(response["result"]["isError"], true);
    let summary = &response["result"]["structuredContent"];
    assert_eq!(summary["flight_id"], manifest.flight_id);
    assert_eq!(summary["mode"], json!(manifest.mode));
    assert_eq!(summary["event_count"], 3);
    assert_eq!(summary["first_error"]["event_name"], "step.failed");
    assert_eq!(summary["active"], false);
}

fn verify_bundle(root: &Path, mode: FlightMode, forbidden: &[String]) {
    assert_eq!(query::flights(root).unwrap().len(), 1);
    let (dir, manifest) = query::select(root, None).unwrap();
    assert_eq!(manifest.mode, mode);
    assert_eq!(manifest.exit_code, Some(7));
    assert_eq!(manifest.event_count, 3);
    assert_eq!(manifest.first_error_seq, Some(3));
    assert!(manifest.pin_reasons.contains(&PinReason::UserMark));
    assert!(!dir.join("terminal.cast").exists());
    let check = |text: &str| {
        assert!(redact::scan_for_secrets(text).is_empty());
        assert!(redact::scan_literals(text, forbidden).is_empty());
    };
    for file in ["manifest.json", "events.jsonl"] {
        check(&fs::read_to_string(dir.join(file)).unwrap());
    }
    verify_readers(root, &dir, &manifest);
    let recording = query::Recording::open(dir.clone(), manifest).unwrap();
    assert!(!recording.truncated_tail);
    let [first, masked, linked] = recording.events.as_slice() else {
        panic!("missing events")
    };
    assert_eq!(first.severity, Severity::Info);
    assert_eq!(masked.attrs, json!({"len_after": forbidden[0].len()}));
    assert_eq!(linked.cause_seq, Some(first.seq));
    assert_eq!(linked.span_id, Some(47));
    assert_eq!(linked.severity, Severity::Error);
    assert_eq!(linked.attrs["count"], 4);
    let request_id = linked.request_id.as_deref().unwrap();
    if mode == FlightMode::Full {
        assert_eq!(request_id, "call-α");
        assert_eq!(linked.attrs["action"], "step.run");
        assert_eq!(linked.attrs["note"], redact::REDACTED);
        assert_eq!(linked.attrs["header"], redact::REDACTED);
        assert_eq!(linked.blob_refs.len(), 1);
        assert_eq!(fs::read_dir(dir.join("blobs")).unwrap().count(), 1);
        let bytes = blobs::read(&dir.join("blobs"), &linked.blob_refs[0]).unwrap();
        check(str::from_utf8(&bytes).unwrap());
        let blob: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(blob["note"], redact::REDACTED);
        assert_eq!(blob["header"], redact::REDACTED);
        assert_eq!(blob["url"], "https://example.invalid/?token=%5Bredacted%5D");
        assert_eq!(blob["data"], "λ");
    } else {
        assert_eq!(request_id.len(), 64);
        assert!(request_id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(linked.attrs, json!({"count":4}));
        assert!(linked.blob_refs.is_empty());
        assert!(!dir.join("blobs").exists());
    }
}

#[test]
#[expect(unsafe_code)]
fn records_and_redacts_in_all_modes() {
    let forbidden = [
        format!("sk-{}", "a".repeat(24)),
        "b".repeat(25),
        "c".repeat(26),
    ];
    let data = json!({
        "note":forbidden[0], "header":format!("Bearer {}", forbidden[1]),
        "url":format!("https://example.invalid/?token={}", forbidden[2]),
        "data":"λ", "count":4, "action":"step.run"
    });
    assert!(!redact::scan_for_secrets(&data.to_string()).is_empty());
    for (code, mode) in [
        (2, FlightMode::Full),
        (1, FlightMode::Metadata),
        (0, FlightMode::Off),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("recordings");
        let handle = open(&root, code);
        let expected = if code == 0 { [0, 0, 0] } else { [1, 2, 3] };
        let mut seq = 100;
        // SAFETY: Only this thread owns handle. Buffers and the exclusive output
        // stay live and disjoint. All calls precede the single free.
        unsafe {
            let name = b"step.start";
            assert_eq!(
                flight_ffi_enqueue(
                    handle,
                    name.as_ptr(),
                    name.len(),
                    b"{}".as_ptr(),
                    2,
                    &mut seq
                ),
                Status::Ok
            );
            let cause = seq;
            assert_eq!(seq, expected[0]);
            assert_eq!(
                flight_ffi_masked_input(handle, forbidden[0].len(), &mut seq),
                Status::Ok
            );
            assert_eq!(seq, expected[1]);
            let name = b"step.failed";
            let fields =
                json!({"severity":"error","cause_seq":cause,"span_id":47,"request_id":"call-α",
                "attrs":data,"pin":"user_mark","json_blob":data})
                .to_string();
            assert_eq!(
                flight_ffi_enqueue(
                    handle,
                    name.as_ptr(),
                    name.len(),
                    fields.as_ptr(),
                    fields.len(),
                    &mut seq
                ),
                Status::Ok
            );
            drop(fields);
            assert_eq!(seq, expected[2]);
            assert_eq!(
                flight_ffi_flush(handle, 0),
                if code == 0 {
                    Status::Ok
                } else {
                    Status::Timeout
                }
            );
            assert_eq!(flight_ffi_flush(handle, 5000), Status::Ok);
            assert_eq!(last_error(), "");
            assert_eq!(flight_ffi_finish(handle, 7), Status::Ok);
            assert_eq!(flight_ffi_finish(handle, 21), Status::Ok);
            assert_eq!(flight_ffi_flush(handle, 100), Status::Closed);
            assert_eq!(flight_ffi_masked_input(handle, 8, &mut seq), Status::Closed);
            assert_eq!(seq, 0);
            assert_eq!(
                flight_ffi_enqueue(handle, ptr::null(), 0, ptr::null(), 0, &mut seq),
                Status::Closed
            );
            assert_eq!(last_error(), "recorder closed");
            assert_eq!(flight_ffi_free(handle), Status::Ok);
        }
        if mode == FlightMode::Off {
            assert!(!root.exists());
        } else {
            verify_bundle(&root, mode, &forbidden);
        }
    }
}

#[test]
#[expect(unsafe_code)]
fn free_finishes_an_unfinished_recording_once() {
    let temp = tempfile::tempdir().unwrap();
    let handle = open(temp.path(), 2);
    let mut seq = 0;
    // SAFETY: This thread alone owns the live handle and output until the single free.
    unsafe {
        assert_eq!(flight_ffi_masked_input(handle, 3, &mut seq), Status::Ok);
        assert_eq!(flight_ffi_free(handle), Status::Ok);
        assert_eq!(flight_ffi_free(ptr::null_mut()), Status::Ok);
    }
    let (_, manifest) = query::select(temp.path(), None).unwrap();
    assert_eq!(manifest.exit_code, Some(0));
    assert_eq!(manifest.event_count, 1);
    assert!(manifest.ended_at_ms.is_some());
}

#[test]
#[expect(unsafe_code)]
fn invalid_roots_return_fixed_errors_and_never_publish_a_handle() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("regular-file");
    fs::write(&file, []).unwrap();
    let storage = file.to_str().unwrap().as_bytes();
    for (root, mode, expected) in [
        (b"".as_slice(), 0, Status::InvalidArgument),
        (b"a\0b", 0, Status::InvalidArgument),
        (b"\xff", 0, Status::InvalidUtf8),
        (storage, -1, Status::InvalidArgument),
        (storage, 3, Status::InvalidArgument),
        (storage, 2, Status::Storage),
        (&vec![b'x'; 4097], 0, Status::TooLarge),
    ] {
        let mut out = ptr::dangling_mut();
        // SAFETY: root stays live. The exclusive slot's old value is never dereferenced.
        let status = unsafe { flight_ffi_open(root.as_ptr(), root.len(), mode, &mut out) };
        assert_eq!(status, expected);
        assert!(out.is_null());
        assert!(!last_error().is_empty());
        assert!(!last_error().contains("regular-file"));
    }
}

#[test]
#[expect(unsafe_code)]
fn required_nulls_clear_outputs_and_errors_are_local_to_the_thread() {
    let mut out = ptr::dangling_mut();
    let mut seq = 7;
    let null = ptr::null_mut();
    let temp = tempfile::tempdir().unwrap();
    let handle = open(temp.path(), 0);
    // SAFETY: Null is checked explicitly. All non-null slots are local, exclusive
    // and disjoint. The live handle is used only here until its single free.
    unsafe {
        assert_eq!(
            flight_ffi_open(ptr::null(), 0, 0, ptr::null_mut()),
            Status::NullPointer
        );
        assert_eq!(
            flight_ffi_open(ptr::null(), 0, 0, &mut out),
            Status::NullPointer
        );
        assert!(out.is_null());
        assert_eq!(flight_ffi_flush(null, 1), Status::NullPointer);
        assert_eq!(flight_ffi_finish(null, 0), Status::NullPointer);
        assert_eq!(
            flight_ffi_masked_input(null, 1, &mut seq),
            Status::NullPointer
        );
        assert_eq!(seq, 0);
        assert_eq!(
            flight_ffi_masked_input(handle, 1, ptr::null_mut()),
            Status::NullPointer
        );
        let name = b"x".as_ptr();
        let fields = b"{}".as_ptr();
        for (h, n, f) in [
            (null, name, fields),
            (handle, ptr::null(), fields),
            (handle, name, ptr::null()),
        ] {
            seq = 7;
            assert_eq!(
                flight_ffi_enqueue(h, n, 1, f, 2, &mut seq),
                Status::NullPointer
            );
            assert_eq!(seq, 0);
        }
        assert_eq!(
            flight_ffi_enqueue(handle, name, 1, fields, 2, ptr::null_mut()),
            Status::NullPointer
        );
        assert_eq!(last_error(), "null pointer");
        assert_eq!(flight_ffi_abi_version(), 1);
        assert_eq!(last_error(), "null pointer");
    }
    std::thread::spawn(|| {
        assert_eq!(last_error(), "");
        let mut out = ptr::null_mut();
        // SAFETY: This independent thread owns the output slot and reads a static byte.
        let status = unsafe { flight_ffi_open(b"x".as_ptr(), 1, -1, &mut out) };
        assert_eq!(status, Status::InvalidArgument);
        assert_eq!(last_error(), "invalid argument");
    })
    .join()
    .unwrap();
    assert_eq!(last_error(), "null pointer");
    // SAFETY: The original thread still owns the only live handle.
    assert_eq!(unsafe { flight_ffi_free(handle) }, Status::Ok);
    assert_eq!(last_error(), "");
}

#[test]
#[expect(unsafe_code)]
fn malformed_events_fail_before_a_sequence_is_allocated() {
    let temp = tempfile::tempdir().unwrap();
    let handle = open(temp.path(), 2);
    let submit = |name: &[u8], fields: &[u8], expected| {
        let mut seq = 100;
        // SAFETY: Slices are live and disjoint, seq is exclusive and this test
        // owns handle for all invocations before the single free.
        let status = unsafe {
            flight_ffi_enqueue(
                handle,
                name.as_ptr(),
                name.len(),
                fields.as_ptr(),
                fields.len(),
                &mut seq,
            )
        };
        assert_eq!(status, expected);
        assert_eq!(seq, u64::from(expected == Status::Ok));
        assert_eq!(last_error().is_empty(), expected == Status::Ok);
    };
    submit(b"\xff", b"{}", Status::InvalidUtf8);
    submit(b"step", b"\xff", Status::InvalidUtf8);
    for name in [
        "",
        "2step",
        "a\0",
        "a b",
        "λ",
        &"x".repeat(129),
        &format!("sk-{}", "d".repeat(24)),
    ] {
        submit(name.as_bytes(), b"{}", Status::InvalidIdentifier);
    }
    for fields in [
        "",
        "{",
        "{}{}",
        "[]",
        "null",
        r#"{"seq":1}"#,
        r#"{"blob_refs":[]}"#,
        r#"{"attrs":[]}"#,
        r#"{"attrs":null}"#,
        r#"{"attrs":{},"attrs":{}}"#,
        r#"{"cause_seq":-1}"#,
        r#"{"request_id":null}"#,
        r#"{"span_id":"47"}"#,
        r#"{"severity":"Info"}"#,
        r#"{"severity":{"info":null}}"#,
        r#"{"pin":{"panic":null}}"#,
        r#"{"pin":"unknown"}"#,
        r#"{"json_blob":null,"json_blob":42}"#,
    ] {
        submit(b"step", fields.as_bytes(), Status::InvalidJson);
    }
    for key in [
        "action",
        "overlay",
        "message_kind",
        "error_kind",
        "effect_kind",
        "effect_kinds",
    ] {
        let fields = json!({"attrs":{key:"not an identifier"}}).to_string();
        submit(b"step", fields.as_bytes(), Status::InvalidIdentifier);
    }
    submit(
        b"step",
        br#"{"attrs":{"effect_kinds":["good","not good"]}}"#,
        Status::InvalidIdentifier,
    );
    submit(b"screen.keyframe", b"{}", Status::InvalidArgument);
    submit(
        b"step",
        br#"{"attrs":{"snapshot_kind":"ax_tree"}}"#,
        Status::InvalidArgument,
    );
    submit(b"step", &vec![b' '; 1_048_577], Status::TooLarge);
    let mut fields = br#"{"json_blob":null}"#.to_vec();
    fields.resize(1_048_576, b' ');
    submit(&[b'x'; 128], &fields, Status::Ok);
    // SAFETY: No other caller or live borrow remains at the point of free.
    assert_eq!(unsafe { flight_ffi_free(handle) }, Status::Ok);
    let (_, manifest) = query::select(temp.path(), None).unwrap();
    assert_eq!(manifest.event_count, 1);
}

#[test]
#[expect(unsafe_code)]
fn finish_caches_a_storage_failure_and_free_does_not_retry() {
    let temp = tempfile::tempdir().unwrap();
    let handle = open(temp.path(), 2);
    let (dir, _) = query::select(temp.path(), None).unwrap();
    // A directory cannot be atomically overwritten by the final manifest.
    let path = dir.join("manifest.json");
    fs::remove_file(&path).unwrap();
    fs::create_dir(path).unwrap();
    // SAFETY: Both calls use the same live, exclusively owned handle before free.
    unsafe {
        assert_eq!(flight_ffi_finish(handle, 1), Status::Storage);
        assert_eq!(flight_ffi_flush(handle, 1), Status::Closed);
        assert_eq!(flight_ffi_finish(handle, 2), Status::Storage);
        assert_eq!(last_error(), "storage failure");
        assert_eq!(flight_ffi_free(handle), Status::Ok);
    }
}

#[test]
fn residual_scan_failure_prevents_enqueue() {
    let temp = tempfile::tempdir().unwrap();
    let mut recorder = FlightRecorderHandle::open(temp.path(), FlightMode::Full).unwrap();
    // The row exceeds the scanner's structured decoding budget after adding
    // the event envelope. Its fallback rejects more than 64 URL candidates.
    let urls = vec!["https://example.invalid/"; 65];
    let mut data = json!({"attrs":{"urls":urls, "padding":""}});
    data["attrs"]["padding"] = "x".repeat(1_048_576 - data.to_string().len()).into();
    let fields = data.to_string();
    assert_eq!(fields.len(), 1_048_576);
    assert_eq!(
        recorder.enqueue_json("step", &fields),
        Err(Status::RedactionViolation)
    );
    assert_eq!(recorder.masked_input(1), Ok(1));
    assert_eq!(recorder.finish(0), Status::Ok);
}
