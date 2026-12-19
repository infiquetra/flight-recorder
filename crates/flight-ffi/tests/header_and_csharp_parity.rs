//! Parse only the declaration forms checked in here. An unfamiliar type or
//! spelling must fail the comparison instead of silently skipping an export.
use flight_ffi::*;
use std::{collections::BTreeSet, ffi::c_char};

const RUST: &str = include_str!("../src/lib.rs");
const HEADER: &str = include_str!("../include/flight_recorder.h");
const MANAGED: &str = include_str!("../../../bindings/csharp/FlightRecorder.cs");

// Freeze the native types independently of the source and declaration parsers.
const _: unsafe extern "C" fn() -> u32 = flight_ffi_abi_version;
const _: unsafe extern "C" fn(
    *const u8,
    usize,
    i32,
    *mut *mut FlightRecorderHandle,
) -> FlightFfiStatus = flight_ffi_open;
const _: unsafe extern "C" fn(
    *mut FlightRecorderHandle,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u64,
) -> FlightFfiStatus = flight_ffi_enqueue;
const _: unsafe extern "C" fn(*mut FlightRecorderHandle, usize, *mut u64) -> FlightFfiStatus =
    flight_ffi_masked_input;
const _: unsafe extern "C" fn(*mut FlightRecorderHandle, u32) -> FlightFfiStatus = flight_ffi_flush;
const _: unsafe extern "C" fn(*mut FlightRecorderHandle, i32) -> FlightFfiStatus =
    flight_ffi_finish;
const _: unsafe extern "C" fn(*mut FlightRecorderHandle) -> FlightFfiStatus = flight_ffi_free;
const _: unsafe extern "C" fn() -> *const c_char = flight_ffi_last_error;

fn unique(entries: impl IntoIterator<Item = String>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for entry in entries {
        assert!(set.insert(entry.clone()), "duplicate declaration: {entry}");
    }
    set
}

fn normalize(s: &str) -> String {
    s.replace('*', " * ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace("( ", "(")
}

fn declarations(source: &str, prefix: &str) -> BTreeSet<String> {
    unique(source.split(prefix).skip(1).map(|rest| {
        let (declaration, _) = rest.split_once(';').unwrap();
        normalize(&format!("{prefix}{declaration}"))
    }))
}

#[test]
fn all_exports_match_the_header_and_imports_in_both_directions() {
    let mut names = BTreeSet::new();
    let mut c = Vec::new();
    let mut cs = Vec::new();
    for export in RUST.split("pub unsafe extern \"C\" fn ").skip(1) {
        let (name, declaration) = export.split_once('(').unwrap();
        assert!(names.insert(name), "duplicate export: {name}");
        let (args, result) = declaration.split_once(") -> ").unwrap();
        let (c_result, cs_result) = match result.split_whitespace().next().unwrap() {
            "u32" => ("uint32_t", "uint"),
            "FlightFfiStatus" => ("FlightFfiStatus", "FlightFfiStatus"),
            "*const" => ("const char *", "IntPtr"),
            other => panic!("unknown return type {other}"),
        };
        let mut c_args = Vec::new();
        let mut cs_args = Vec::new();
        for arg in args.trim().trim_end_matches(',').split_terminator(',') {
            let (key, ty) = arg.trim().split_once(": ").unwrap();
            let (c_type, cs_type) = match ty {
                "*const u8" => ("const uint8_t *", "[In] byte[]"),
                "usize" => ("size_t", "UIntPtr"),
                "i32" => ("int32_t", "int"),
                "u32" => ("uint32_t", "uint"),
                "*mut u64" => ("uint64_t *", "out ulong"),
                "*mut *mut FlightRecorderHandle" => {
                    ("FlightRecorderHandle **", "out FlightRecorderSafeHandle")
                }
                "*mut FlightRecorderHandle" if name == "flight_ffi_free" => {
                    ("FlightRecorderHandle *", "IntPtr")
                }
                "*mut FlightRecorderHandle" => {
                    ("FlightRecorderHandle *", "FlightRecorderSafeHandle")
                }
                other => panic!("unknown argument type {other}"),
            };
            c_args.push(format!("{c_type} {key}"));
            cs_args.push(format!("{cs_type} {key}"));
        }
        if c_args.is_empty() {
            c_args.push("void".to_owned());
        }
        c.push(normalize(&format!(
            "{c_result} {name}({})",
            c_args.join(", ")
        )));
        cs.push(normalize(&format!(
            r#"[DllImport("flight_ffi", EntryPoint = "{name}", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
                internal static extern {cs_result} {name}({})"#,
            cs_args.join(", ")
        )));
    }
    assert_eq!(names.len(), 8);
    assert_eq!(RUST.matches("#[unsafe(no_mangle)]").count(), names.len());
    assert!(!RUST.contains("export_name"));
    assert_eq!(HEADER.matches("flight_ffi_").count(), names.len());
    // C comments and directives precede declarations. Keep only the prototypes.
    let prototypes = HEADER
        .split("*/")
        .flat_map(|part| part.split("/*").next().unwrap().split(';'))
        .filter(|s| s.contains("flight_ffi_"))
        .map(normalize);
    assert_eq!(unique(prototypes), unique(c));
    assert_eq!(declarations(MANAGED, "[DllImport("), unique(cs));
    assert_eq!(MANAGED.matches("static extern ").count(), names.len());
    for name in names {
        assert!(
            MANAGED.contains(&format!("Native.{name}(")),
            "unused {name}"
        );
    }
    assert!(MANAGED.contains("class FlightRecorderSafeHandle : SafeHandle"));
    assert!(MANAGED.contains("public FlightRecorderSafeHandle() : base(IntPtr.Zero, true)"));
    assert!(MANAGED.contains("protected override bool ReleaseHandle()"));
    assert_eq!(MANAGED.matches("Native.flight_ffi_free(handle)").count(), 1);
    assert!(MANAGED.contains("finally { handle.Dispose(); }"));
}

fn variants(source: &'static str, marker: &str) -> Vec<(&'static str, i32)> {
    let (_, rest) = source.split_once(marker).unwrap();
    let (_, body) = rest.split_once('{').unwrap();
    let (body, _) = body.split_once('}').unwrap();
    body.trim()
        .split_terminator(',')
        .map(|entry| {
            let (key, value) = entry.trim().split_once('=').unwrap();
            (key.trim(), value.trim().parse().unwrap())
        })
        .collect()
}

#[test]
fn fixed_width_values_and_status_names_are_stable() {
    assert_eq!(FLIGHT_FFI_ABI_VERSION, 1);
    assert!(MANAGED.contains("public const uint AbiVersion = 1;"));
    assert!(HEADER.contains("typedef int32_t FlightFfiStatus;"));
    assert!(HEADER.contains("typedef struct FlightRecorderHandle FlightRecorderHandle;"));
    assert!(RUST.contains("#[repr(i32)]"));
    let modes = [("Off", 0), ("Metadata", 1), ("Full", 2)];
    assert_eq!(variants(MANAGED, "enum FlightRecorderMode : int"), modes);
    let statuses = [
        ("Ok", 0),
        ("NullPointer", -1),
        ("InvalidUtf8", -2),
        ("InvalidIdentifier", -3),
        ("InvalidArgument", -4),
        ("InvalidJson", -5),
        ("TooLarge", -6),
        ("Closed", -7),
        ("NotQueued", -8),
        ("Storage", -9),
        ("Timeout", -10),
        ("PanicCaught", -11),
        ("RedactionViolation", -12),
    ];
    assert_eq!(variants(RUST, "pub enum FlightFfiStatus"), statuses);
    assert_eq!(variants(MANAGED, "enum FlightFfiStatus : int"), statuses);
    let mut expected = vec!["ABI_VERSION 1".to_owned()];
    for (mode, value) in modes {
        expected.push(format!("MODE_{} {value}", mode.to_ascii_uppercase()));
    }
    for (name, value) in statuses {
        let mut upper = String::new();
        for ch in name.chars() {
            if ch.is_ascii_uppercase() && !upper.is_empty() {
                upper.push('_');
            }
            upper.push(ch.to_ascii_uppercase());
        }
        expected.push(format!("{upper} {value}"));
    }
    let constants = HEADER
        .lines()
        .filter_map(|line| line.strip_prefix("#define FLIGHT_FFI_"))
        .map(normalize);
    assert_eq!(unique(constants), unique(expected));
}
