//! Local recording for C and managed callers. See `include/flight_recorder.h`
//! for buffer ownership, serialization requirements and the JSON schema.

#[cfg(panic = "abort")]
compile_error!("flight-ffi requires unwinding to contain panics at its C boundary");

use flight_recorder::{
    Event, FlightConfig, FlightMode, FlightRedactor, FlightWriter, PinReason, RedactedEvent,
    Severity, event::MAX_EVENT_NAME_BYTES, redact::MaskedInputRecord,
};
use serde::{Deserialize, Deserializer, de::IntoDeserializer};
use serde_json::{Map, Value};
use std::{
    cell::Cell,
    ffi::{CStr, c_char},
    path::Path,
    ptr, slice, str,
    time::Duration,
};

pub const FLIGHT_FFI_ABI_VERSION: u32 = 1;
const MAX_ROOT_BYTES: usize = 4096;
const MAX_FIELDS_BYTES: usize = 1_048_576;

#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlightFfiStatus {
    Ok = 0,
    NullPointer = -1,
    InvalidUtf8 = -2,
    InvalidIdentifier = -3,
    InvalidArgument = -4,
    InvalidJson = -5,
    TooLarge = -6,
    Closed = -7,
    NotQueued = -8,
    Storage = -9,
    Timeout = -10,
    PanicCaught = -11,
    RedactionViolation = -12,
}

use FlightFfiStatus as Status;

impl FlightFfiStatus {
    fn message(self) -> &'static CStr {
        match self {
            Self::Ok => c"",
            Self::NullPointer => c"null pointer",
            Self::InvalidUtf8 => c"invalid UTF-8",
            Self::InvalidIdentifier => c"invalid identifier",
            Self::InvalidArgument => c"invalid argument",
            Self::InvalidJson => c"invalid JSON fields",
            Self::TooLarge => c"input too large",
            Self::Closed => c"recorder closed",
            Self::NotQueued => c"event not queued",
            Self::Storage => c"storage failure",
            Self::Timeout => c"flush timed out",
            Self::PanicCaught => c"recorder panic caught",
            Self::RedactionViolation => c"redaction check failed",
        }
    }
}

// Optional typed keys can be omitted. Only json_blob accepts explicit null.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

// Unit variants also accept externally tagged objects by default. This
// interface requires exactly the core enum's snake-case string spelling.
fn enum_name<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    T::deserialize(String::deserialize(d)?.into_deserializer())
}

fn pin<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PinReason>, D::Error> {
    enum_name(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    #[serde(default, deserialize_with = "enum_name")]
    severity: Severity,
    #[serde(default, deserialize_with = "present")]
    cause_seq: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    span_id: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    request_id: Option<String>,
    #[serde(default)]
    attrs: Map<String, Value>,
    #[serde(default, deserialize_with = "pin")]
    pin: Option<PinReason>,
    json_blob: Option<Value>,
}

impl Fields {
    fn parse(json: &str) -> Result<Self, Status> {
        if json.len() > MAX_FIELDS_BYTES {
            return Err(Status::TooLarge);
        }
        // Serde's struct deserializer also accepts positional arrays.
        if !json.trim_start().starts_with('{') {
            return Err(Status::InvalidJson);
        }
        let fields: Self = serde_json::from_str(json).map_err(|_| Status::InvalidJson)?;
        for (key, value) in &fields.attrs {
            match key.as_str() {
                "snapshot_kind" | "snapshot_seq" | "blob_refs" => {
                    return Err(Status::InvalidArgument);
                }
                "action" | "overlay" | "message_kind" | "error_kind" | "effect_kind" => {
                    identifier(value)?;
                }
                "effect_kinds" => {
                    for kind in value.as_array().ok_or(Status::InvalidIdentifier)? {
                        identifier(kind)?;
                    }
                }
                _ => {}
            }
        }
        Ok(fields)
    }
}

fn identifier(value: &Value) -> Result<(), Status> {
    Event::try_dynamic(value.as_str().ok_or(Status::InvalidIdentifier)?)
        .map(|_| ())
        .map_err(|_| Status::InvalidIdentifier)
}

/// Single-owner recorder. Finish before releasing it to obtain the storage result.
pub struct FlightRecorderHandle {
    writer: FlightWriter,
    finished: Option<FlightFfiStatus>,
}

impl FlightRecorderHandle {
    pub fn open(root: &Path, mode: FlightMode) -> Result<Box<Self>, FlightFfiStatus> {
        let path = root.to_str().ok_or(Status::InvalidUtf8)?;
        if path.len() > MAX_ROOT_BYTES {
            return Err(Status::TooLarge);
        }
        if path.is_empty() || path.contains('\0') {
            return Err(Status::InvalidArgument);
        }
        let config = FlightConfig {
            mode,
            cast: false,
            ..FlightConfig::default()
        };
        let writer = FlightWriter::open(root, config);
        if mode != FlightMode::Off
            && (writer.path().is_none() || writer.take_degraded_notice().is_some())
        {
            return Err(Status::Storage);
        }
        Ok(Box::new(Self {
            writer,
            finished: None,
        }))
    }

    fn ensure_open(&self) -> Result<(), Status> {
        if self.finished.is_some() {
            Err(Status::Closed)
        } else {
            Ok(())
        }
    }

    pub fn enqueue_json(&mut self, name: &str, fields_json: &str) -> Result<u64, FlightFfiStatus> {
        self.ensure_open()?;
        let mut input = Event::try_dynamic(name).map_err(|_| Status::InvalidIdentifier)?;
        if name == "screen.keyframe" {
            return Err(Status::InvalidArgument);
        }
        let fields = Fields::parse(fields_json)?;
        input.event.severity = fields.severity;
        input.event.cause_seq = fields.cause_seq;
        input.event.span_id = fields.span_id;
        input.event.request_id = fields.request_id;
        input.event.attrs = Value::Object(fields.attrs);
        input.event.pin = fields.pin;
        let mode = self.writer.mode();
        let mut event = FlightRedactor::event(input, mode);
        if mode == FlightMode::Full
            && let Some(blob) = fields.json_blob
        {
            event = event.with_blob(FlightRedactor::json_blob(&blob));
        }
        self.enqueue_redacted(event)
    }

    pub fn masked_input(&mut self, len_after: usize) -> Result<u64, FlightFfiStatus> {
        self.enqueue_redacted(FlightRedactor::masked_input(
            MaskedInputRecord::new(len_after),
            self.writer.mode(),
        ))
    }

    /// Accept only inputs already prepared by the core redactor, including typed snapshots.
    pub fn enqueue_redacted(&mut self, event: RedactedEvent) -> Result<u64, FlightFfiStatus> {
        self.ensure_open()?;
        if self.writer.mode() == FlightMode::Off {
            return Ok(0);
        }
        if !event.passes_secret_scan() {
            return Err(Status::RedactionViolation);
        }
        self.writer
            .enqueue(event)
            .ok_or_else(|| self.failure(Status::NotQueued))
    }

    fn failure(&self, otherwise: Status) -> Status {
        if self.writer.take_degraded_notice().is_some() {
            Status::Storage
        } else {
            otherwise
        }
    }

    pub fn flush(&mut self, timeout_ms: u32) -> FlightFfiStatus {
        if self.finished.is_some() {
            Status::Closed
        } else if self
            .writer
            .flush_within(Duration::from_millis(u64::from(timeout_ms)))
        {
            Status::Ok
        } else {
            self.failure(Status::Timeout)
        }
    }

    /// Drain and join at most once. A panic while joining also closes the handle.
    pub fn finish(&mut self, exit_code: i32) -> FlightFfiStatus {
        if let Some(status) = self.finished {
            return status;
        }
        self.finished = Some(Status::PanicCaught);
        let status = match self.writer.finish(exit_code) {
            Ok(_) => Status::Ok,
            Err(_) => Status::Storage,
        };
        self.finished = Some(status);
        status
    }
}

thread_local! {
    static LAST_ERROR: Cell<&'static CStr> = const { Cell::new(c"") };
    #[cfg(test)]
    static PANIC_ONCE: Cell<bool> = const { Cell::new(false) };
}

fn report(status: Status) -> Status {
    let _ = LAST_ERROR.try_with(|slot| slot.set(status.message()));
    status
}

fn caught(payload: Box<dyn std::any::Any + Send>) -> Status {
    // A custom panic payload may itself panic on drop. Never unwind a second
    // payload through C, even if its destructor would also panic.
    if let Err(nested) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload))) {
        std::mem::forget(nested);
    }
    report(Status::PanicCaught)
}

fn checked(call: impl FnOnce() -> Result<(), Status>) -> Status {
    report(match call() {
        Ok(()) => Status::Ok,
        Err(status) => status,
    })
}

fn decode(bytes: &[u8]) -> Result<&str, Status> {
    str::from_utf8(bytes).map_err(|_| Status::InvalidUtf8)
}

/// Return the native interface version, independently of the bundle version.
///
/// # Safety
/// No pointers or caller state are required.
// SAFETY: This library owns the unique flight_ffi_abi_version symbol.
#[expect(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flight_ffi_abi_version() -> u32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| FLIGHT_FFI_ABI_VERSION))
        .unwrap_or_else(|payload| {
            caught(payload);
            0
        })
}

/// Open an independent recording. The caller owns the result until one free.
///
/// # Safety
/// A non-null root must be immutable and readable in one live allocation for
/// root_len bytes. A non-null out_handle must be aligned, writable, exclusive,
/// and disjoint from root. Serialize all operations on the returned handle.
// SAFETY: This library owns the unique flight_ffi_open symbol.
#[expect(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flight_ffi_open(
    root: *const u8,
    root_len: usize,
    mode: i32,
    out_handle: *mut *mut FlightRecorderHandle,
) -> FlightFfiStatus {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        checked(|| {
            if out_handle.is_null() {
                return Err(Status::NullPointer);
            }
            // SAFETY: The caller supplies exclusive, aligned storage, possibly uninitialized.
            unsafe { out_handle.write(ptr::null_mut()) };
            if root.is_null() {
                return Err(Status::NullPointer);
            }
            if root_len > MAX_ROOT_BYTES {
                return Err(Status::TooLarge);
            }
            let mode = match mode {
                0 => FlightMode::Off,
                1 => FlightMode::Metadata,
                2 => FlightMode::Full,
                _ => return Err(Status::InvalidArgument),
            };
            // SAFETY: Bounded, non-null and readable in one immutable allocation for this call.
            let root = decode(unsafe { slice::from_raw_parts(root, root_len) })?;
            let owner = FlightRecorderHandle::open(Path::new(root), mode)?;
            // SAFETY: The same exclusive slot receives sole ownership on success.
            unsafe { out_handle.write(Box::into_raw(owner)) };
            Ok(())
        })
    }))
    .unwrap_or_else(caught)
}

/// Copy and redact one event. The fields buffer contains a single JSON object.
///
/// # Safety
/// A non-null handle must be live, exclusively held, and obtained from open.
/// Each non-null input must be immutable and readable in one live allocation for
/// the stated byte count. A non-null out_seq must be aligned and writable.
/// The handle, input and output regions must be disjoint for the entire call.
// SAFETY: This library owns the unique flight_ffi_enqueue symbol.
#[expect(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flight_ffi_enqueue(
    handle: *mut FlightRecorderHandle,
    name: *const u8,
    name_len: usize,
    fields_json: *const u8,
    fields_len: usize,
    out_seq: *mut u64,
) -> FlightFfiStatus {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        checked(|| {
            if out_seq.is_null() {
                return Err(Status::NullPointer);
            }
            // SAFETY: The exclusive output slot is aligned and disjoint from all inputs.
            unsafe { out_seq.write(0) };
            // SAFETY: A non-null handle is live and exclusively borrowed for this call.
            let recorder = unsafe { handle.as_mut() }.ok_or(Status::NullPointer)?;
            recorder.ensure_open()?;
            if name.is_null() || fields_json.is_null() {
                return Err(Status::NullPointer);
            }
            if !(1..=MAX_EVENT_NAME_BYTES).contains(&name_len) {
                return Err(Status::InvalidIdentifier);
            }
            if fields_len > MAX_FIELDS_BYTES {
                return Err(Status::TooLarge);
            }
            // SAFETY: Each non-null, bounded region is in one immutable live allocation.
            let (name, fields) = unsafe {
                (
                    slice::from_raw_parts(name, name_len),
                    slice::from_raw_parts(fields_json, fields_len),
                )
            };
            let seq = recorder.enqueue_json(decode(name)?, decode(fields)?)?;
            // SAFETY: The same exclusive slot remains writable and live.
            unsafe { out_seq.write(seq) };
            Ok(())
        })
    }))
    .unwrap_or_else(caught)
}

/// Record only the resulting length of a masked field.
///
/// # Safety
/// A non-null handle must be a live, exclusive result of open. A non-null
/// out_seq must be aligned, exclusive, writable and disjoint from the handle.
// SAFETY: This library owns the unique flight_ffi_masked_input symbol.
#[expect(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flight_ffi_masked_input(
    handle: *mut FlightRecorderHandle,
    len_after: usize,
    out_seq: *mut u64,
) -> FlightFfiStatus {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        checked(|| {
            if out_seq.is_null() {
                return Err(Status::NullPointer);
            }
            // SAFETY: The output is aligned, writable and disjoint from the handle.
            unsafe { out_seq.write(0) };
            // SAFETY: Non-null means a live handle, exclusively held during the call.
            let recorder = unsafe { handle.as_mut() }.ok_or(Status::NullPointer)?;
            let seq = recorder.masked_input(len_after)?;
            // SAFETY: The output slot remains exclusively writable.
            unsafe { out_seq.write(seq) };
            Ok(())
        })
    }))
    .unwrap_or_else(caught)
}

/// Wait up to timeout_ms for the writer to flush.
///
/// # Safety
/// A non-null handle must be a live, exclusive result of open.
// SAFETY: This library owns the unique flight_ffi_flush symbol.
#[expect(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flight_ffi_flush(
    handle: *mut FlightRecorderHandle,
    timeout_ms: u32,
) -> FlightFfiStatus {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        #[cfg(test)]
        if PANIC_ONCE.replace(false) {
            panic!("injected panic");
        }
        // SAFETY: The caller holds the only live borrow when non-null.
        report(match unsafe { handle.as_mut() } {
            Some(recorder) => recorder.flush(timeout_ms),
            None => Status::NullPointer,
        })
    }))
    .unwrap_or_else(caught)
}

/// Finish once, preserving the first exit code and result until free.
///
/// # Safety
/// A non-null handle must be a live, exclusive result of open, even on repeat calls.
// SAFETY: This library owns the unique flight_ffi_finish symbol.
#[expect(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flight_ffi_finish(
    handle: *mut FlightRecorderHandle,
    exit_code: i32,
) -> FlightFfiStatus {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: The caller holds the only live borrow when non-null.
        report(match unsafe { handle.as_mut() } {
            Some(recorder) => recorder.finish(exit_code),
            None => Status::NullPointer,
        })
    }))
    .unwrap_or_else(caught)
}

/// Consume the handle, finishing first with exit code zero if necessary.
///
/// # Safety
/// Pass null or the unique live pointer from open. No call may overlap free
/// or use this allocation afterwards, even if free reports a failure.
// SAFETY: This library owns the unique flight_ffi_free symbol.
#[expect(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flight_ffi_free(handle: *mut FlightRecorderHandle) -> FlightFfiStatus {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() {
            return report(Status::Ok);
        }
        // SAFETY: We take back exactly one Box transferred by open, with no live borrows.
        let mut recorder = unsafe { Box::from_raw(handle) };
        let status = if recorder.finished.is_none() {
            recorder.finish(0)
        } else {
            Status::Ok
        };
        drop(recorder);
        report(status)
    }))
    .unwrap_or_else(caught)
}

/// Return this thread's last status message without clearing it.
///
/// # Safety
/// Copy the borrowed, zero-terminated ASCII string immediately on this thread.
/// Do not free or modify it.
// SAFETY: This library owns the unique flight_ffi_last_error symbol.
#[expect(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flight_ffi_last_error() -> *const c_char {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        LAST_ERROR
            .try_with(Cell::get)
            .unwrap_or(Status::PanicCaught.message())
            .as_ptr()
    }))
    .unwrap_or_else(|payload| caught(payload).message().as_ptr())
}

#[test]
#[expect(unsafe_code)]
fn panic_stays_inside_the_export() {
    PANIC_ONCE.set(true);
    // SAFETY: Null is a permitted argument and the static message is read immediately.
    unsafe {
        assert_eq!(flight_ffi_flush(ptr::null_mut(), 0), Status::PanicCaught);
        assert_eq!(
            CStr::from_ptr(flight_ffi_last_error()),
            c"recorder panic caught"
        );
        assert_eq!(flight_ffi_flush(ptr::null_mut(), 0), Status::NullPointer);
        assert_eq!(flight_ffi_free(ptr::null_mut()), Status::Ok);
        assert_eq!(CStr::from_ptr(flight_ffi_last_error()), c"");
    }
}
