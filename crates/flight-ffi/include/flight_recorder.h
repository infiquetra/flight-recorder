#ifndef FLIGHT_RECORDER_H
#define FLIGHT_RECORDER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FLIGHT_FFI_ABI_VERSION 1
#define FLIGHT_FFI_MODE_OFF 0
#define FLIGHT_FFI_MODE_METADATA 1
#define FLIGHT_FFI_MODE_FULL 2

typedef struct FlightRecorderHandle FlightRecorderHandle;
typedef int32_t FlightFfiStatus;
#define FLIGHT_FFI_OK 0
#define FLIGHT_FFI_NULL_POINTER -1
#define FLIGHT_FFI_INVALID_UTF8 -2
#define FLIGHT_FFI_INVALID_IDENTIFIER -3
#define FLIGHT_FFI_INVALID_ARGUMENT -4
#define FLIGHT_FFI_INVALID_JSON -5
#define FLIGHT_FFI_TOO_LARGE -6
#define FLIGHT_FFI_CLOSED -7
#define FLIGHT_FFI_NOT_QUEUED -8
#define FLIGHT_FFI_STORAGE -9
#define FLIGHT_FFI_TIMEOUT -10
#define FLIGHT_FFI_PANIC_CAUGHT -11
#define FLIGHT_FFI_REDACTION_VIOLATION -12

/* All buffers are required, immutable UTF-8 with byte lengths excluding any
 * terminator. Each must be readable within one allocation through the call.
 * Output slots must be aligned, writable and exclusive. No regions may overlap.
 * No input buffer is retained. Failures clear a supplied output to NULL or 0.
 *
 * A successful open transfers a single opaque handle to the caller. Serialize
 * all operations per handle across threads, including finish and free. Separate
 * handles are independent. A stale pointer, concurrent free or double free is
 * invalid. Native panic handling cannot recover from invalid pointers or aborts.
 */
uint32_t flight_ffi_abi_version(void);

/* root is a nonempty storage directory path of at most 4096 bytes without NUL.
 * Off mode creates no directory and returns sequence 0 for valid submissions.
 */
FlightFfiStatus flight_ffi_open(const uint8_t *root, size_t root_len, int32_t mode,
                               FlightRecorderHandle **out_handle);

/* name is a nonsecret integration identifier matching [A-Za-z_][A-Za-z0-9_.:-]{0,127}.
 * fields_json is one object of at most 1048576 bytes. Use {} for defaults.
 * Optional keys are severity (trace/debug/info/warn/error/fatal, default info),
 * cause_seq and span_id (unsigned 64-bit), request_id (string), attrs (object),
 * pin (non_zero_exit/panic/unexpected_disconnect/parse_error/dropped_events/
 * subprocess_crash/user_mark), and json_blob (any value, null for none, Full only).
 * Action, overlay, message_kind, error_kind and effect_kind attributes must be
 * identifiers. effect_kinds is an array of identifiers. Typed screen.keyframe
 * events and snapshot_kind, snapshot_seq and blob_refs attributes are reserved.
 * An active recording returns a positive sequence usable as a later cause_seq.
 */
FlightFfiStatus flight_ffi_enqueue(FlightRecorderHandle *handle, const uint8_t *name,
                                  size_t name_len, const uint8_t *fields_json,
                                  size_t fields_len, uint64_t *out_seq);

/* Supply the resulting field length only. Never supply keystrokes. */
FlightFfiStatus flight_ffi_masked_input(FlightRecorderHandle *handle, size_t len_after,
                                       uint64_t *out_seq);
FlightFfiStatus flight_ffi_flush(FlightRecorderHandle *handle, uint32_t timeout_ms);

/* Finish drains and joins the writer and may block on storage. Repeating it
 * returns the first result. Only finish and free remain valid on this handle.
 */
FlightFfiStatus flight_ffi_finish(FlightRecorderHandle *handle, int32_t exit_code);

/* Free finishes an unfinished recorder with exit code 0. This consumes the
 * handle even on error. Never retry. Passing NULL succeeds.
 */
FlightFfiStatus flight_ffi_free(FlightRecorderHandle *handle);

/* Copy this borrowed, zero-terminated ASCII message immediately on this thread.
 * Never free or modify it. Status calls replace it (empty on success). Neither
 * this getter nor the version getter clears it.
 */
const char *flight_ffi_last_error(void);

#ifdef __cplusplus
}
#endif
#endif
