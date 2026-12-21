# Changelog

All notable changes to this workspace are documented here. Every crate in the
workspace shares one version. Releases are published as git tags and GitHub
Releases; nothing is published to crates.io or NuGet.

## [0.2.0] - 2026-12-20

This release adds three crates for structured snapshots, native and managed
callers, and telemetry export. All six crates move to version 0.2.0.

### Added

- `flight-snapshots` records accessibility trees, document trees and simulation
  state as bounded, redacted keyframes in content-addressed blobs. Metadata
  mode keeps only structural fields. The reader verifies the event link,
  digest, envelope and simulation state hash before returning whole items
  within the requested byte limit.
- `flight-mcp` returns structured snapshots from `flight_get_snapshot` and pages
  them by item. Terminal screens keep their existing format and response
  fields.
- `flight-ffi` exposes eight C functions around an opaque, single-owner recorder
  handle, built as `rlib`, `cdylib` and `staticlib`. The header
  `crates/flight-ffi/include/flight_recorder.h` defines `FLIGHT_FFI_ABI_VERSION`
  1 and documents buffer ownership and per-handle serialization. Panics are
  contained at the boundary and returned as `FLIGHT_FFI_PANIC_CAUGHT`.
- `bindings/csharp/FlightRecorder.cs` wraps the native library through
  P/Invoke with a `SafeHandle`. Parity tests compare declarations and numeric
  constants across Rust, C and C#.
- `flight-exporters` exports finished recordings to OpenTelemetry Protocol
  (OTLP) collectors, Sentry and PostHog behind the opt-in features
  `export-otlp`, `export-sentry` and `export-posthog`. `Structural` privacy is
  the default; `RedactedFull` adds re-redacted event content. Attachments and
  local paths are never sent.
- Exporters prepare and scan every request for secret patterns, caller-supplied
  recording literals and misplaced credentials before the first connection. A
  failed check opens no connection. Transport uses pure Rust TLS.
- A workspace test records one flight with every Wave 2 capture path, reads it
  through the SQL and MCP readers, and exports it in both privacy modes to
  loopback listeners.
- A release metadata test keeps the workspace version, internal dependency
  versions and the crate list in `README.md` synchronized.

### Changed

- Internal path dependencies between workspace crates now require version
  0.2.0.
- Continuous integration builds the native bindings, checks each exporter
  feature on its own, and rejects C toolchain and native TLS dependencies in
  the exporter graph.

### Compatibility

- The Flight Bundle format stays at version 1. Structured snapshots use the
  existing event attributes and attachment references, documented in
  `docs/formats/flight-bundle-v1.md`. The SQLite index schema is unchanged, and
  readers still accept Talaria 0.9.5 recordings.
- The core `flight-recorder` crate keeps its original dependency set.

## [0.1.0] - 2026-12-01

### Added

- `flight-recorder`, a pure Rust library for capture, retention, scrubbing,
  Perfetto export and regression fixtures in the Flight Bundle v1 format.
- `flight-sql`, read-only SQL queries over a temporary SQLite index of selected
  bundles.
- `flight-mcp`, a read-only Model Context Protocol server over standard input
  and output.

[0.2.0]: https://github.com/infiquetra/flight-recorder/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/infiquetra/flight-recorder/releases/tag/v0.1.0
