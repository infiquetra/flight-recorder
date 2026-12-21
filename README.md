# Flight Recorder

Flight Recorder captures local application diagnostics in a Flight Bundle.
Events, causal links, screen snapshots and redacted blobs stay in a directory
owned by the user. Applications choose the recording mode and retention budget.

| Crate | Purpose |
| --- | --- |
| `flight-recorder` | Pure Rust library for capture, retention, scrubbing, Perfetto export and regression fixtures |
| `flight-sql` | Read-only SQL queries over a temporary SQLite index of selected bundles |
| `flight-mcp` | Model Context Protocol (MCP) server for read-only inspection over standard input and output |
| `flight-snapshots` | Bounded, redacted accessibility, document and simulation snapshots stored as structured keyframes |
| `flight-ffi` | C interface for recording from native and managed callers, with a C header and C# bindings |
| `flight-exporters` | Opt-in export of scrubbed recordings to OpenTelemetry, Sentry and PostHog |

Downstream projects pin a release by git tag, for example `v0.2.0`. The crates
are not published to crates.io and the C# bindings are not published to NuGet.
See the [changelog](CHANGELOG.md) for release notes.

## Use the recorder

Construct a `FlightConfig` with `FlightConfig::for_app("example", "1.0")` and
pass it to `FlightWriter::open`. Give each event a constant name and send it
through `FlightRedactor` before recording it. Use metadata mode when a
recording only needs structure and timing. Full recordings and replay fixtures
can contain user content.

The reader accepts Talaria 0.9.5 recordings. Older Talaria binaries require
the original manifest format. See the [Flight Bundle v1 specification](docs/formats/flight-bundle-v1.md).

## Record structured snapshots

`flight-snapshots` records accessibility trees, document trees and simulation
state as content-addressed keyframes linked to an event. Node, depth and byte
limits bound each capture, and metadata mode keeps only structural fields. The
`flight_get_snapshot` tool pages structured snapshots in whole items.

## Record from C and C#

`flight-ffi` builds `rlib`, `cdylib` and `staticlib` outputs named `flight_ffi`.
The C declarations are in
[`crates/flight-ffi/include/flight_recorder.h`](crates/flight-ffi/include/flight_recorder.h),
which documents buffer ownership, per-handle serialization and the event JSON
schema. The managed wrapper in
[`bindings/csharp/FlightRecorder.cs`](bindings/csharp/FlightRecorder.cs) loads
the same library through P/Invoke and owns each recorder through a
`SafeHandle`. The native ABI version is `FLIGHT_FFI_ABI_VERSION` 1, which is
separate from the crate version. Panics are contained at the C boundary and
reported as a status code.

```sh
cargo build --locked --release -p flight-ffi
```

## Export recordings

`flight-exporters` sends finished recordings to OpenTelemetry Protocol (OTLP)
collectors, Sentry or PostHog. Each destination is behind its own feature, and
no feature is enabled by default.

```sh
cargo build --locked -p flight-exporters --features export-otlp
```

The default `Structural` privacy mode sends event structure and timing.
`RedactedFull` adds re-redacted event content. Neither mode sends attachments
or local paths. Every request is prepared and scanned for secret patterns,
supplied recording literals and misplaced credentials before the first
connection. A failed check sends nothing. Transport uses pure Rust TLS with no
C toolchain dependency.

## Inspect recordings

From a checkout with the pinned Rust toolchain, configure your MCP client to
launch the server with a flight store it is allowed to read.

```sh
cargo run --locked -p flight-mcp -- --flight-dir /path/to/flights
```

Repeat `--flight-dir` for additional stores, or set `FLIGHT_RECORDER_DIR` to a
platform path list. The server speaks newline-delimited JSON-RPC 2.0 on stdio.

| Tool | Result |
| --- | --- |
| `flight_list_bundles` | Newest flights, optionally filtered by application or pin state |
| `flight_bundle_summary` | Event counts, errors, marks and crash-tail status |
| `flight_causal_slice` | Related events around the last event, an error or a mark |
| `flight_query_sql` | Bounded results from a single query over flights, events, spans and errors |
| `flight_get_snapshot` | Recorded screen at a sequence number, optionally with style runs |
| `flight_get_blob` | A bounded portion of a digest-verified attachment |

Pass `flight_id` to select a bundle. The snapshot and blob tools require it.
For SQL, `flight_id: "*"` selects up to the 20 newest bundles. The default query
budget is 500 rows, 64 KiB and two seconds.

## License

[MIT](LICENSE)
