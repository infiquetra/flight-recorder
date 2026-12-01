# Flight Recorder

Flight Recorder captures local application diagnostics in a Flight Bundle.
Events, causal links, screen snapshots and redacted blobs stay in a directory
owned by the user. Applications choose the recording mode and retention budget.

| Crate | Purpose |
| --- | --- |
| `flight-recorder` | Pure Rust library for capture, retention, scrubbing, Perfetto export and regression fixtures |
| `flight-sql` | Read-only SQL queries over a temporary SQLite index of selected bundles |
| `flight-mcp` | Model Context Protocol (MCP) server for read-only inspection over standard input and output |

## Use the recorder

Construct a `FlightConfig` with `FlightConfig::for_app("example", "1.0")` and
pass it to `FlightWriter::open`. Give each event a constant name and send it
through `FlightRedactor` before recording it. Use metadata mode when a
recording only needs structure and timing. Full recordings and replay fixtures
can contain user content.

The reader accepts Talaria 0.9.5 recordings. Older Talaria binaries require
the original manifest format. See the [Flight Bundle v1 specification](docs/formats/flight-bundle-v1.md).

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
