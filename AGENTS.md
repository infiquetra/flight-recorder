# Working on Flight Recorder

Keep the core independent of applications, terminal libraries and native build
dependencies. Put SQLite code in `flight-sql` and the stdio protocol in
`flight-mcp`. Apply the workspace lints in every crate.

Preserve compatibility with Talaria 0.9.5 inputs and the index row schema. Keep
application-specific scrub names and replay files in the application integration.
Document wire format changes in [the format specification](docs/formats/flight-bundle-v1.md).

Run these checks from the workspace root before submitting a change.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
sh tools/release/doc-scan.sh .
```

For changes to SQL indexing, also time the release build with
`cargo test --locked -p flight-sql --release --test sql_query indexes_100k_events_within_budget -- --ignored --nocapture`.
Use synthetic data in tests, examples and documentation.
