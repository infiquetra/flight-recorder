# Flight Bundle v1

A flight describes one invocation. The recorder creates a directory named with
a random, 32-character hexadecimal flight ID under the configured flight root.
All files and directories it creates have owner-only permissions on Unix.

## Manifest

Read `manifest.json` first. The recorder publishes it by atomic rename on open,
pin, flush and completion. Counters describe the last published checkpoint.
Millisecond timestamps are measured from the Unix epoch.

| Fields | Meaning |
| --- | --- |
| `schema_version`, `flight_id`, `parent_flight_id` | Format version 1, this flight, and optional parent |
| `app_name`, `app_version`, `command`, `seat`, `git_commit` | Application name and version, subcommand name, optional terminal seat and optional build revision |
| `mode`, `terminal` | Capture mode and initial geometry as `cols` and `rows` |
| `started_at_ms`, `ended_at_ms`, `exit_code` | Start, optional completion time and optional process status |
| `pinned`, `pin_reasons` | Retention status and distinct triggers |
| `event_count`, `dropped_events`, `first_error_seq`, `marks` | Written event count, lost event count, optional first error pointer and the 16 most recent bookmark sequence numbers. The event stream retains the full history. |

Talaria 0.9.5 wrote `talaria_version` and omitted `app_name`. The reader
accepts that version field and assigns the application name `talaria` to those
bundles. New writers store only `app_name` and `app_version`. The schema
version remains 1. Compatibility runs one way: this reader opens 0.9.5 bundles,
but the Talaria 0.9.5 reader cannot open the new manifests.

A completed flight may have a null exit code when the writer closed without an explicit process status.
Use the advisory lock on `.active.lock` to check whether a writer still owns a flight.

## Events and attachments

Each complete line of `events.jsonl` contains one JSON object. Rows use OpenTelemetry
log concepts for event name, severity, timestamp and attributes. `seq` starts at 1
and increases in write order. `cause_seq` links to an earlier event. Producers can
use the sequence returned by a successful enqueue as the cause of a later event.
`span_id` and `request_id` correlate related work. `ts_ms` is the capture time.
Clock adjustments do not change sequence order.

The remaining fields are `event_name`, `severity`, `attrs`, `effects`, `notices`,
`errors` and `blob_refs`. Each reference identifies the SHA-256 digest of the exact
redacted bytes in `blobs/<digest>`. The reader checks the digest before returning
the bytes. Identical content shares one file within a flight.

A `proc.stop` event can record a signal and the reason a subprocess was stopped.

A screen captured with an event is stored in `snapshots/<seq>.json.gz`. Its JSON
contains `cols`, `rows`, `reason`, plain-text `lines` and `styles`. Each style run
has a zero-based row and column, width in terminal cells, red/green/blue foreground
and background triples, and a bold flag. A potentially sensitive multi-line screen
retains its geometry and replaces its text with the redaction marker. The snapshot
can render itself as static SVG.

Full capture creates `terminal.cast`. The header carries version 3, initial terminal
geometry and the start timestamp in seconds. Each subsequent line is an array of
elapsed seconds since the previous cast event, event code and string payload. Codes
are `o` for output, `r` for resize, `m` for marker and `x` for exit. Both streams
are uncompressed and append-only. After a process interruption, readers can consume
complete lines before a partial final line. [Asciicast v3](https://docs.asciinema.org/manual/asciicast/v3/)

## Structured snapshots

Version 1 also supports structured `screen.keyframe` events. The existing
`attrs` and `blob_refs` columns carry the link. A terminal grid may omit
`attrs.snapshot_kind` or set it to `terminal_grid`. Its compressed screen file
and fields stay unchanged.

| `attrs.snapshot_kind` | Contents of each item |
| --- | --- |
| `ax_tree` | Accessibility node with a role, bounds and state flags |
| `dom_tree` | Document Object Model node using the same tree representation |
| `sim_state` | Simulation entry with `kind` set to `entity` or `metric`, a `key` and a redacted `value` |

In Full mode each structured event references exactly one redacted JSON blob.
Its name is the 64 lowercase hexadecimal digits of the SHA-256 digest of the
stored bytes. No sequence number, clock time or flight identifier is added to
the blob, so identical snapshots share one file. For example, a single button
can produce this envelope.

```json
{"snapshot_kind":"ax_tree","node_count":1,"truncated":false,"omitted_nodes":0,"items":[{"parent":null,"role":"button","label":"Continue","bounds":[0,0,80,20],"flags":[]}]}
```

The event repeats `snapshot_kind` and `node_count` in `attrs`. Only simulation
events also repeat `tick`. Metadata mode keeps those attributes and writes
`"blob_refs":[]` without the attachment. A structural export omits the reference
field entirely.

The envelope holds at most 2,048 items and 1,048,576 encoded bytes. A root
has depth 1 and the maximum depth is 64. Producers can choose smaller positive
item and depth limits. `node_count` equals the length of `items`. Capture drops
whole items, including descendants of skipped or protected nodes.
`omitted_nodes` counts all excluded entries and `truncated` is true when that
count is positive.

Tree nodes use an absolute, zero-based `parent` index pointing to an earlier
node, or null for a root. Bounds are left, top, width and height. Ordinary
nodes may have a redacted `label`, `value` or `url`. URLs lose user information,
queries and fragments. Hosts must mark masked, password, secure, secret and
payment fields. The document adapter also checks password inputs and
case-insensitive autocomplete tokens for passwords, one-time codes and card
fields. Protected nodes retain only their position, role, bounds, known flags
and optional character count in `value_len`.

Simulation envelopes add unsigned `tick` and `frame` numbers and a `state_hash`.
Redaction applies to the maps before conversion to items. Entities precede
metrics, with keys sorted within each group. The state hash covers the compact
JSON array of retained redacted items with object keys sorted recursively.
The digest in the event covers the complete envelope.

### Reading snapshots

The Model Context Protocol tool `flight_get_snapshot` takes `flight_id` and
`seq`. It checks the compressed terminal screen first. A terminal result has
`flight_id`, `seq`, `cols`, `rows`, `reason`, `lines` and `truncated`, plus `styles`
only when `include_styles` is true. A nonzero `offset` is invalid for a terminal.
A corrupt screen is an error. Only a missing screen permits lookup through a
unique committed event and its verified attachment.

Structured results include `flight_id`, `seq`, `snapshot_kind`, `node_count`,
`omitted_nodes`, `offset`, `next_offset`, `truncated` and `items`, plus `tick`,
`frame` and `state_hash` for simulations. The zero-based item offset defaults to
zero. Parent indices remain absolute. Pass `next_offset` to read the next page
until it is null. A page is truncated if capture omitted items or another page
exists. An offset equal to the retained count returns an empty page. A larger
offset is invalid.

`max_bytes` bounds the encoded result object, excluding the protocol wrapper
and its text copy. It defaults to 65,536 and accepts 1 through 262,144. Each
structured page returns the longest prefix of whole items that fits. The tool
reports an argument error if the metadata or the next item cannot fit.

## Capture modes and redaction

The writer accepts events and blobs prepared by the flight redactor. Producers use
integration identifiers for event names. The C interface accepts a validated name
of up to 128 bytes. Supplying a name does not register it for structural export.
Producers supply complete text fields or structured JSON for redaction before
enqueueing. Secret-entry producers use `MaskedInputRecord`,
which accepts only a character count. The caller knows which surface owns keyboard
focus and must omit masked or incognito content from all screen and cast inputs.

Full mode retains redacted content. Metadata mode writes only the manifest, lock and
event stream. It keeps causal pointers, severity, constant action, overlay and error
kinds, and allowlisted numeric attributes such as dimensions, timing and status codes.
Request, connection, process, session, submission and turn IDs are hashed so equal
IDs still correlate without persisting arbitrary text.
Off mode creates no directory.

## Lifecycle and retention

The writer drains a bounded queue on its own thread. Overflow produces a `flight.dropped`
event with a `dropped_count` attribute and pins the flight. A normal finish drains and closes the bundle
before running retention. The panic hook can request a pin and flush with a shared
250 ms deadline and receives a success flag. A storage failure disables recording
and makes a single warning available to the application.

A successful flush drains earlier records to the operating system and publishes the
manifest. The deadline covers process teardown. Power-loss durability depends on
the filesystem's writeback policy.

The default budgets are 512 MiB and 14 days for inactive, unpinned flights.
Cleanup evicts the oldest by start time, including flights whose process ended
before recording a completion time. Cleanup skips bundles whose manifest it
cannot read or validate. A root-level `.ring.lock` serializes cleanup passes.
Cleanup acquires each flight's active lock before inspecting or removing it.
Pinned storage above 1 GiB produces a warning in the cleanup report. Pin reasons
are nonzero exit, panic, unexpected disconnect, parse error, recorder drops,
subprocess crash and user mark.

## Reading a bundle

Both event and cast streams commit a row with its final newline. Readers recover
complete rows before a partial or invalid final row and report `truncated_tail`.
A malformed interior row is an error. Use sequence numbers to select a window
when the system clock changed during a flight. Causes, effects, spans and request
identifiers connect related events across that window.

The Model Context Protocol server reads stores supplied with `--flight-dir` or
the platform path list in `FLIGHT_RECORDER_DIR`. Its tools select the newest
flight by default when a flight identifier is optional. The SQL engine indexes
the selected recordings in a temporary SQLite database outside the stores.

## Exports and regression fixtures

`scrub::write_bundle` writes a gzip-compressed JSON archive. A full archive
retains recorded content and attachments. A structural archive keeps registered
event names, severity, timing, causal links, geometry and status fields. Equal
request identifiers receive the same hash. The archive omits raw blobs, screen
rows, terminal output and free-form error messages. Application integrations
register their own structural vocabulary with `ScrubAllowlist`.

The optional `flight-exporters` crate reads the same committed version 1 events.
Enable `export-otlp` for OpenTelemetry Protocol logs and traces, `export-sentry`
for transactions and pinned errors, or `export-posthog` for batch analytics.
Each destination receives the flight identifier, causal links, hashed request
identifiers, severity and pin reasons. After an interrupted recording, complete
events remain available with `flight.truncated_tail` set to true.

`ExportPrivacy::Structural` is the default. It uses the structural archive
projection. `RedactedFull` adds event content after another redaction pass.
Neither mode reads attachment files. Structured keyframes contribute their
kind, retained count and simulation tick where applicable. The stored trees,
simulation items and terminal screens stay local.

Supply known recording secrets in `recording_secrets` for literal checks.
Before connecting, the exporter checks all planned telemetry and ordinary
headers for credentials. Destination credentials are allowed only in the
OpenTelemetry `Authorization` header, the Sentry `X-Sentry-Auth` header or
PostHog's top-level `api_key`. A failed privacy check cancels the entire send.

### OpenTelemetry options

`otlp::export` sends logs and then traces, with no resource attributes.
`otlp::export_with_options` takes an `otlp::Options` value that selects the
signals and names the resource attributes. `OtlpSignals::TracesAndLogs` is the
default. `OtlpSignals::TracesOnly` sends nothing to `/v1/logs` and suits a
receiver that has no logs endpoint. Set the endpoint to the receiver's
OpenTelemetry Protocol prefix, because the exporter appends `/v1/traces` and
`/v1/logs`. A probe on 2026-12-22 sent an empty request to a Langfuse 4.35.0
host. The traces path answered `{}` and the logs path answered with status 404.
Populated requests are checked against a local replay of those responses.

Each span and log record carries the flight identifier in lowercase as its
`traceId`, as W3C Trace Context requires. The `flight.bundle_id` attribute
holds the identifier in the recorded case, which is the spelling that the
`flight_id` argument of the Model Context Protocol tools must match. An
identifier made only of zeros is an invalid recording.

Resource attributes are sent in sorted key order on both signals. These nine
keys are accepted.

| Key | Intended content |
| --- | --- |
| `service.name`, `service.version` | The producing application and its version |
| `herdr.workspace_id`, `herdr.plan_id`, `herdr.seat` | The workspace, plan and seat that the flight belongs to |
| `herdr.issue_ref` | An issue reference without a slash, such as `flight-recorder#12` |
| `langfuse.session.id`, `langfuse.environment` | Langfuse grouping and environment |
| `langfuse.tags` | A comma-separated list of tags |

The exporter checks every attribute before it builds a request or opens a
connection, including for a recording with no events. A failed check sends
nothing, and the error never contains the key or the value.

| Result | Cause |
| --- | --- |
| `InvalidConfig` | A key outside the table above, an empty value, a value longer than 1024 bytes, or an ASCII control character |
| `RedactionViolation` | A forward slash, backslash, tilde, two consecutive periods, or a drive prefix (one letter and a colon) |
| `RedactionViolation` | A private, loopback or link-local address, alone or inside a longer value. This covers the RFC 1918 ranges, `127.0.0.0/8` and `169.254.0.0/16` in dotted decimal form, and `::1`, `fc00::/7`, `fe80::/10` and IPv4-mapped forms of those IPv4 ranges |
| `RedactionViolation` | A recognized secret pattern, a configured recording secret or the destination credential |

Attributes are checked in sorted key order and the first failure is reported.
For one attribute, the `InvalidConfig` rules are applied before the others.
These checks do not recognize host names, other address ranges or other
spellings of an address. The caller remains responsible for what it puts in an
attribute. `Options` prints its values in debug output, so do not log it before
an export has accepted it.

Callers may export only recordings that belong to the Personal area. Recordings
from the Job area must never be exported. The exporter cannot tell the two
apart, so the caller has to enforce this boundary.

`perfetto::trace` produces Chrome Trace JSON. Process names use the application
name from the manifest. The same allowlist controls exported event names.

`fixture::compile` writes ordered input, resize, wire and screen steps to
`steps.json`. A `FixtureHarness` can write companion files into the private
staging directory using the redacted frames in the fixture plan. All files
become visible together when the compiler renames the directory. The
`GenericFixtureHarness` emits only the steps file. Inspect
`unsupported_transports` and `unavailable_websocket_frames` before replay.
