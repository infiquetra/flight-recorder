use crate::confinement::{AccessError, Bundle, Roots, valid_hex};
use flight_recorder::{
    FlightError, FlightMode, ScreenSnapshot,
    query::{self, Anchor, Window},
    scrub,
};
use flight_snapshots::{MAX_SNAPSHOT_BYTES, SnapshotEnvelope, decode_snapshot};
use flight_sql::{
    DEFAULT_MAX_BYTES, DEFAULT_ROW_LIMIT, FlightIndex, FlightSqlError, MAX_BYTES, MAX_ROW_LIMIT,
    QueryOptions,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use thiserror::Error;

const LIST_DEFAULT: usize = 20;
const LIST_MAX: usize = 100;
const SQL_FLIGHTS_MAX: usize = 20;
const CAUSAL_DEFAULT: usize = 4_000;
const CAUSAL_MAX: usize = 16_000;
const BLOB_DEFAULT: usize = 16 * 1024;
const BLOB_MAX: usize = 64 * 1024;
const ID_PATTERN: &str = "^[A-Fa-f0-9]{32}$";
const DIGEST_PATTERN: &str = "^[A-Fa-f0-9]{64}$";

#[derive(Debug, Error)]
pub(crate) enum ToolError {
    #[error("{0}")]
    Arguments(&'static str),
    #[error(transparent)]
    Access(#[from] AccessError),
    #[error("could not read flight data")]
    Flight(#[from] FlightError),
    #[error(transparent)]
    Sql(#[from] FlightSqlError),
    #[error("could not encode flight data")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Unavailable(&'static str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    limit: Option<usize>,
    #[serde(default)]
    pinned_only: bool,
    app_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SummaryArgs {
    flight_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AnchorArg {
    Last,
    Error,
    Mark,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CausalArgs {
    flight_id: Option<String>,
    anchor: Option<AnchorArg>,
    mark: Option<u64>,
    from_seq: Option<u64>,
    to_seq: Option<u64>,
    from_ms: Option<u64>,
    to_ms: Option<u64>,
    turn: Option<String>,
    max_tokens: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SqlArgs {
    flight_id: Option<String>,
    sql: String,
    limit: Option<usize>,
    max_bytes: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotArgs {
    flight_id: String,
    seq: u64,
    #[serde(default)]
    include_styles: bool,
    #[serde(default)]
    offset: usize,
    max_bytes: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlobArgs {
    flight_id: String,
    digest: String,
    #[serde(default)]
    offset: u64,
    max_bytes: Option<usize>,
}

fn args<T: DeserializeOwned>(value: Value) -> Result<T, ToolError> {
    serde_json::from_value(value).map_err(|_| ToolError::Arguments("invalid tool arguments"))
}

fn bounded(
    value: Option<usize>,
    default: usize,
    max: usize,
    message: &'static str,
) -> Result<usize, ToolError> {
    let value = value.unwrap_or(default);
    if !(1..=max).contains(&value) {
        return Err(ToolError::Arguments(message));
    }
    Ok(value)
}

pub(crate) fn call(roots: &Roots, name: &str, arguments: Value) -> Result<Value, ToolError> {
    match name {
        "flight_list_bundles" => list(roots, args(arguments)?),
        "flight_bundle_summary" => summary(roots, args(arguments)?),
        "flight_causal_slice" => causal(roots, args(arguments)?),
        "flight_query_sql" => sql(roots, args(arguments)?),
        "flight_get_snapshot" => snapshot(roots, args(arguments)?),
        "flight_get_blob" => blob(roots, args(arguments)?),
        _ => Err(ToolError::Arguments("unknown tool")),
    }
}

fn list(roots: &Roots, args: ListArgs) -> Result<Value, ToolError> {
    let limit = bounded(
        args.limit,
        LIST_DEFAULT,
        LIST_MAX,
        "limit must be between 1 and 100",
    )?;
    let mut total = 0;
    let mut flights = Vec::new();
    for bundle in roots.newest()? {
        let m = bundle.manifest;
        if (args.pinned_only && !m.pinned)
            || args.app_name.as_ref().is_some_and(|app| *app != m.app_name)
        {
            continue;
        }
        total += 1;
        if flights.len() < limit {
            flights.push(json!({
                "flight_id": m.flight_id, "app_name": m.app_name, "app_version": m.app_version,
                "started_at_ms": m.started_at_ms, "ended_at_ms": m.ended_at_ms,
                "command": m.command, "mode": m.mode, "event_count": m.event_count,
                "pinned": m.pinned, "pin_reasons": m.pin_reasons,
                "first_error_seq": m.first_error_seq, "marks": m.marks,
            }));
        }
    }
    Ok(json!({"flights": flights, "total": total, "omitted": total - flights.len()}))
}

fn summary(roots: &Roots, args: SummaryArgs) -> Result<Value, ToolError> {
    let Bundle { source, manifest } = roots.find(args.flight_id.as_deref())?;
    let mut result = query::summary(&source, &manifest)?;
    result["app_name"] = manifest.app_name.into();
    result["app_version"] = manifest.app_version.into();
    Ok(result)
}

fn causal(roots: &Roots, args: CausalArgs) -> Result<Value, ToolError> {
    let max_tokens = bounded(
        args.max_tokens,
        CAUSAL_DEFAULT,
        CAUSAL_MAX,
        "max_tokens must be between 1 and 16000",
    )?;
    if args.mark.is_some() && !matches!(args.anchor, Some(AnchorArg::Mark)) {
        return Err(ToolError::Arguments("mark requires the mark anchor"));
    }
    let window = Window {
        from_seq: args.from_seq,
        to_seq: args.to_seq,
        from_ms: args.from_ms,
        to_ms: args.to_ms,
        turn: args.turn.as_deref(),
    };
    let has_window = window.from_seq.is_some()
        || window.to_seq.is_some()
        || window.from_ms.is_some()
        || window.to_ms.is_some()
        || window.turn.is_some();
    let anchor = match args.anchor {
        Some(AnchorArg::Last) => Some(Anchor::Last),
        Some(AnchorArg::Error) => Some(Anchor::Error),
        Some(AnchorArg::Mark) => Some(Anchor::Mark(args.mark)),
        None if has_window => None,
        None => Some(Anchor::Last),
    };
    let (source, recording) = roots.find(args.flight_id.as_deref())?.recording()?;
    let indices = recording.focused_window(&window, anchor)?;
    let report = query::report_from(&source, &recording, &indices, max_tokens, true)?;
    Ok(serde_json::from_str(&report)?)
}

fn sql(roots: &Roots, args: SqlArgs) -> Result<Value, ToolError> {
    let options = QueryOptions {
        limit: bounded(
            args.limit,
            DEFAULT_ROW_LIMIT,
            MAX_ROW_LIMIT,
            "limit must be between 1 and 2000",
        )?,
        max_bytes: bounded(
            args.max_bytes,
            DEFAULT_MAX_BYTES,
            MAX_BYTES,
            "max_bytes must be between 1 and 262144",
        )?,
        ..QueryOptions::default()
    };
    let bundles = if args.flight_id.as_deref() == Some("*") {
        roots.newest()?.into_iter().take(SQL_FLIGHTS_MAX).collect()
    } else {
        vec![roots.find(args.flight_id.as_deref())?]
    };
    let sources = bundles
        .into_iter()
        .map(|bundle| Ok((bundle.manifest, bundle.source)));
    let mut index = FlightIndex::build(sources, &roots.paths())?;
    Ok(serde_json::to_value(index.query(&args.sql, options)?)?)
}

#[derive(Serialize)]
struct SnapshotPage<'a> {
    flight_id: &'a str,
    seq: u64,
    cols: u16,
    rows: u16,
    reason: &'a str,
    lines: Vec<&'a String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    styles: Option<Vec<&'a flight_recorder::CellStyle>>,
    truncated: bool,
}

fn snapshot(roots: &Roots, args: SnapshotArgs) -> Result<Value, ToolError> {
    let max_bytes = bounded(
        args.max_bytes,
        DEFAULT_MAX_BYTES,
        MAX_BYTES,
        "max_bytes must be between 1 and 262144",
    )?;
    let bundle = roots.find(Some(&args.flight_id))?;
    if let Some(screen) = scrub::read_snapshot(&bundle.source, args.seq)? {
        if args.offset != 0 {
            return Err(ToolError::Arguments(
                "offset requires a structured snapshot",
            ));
        }
        return snapshot_page(&args, &screen, max_bytes);
    }
    let envelope = structured_snapshot(&bundle, args.seq)?;
    structured_page(&args, envelope, max_bytes)
}

fn structured_snapshot(bundle: &Bundle, seq: u64) -> Result<SnapshotEnvelope, ToolError> {
    const MISSING: ToolError = ToolError::Unavailable("snapshot not found");
    const INVALID: ToolError = ToolError::Unavailable("invalid structured snapshot");
    let mut found = None;
    for batch in query::EventBatches::open(&bundle.source)? {
        for event in batch.map_err(|_| INVALID)? {
            if event.seq == seq && found.replace(event).is_some() {
                return Err(INVALID);
            }
        }
    }
    let event = found.ok_or(MISSING)?;
    let Some(kind) = event.attrs.get("snapshot_kind") else {
        return Err(MISSING);
    };
    if kind == "terminal_grid"
        || (bundle.manifest.mode == FlightMode::Metadata && event.blob_refs.is_empty())
    {
        return Err(MISSING);
    }
    let [digest] = event.blob_refs.as_slice() else {
        return Err(INVALID);
    };
    if bundle.manifest.mode != FlightMode::Full
        || event.event_name != "screen.keyframe"
        || !matches!(kind.as_str(), Some("ax_tree" | "dom_tree" | "sim_state"))
        || !valid_hex(digest, 64)
        || digest.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err(INVALID);
    }
    let blob = scrub::read_blob_range(&bundle.source, digest, 0, MAX_SNAPSHOT_BYTES)
        .map_err(|_| INVALID)?;
    if blob.total_bytes > MAX_SNAPSHOT_BYTES as u64 {
        return Err(INVALID);
    }
    let envelope = decode_snapshot(&blob.bytes).map_err(|_| INVALID)?;
    if *kind != json!(envelope.snapshot_kind)
        || event.attrs["node_count"] != envelope.node_count
        || event.attrs.get("tick") != envelope.tick.map(Value::from).as_ref()
    {
        return Err(INVALID);
    }
    Ok(envelope)
}

fn structured_page(
    args: &SnapshotArgs,
    mut envelope: SnapshotEnvelope,
    max_bytes: usize,
) -> Result<Value, ToolError> {
    const METADATA: ToolError = ToolError::Arguments("max_bytes cannot hold snapshot metadata");
    const ITEM: ToolError = ToolError::Arguments("max_bytes cannot hold one snapshot item");
    let items = std::mem::take(&mut envelope.items);
    if args.offset > items.len() {
        return Err(ToolError::Arguments("offset exceeds snapshot node count"));
    }
    let mut page = serde_json::to_value(&envelope)?;
    page["flight_id"] = json!(args.flight_id);
    page["seq"] = args.seq.into();
    page["offset"] = args.offset.into();
    let set_cursor = |page: &mut Value, end: usize| {
        let more = end < items.len();
        page["next_offset"] = json!(more.then_some(end));
        page["truncated"] = (envelope.truncated || more).into();
    };
    set_cursor(&mut page, args.offset);
    if serde_json::to_vec(&page)?.len() > max_bytes {
        return Err(METADATA);
    }
    // Measure the empty array with each prospective cursor. Its digits, null
    // and the final boolean can change the byte budget on the last item.
    let mut end = args.offset;
    let mut bytes = 0;
    for item in &items[args.offset..] {
        bytes += serde_json::to_vec(item)?.len() + usize::from(end != args.offset);
        set_cursor(&mut page, end + 1);
        if serde_json::to_vec(&page)?.len() + bytes > max_bytes {
            set_cursor(&mut page, end);
            break;
        }
        end += 1;
    }
    if end == args.offset && end < items.len() {
        return Err(ITEM);
    }
    page["items"] = serde_json::to_value(&items[args.offset..end])?;
    if serde_json::to_vec(&page)?.len() > max_bytes {
        return Err(ITEM);
    }
    Ok(page)
}

fn snapshot_page(
    args: &SnapshotArgs,
    snapshot: &ScreenSnapshot,
    max_bytes: usize,
) -> Result<Value, ToolError> {
    const TOO_SMALL: ToolError = ToolError::Arguments("max_bytes cannot hold snapshot metadata");
    let mut page = SnapshotPage {
        flight_id: &args.flight_id,
        seq: args.seq,
        cols: snapshot.cols,
        rows: snapshot.rows,
        reason: &snapshot.reason,
        lines: Vec::new(),
        styles: args.include_styles.then(Vec::new),
        truncated: false,
    };
    if page.reason.len() > max_bytes {
        return Err(TOO_SMALL);
    }
    let mut remaining = max_bytes
        .checked_sub(serde_json::to_vec(&page)?.len())
        .ok_or(TOO_SMALL)?;
    page.truncated = append_bounded(&mut page.lines, &snapshot.lines, &mut remaining)?;
    if let Some(styles) = &mut page.styles {
        page.truncated |= append_bounded(styles, &snapshot.styles, &mut remaining)?;
    }
    Ok(serde_json::to_value(page)?)
}

fn append_bounded<'a, T: Serialize>(
    out: &mut Vec<&'a T>,
    items: &'a [T],
    remaining: &mut usize,
) -> Result<bool, serde_json::Error> {
    for item in items {
        let cost = serde_json::to_vec(item)?.len() + usize::from(!out.is_empty());
        let Some(next) = remaining.checked_sub(cost) else {
            return Ok(true);
        };
        *remaining = next;
        out.push(item);
    }
    Ok(false)
}

fn blob(roots: &Roots, args: BlobArgs) -> Result<Value, ToolError> {
    let max_bytes = bounded(
        args.max_bytes,
        BLOB_DEFAULT,
        BLOB_MAX,
        "max_bytes must be between 1 and 65536",
    )?;
    if !valid_hex(&args.digest, 64) {
        return Err(ToolError::Arguments(
            "digest must be 64 hexadecimal characters",
        ));
    }
    let digest = args.digest.to_ascii_lowercase();
    let bundle = roots.find(Some(&args.flight_id))?;
    let page = scrub::read_blob_range(&bundle.source, &digest, args.offset, max_bytes)?;
    let end = args.offset + page.bytes.len() as u64;
    Ok(json!({
        "flight_id": args.flight_id, "digest": digest, "offset": args.offset,
        "size_bytes": page.total_bytes, "length": page.bytes.len(), "encoding": "hex",
        "data": hex::encode(page.bytes), "truncated": end < page.total_bytes,
    }))
}

fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({
        "name": name, "description": description,
        "inputSchema": {
            "type": "object", "properties": properties, "required": required, "additionalProperties": false,
        },
        "annotations": {
            "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false,
        },
    })
}

fn number(default: usize, max: usize) -> Value {
    json!({"type": "integer", "minimum": 1, "maximum": max, "default": default})
}

pub(crate) fn definitions() -> Value {
    let id = json!({"type": "string", "pattern": ID_PATTERN});
    let unsigned = json!({"type": "integer", "minimum": 0});
    json!({"tools": [
        tool("flight_list_bundles", "List newest Flight Bundles, optionally filtered by app name or pin state.",
            json!({"limit": number(LIST_DEFAULT, LIST_MAX),
                "pinned_only": {"type": "boolean", "default": false}, "app_name": {"type": "string"}}), &[]),
        tool("flight_bundle_summary", "Summarize one Flight Bundle. Omitting the flight ID selects the newest.",
            json!({"flight_id": id}), &[]),
        tool("flight_causal_slice", "Report linked events near an anchor, or events within an inclusive window. Defaults to the newest bundle and its last event when no window is supplied.",
            json!({"flight_id": id, "anchor": {"type": "string", "enum": ["last", "error", "mark"]},
                "mark": unsigned, "from_seq": unsigned, "to_seq": unsigned, "from_ms": unsigned,
                "to_ms": unsigned, "turn": {"type": "string"}, "max_tokens": number(CAUSAL_DEFAULT, CAUSAL_MAX)}), &[]),
        tool("flight_query_sql", "Run one read-only query on flights, events, spans or errors. Use * for up to 20 newest bundles. The byte limit includes the serialized result.",
            json!({"flight_id": {"type": "string", "anyOf": [{"pattern": ID_PATTERN}, {"const": "*"}]},
                "sql": {"type": "string", "minLength": 1, "maxLength": 65536},
                "limit": number(DEFAULT_ROW_LIMIT, MAX_ROW_LIMIT), "max_bytes": number(DEFAULT_MAX_BYTES, MAX_BYTES)}), &["sql"]),
        tool("flight_get_snapshot", "Read terminal lines with optional styles or page through structured snapshot items by offset. The byte limit includes the serialized result.",
            json!({"flight_id": id, "seq": unsigned, "include_styles": {"type": "boolean", "default": false},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "max_bytes": number(DEFAULT_MAX_BYTES, MAX_BYTES)}), &["flight_id", "seq"]),
        tool("flight_get_blob", "Read a byte range of a verified SHA-256 blob, returned as hexadecimal text.",
            json!({"flight_id": id, "digest": {"type": "string", "pattern": DIGEST_PATTERN},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "max_bytes": number(BLOB_DEFAULT, BLOB_MAX)}), &["flight_id", "digest"]),
    ]})
}
