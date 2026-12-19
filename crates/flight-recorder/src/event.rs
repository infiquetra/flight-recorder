use crate::{
    CastEvent, FlightMode, PinReason, ScreenSnapshot, blobs,
    bundle::now_ms,
    redact::{redact_json_value, redact_text, scan_for_secrets},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
    Fatal,
}

/// Runtime text belongs in attrs, effects, notices or errors. Names are integration constants.
pub struct Event {
    pub event_name: &'static str,
    pub severity: Severity,
    pub ts_ms: u64,
    pub cause_seq: Option<u64>,
    pub span_id: Option<u64>,
    pub request_id: Option<String>,
    pub overlay: Option<&'static str>,
    pub action: Option<&'static str>,
    /// Reducer variant and effect names, independent of their runtime payloads.
    pub message_kind: Option<&'static str>,
    pub effect_kinds: Vec<&'static str>,
    pub error_kind: Option<&'static str>,
    pub attrs: Value,
    pub effects: Vec<Value>,
    pub notices: Vec<Value>,
    pub errors: Vec<Value>,
    pub pin: Option<PinReason>,
}

pub const MAX_EVENT_NAME_BYTES: usize = 128;

/// An event with an optional owned integration identifier, consumed by the redactor.
pub struct EventInput {
    pub event: Event,
    dynamic_name: Option<Box<str>>,
}

impl From<Event> for EventInput {
    fn from(event: Event) -> Self {
        Self {
            event,
            dynamic_name: None,
        }
    }
}

impl Event {
    /// Capture a transient integration identifier. This never registers a name
    /// for structural export. Put user text in ordinary event fields.
    pub fn try_dynamic(name: &str) -> Result<EventInput, crate::FlightError> {
        let mut bytes = name.bytes();
        if name.len() > MAX_EVENT_NAME_BYTES
            || !bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            || !bytes.all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
            || redact_text(name) != name
            || !scan_for_secrets(name).is_empty()
        {
            return Err(crate::FlightError::Invalid("invalid event name"));
        }
        Ok(EventInput {
            event: Self::new("unknown"),
            dynamic_name: Some(name.into()),
        })
    }

    /// A lifecycle event whose acceptance pins the flight for inspection.
    pub fn trigger(reason: PinReason) -> Self {
        let (name, severity) = match reason {
            PinReason::NonZeroExit => ("non_zero_exit", Severity::Error),
            PinReason::Panic => ("runtime.panic", Severity::Error),
            PinReason::UnexpectedDisconnect => ("unexpected_disconnect", Severity::Error),
            PinReason::ParseError => ("parse_error", Severity::Error),
            PinReason::DroppedEvents => ("flight.dropped", Severity::Warn),
            PinReason::SubprocessCrash => ("subprocess_crash", Severity::Error),
            PinReason::UserMark => ("mark", Severity::Info),
        };
        Self {
            severity,
            pin: Some(reason),
            ..Self::new(name)
        }
    }

    pub fn new(name: &'static str) -> Self {
        Self {
            event_name: name,
            severity: Severity::Info,
            ts_ms: now_ms(),
            cause_seq: None,
            span_id: None,
            request_id: None,
            overlay: None,
            action: None,
            message_kind: None,
            effect_kinds: Vec::new(),
            error_kind: None,
            attrs: Value::Object(Map::new()),
            effects: vec![],
            notices: vec![],
            errors: vec![],
            pin: None,
        }
    }
}

/// Read schema. Deserializing a row never grants permission to enqueue it.
#[derive(Debug, Deserialize, Serialize)]
pub struct EventRecord {
    pub seq: u64,
    pub ts_ms: u64,
    pub cause_seq: Option<u64>,
    pub span_id: Option<u64>,
    pub event_name: String,
    pub severity: Severity,
    pub attrs: Value,
    pub effects: Vec<Value>,
    pub notices: Vec<Value>,
    pub errors: Vec<Value>,
    pub blob_refs: Vec<String>,
    pub request_id: Option<String>,
}

pub struct RedactedBlob(Vec<u8>);
impl RedactedBlob {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn digest(&self) -> String {
        blobs::digest(&self.0)
    }
}

pub struct RedactedEvent {
    mode: FlightMode,
    pub(crate) has_error: bool,
    pub(crate) record: EventRecord,
    pub(crate) pin: Option<PinReason>,
    pub(crate) blobs: Vec<RedactedBlob>,
    pub(crate) snapshot: Option<ScreenSnapshot>,
    pub(crate) cast: Option<CastEvent>,
}

impl RedactedEvent {
    /// Check the redacted payloads before enqueueing, without exposing mutable rows.
    pub fn passes_secret_scan(&self) -> bool {
        let clean = |text: &str| scan_for_secrets(text).is_empty();
        serde_json::to_string(&self.record).is_ok_and(|row| clean(&row))
            && self
                .blobs
                .iter()
                .all(|b| std::str::from_utf8(b.as_bytes()).is_ok_and(clean))
            && self
                .snapshot
                .as_ref()
                .is_none_or(|s| serde_json::to_string(s).is_ok_and(|snapshot| clean(&snapshot)))
            && match &self.cast {
                Some(CastEvent::Output(s) | CastEvent::Marker(s)) => clean(s),
                _ => true,
            }
    }

    pub(crate) fn for_writer(&mut self, mode: FlightMode) {
        if mode == FlightMode::Metadata {
            if self.mode == FlightMode::Full {
                self.record.attrs = structural_attrs(&self.record.attrs);
                self.record.effects.clear();
                self.record.notices.clear();
                self.record.errors.clear();
                self.record.request_id = self
                    .record
                    .request_id
                    .as_deref()
                    .map(|s| blobs::digest(s.as_bytes()));
            }
            self.snapshot = None;
            self.cast = None;
            self.blobs.clear();
        }
    }
    pub fn with_blob(mut self, blob: RedactedBlob) -> Self {
        if self.mode == FlightMode::Full {
            self.blobs.push(blob);
        }
        self
    }
    pub fn with_snapshot(mut self, screen: ScreenSnapshot) -> Self {
        if self.mode == FlightMode::Full {
            self.snapshot = Some(screen.scrub());
        }
        self
    }
    pub fn with_cast(mut self, cast: CastEvent) -> Self {
        if self.mode == FlightMode::Full {
            self.cast = Some(cast.scrub());
        }
        self
    }
}

pub struct FlightRedactor;

impl FlightRedactor {
    pub fn masked_input(
        input: crate::redact::MaskedInputRecord,
        mode: FlightMode,
    ) -> RedactedEvent {
        let mut event = Event::new("masked_char");
        event.attrs = serde_json::json!({ "len_after": input.len_after });
        Self::event(event, mode)
    }

    pub fn blob(text: &str) -> RedactedBlob {
        RedactedBlob(redact_text(text).into_bytes())
    }
    pub fn json_blob(value: &Value) -> RedactedBlob {
        RedactedBlob(redact_json_value(value).to_string().into_bytes())
    }
    pub fn event(input: impl Into<EventInput>, mode: FlightMode) -> RedactedEvent {
        let EventInput {
            event,
            dynamic_name,
        } = input.into();
        let full = mode == FlightMode::Full;
        let mut attrs = if full {
            redact_json_value(&event.attrs)
        } else {
            structural_attrs(&event.attrs)
        };
        for (key, value) in [
            ("overlay", event.overlay),
            ("action", event.action),
            ("message_kind", event.message_kind),
            ("error_kind", event.error_kind),
        ] {
            if let Some(v) = value {
                if !attrs.is_object() {
                    attrs = Value::Object(Map::new());
                }
                attrs[key] = Value::String(redact_text(v));
            }
        }
        let values = |items: &[Value]| {
            if full {
                items.iter().map(redact_json_value).collect()
            } else {
                Vec::new()
            }
        };
        let request_id = event.request_id.as_deref().map(|s| {
            if full {
                redact_text(s)
            } else {
                blobs::digest(s.as_bytes())
            }
        });
        RedactedEvent {
            has_error: !event.errors.is_empty()
                || event.error_kind.is_some()
                || matches!(event.severity, Severity::Error | Severity::Fatal),
            record: EventRecord {
                seq: 0,
                ts_ms: event.ts_ms,
                cause_seq: event.cause_seq,
                span_id: event.span_id,
                event_name: redact_text(dynamic_name.as_deref().unwrap_or(event.event_name)),
                severity: event.severity,
                attrs,
                effects: values(&event.effects)
                    .into_iter()
                    .chain(
                        event
                            .effect_kinds
                            .into_iter()
                            .map(|kind| Value::String(redact_text(kind))),
                    )
                    .collect(),
                notices: values(&event.notices),
                errors: values(&event.errors),
                blob_refs: vec![],
                request_id,
            },
            mode,
            pin: event.pin,
            blobs: vec![],
            snapshot: None,
            cast: None,
        }
    }
}

#[test]
fn dynamic_names_are_owned_and_do_not_extend_structural_exports() {
    for n in 0..256 {
        let mut input = Event::try_dynamic(&format!("_step:{n}.run-1")).unwrap();
        input.event.event_name = "mark";
        let row = FlightRedactor::event(input, FlightMode::Full).record;
        assert_eq!(row.event_name, format!("_step:{n}.run-1"));
        assert_eq!(crate::ScrubAllowlist::core().event_name(&row), "unknown");
    }
    let legacy = Event {
        event_name: "mark",
        ..Event::new("other")
    };
    assert_eq!(
        FlightRedactor::event(legacy, FlightMode::Metadata)
            .record
            .event_name,
        "mark"
    );
    assert_eq!(
        FlightRedactor::event(Event::new("mark"), FlightMode::Full)
            .record
            .event_name,
        "mark"
    );
}

#[test]
fn dynamic_names_are_bounded_ascii_identifiers() {
    for name in ["X", "_", &"x".repeat(128)] {
        assert!(Event::try_dynamic(name).is_ok());
    }
    for name in [
        "",
        "0x",
        ".x",
        "a b",
        "å",
        "a\n",
        "a\0",
        "a\x7f",
        &"x".repeat(129),
        &format!("sk-{}", "x".repeat(24)),
        &format!("token:{}", "z".repeat(16)),
    ] {
        assert!(matches!(
            Event::try_dynamic(name),
            Err(crate::FlightError::Invalid("invalid event name"))
        ));
    }
}

// Hash correlation identifiers because the peer controls their spelling.
fn structural_attrs(input: &Value) -> Value {
    let mut out = Map::new();
    for key in [
        "conn_id",
        "proc_id",
        "turn_id",
        "submission_id",
        "session_id",
    ] {
        if let Some(id) = input.get(key).and_then(Value::as_str) {
            out.insert(key.into(), blobs::digest(id.as_bytes()).into());
        }
    }
    for key in [
        "http_status",
        "exit_code",
        "cols",
        "rows",
        "col",
        "row",
        "len_after",
        "duration_ms",
        "count",
        "dropped_count",
        "chunk_count",
        "byte_count",
        "span_ms",
        "status",
        "stdout_bytes",
        "stderr_bytes",
        "stdout_total_bytes",
        "stderr_total_bytes",
        "bytes",
        "total_bytes",
    ] {
        if let Some(value) = input.get(key).filter(|v| v.is_i64() || v.is_u64()) {
            out.insert(key.to_string(), value.clone());
        }
    }
    for key in [
        "stdout_truncated",
        "stderr_truncated",
        "unexpected",
        "incognito",
    ] {
        if let Some(value) = input.get(key).and_then(Value::as_bool) {
            out.insert(key.to_string(), value.into());
        }
    }
    for (key, allowed) in [
        (
            "role",
            &[
                "foreground",
                "side",
                "fleet",
                "peek",
                "rest",
                "status_command",
                "git",
                "editor",
                "voice",
                "acp",
            ][..],
        ),
        (
            "kind",
            &[
                "masked_char",
                "press",
                "repeat",
                "release",
                "message.delta",
                "thinking.delta",
            ],
        ),
        ("state_summary", &["opening", "idle", "running"]),
        ("method", &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]),
        (
            "surface",
            &[
                "prompts",
                "configure_prompts",
                "peek_prompts",
                "providers",
                "mcp",
                "connectors",
                "memory",
                "settings",
            ],
        ),
        ("level", &["info", "warn", "error"]),
        ("outcome", &["matched", "chord", "unbound", "swallowed"]),
        (
            "reason",
            &[
                "startup",
                "submit",
                "overlay_open",
                "overlay_close",
                "resize",
                "notice",
                "error",
                "mark",
                "turn_settle",
                "heartbeat_timeout",
                "normal_exit",
                "timeout",
                "shutdown",
                "byte_cap",
                "drop",
                "start_race",
            ],
        ),
        ("signal", &["SIGTERM", "SIGKILL"]),
    ] {
        if let Some(value) = input.get(key).and_then(Value::as_str)
            && allowed.contains(&value)
        {
            out.insert(key.to_string(), value.into());
        }
    }
    snapshot_attrs(input, &mut out);
    Value::Object(out)
}

pub(crate) const SNAPSHOT_KINDS: [&str; 4] = ["terminal_grid", "ax_tree", "dom_tree", "sim_state"];

pub(crate) fn snapshot_attrs(input: &Value, out: &mut Map<String, Value>) {
    if let Some(kind) = input.get("snapshot_kind").and_then(Value::as_str)
        && SNAPSHOT_KINDS.contains(&kind)
    {
        out.insert("snapshot_kind".into(), kind.into());
    }
    for key in ["node_count", "tick"] {
        if let Some(value) = input.get(key).and_then(Value::as_u64) {
            out.insert(key.into(), value.into());
        }
    }
}
