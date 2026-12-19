//! Bounded, application-independent keyframes stored as redacted Flight Bundle blobs.

mod ax_tree;
mod dom_tree;
mod sim_state;

pub use ax_tree::{AxTreeSnapshot, NodeFlag, NodeRole, TreeNode};
pub use dom_tree::{DomNode, DomTreeSnapshot};
pub use sim_state::{SimStateSnapshot, StateItem, StateKind};

use flight_recorder::{Event, FlightError, FlightMode, FlightRedactor, RedactedEvent, redact};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MAX_SNAPSHOT_BYTES: usize = 1_048_576;
const MAX_NODES: usize = 2_048;
const MAX_DEPTH: usize = 64;
const INVALID: FlightError = FlightError::Invalid("invalid structured snapshot");

#[derive(Clone, Copy, Debug)]
pub struct SnapshotLimits {
    pub max_nodes: usize,
    pub max_depth: usize,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_nodes: MAX_NODES,
            max_depth: MAX_DEPTH,
        }
    }
}

impl SnapshotLimits {
    fn validate(self) -> Result<(), FlightError> {
        if !(1..=MAX_NODES).contains(&self.max_nodes) || !(1..=MAX_DEPTH).contains(&self.max_depth)
        {
            return Err(FlightError::Invalid("invalid snapshot limits"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotKind {
    AxTree,
    DomTree,
    SimState,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SnapshotItem {
    Tree(TreeNode),
    State(StateItem),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotEnvelope {
    pub snapshot_kind: SnapshotKind,
    pub node_count: usize,
    pub truncated: bool,
    pub omitted_nodes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tick: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_hash: Option<String>,
    pub items: Vec<SnapshotItem>,
}

fn state_hash(items: &[SnapshotItem]) -> Result<String, FlightError> {
    let mut value = serde_json::to_value(items)?;
    value.sort_all_objects();
    Ok(FlightRedactor::json_blob(&value).digest())
}

// Measure each normalized item once. Keep the items separate from the header until
// its final counters fit, so trimming does not repeatedly serialize the whole tree.
struct Capture {
    items: Vec<SnapshotItem>,
    sizes: Vec<usize>,
    bytes: usize,
}

impl Capture {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            sizes: Vec::new(),
            bytes: 0,
        }
    }

    fn push(&mut self, item: SnapshotItem) -> Result<bool, FlightError> {
        let cost = serde_json::to_vec(&item)?.len() + usize::from(!self.items.is_empty());
        if cost > MAX_SNAPSHOT_BYTES - self.bytes {
            return Ok(false);
        }
        self.bytes += cost;
        self.sizes.push(cost);
        self.items.push(item);
        Ok(true)
    }

    fn finish(
        mut self,
        kind: SnapshotKind,
        total: usize,
        clock: Option<(u64, u64)>,
        mode: FlightMode,
    ) -> Result<RedactedEvent, FlightError> {
        let mut envelope = SnapshotEnvelope {
            snapshot_kind: kind,
            node_count: self.items.len(),
            truncated: self.items.len() < total,
            omitted_nodes: total - self.items.len(),
            tick: clock.map(|(tick, _)| tick),
            frame: clock.map(|(_, frame)| frame),
            state_hash: clock.map(|_| "0".repeat(64)),
            items: Vec::new(),
        };
        while serde_json::to_vec(&envelope)?.len() + self.bytes > MAX_SNAPSHOT_BYTES {
            self.bytes -= self.sizes.pop().ok_or(INVALID)?;
            self.items.pop();
            envelope.node_count -= 1;
            envelope.omitted_nodes += 1;
            envelope.truncated = true;
        }
        let mut event = Event::new("screen.keyframe");
        event.attrs = json!({"snapshot_kind": kind, "node_count": envelope.node_count});
        if let Some(tick) = envelope.tick {
            event.attrs["tick"] = tick.into();
        }
        let event = FlightRedactor::event(event, mode);
        if mode != FlightMode::Full {
            return Ok(event);
        }
        envelope.items = self.items;
        if clock.is_some() {
            envelope.state_hash = Some(state_hash(&envelope.items)?);
        }
        let mut value = serde_json::to_value(envelope)?;
        value.sort_all_objects();
        let blob = FlightRedactor::json_blob(&value);
        check_bytes(blob.as_bytes())?;
        if blob.as_bytes() != serde_json::to_vec(&value)? {
            return Err(INVALID);
        }
        Ok(event.with_blob(blob))
    }
}

fn check_bytes(bytes: &[u8]) -> Result<(), FlightError> {
    if bytes.len() > MAX_SNAPSHOT_BYTES
        || !redact::scan_for_secrets(std::str::from_utf8(bytes).map_err(|_| INVALID)?).is_empty()
    {
        return Err(INVALID);
    }
    Ok(())
}

/// Validate the complete attachment before exposing any item to a reader.
pub fn decode_snapshot(bytes: &[u8]) -> Result<SnapshotEnvelope, FlightError> {
    check_bytes(bytes)?;
    let envelope: SnapshotEnvelope = serde_json::from_slice(bytes)?;
    if envelope.node_count > MAX_NODES
        || envelope.node_count != envelope.items.len()
        || envelope.truncated != (envelope.omitted_nodes > 0)
        || envelope
            .node_count
            .checked_add(envelope.omitted_nodes)
            .is_none()
    {
        return Err(INVALID);
    }
    // Reject omitted required nullable fields, explicit nulls for optional fields,
    // and input which would change when passed through the recorder's redactor.
    let value = serde_json::to_value(&envelope)?;
    if value != serde_json::from_slice::<Value>(bytes)?
        || value != redact::redact_json_value(&value)
    {
        return Err(INVALID);
    }
    match envelope.snapshot_kind {
        SnapshotKind::SimState => sim_state::validate(&envelope)?,
        SnapshotKind::AxTree | SnapshotKind::DomTree => ax_tree::validate(&envelope)?,
    }
    Ok(envelope)
}
