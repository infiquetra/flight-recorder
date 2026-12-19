use crate::{
    Capture, INVALID, MAX_DEPTH, MAX_SNAPSHOT_BYTES, SnapshotEnvelope, SnapshotItem, SnapshotKind,
    SnapshotLimits, state_hash,
};
use flight_recorder::{FlightError, FlightMode, RedactedEvent, redact};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Clone, Default)]
pub struct SimStateSnapshot {
    pub tick: u64,
    pub frame: u64,
    pub entities: BTreeMap<String, Value>,
    pub metrics: BTreeMap<String, Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateKind {
    Entity,
    Metric,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateItem {
    pub kind: StateKind,
    pub key: String,
    pub value: Value,
}

// Bound the work before cloning or serializing host values. Exact escaped byte
// counts are applied to the redacted items by Capture.
fn within_limits(value: &Value, depth: usize, remaining: &mut usize) -> bool {
    if depth == 0 || *remaining == 0 {
        return false;
    }
    *remaining -= 1;
    match value {
        Value::Object(map) => map.iter().all(|(key, child)| {
            spend(remaining, key.len()) && within_limits(child, depth - 1, remaining)
        }),
        Value::Array(array) => array
            .iter()
            .all(|child| within_limits(child, depth - 1, remaining)),
        Value::String(text) => spend(remaining, text.len()),
        _ => true,
    }
}

fn spend(remaining: &mut usize, cost: usize) -> bool {
    let Some(next) = remaining.checked_sub(cost) else {
        return false;
    };
    *remaining = next;
    true
}

// Values supplied directly by a host need not have gone through a depth-limited parser.
fn discard(value: Value) {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(map) => pending.extend(map.into_values()),
            Value::Array(array) => pending.extend(array),
            _ => {}
        }
    }
}

fn redacted_map(map: Map<String, Value>) -> Map<String, Value> {
    let mut redacted = redact::redact_json_value(&Value::Object(map));
    redacted.sort_all_objects();
    let Value::Object(map) = redacted else {
        unreachable!()
    };
    map
}

impl SimStateSnapshot {
    pub fn into_event(
        self,
        mode: FlightMode,
        limits: SnapshotLimits,
    ) -> Result<RedactedEvent, FlightError> {
        limits.validate()?;
        let total = self.entities.len() + self.metrics.len();
        let mut out = Capture::new();
        let mut remaining = MAX_SNAPSHOT_BYTES;
        for (kind, fields) in [
            (StateKind::Entity, self.entities),
            (StateKind::Metric, self.metrics),
        ] {
            let mut map = Map::new();
            for (key, value) in fields {
                if out.items.len() + map.len() == limits.max_nodes
                    || !spend(&mut remaining, key.len())
                    || !within_limits(&value, limits.max_depth, &mut remaining)
                {
                    remaining = 0;
                    discard(value);
                    continue;
                }
                map.insert(key, value);
            }
            for (key, value) in redacted_map(map) {
                if !out.push(SnapshotItem::State(StateItem { kind, key, value }))? {
                    remaining = 0;
                    break;
                }
            }
        }
        out.finish(
            SnapshotKind::SimState,
            total,
            Some((self.tick, self.frame)),
            mode,
        )
    }
}

pub(crate) fn validate(envelope: &SnapshotEnvelope) -> Result<(), FlightError> {
    if envelope.tick.is_none() || envelope.frame.is_none() || envelope.state_hash.is_none() {
        return Err(INVALID);
    }
    let mut previous = None;
    let mut remaining = MAX_SNAPSHOT_BYTES;
    let mut entities = Map::new();
    let mut metrics = Map::new();
    for item in &envelope.items {
        let SnapshotItem::State(item) = item else {
            return Err(INVALID);
        };
        let current = (item.kind, &item.key);
        if previous.is_some_and(|prev| prev >= current)
            || !within_limits(&item.value, MAX_DEPTH, &mut remaining)
        {
            return Err(INVALID);
        }
        previous = Some(current);
        let fields = match item.kind {
            StateKind::Entity => &mut entities,
            StateKind::Metric => &mut metrics,
        };
        fields.insert(item.key.clone(), item.value.clone());
    }
    for map in [entities, metrics] {
        if redacted_map(map.clone()) != map {
            return Err(INVALID);
        }
    }
    if envelope.state_hash.as_deref() != Some(&state_hash(&envelope.items)?) {
        return Err(INVALID);
    }
    Ok(())
}
