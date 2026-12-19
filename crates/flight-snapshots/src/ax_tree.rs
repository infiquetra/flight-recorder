use crate::{
    Capture, INVALID, MAX_DEPTH, MAX_SNAPSHOT_BYTES, SnapshotEnvelope, SnapshotItem, SnapshotKind,
    SnapshotLimits,
};
use flight_recorder::{FlightError, FlightMode, RedactedEvent, redact};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Hosts map native roles to this vocabulary. Arbitrary text cannot become a role.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    #[default]
    Generic,
    Application,
    Window,
    Document,
    Dialog,
    Region,
    Main,
    Banner,
    Navigation,
    Complementary,
    ContentInfo,
    Search,
    Form,
    Group,
    Heading,
    Link,
    Button,
    Text,
    TextBox,
    SearchBox,
    Input,
    Password,
    CheckBox,
    Radio,
    Switch,
    Slider,
    ComboBox,
    List,
    ListBox,
    ListItem,
    Option,
    Image,
    Table,
    Row,
    Cell,
    Grid,
    Menu,
    MenuItem,
    Tab,
    TabList,
    TabPanel,
    Tree,
    TreeItem,
    Toolbar,
    Status,
    Alert,
    ProgressBar,
    Separator,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeFlag {
    Focused,
    Focusable,
    Selected,
    Checked,
    Disabled,
    Expanded,
    ReadOnly,
    Required,
    Pressed,
    Hidden,
    Editable,
    Interactive,
    Masked,
    Password,
    Secure,
    Secret,
    Payment,
}

/// Parent indices refer to earlier entries in the host's flat list.
/// Mark protected fields even when their text looks innocuous.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeNode {
    pub parent: Option<usize>,
    pub role: NodeRole,
    /// Left, top, width and height.
    pub bounds: [i32; 4],
    pub flags: BTreeSet<NodeFlag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Clone, Default)]
pub struct AxTreeSnapshot {
    pub nodes: Vec<TreeNode>,
}

impl AxTreeSnapshot {
    pub fn into_event(
        self,
        mode: FlightMode,
        limits: SnapshotLimits,
    ) -> Result<RedactedEvent, FlightError> {
        capture(self.nodes.into_iter(), SnapshotKind::AxTree, mode, limits)
    }
}

fn clean_url(raw: &str) -> Option<String> {
    if raw.contains(['\\', '\n', '\r', '\t']) {
        return None;
    }
    let (scheme, rest) = raw.split(['?', '#']).next()?.split_once("://")?;
    let end = rest.find('/').unwrap_or(rest.len());
    let host = rest[..end].rsplit('@').next()?;
    if host.is_empty() || !scheme.bytes().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let url = redact::clean_url(&format!("{scheme}://{host}{}", &rest[end..]))?;
    (url != redact::REDACTED).then_some(url)
}

fn clean_text(text: &str) -> Option<String> {
    if text.contains("://") {
        clean_url(text)
    } else {
        Some(redact::redact_text(text))
    }
}

impl TreeNode {
    fn protected(&self) -> bool {
        self.role == NodeRole::Password
            || self.flags.iter().any(|flag| {
                matches!(
                    flag,
                    NodeFlag::Masked
                        | NodeFlag::Password
                        | NodeFlag::Secure
                        | NodeFlag::Secret
                        | NodeFlag::Payment
                )
            })
    }

    fn normalize(&mut self) -> bool {
        if self.protected() {
            self.label = None;
            self.url = None;
            if let Some(value) = self.value.take() {
                self.value_len = Some(value.chars().count());
            }
        } else {
            if [&self.label, &self.value, &self.url]
                .into_iter()
                .flatten()
                .any(|text| text.len() > MAX_SNAPSHOT_BYTES)
            {
                return false;
            }
            self.label = self.label.as_deref().and_then(clean_text);
            self.value = self.value.as_deref().and_then(clean_text);
            self.url = self.url.as_deref().and_then(clean_url);
            self.value_len = None;
        }
        true
    }
}

pub(crate) fn capture(
    nodes: impl ExactSizeIterator<Item = TreeNode>,
    kind: SnapshotKind,
    mode: FlightMode,
    limits: SnapshotLimits,
) -> Result<RedactedEvent, FlightError> {
    limits.validate()?;
    let total = nodes.len();
    let mut out = Capture::new();
    // Only retained, unprotected nodes can be parents. This table stays bounded
    // even for a long chain below an omitted node.
    let mut parents = BTreeMap::new();
    for (index, mut node) in nodes.enumerate() {
        if out.items.len() == limits.max_nodes {
            break;
        }
        let mut depth = 1;
        if let Some(parent) = node.parent {
            if parent >= index {
                return Err(INVALID);
            }
            let Some(&(retained, parent_depth)) = parents.get(&parent) else {
                continue;
            };
            node.parent = Some(retained);
            depth += parent_depth;
        }
        if depth > limits.max_depth {
            continue;
        }
        if node.bounds[2] < 0 || node.bounds[3] < 0 {
            return Err(INVALID);
        }
        if !node.normalize() {
            break;
        }
        if !node.protected() {
            parents.insert(index, (out.items.len(), depth));
        }
        if !out.push(SnapshotItem::Tree(node))? {
            break;
        }
    }
    out.finish(kind, total, None, mode)
}

pub(crate) fn validate(envelope: &SnapshotEnvelope) -> Result<(), FlightError> {
    if envelope.tick.is_some() || envelope.frame.is_some() || envelope.state_hash.is_some() {
        return Err(INVALID);
    }
    let mut depths = Vec::new();
    for item in &envelope.items {
        let SnapshotItem::Tree(node) = item else {
            return Err(INVALID);
        };
        let depth = match node.parent {
            None => 1,
            Some(parent) => 1 + depths.get(parent).copied().flatten().ok_or(INVALID)?,
        };
        if depth > MAX_DEPTH || node.bounds[2] < 0 || node.bounds[3] < 0 {
            return Err(INVALID);
        }
        let protected = node.protected();
        if (protected && (node.label.is_some() || node.value.is_some() || node.url.is_some()))
            || (!protected && node.value_len.is_some())
            || node.url.as_deref().and_then(clean_url) != node.url
            || node.label.as_deref().and_then(clean_text) != node.label
            || node.value.as_deref().and_then(clean_text) != node.value
        {
            return Err(INVALID);
        }
        depths.push((!protected).then_some(depth));
    }
    Ok(())
}
