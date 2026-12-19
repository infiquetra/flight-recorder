use crate::{NodeFlag, SnapshotKind, SnapshotLimits, TreeNode, ax_tree};
use flight_recorder::{FlightError, FlightMode, RedactedEvent};

/// Input hints affect withholding only. Neither string is saved in the bundle.
#[derive(Clone, Default)]
pub struct DomNode {
    pub node: TreeNode,
    pub input_type: String,
    pub autocomplete: String,
}

impl DomNode {
    fn into_node(mut self) -> TreeNode {
        if self.input_type.trim().eq_ignore_ascii_case("password") {
            self.node.flags.insert(NodeFlag::Password);
        }
        for token in self.autocomplete.split_ascii_whitespace() {
            if token
                .get(..3)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("cc-"))
            {
                self.node.flags.insert(NodeFlag::Payment);
            } else if ["current-password", "new-password", "one-time-code"]
                .iter()
                .any(|hint| token.eq_ignore_ascii_case(hint))
            {
                self.node.flags.insert(NodeFlag::Secret);
            }
        }
        self.node
    }
}

#[derive(Clone, Default)]
pub struct DomTreeSnapshot {
    pub nodes: Vec<DomNode>,
}

impl DomTreeSnapshot {
    pub fn into_event(
        self,
        mode: FlightMode,
        limits: SnapshotLimits,
    ) -> Result<RedactedEvent, FlightError> {
        ax_tree::capture(
            self.nodes.into_iter().map(DomNode::into_node),
            SnapshotKind::DomTree,
            mode,
            limits,
        )
    }
}
