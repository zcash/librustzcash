//! To be used in Zebra. Originally also consumed by zcashd via FFI bindings,
//! which reached End-of-Support in July 2026.
//!
//! ## Scope
//!
//! This crate provides the chain history tree that [ZIP 221] specifies. The tree is a
//! Merkle Mountain Range, and each leaf holds data about one block. This crate provides:
//!
//! - the node data for each tree version, with the node data encoding ([`V1`], [`V2`],
//!   [`V3`]);
//! - operations on a partially loaded tree ([`Tree`]): append a leaf, remove the last
//!   leaf, and read the root node.
//!
//! The following do not belong in this crate:
//!
//! - storage for the tree nodes. The caller loads the nodes that an operation needs into
//!   a [`Tree`]. The caller then stores the nodes that the operation creates;
//! - block types and block header types. The `zcash_primitives` crate provides them.
//!
//! Among the crates of this workspace, this crate depends on `zcash_encoding` only.
//!
//! [ZIP 221]: https://zips.z.cash/zip-0221

#![no_std]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

#[macro_use]
extern crate alloc;

mod entry;
mod node_data;
mod tree;
mod version;

#[cfg(test)]
mod test_vectors;

pub use entry::{Entry, MAX_ENTRY_SIZE};
pub use node_data::{MAX_NODE_DATA_SIZE, NodeData, V2 as NodeDataV2, V3 as NodeDataV3};
pub use tree::Tree;
pub use version::{V1, V2, V3, Version};

/// Crate-level error type
#[derive(Debug)]
pub enum Error {
    /// Entry expected to be presented in the tree view while it was not.
    ExpectedInMemory(EntryLink),
    /// Entry expected to be a node (specifying for which link this is not true).
    ExpectedNode(Option<EntryLink>),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::ExpectedInMemory(l) => write!(f, "Node/leaf expected to be in memory: {l}"),
            Self::ExpectedNode(None) => write!(f, "Node expected"),
            Self::ExpectedNode(Some(l)) => write!(f, "Node expected, not leaf: {l}"),
        }
    }
}

/// Reference to the tree node.
#[derive(Clone, Copy, Debug)]
pub enum EntryLink {
    /// Reference to the stored (in the array representation) leaf/node.
    Stored(u32),
    /// Reference to the generated leaf/node.
    Generated(u32),
}

impl core::fmt::Display for EntryLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Stored(v) => write!(f, "stored({v})"),
            Self::Generated(v) => write!(f, "generated({v})"),
        }
    }
}

/// MMR Node. It is leaf when `left`, `right` are `None` and node when they are not.
#[derive(Debug)]
pub enum EntryKind {
    /// Leaf entry.
    Leaf,
    /// Node entry with children links.
    Node(EntryLink, EntryLink),
}

impl Error {
    /// Entry expected to be a node (specifying for which link this is not true).
    pub fn link_node_expected(link: EntryLink) -> Self {
        Self::ExpectedNode(Some(link))
    }

    /// Some entry is expected to be node
    pub fn node_expected() -> Self {
        Self::ExpectedNode(None)
    }

    pub(crate) fn augment(self, link: EntryLink) -> Self {
        match self {
            Error::ExpectedNode(_) => Error::ExpectedNode(Some(link)),
            val => val,
        }
    }
}
