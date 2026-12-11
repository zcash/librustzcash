//! Orchard-protocol bundle fields in the PCZT v3 encoding.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use super::{Bundle as LogicalBundle, v1, v2::SerializedNoteVersion};
use crate::{EncodingError, common::SecretKeyBytes};

/// The v3 bundle metadata and mandatory, uncompressed action fields.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Bundle {
    actions: Vec<v1::Action>,
    flags: u8,
    value_sum: (u64, bool),
    anchor: Option<[u8; 32]>,
    note_version: SerializedNoteVersion,
    zkproof: Option<Vec<u8>>,
    bsk: Option<SecretKeyBytes>,
}

impl TryFrom<LogicalBundle> for Bundle {
    type Error = EncodingError;

    fn try_from(bundle: LogicalBundle) -> Result<Self, Self::Error> {
        #[cfg(feature = "orchard")]
        let bundle = {
            let mut bundle = bundle;
            bundle
                .resolve_fields()
                .map_err(|_| EncodingError::UnresolvedOrchardFields)?;
            bundle
        };

        Ok(Self {
            actions: bundle
                .actions
                .into_iter()
                .map(|action| {
                    v1::Action::try_from(action).map_err(|_| EncodingError::UnresolvedOrchardFields)
                })
                .collect::<Result<_, _>>()?,
            flags: bundle.flags,
            value_sum: bundle.value_sum,
            anchor: bundle.anchor,
            note_version: bundle.note_version.into(),
            zkproof: bundle.zkproof,
            bsk: bundle.bsk,
        })
    }
}

impl From<Bundle> for LogicalBundle {
    fn from(bundle: Bundle) -> Self {
        Self {
            actions: bundle.actions.into_iter().map(Into::into).collect(),
            flags: bundle.flags,
            value_sum: super::decode_value_sum(bundle.value_sum),
            anchor: bundle.anchor,
            note_version: bundle.note_version.into(),
            zkproof: bundle.zkproof,
            bsk: bundle.bsk,
        }
    }
}
