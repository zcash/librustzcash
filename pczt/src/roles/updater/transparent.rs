use transparent::pczt::{ParseError, Updater, UpdaterError};
use zcash_protocol::value::Zatoshis;

use crate::Pczt;

impl super::Updater {
    /// Updates the transparent bundle with information in the given closure.
    ///
    /// Returns [`TransparentError::InvalidPczt`] if the result conflicts with
    /// transaction-wide metadata, including the PCZT's coin type.
    pub fn update_transparent_with<F>(self, f: F) -> Result<Self, TransparentError>
    where
        F: FnOnce(Updater<'_, Zatoshis>) -> Result<(), UpdaterError>,
    {
        let Pczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
        } = self.pczt;

        let mut bundle = transparent
            .into_parsed()
            .map_err(TransparentError::Parser)?;

        bundle.update_with(f).map_err(TransparentError::Updater)?;

        let updated = Self {
            pczt: Pczt {
                global,
                transparent: crate::transparent::Bundle::serialize_from(bundle),
                sapling,
                orchard,
                ironwood,
            },
        };
        updated
            .pczt
            .validate()
            .map_err(TransparentError::InvalidPczt)?;
        Ok(updated)
    }
}

/// Errors that can occur while updating the transparent bundle of a PCZT.
#[derive(Debug)]
#[non_exhaustive]
pub enum TransparentError {
    Parser(ParseError),
    Updater(UpdaterError),
    /// The updated bundle conflicts with transaction-wide PCZT metadata.
    InvalidPczt(crate::ValidationError),
}
