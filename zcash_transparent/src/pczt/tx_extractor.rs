use alloc::vec::Vec;
use core::fmt::Debug;
use zcash_script::script;

use crate::{
    address::Script,
    bundle::{Authorization, EffectsOnly, OutPoint, TxIn, TxOut, pq},
    sighash::{TransparentAuthorizingContext, TransparentSigningContext},
};

use super::Input;

impl<V: Copy + Debug> super::Bundle<V> {
    /// Extracts the effects of this PCZT bundle as a [regular `Bundle`].
    ///
    /// This is used by the Signer role to produce the transaction sighash.
    ///
    /// [regular `Bundle`]: crate::bundle::Bundle
    pub fn extract_effects(
        &self,
    ) -> Result<Option<crate::bundle::Bundle<EffectsOnly, V>>, TxExtractorError> {
        self.to_tx_data(|_| Ok(()), |_| Ok(EffectsOnly))
    }

    /// Returns the genuine previous outputs in input order for signature hashing.
    pub fn signing_context(&self) -> TransparentSigningContext<V> {
        signing_context(self)
    }

    /// Extracts a fully authorized [regular `Bundle`] from this PCZT bundle.
    ///
    /// This is used by the Transaction Extractor role to produce the final transaction.
    ///
    /// [regular `Bundle`]: crate::bundle::Bundle
    pub fn extract(
        &self,
    ) -> Result<Option<crate::bundle::Bundle<Unbound<V>, V>>, TxExtractorError> {
        self.to_tx_data(
            |input| {
                input
                    .script_sig
                    .clone()
                    .ok_or(TxExtractorError::MissingScriptSig)
            },
            |bundle| Ok(Unbound(signing_context(bundle))),
        )
    }

    fn to_tx_data<A, E, F, G>(
        &self,
        script_sig: F,
        bundle_auth: G,
    ) -> Result<Option<crate::bundle::Bundle<A, V>>, E>
    where
        A: Authorization,
        E: From<TxExtractorError>,
        F: Fn(&Input<V>) -> Result<<A as Authorization>::ScriptSig, E>,
        G: FnOnce(&Self) -> Result<A, E>,
    {
        let vin = self
            .inputs
            .iter()
            .map(|input| {
                let prevout = OutPoint::new(input.prevout_txid, input.prevout_index);

                Ok(TxIn::from_parts(
                    prevout,
                    script_sig(input)?,
                    input.sequence.unwrap_or(u32::MAX),
                ))
            })
            .collect::<Result<Vec<_>, E>>()?;

        let vout = self
            .outputs
            .iter()
            .map(|output| TxOut::new(output.value, Script::from(&output.script_pubkey)))
            .collect::<Vec<_>>();

        Ok(if vin.is_empty() && vout.is_empty() {
            None
        } else {
            Some(crate::bundle::Bundle::from_legacy_parts(
                vin,
                vout,
                bundle_auth(self)?,
            ))
        })
    }
}

/// Errors that can occur while extracting a regular transparent bundle from a PCZT
/// bundle.
#[derive(Debug)]
pub enum TxExtractorError {
    /// The Transaction Extractor role requires all `script_sig` fields to be set.
    MissingScriptSig,
}

fn signing_context<V: Copy>(bundle: &super::Bundle<V>) -> TransparentSigningContext<V> {
    let inputs = bundle
        .inputs
        .iter()
        .map(|input| {
            (
                OutPoint::new(input.prevout_txid, input.prevout_index),
                TxOut::new(input.value, Script::from(&input.script_pubkey)),
            )
        })
        .collect();

    TransparentSigningContext::new(inputs, vec![])
}

/// Authorizing data for a transparent bundle in a transaction that is just missing
/// binding signatures.
#[derive(Debug)]
pub struct Unbound<V>(TransparentSigningContext<V>);

impl<V: Debug> Authorization for Unbound<V> {
    type ScriptSig = script::Sig;
}

impl<V: Debug> TransparentAuthorizingContext<V> for Unbound<V> {
    fn spent_outputs<'a>(&'a self) -> impl ExactSizeIterator<Item = (&'a OutPoint, &'a TxOut<V>)>
    where
        V: 'a,
    {
        self.0.spent_outputs()
    }

    fn spent_pq_outputs<'a>(
        &'a self,
    ) -> impl ExactSizeIterator<Item = (&'a OutPoint, &'a pq::Output<V>)>
    where
        V: 'a,
    {
        self.0.spent_pq_outputs()
    }
}
