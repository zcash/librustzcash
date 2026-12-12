use alloc::vec::Vec;
use core::fmt::Debug;
use zcash_script::script;

use crate::{
    address::Script,
    bundle::{Authorization, EffectsOnly, OutPoint, TxIn, TxOut, pq},
    sighash::{TransparentAuthorizingContext, TransparentSigningContext},
};

use super::{Input, PqInput};

impl<V: Copy + Debug> super::Bundle<V> {
    /// Extracts the effects of this PCZT bundle as a [regular `Bundle`].
    ///
    /// This is used by the Signer role to produce the transaction sighash.
    ///
    /// [regular `Bundle`]: crate::bundle::Bundle
    pub fn extract_effects(
        &self,
    ) -> Result<Option<crate::bundle::Bundle<EffectsOnly, V>>, TxExtractorError> {
        self.to_tx_data(|_| Ok(()), |_| Ok(()), |_| Ok(EffectsOnly))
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
                    .map(Script::from)
                    .ok_or(TxExtractorError::MissingScriptSig)
            },
            |input| {
                input
                    .input_script
                    .clone()
                    .map(|bytes| Script(script::Code(bytes)))
                    .ok_or(TxExtractorError::MissingPqScriptSig)
            },
            |bundle| Ok(Unbound(signing_context(bundle))),
        )
    }

    fn to_tx_data<A, E, F, G>(
        &self,
        script_sig: F,
        pq_script_sig: impl Fn(&PqInput<V>) -> Result<<A as Authorization>::ScriptSig, E>,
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

        let pq_vin = self
            .pq_inputs
            .iter()
            .map(|input| {
                if input.format != pq::Format::V0 || input.scheme != pq::Scheme::BONSAI {
                    return Err(TxExtractorError::UnsupportedPqProtocol.into());
                }
                pq::Input::new(
                    OutPoint::new(input.prevout_txid, input.prevout_index),
                    pq_script_sig(input)?,
                    input.sequence.unwrap_or(u32::MAX),
                )
                .map_err(|_| TxExtractorError::NullPqPrevout.into())
            })
            .collect::<Result<Vec<_>, E>>()?;

        let pq_vout = self
            .pq_outputs
            .iter()
            .map(|output| {
                if output.format != pq::Format::V0 || output.scheme != pq::Scheme::BONSAI {
                    return Err(TxExtractorError::UnsupportedPqProtocol.into());
                }
                Ok(pq::Output::new(
                    output.value,
                    output.scheme,
                    output.commitment,
                ))
            })
            .collect::<Result<Vec<_>, E>>()?;

        Ok(
            if vin.is_empty() && vout.is_empty() && pq_vin.is_empty() && pq_vout.is_empty() {
                None
            } else {
                Some(crate::bundle::Bundle::from_parts(
                    vin,
                    vout,
                    pq_vin,
                    pq_vout,
                    bundle_auth(self)?,
                ))
            },
        )
    }
}

/// Errors that can occur while extracting a regular transparent bundle from a PCZT
/// bundle.
#[derive(Debug)]
#[non_exhaustive]
pub enum TxExtractorError {
    /// The Transaction Extractor role requires all `script_sig` fields to be set.
    MissingScriptSig,
    /// A PQ input is missing its final input script.
    MissingPqScriptSig,
    /// A PQ input cannot spend the null outpoint.
    NullPqPrevout,
    /// The PQ output format or signature scheme is unsupported.
    UnsupportedPqProtocol,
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

    let pq_inputs = bundle
        .pq_inputs
        .iter()
        .map(|input| {
            (
                OutPoint::new(input.prevout_txid, input.prevout_index),
                pq::Output::new(input.value, input.scheme, input.commitment),
            )
        })
        .collect();

    TransparentSigningContext::new(inputs, pq_inputs)
}

/// Authorizing data for a transparent bundle in a transaction that is just missing
/// binding signatures.
#[derive(Debug)]
pub struct Unbound<V>(TransparentSigningContext<V>);

impl<V: Debug> Authorization for Unbound<V> {
    type ScriptSig = Script;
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

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec};

    use zcash_script::script;

    use crate::{
        bundle::{OutPoint, pq},
        pczt::{Bundle, PqInput, PqOutput},
        sighash::TransparentAuthorizingContext,
    };

    use super::TxExtractorError;

    fn pq_only_bundle(input_script: Option<alloc::vec::Vec<u8>>) -> Bundle<u64> {
        let input = PqInput::parse(
            [7; 32],
            3,
            None,
            None,
            None,
            input_script,
            11,
            pq::Format::V0.to_byte(),
            pq::Scheme::BONSAI.to_byte(),
            [8; 32],
            None,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .unwrap();
        let output = PqOutput::parse(
            9,
            pq::Format::V0.to_byte(),
            pq::Scheme::BONSAI.to_byte(),
            [9; 32],
            None,
            BTreeMap::new(),
            None,
            BTreeMap::new(),
        )
        .unwrap();
        Bundle::parse_with_pq(vec![], vec![], vec![input], vec![output]).unwrap()
    }

    #[test]
    fn pq_only_effects_and_signing_context_are_not_dropped() {
        let bundle = pq_only_bundle(None);
        let context = bundle.signing_context();
        assert_eq!(context.spent_outputs().len(), 0);
        let spent = context.spent_pq_outputs().next().unwrap();
        assert_eq!(*spent.0, OutPoint::new([7; 32], 3));
        assert_eq!(spent.1.value(), 11);
        assert_eq!(*spent.1.commitment(), pq::Commitment::from_bytes([8; 32]));
        let effects = bundle.extract_effects().unwrap().unwrap();
        assert!(effects.vin().is_empty());
        assert!(effects.vout().is_empty());
        assert_eq!(effects.pq_inputs().len(), 1);
        assert_eq!(effects.pq_outputs().len(), 1);
        assert_eq!(effects.pq_outputs()[0].scheme(), pq::Scheme::BONSAI);
        assert_eq!(
            *effects.pq_outputs()[0].commitment(),
            pq::Commitment::from_bytes([9; 32])
        );
    }

    #[test]
    fn extraction_requires_pq_script_and_preserves_long_pushes() {
        let missing = pq_only_bundle(None);
        assert!(matches!(
            missing.extract(),
            Err(TxExtractorError::MissingPqScriptSig)
        ));
        let signature = vec![5; 7812];
        let script = pq::input_script(&[&signature], &script::Code(vec![6; 40])).unwrap();
        let bundle = pq_only_bundle(Some(script.0.0.clone()));
        let extracted = bundle.extract().unwrap().unwrap();
        assert_eq!(extracted.pq_inputs()[0].script_sig(), &script);
        assert_eq!(extracted.pq_outputs()[0].value(), 9);
    }

    #[test]
    fn extraction_rejects_unsupported_pq_protocol_without_normalizing_it() {
        let mut bundle = pq_only_bundle(None);
        bundle.pq_inputs[0].format = pq::Format::from_byte(3);
        assert!(matches!(
            bundle.extract_effects(),
            Err(TxExtractorError::UnsupportedPqProtocol)
        ));
        let mut bundle = pq_only_bundle(None);
        bundle.pq_outputs[0].scheme = pq::Scheme::from_byte(2);
        assert!(matches!(
            bundle.extract_effects(),
            Err(TxExtractorError::UnsupportedPqProtocol)
        ));
    }
}
