//! The Orchard-family pools, Orchard and Ironwood, which share Orchard keys and addresses.

use alloc::vec::Vec;

use orchard::{
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    note::Nullifier,
    value::Sign,
};
use rand_core::{CryptoRng, Rng};
use zcash_primitives::transaction::{
    builder::{DeferredPcztBuilder, Error as BuilderError, PcztResult},
    fees::zip317::FeeError as Zip317FeeError,
};
use zcash_protocol::{
    consensus::{NetworkType, Parameters},
    memo::MemoBytes,
    value::{BalanceError, ZatBalance, Zatoshis},
};

use zcash_keys::keys::UnifiedFullViewingKey;

use super::{
    Pool, Receivable, Spendable,
    binding::BindingTime,
    sealed::{Internal, PoolOps, RealSpend, ReceivableOps, Sealed, SpendableOps},
    shape::BundleShape,
};
use crate::{
    build::{BuildError, output_action_index},
    pczt_spends::{RealSpendError, real_spend_nullifiers},
};

/// The internal-scope diversifier index of the account's own address in the Orchard-family
/// pools, to which every migration output is sent.
pub(crate) const INTERNAL_ADDRESS_INDEX: u32 = 0;

/// The account's internal address in the Orchard-family pools.
pub(crate) fn internal_address(key: &FullViewingKey) -> orchard::Address {
    key.address_at(INTERNAL_ADDRESS_INDEX, Scope::Internal)
}

/// The shape-count of an Orchard-family bundle of `actions` actions, saturating at `u32::MAX`.
fn action_count(actions: usize) -> u32 {
    u32::try_from(actions).unwrap_or(u32::MAX)
}

/// The value sum an Orchard-family PCZT bundle records: the magnitude of the value of its spends
/// minus the value of its outputs, and the sign of that difference.
struct PcztValueSum {
    magnitude: u64,
    sign: Sign,
}

impl From<&(u64, bool)> for PcztValueSum {
    /// The PCZT encoding of a value sum: its magnitude, and whether it is negative.
    fn from(&(magnitude, negative): &(u64, bool)) -> Self {
        let sign = if negative {
            Sign::Negative
        } else {
            Sign::Positive
        };
        PcztValueSum { magnitude, sign }
    }
}

impl TryFrom<PcztValueSum> for ZatBalance {
    type Error = BalanceError;

    fn try_from(sum: PcztValueSum) -> Result<Self, Self::Error> {
        let magnitude = i64::try_from(sum.magnitude).map_err(|_| BalanceError::Overflow)?;
        ZatBalance::from_i64(match sum.sign {
            Sign::Positive => magnitude,
            Sign::Negative => -magnitude,
        })
    }
}

/// The Orchard pool.
#[derive(Clone, Copy, Debug)]
pub struct Orchard;

/// The Ironwood pool.
#[derive(Clone, Copy, Debug)]
pub struct Ironwood;

impl Sealed for Orchard {}

impl Sealed for Ironwood {}

impl Pool for Orchard {
    type ViewingKey = FullViewingKey;
}

impl PoolOps for Orchard {
    fn viewing_key(_: Internal, ufvk: &UnifiedFullViewingKey) -> Option<&FullViewingKey> {
        ufvk.orchard()
    }

    fn bundle_shape(_: Internal, pczt: &pczt::Pczt) -> BundleShape {
        BundleShape::orchard(action_count(pczt.orchard().actions().len()))
    }

    fn value_balance(_: Internal, pczt: &pczt::Pczt) -> Result<ZatBalance, BalanceError> {
        ZatBalance::try_from(PcztValueSum::from(pczt.orchard().value_sum()))
    }
}

impl Spendable for Orchard {
    type Note = orchard::Note;

    type SpendingKey = SpendingKey;

    /// An Orchard nullifier is derived from the note alone (its `rho` is the nullifier of the
    /// spend in the same action), not from its position in the commitment tree.
    const NULLIFIER_BINDING: BindingTime = BindingTime::Plan;
}

impl SpendableOps for Orchard {
    type Nullifier = Nullifier;

    fn derive_viewing_key(_: Internal, sk: &SpendingKey) -> FullViewingKey {
        FullViewingKey::from(sk)
    }

    fn sign<R>(
        _: Internal,
        rng: R,
        pczt: pczt::Pczt,
        network: NetworkType,
        sk: &SpendingKey,
    ) -> Result<pczt::Pczt, BuildError>
    where
        R: Rng + CryptoRng,
    {
        let ask = SpendAuthorizingKey::from(sk);
        crate::build::sign_pczt(rng, pczt, network, &ask)
    }

    fn note_value(_: Internal, note: &orchard::Note) -> Result<Zatoshis, BalanceError> {
        Zatoshis::from_u64(note.value().inner())
    }

    fn add_spend<P>(
        _: Internal,
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        note: orchard::Note,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        builder.add_orchard_spend(key.clone(), note)
    }

    fn add_change_output<P>(
        _: Internal,
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        value: Zatoshis,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        builder.add_orchard_change_output(
            key.clone(),
            Some(key.to_ovk(Scope::Internal)),
            internal_address(key),
            value,
            MemoBytes::empty(),
        )
    }

    /// Each spend and each change output occupies an action of its own: a change output pairs
    /// with a fabricated zero-valued spend.
    fn occupied_shape(_: Internal, spends: usize, change_outputs: usize) -> BundleShape {
        let actions = spends.saturating_add(change_outputs);
        BundleShape::orchard(u32::try_from(actions).unwrap_or(u32::MAX))
    }

    /// An Orchard output note is fixed at build time: its recipient and rseed are in the output,
    /// and its rho is the nullifier of the action's spend. Mining only assigns its tree position.
    fn recover_change_outputs<P>(
        _: Internal,
        built: &PcztResult<P>,
        values: &[Zatoshis],
    ) -> Result<Vec<(u32, orchard::Note)>, BuildError>
    where
        P: Parameters,
    {
        let bundle =
            built.pczt_parts.orchard.as_ref().ok_or_else(|| {
                BuildError::Build("preparation: no orchard bundle was built".into())
            })?;
        let note_version = bundle.bundle_version().note_version();
        values
            .iter()
            .enumerate()
            .map(|(i, &value)| {
                let ai = output_action_index(&built.orchard_meta, i)?;
                let action = bundle.actions().get(ai as usize).ok_or_else(|| {
                    BuildError::Build(format!("preparation: no action at index {ai}"))
                })?;
                let recipient = action.output().recipient().ok_or_else(|| {
                    BuildError::Build("preparation: built output lacks its recipient".into())
                })?;
                let rseed = action.output().rseed().ok_or_else(|| {
                    BuildError::Build("preparation: built output lacks its rseed".into())
                })?;
                // rho of an action's output note is the action's nullifier; the two share one
                // canonical base-field encoding, so the public byte round-trip cannot fail.
                let rho = orchard::note::Rho::from_bytes(&action.spend().nullifier().to_bytes())
                    .into_option()
                    .ok_or_else(|| {
                        BuildError::Build("preparation: nullifier is not a valid rho".into())
                    })?;
                let note = orchard::note::Note::from_parts(
                    recipient,
                    orchard::value::NoteValue::from_raw(u64::from(value)),
                    rho,
                    rseed,
                    note_version,
                )
                .into_option()
                .ok_or_else(|| {
                    BuildError::Build("preparation: recovered note parts are invalid".into())
                })?;
                Ok((ai, note))
            })
            .collect()
    }

    fn nullifier(_: Internal, key: &FullViewingKey, note: &orchard::Note) -> Option<Nullifier> {
        Some(note.nullifier(key))
    }

    fn nullifier_bytes(_: Internal, nullifier: Nullifier) -> [u8; 32] {
        nullifier.to_bytes()
    }

    fn nullifier_from_bytes(_: Internal, bytes: &[u8; 32]) -> Option<Nullifier> {
        Nullifier::from_bytes(bytes).into()
    }

    fn real_spends(
        _: Internal,
        pczt: &pczt::Pczt,
    ) -> Result<Vec<RealSpend<Nullifier>>, RealSpendError> {
        let nullifiers = real_spend_nullifiers(pczt)?;
        Ok(nullifiers
            .into_iter()
            .map(|(index, nullifier)| RealSpend { index, nullifier })
            .collect())
    }
}

impl Pool for Ironwood {
    type ViewingKey = FullViewingKey;
}

/// Ironwood shares Orchard keys, so an account's Ironwood key is the Orchard component of its
/// unified key.
impl PoolOps for Ironwood {
    fn viewing_key(_: Internal, ufvk: &UnifiedFullViewingKey) -> Option<&FullViewingKey> {
        ufvk.orchard()
    }

    fn bundle_shape(_: Internal, pczt: &pczt::Pczt) -> BundleShape {
        BundleShape::ironwood(action_count(pczt.ironwood().actions().len()))
    }

    fn value_balance(_: Internal, pczt: &pczt::Pczt) -> Result<ZatBalance, BalanceError> {
        ZatBalance::try_from(PcztValueSum::from(pczt.ironwood().value_sum()))
    }
}

impl Receivable for Ironwood {}

impl ReceivableOps for Ironwood {
    fn add_internal_output<P>(
        _: Internal,
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        value: Zatoshis,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        builder.add_ironwood_output(
            Some(key.to_ovk(Scope::Internal)),
            internal_address(key),
            value,
            MemoBytes::empty(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        build::test_util::{account, orchard_ufvk},
        pools::sealed::INTERNAL,
    };

    /// Both pools of the Orchard -> Ironwood crossing take their key from the one unified key, so
    /// a migration pays the destination address of the account whose notes it spends.
    #[test]
    fn both_pools_take_the_orchard_component_of_one_unified_key() {
        let fvk = account(7);
        let ufvk = orchard_ufvk(&fvk);
        assert_eq!(Orchard::viewing_key(INTERNAL, &ufvk), Some(&fvk));
        assert_eq!(Ironwood::viewing_key(INTERNAL, &ufvk), Some(&fvk));
    }

    #[test]
    fn pczt_value_sums_convert_with_their_sign() {
        let balance = |encoded: (u64, bool)| ZatBalance::try_from(PcztValueSum::from(&encoded));
        assert_eq!(balance((0, false)), Ok(ZatBalance::zero()));
        assert_eq!(balance((15_000, false)), ZatBalance::from_i64(15_000));
        assert_eq!(balance((15_000, true)), ZatBalance::from_i64(-15_000));
        assert_eq!(balance((u64::MAX, false)), Err(BalanceError::Overflow));
    }
}
