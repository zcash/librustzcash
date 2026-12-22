//! The Sapling pool, as the source of a migration.

use alloc::vec::Vec;

use ::sapling::{
    Nullifier,
    keys::{FullViewingKey, SpendAuthorizingKey},
    value::NoteValue,
    zip32::{DiversifiableFullViewingKey, ExtendedSpendingKey},
};
use incrementalmerkletree::Position;
use pczt::roles::{signer::Signer, updater::Updater};
use rand_core::{CryptoRng, Rng};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::{
    TxVersion,
    builder::{DeferredPcztBuilder, Error as BuilderError, PcztResult},
    fees::zip317::FeeError as Zip317FeeError,
};
use zcash_protocol::{
    consensus::{NetworkType, Parameters},
    memo::MemoBytes,
    value::{BalanceError, ZatBalance, Zatoshis},
};
use zip32::Scope;

use super::{
    Pool, Spendable,
    binding::BindingTime,
    sealed::{Internal, PoolOps, RealSpend, Sealed, SpendableOps},
    shape::BundleShape,
};
use crate::{build::BuildError, pczt_spends::RealSpendError};

/// The Sapling pool.
#[derive(Clone, Copy, Debug)]
pub struct Sapling;

/// A Sapling note, with the position its nullifier depends on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaplingNote {
    note: ::sapling::Note,
    position: Option<Position>,
}

impl SaplingNote {
    /// A mined note, at `position` in the Sapling note commitment tree.
    pub fn mined(note: ::sapling::Note, position: Position) -> Self {
        Self {
            note,
            position: Some(position),
        }
    }

    /// A note that is not in the note commitment tree yet. It cannot be spent.
    pub(crate) fn unmined(note: ::sapling::Note) -> Self {
        Self {
            note,
            position: None,
        }
    }

    /// The note.
    pub fn note(&self) -> &::sapling::Note {
        &self.note
    }

    /// The position of the note in the note commitment tree, or `None` if it is not mined.
    pub fn position(&self) -> Option<Position> {
        self.position
    }
}

/// The shape-count of `n` Sapling spends or outputs, saturating at `u32::MAX`.
fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The full viewing key that `key` spends a note sent to `recipient` with, or `None` if `recipient`
/// is not an address of the account.
fn viewing_key_for(
    key: &DiversifiableFullViewingKey,
    recipient: &::sapling::PaymentAddress,
) -> Option<FullViewingKey> {
    let (_, scope) = key.decrypt_diversifier(recipient)?;
    Some(match scope {
        Scope::External => key.fvk().clone(),
        Scope::Internal => key.to_internal_fvk(),
    })
}

impl Sealed for Sapling {}

impl Pool for Sapling {
    type ViewingKey = DiversifiableFullViewingKey;
}

impl PoolOps for Sapling {
    fn viewing_key(
        _: Internal,
        ufvk: &UnifiedFullViewingKey,
    ) -> Option<&DiversifiableFullViewingKey> {
        ufvk.sapling()
    }

    fn bundle_shape(_: Internal, pczt: &pczt::Pczt) -> BundleShape {
        let bundle = pczt.sapling();
        BundleShape::sapling(count(bundle.spends().len()), count(bundle.outputs().len()))
    }

    fn value_balance(_: Internal, pczt: &pczt::Pczt) -> Result<ZatBalance, BalanceError> {
        let value_sum =
            i64::try_from(*pczt.sapling().value_sum()).map_err(|_| BalanceError::Overflow)?;
        ZatBalance::from_i64(value_sum)
    }
}

impl Spendable for Sapling {
    type Note = SaplingNote;

    type SpendingKey = ExtendedSpendingKey;

    /// A Sapling nullifier commits to the note's position in the commitment tree.
    const NULLIFIER_BINDING: BindingTime = BindingTime::InputsMined;
}

impl SpendableOps for Sapling {
    type Nullifier = Nullifier;

    fn derive_viewing_key(_: Internal, sk: &ExtendedSpendingKey) -> DiversifiableFullViewingKey {
        sk.to_diversifiable_full_viewing_key()
    }

    /// Signs the spends of the notes that the account received at its external and its internal
    /// addresses. Also sets the proof generation key of each, which the signer needs to check the
    /// spend and the prover needs later: it reveals the account's Sapling activity, but does not
    /// authorize a spend.
    fn sign<R>(
        _: Internal,
        mut rng: R,
        pczt: pczt::Pczt,
        network: NetworkType,
        sk: &ExtendedSpendingKey,
    ) -> Result<pczt::Pczt, BuildError>
    where
        R: Rng + CryptoRng,
    {
        let internal_sk = sk.derive_internal().ok_or_else(|| {
            BuildError::Build("the account has no internal Sapling spending key".into())
        })?;
        let key = sk.to_diversifiable_full_viewing_key();

        let mut authorized: Vec<(usize, SpendAuthorizingKey)> = Vec::new();
        let pczt = Updater::new(pczt)
            .map_err(|e| BuildError::Build(format!("updater init: {e:?}")))?
            .update_sapling_with(|mut updater| {
                let owned: Vec<(usize, &ExtendedSpendingKey)> = updater
                    .bundle()
                    .spends()
                    .iter()
                    .enumerate()
                    .filter(|(_, spend)| spend.spend_auth_sig().is_none())
                    .filter_map(|(index, spend)| {
                        let recipient = spend.recipient().as_ref()?;
                        let (_, scope) = key.decrypt_diversifier(recipient)?;
                        let sk = match scope {
                            Scope::External => sk,
                            Scope::Internal => &internal_sk,
                        };
                        Some((index, sk))
                    })
                    .collect();
                for (index, sk) in owned {
                    let proof_generation_key = sk.expsk().proof_generation_key();
                    updater.update_spend_with(index, |mut spend| {
                        spend.set_proof_generation_key(proof_generation_key)
                    })?;
                    authorized.push((index, sk.expsk().ask().clone()));
                }
                Ok(())
            })
            .map_err(|e| BuildError::Build(format!("set Sapling proof keys: {e:?}")))?
            .finish();

        let mut signer = Signer::new(pczt, network)
            .map_err(|e| BuildError::Build(format!("signer init: {e:?}")))?;
        for (index, ask) in &authorized {
            signer
                .sign_sapling(&mut rng, *index, ask)
                .map_err(|e| BuildError::Build(format!("sign sapling: {e:?}")))?;
        }
        Ok(signer.finish())
    }

    fn note_value(_: Internal, note: &SaplingNote) -> Result<Zatoshis, BalanceError> {
        Zatoshis::from_u64(note.note.value().inner())
    }

    /// Selects a V7 transaction, the only version that can defer the witness of a Sapling spend.
    ///
    /// Also returns an error if `note` is not mined, or was not sent to an address of `key`.
    fn add_spend<P>(
        _: Internal,
        builder: &mut DeferredPcztBuilder<P>,
        key: &DiversifiableFullViewingKey,
        note: SaplingNote,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        let position = note.position.ok_or(BuilderError::SaplingBuild(
            ::sapling::builder::Error::PositionOutOfRange,
        ))?;
        let fvk = viewing_key_for(key, &note.note.recipient()).ok_or(
            BuilderError::SaplingBuild(::sapling::builder::Error::InvalidAddress),
        )?;
        builder.propose_version(TxVersion::V7)?;
        builder.add_sapling_spend(fvk, note.note, position)
    }

    fn add_change_output<P>(
        _: Internal,
        builder: &mut DeferredPcztBuilder<P>,
        key: &DiversifiableFullViewingKey,
        value: Zatoshis,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        let (_, internal_address) = key.change_address();
        builder.add_sapling_output(
            Some(key.to_ovk(Scope::Internal)),
            internal_address,
            value,
            MemoBytes::empty(),
        )
    }

    /// Spends and outputs are counted apart: a change output needs no spend of its own.
    fn occupied_shape(_: Internal, spends: usize, change_outputs: usize) -> BundleShape {
        BundleShape::sapling(count(spends), count(change_outputs))
    }

    /// The recovered notes are not mined, so they have no position.
    fn recover_change_outputs<P>(
        _: Internal,
        built: &PcztResult<P>,
        values: &[Zatoshis],
    ) -> Result<Vec<(u32, SaplingNote)>, BuildError>
    where
        P: Parameters,
    {
        let bundle = built
            .pczt_parts
            .sapling
            .as_ref()
            .ok_or_else(|| BuildError::Build("no Sapling bundle was built".into()))?;
        values
            .iter()
            .enumerate()
            .map(|(i, &value)| {
                let index = built.sapling_meta.output_index(i).ok_or_else(|| {
                    BuildError::Build(format!("no Sapling output index for output {i}"))
                })?;
                let output = bundle.outputs().get(index).ok_or_else(|| {
                    BuildError::Build(format!("no Sapling output at index {index}"))
                })?;
                let recipient = output.recipient().ok_or_else(|| {
                    BuildError::Build("a built Sapling output lacks its recipient".into())
                })?;
                let rseed = output.rseed().ok_or_else(|| {
                    BuildError::Build("a built Sapling output lacks its rseed".into())
                })?;
                let note = ::sapling::Note::from_parts(
                    recipient,
                    NoteValue::from_raw(u64::from(value)),
                    ::sapling::Rseed::AfterZip212(rseed),
                );
                Ok((count(index), SaplingNote::unmined(note)))
            })
            .collect()
    }

    /// A note that is not mined has no position, and so no nullifier.
    fn nullifier(
        _: Internal,
        key: &DiversifiableFullViewingKey,
        note: &SaplingNote,
    ) -> Option<Nullifier> {
        let position = u64::from(note.position?);
        let (_, scope) = key.decrypt_diversifier(&note.note.recipient())?;
        let nk = key.to_nk(scope);
        Some(note.note.nf(&nk, position))
    }

    fn nullifier_bytes(_: Internal, nullifier: Nullifier) -> [u8; 32] {
        nullifier.0
    }

    /// Any 32 bytes encode a Sapling nullifier.
    fn nullifier_from_bytes(_: Internal, bytes: &[u8; 32]) -> Option<Nullifier> {
        Some(Nullifier(*bytes))
    }

    fn real_spends(
        _: Internal,
        pczt: &pczt::Pczt,
    ) -> Result<Vec<RealSpend<Nullifier>>, RealSpendError> {
        let real_spends: Vec<RealSpend<Nullifier>> = pczt
            .sapling()
            .spends()
            .iter()
            .enumerate()
            .filter(|(_, spend)| spend.witness().is_none())
            .map(|(index, spend)| {
                let nullifier = Nullifier(*spend.nullifier());
                RealSpend { index, nullifier }
            })
            .collect();
        if real_spends.is_empty() {
            Err(RealSpendError::NoRealSpends)
        } else {
            Ok(real_spends)
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use ::sapling::zip32::testing::arb_extended_spending_key;
    use proptest::prelude::*;
    use zcash_protocol::{
        consensus::{BlockHeight, NetworkUpgrade, ZIP212_GRACE_PERIOD},
        local_consensus::LocalNetwork,
        value::COIN,
    };

    use super::*;
    use crate::build::test_util::{TARGET_HEIGHT, regtest_network};

    /// A height past the ZIP 212 grace period, within which a PCZT cannot hold Sapling outputs.
    pub(crate) const TARGET: BlockHeight =
        BlockHeight::from_u32(TARGET_HEIGHT + ZIP212_GRACE_PERIOD);
    /// The largest note value the tests draw: well above any fee, well below the money supply.
    const MAX_NOTE_VALUE: u64 = 10_000 * COIN;

    /// A regtest network on which NU8, and with it V7, is active at [`TARGET`].
    pub(crate) fn network() -> LocalNetwork {
        regtest_network(true)
            .activating_through(NetworkUpgrade::Nu8, TARGET)
            .expect("NU8 activates after NU6.3")
    }

    /// A mined note of `account`, received at its external or its internal address, before or after
    /// ZIP 212 changed how the randomness of a note is derived.
    fn arb_note(account: ExtendedSpendingKey) -> impl Strategy<Value = SaplingNote> {
        let key = account.to_diversifiable_full_viewing_key();
        let addresses = [key.default_address().1, key.change_address().1];
        (
            prop::sample::select(addresses.to_vec()),
            COIN..MAX_NOTE_VALUE,
            any::<[u8; 32]>(),
            any::<bool>(),
            any::<u32>(),
        )
            .prop_map(|(address, value, rseed, before_zip212, position)| {
                let value = NoteValue::from_raw(value);
                let rseed = ::sapling::Rseed::AfterZip212(rseed);
                let mut note = ::sapling::Note::from_parts(address, value, rseed);
                if before_zip212 {
                    let rseed = ::sapling::Rseed::BeforeZip212(note.rcm());
                    note = ::sapling::Note::from_parts(address, value, rseed);
                }
                SaplingNote::mined(note, Position::from(u64::from(position)))
            })
    }

    /// An account and one of its notes.
    pub(crate) fn arb_account_and_note() -> impl Strategy<Value = (ExtendedSpendingKey, SaplingNote)>
    {
        arb_extended_spending_key()
            .prop_flat_map(|account| (Just(account.clone()), arb_note(account)))
    }
}

#[cfg(test)]
mod tests {
    use core::slice;

    use ::sapling::{
        MerklePath, NOTE_COMMITMENT_TREE_DEPTH, Node, zip32::testing::arb_extended_spending_key,
    };
    use incrementalmerkletree::{Hashable, Level};
    use proptest::prelude::*;
    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;
    use zcash_primitives::transaction::{builder::BundlePadding, fees::zip317};

    use super::{
        testing::{TARGET, arb_account_and_note, network},
        *,
    };
    use crate::{build::finalize_pczt, pools::sealed::INTERNAL};

    /// The change output, with one dummy.
    const OUTPUTS: u32 = 2;

    /// Spends `notes` and returns their whole value, less the fee, as change.
    fn build_self_send(
        account: &ExtendedSpendingKey,
        notes: &[SaplingNote],
        rng: &mut ChaCha8Rng,
    ) -> (pczt::Pczt, Zatoshis, Vec<(u32, SaplingNote)>) {
        let params = network();
        let key = Sapling::derive_viewing_key(INTERNAL, account);
        let mut builder = DeferredPcztBuilder::new::<Zip317FeeError>(
            params,
            TARGET,
            BundlePadding::DEFAULT,
            BundlePadding::DEFAULT,
        )
        .expect("the target height supports deferred anchors");
        for note in notes {
            Sapling::add_spend(INTERNAL, &mut builder, &key, note.clone())
                .expect("the note is spent");
        }
        let fee = BundleShape::sapling(count(notes.len()), OUTPUTS)
            .zip317_fee(&params, TARGET)
            .expect("the fee computes");
        let value = notes
            .iter()
            .map(|note| Sapling::note_value(INTERNAL, note).expect("the value is valid"))
            .sum::<Option<Zatoshis>>()
            .expect("the total value is valid");
        let change = (value - fee).expect("the notes cover the fee");
        Sapling::add_change_output(INTERNAL, &mut builder, &key, change)
            .expect("the change is added");
        let built = builder
            .build_for_pczt(&mut *rng, &zip317::FeeRule::standard())
            .expect("the transaction builds");
        let recovered = Sapling::recover_change_outputs(INTERNAL, &built, &[change])
            .expect("the change is recovered");
        let pczt = finalize_pczt(rng, &params, built.pczt_parts, None).expect("it is finalized");
        (pczt, fee, recovered)
    }

    proptest! {
        /// A transaction built through the pool's operations has the shape the pool predicts once
        /// padded, releases exactly its fee, spends the note under the nullifier of its position,
        /// and returns the change to the account's internal address.
        #[test]
        fn a_sapling_self_send_matches_its_description(
            (account, note) in arb_account_and_note(),
            seed in any::<u64>(),
        ) {
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let notes = slice::from_ref(&note);
            let (pczt, fee, recovered) = build_self_send(&account, notes, &mut rng);

            let shape = Sapling::bundle_shape(INTERNAL, &pczt);
            prop_assert_eq!(shape, BundleShape::sapling(1, OUTPUTS));
            prop_assert!(Sapling::occupied_shape(INTERNAL, 1, 1).fits_within(&shape));
            let balance = Sapling::value_balance(INTERNAL, &pczt);
            prop_assert_eq!(balance, Ok(ZatBalance::from(fee)));

            let key = account.to_diversifiable_full_viewing_key();
            let (_, scope) = key
                .decrypt_diversifier(&note.note().recipient())
                .expect("the note is the account's");
            let position = note.position().expect("the note is mined");
            let exp_nullifier = note.note().nf(&key.to_nk(scope), u64::from(position));
            let exp_spend = RealSpend { index: 0, nullifier: exp_nullifier };
            let real_spends = Sapling::real_spends(INTERNAL, &pczt);
            prop_assert_eq!(real_spends, Ok(vec![exp_spend]));

            let [(_, change)] = &recovered[..] else {
                panic!("one change output is recovered, got {recovered:?}");
            };
            prop_assert_eq!(change.note().recipient(), key.change_address().1);
            prop_assert_eq!(change.position(), None);
        }

        /// The nullifier of a note is the one its spend reveals, whichever address of the account
        /// received the note. A note that is not mined, or that belongs to another account, has
        /// none.
        #[test]
        fn a_sapling_nullifier_is_the_one_its_spend_reveals(
            (account, note) in arb_account_and_note(),
            other in arb_extended_spending_key(),
            seed in any::<u64>(),
        ) {
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let key = Sapling::derive_viewing_key(INTERNAL, &account);
            let other_key = Sapling::derive_viewing_key(INTERNAL, &other);
            let unmined = SaplingNote::unmined(note.note().clone());
            let (pczt, _, _) = build_self_send(&account, slice::from_ref(&note), &mut rng);
            let real_spends = Sapling::real_spends(INTERNAL, &pczt)
                .expect("the transaction spends the note");
            let [real_spend] = real_spends[..] else {
                panic!("the transaction has one spend, got {real_spends:?}");
            };

            let nullifier = Sapling::nullifier(INTERNAL, &key, &note);
            let unmined_nullifier = Sapling::nullifier(INTERNAL, &key, &unmined);
            let foreign_nullifier = Sapling::nullifier(INTERNAL, &other_key, &note);

            prop_assert_eq!(nullifier, Some(real_spend.nullifier));
            prop_assert_eq!(unmined_nullifier, None);
            prop_assert_eq!(foreign_nullifier, None);
        }

        /// A spend that already has a witness, as a padding dummy does, is not a real spend, and
        /// the other spend keeps its index in the bundle.
        #[test]
        fn a_real_spend_keeps_its_index_next_to_a_witnessed_spend(
            (account, note) in arb_account_and_note(),
            witnessed in 0..2usize,
            seed in any::<u64>(),
        ) {
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            // The same note at another position has another nullifier.
            let position = u64::from(note.position().expect("the note is mined"));
            let other_position = Position::from(position ^ 1);
            let other_note = SaplingNote::mined(note.note().clone(), other_position);
            let (pczt, _, _) = build_self_send(&account, &[note, other_note], &mut rng);
            let spends = pczt.sapling().spends();
            let index = 1 - witnessed;
            let nullifier = Nullifier(*spends[index].nullifier());
            let exp_spends = vec![RealSpend { index, nullifier }];
            let spend_position = spends[witnessed].position().expect("the spend has a position");
            let spend_position = Position::from(u64::from(spend_position));
            let auth_path = (0..NOTE_COMMITMENT_TREE_DEPTH)
                .map(|level| Node::empty_root(Level::from(level)))
                .collect();
            let witness = MerklePath::from_parts(auth_path, spend_position)
                .expect("the path has the depth of the tree");
            let pczt = Updater::new(pczt)
                .expect("the PCZT is valid")
                .set_sapling_spend_witnesses([(witnessed, witness)])
                .expect("the witness is installed")
                .finish();

            let real_spends = Sapling::real_spends(INTERNAL, &pczt);

            prop_assert_eq!(real_spends, Ok(exp_spends));
        }

        /// Signing authorizes the account's spend, whichever of its addresses received the note,
        /// and only the account's.
        #[test]
        fn signing_authorizes_only_the_accounts_own_spend(
            (account, note) in arb_account_and_note(),
            other in arb_extended_spending_key(),
            seed in any::<u64>(),
        ) {
            let network = network().network_type();
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let (pczt, _, _) = build_self_send(&account, slice::from_ref(&note), &mut rng);
            let is_signed = |pczt: &pczt::Pczt| pczt.sapling().spends()[0].spend_auth_sig().is_some();
            prop_assert!(!is_signed(&pczt));

            let signed = Sapling::sign(INTERNAL, &mut rng, pczt.clone(), network, &account)
                .expect("the account signs");
            prop_assert!(is_signed(&signed));

            let foreign = Sapling::sign(INTERNAL, &mut rng, pczt, network, &other)
                .expect("another account signs nothing");
            prop_assert!(!is_signed(&foreign));
        }

        /// A note that is not mined, or that belongs to another account, cannot be spent.
        #[test]
        fn only_a_mined_note_of_the_account_is_spent(
            (account, note) in arb_account_and_note(),
            other in arb_extended_spending_key(),
        ) {
            let mut builder = DeferredPcztBuilder::new::<Zip317FeeError>(
                network(),
                TARGET,
                BundlePadding::DEFAULT,
                BundlePadding::DEFAULT,
            )
            .expect("the target height supports deferred anchors");
            let key = Sapling::derive_viewing_key(INTERNAL, &account);
            let unmined = SaplingNote::unmined(note.note().clone());
            prop_assert!(Sapling::add_spend(INTERNAL, &mut builder, &key, unmined).is_err());

            let other_key = Sapling::derive_viewing_key(INTERNAL, &other);
            prop_assert!(Sapling::add_spend(INTERNAL, &mut builder, &other_key, note).is_err());
        }
    }
}
