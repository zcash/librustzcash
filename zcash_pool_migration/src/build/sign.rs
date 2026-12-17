//! Pre-signing a migration PCZT: adding the Orchard spend-authorization signatures.
//!
//! The migration signs UP FRONT (capturing the account's authorization in as few signing sessions
//! as possible) and proves LATER, at scheduling time. This works because a spend-authorization
//! signature is over the transaction's sighash, which is fixed once the effecting data is finalized,
//! independent of the (still-absent) zk proofs: a finalized but unproven PCZT can be signed. The
//! signed, unproven PCZT is safe to persist and schedule; it cannot be broadcast until it is also
//! proven and extracted.

use orchard::keys::SpendAuthorizingKey;
use pczt::roles::signer::{Error as SignerError, Signer};
use rand_core::{CryptoRng, Rng};
use zcash_protocol::consensus::NetworkType;

use super::BuildError;

/// Sign every Orchard spend in an assembled migration PCZT that `ask` authorizes, returning the
/// signed (still unproven) PCZT. Spends the key does not own are left unsigned: the builder's
/// fabricated zero-valued dummy spends, and any real spend belonging to another account.
///
/// `rng` provides the randomness for the signatures. `network` is the network of `ask`.
///
/// # Errors
///
/// Returns [`BuildError::Build`] if the signer cannot be initialized, which includes a PCZT
/// for another network than `network`, or if a spend fails to sign for a reason other than
/// the spend not being authorized by `ask`.
pub fn sign_pczt<R: Rng + CryptoRng>(
    mut rng: R,
    pczt: pczt::Pczt,
    network: NetworkType,
    ask: &SpendAuthorizingKey,
) -> Result<pczt::Pczt, BuildError> {
    let mut signer =
        Signer::new(pczt, network).map_err(|e| BuildError::Build(format!("signer init: {e:?}")))?;
    for index in 0.. {
        match signer.sign_orchard(&mut rng, index, ask) {
            Ok(()) => {}
            // Past the last Orchard spend.
            Err(SignerError::InvalidIndex) => break,
            // A dummy spend, or a real spend from another account: not ours to authorize.
            Err(SignerError::OrchardSign(orchard::pczt::SignerError::WrongSpendAuthorizingKey)) => {
            }
            Err(e) => return Err(BuildError::Build(format!("sign orchard: {e:?}"))),
        }
    }
    Ok(signer.finish())
}

#[cfg(test)]
mod tests {
    // Network-less planner arithmetic at the pre-Revision-2 marginal fee.
    #![allow(deprecated)]

    use super::*;
    use orchard::keys::FullViewingKey;
    use proptest::prelude::*;
    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;
    use zcash_protocol::{consensus::Parameters as _, value::COIN};

    use crate::build::build_prep_tx;
    use crate::build::test_util::{
        TARGET_HEIGHT, regtest_network, single_note_witness, spending_key,
    };
    use crate::preparation::{PREP_TX_ACTIONS, PrepOutput};
    use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;
    use zcash_protocol::zip315::TargetHeight;

    use crate::denomination::zat;

    /// Builds a note-preparation PCZT spending one note owned by `fvk`. Deterministic in `note_seed`.
    /// It uses one spend and `PREP_TX_ACTIONS - 1` outputs so the bundle fills the action budget
    /// exactly, with no fabricated-only padding actions (which foreign-key signing would otherwise
    /// touch, since a padding spend is not the account's).
    fn build_prep(fvk: &FullViewingKey, note_seed: u64) -> pczt::Pczt {
        let per = 4 * COIN;
        let outputs = [PrepOutput::Funding(zat(per)); PREP_TX_ACTIONS - 1];
        // The spent note funds the outputs plus the padded 16-action fee.
        let fee = PREP_TX_ACTIONS as u64 * MARGINAL_FEE.into_u64();
        let note_value = (PREP_TX_ACTIONS as u64 - 1) * per + fee;
        let (note, _path, _anchor) = single_note_witness(fvk, note_value, note_seed);
        let params = regtest_network(true);
        let rng = ChaCha8Rng::seed_from_u64(note_seed);
        let expiry = u32::from(crate::scheduling::expiry_height(
            &crate::scheduling::BlockSpacing::UNIFORM,
            TargetHeight::from(TARGET_HEIGHT),
        ));
        let (pczt, _) = build_prep_tx(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            expiry,
            fvk,
            vec![note],
            &outputs,
            None,
            rng,
        )
        .expect("the preparation transaction builds");
        pczt
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// Pre-signing a finalized (unproven) preparation PCZT adds the account's Orchard spend
        /// authorization: the serialized PCZT changes when signed with the account's own key, and is
        /// unchanged when signed with a foreign key, whose spends it does not own.
        #[test]
        fn pre_signing_authorizes_only_the_accounts_own_spend(
            account_seed in any::<u64>(),
            note_seed in any::<u64>(),
        ) {
            let sk = spending_key(account_seed);
            let fvk = FullViewingKey::from(&sk);
            let ask = SpendAuthorizingKey::from(&sk);

            // `Pczt::serialize` consumes the PCZT, and the build is deterministic in `note_seed`, so
            // each comparison builds a fresh (identical) unsigned PCZT.
            let unsigned = build_prep(&fvk, note_seed).serialize().expect("serialize");

            let network = regtest_network(true).network_type();
            let signed = sign_pczt(ChaCha8Rng::seed_from_u64(note_seed), build_prep(&fvk, note_seed), network, &ask)
                .expect("signing the account's own spend")
                .serialize()
                .expect("serialize");
            prop_assert_ne!(signed, unsigned.clone());

            // A foreign key authorizes nothing: the real spend is skipped as a key mismatch.
            let foreign_ask = SpendAuthorizingKey::from(&spending_key(account_seed ^ 0x5a5a_5a5a));
            let untouched = sign_pczt(ChaCha8Rng::seed_from_u64(note_seed), build_prep(&fvk, note_seed), network, &foreign_ask)
                .expect("a foreign key signs nothing")
                .serialize()
                .expect("serialize");
            prop_assert_eq!(untouched, unsigned);
        }
    }
}
