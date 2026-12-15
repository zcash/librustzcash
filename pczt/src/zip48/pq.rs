//! The check of a PCZT against a PQ wallet policy of the draft Revision 1 of [ZIP 48],
//! which a cosigner of a post-quantum threshold wallet makes before it signs.
//!
//! The cosigner holds the policy: unlike the policy of a legacy ZIP 48 account, the PCZT
//! does not carry it. [`verify_pq_policy`] applies the conditions under which ZIP 48 lets a
//! signer that holds the policy sign a PQ input, and the rule by which it shows an output
//! as change.
//!
//! [ZIP 48]: https://zips.z.cash/zip-0048

use alloc::vec::Vec;
use core::fmt;

use getset::Getters;
use transparent::{
    bundle::pq::{Commitment, PqKeyIndex, bonsai::PublicKey},
    pczt::{Bundle, ParseError, PqInput},
};
use zcash_keys::keys::transparent::pq::{
    PqKeyOrigin, PqKeyTree,
    zip48::{Cosigner, CosignerId, PqWalletPolicy},
};
use zcash_protocol::{
    consensus::{NetworkConstants, NetworkType},
    value::Zatoshis,
};

use crate::{Pczt, common::Global};

/// What a PQ output of a verified PCZT is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqPolicyOutput {
    /// The output pays the address of the policy at this key index, which a PQ input of
    /// the transaction spends from.
    Change(PqKeyIndex),
    /// The output is a payment, also when it pays another address of the policy.
    Payment,
}

/// What [`verify_pq_policy`] established about a PCZT.
#[derive(Clone, Debug, PartialEq, Eq, Getters)]
#[getset(get = "pub")]
pub struct PqPolicyVerification {
    /// The key index of the address of the policy whose coin each PQ input spends, in the
    /// order of the PQ inputs.
    input_indices: Vec<PqKeyIndex>,

    /// For each PQ input, the pair of its position in the PQ inputs and the own cosigner's
    /// key at its key index, in the order of the PQ inputs. These are the pairs that
    /// `Signer::sign_pq_keys` takes.
    selections: Vec<(usize, PublicKey)>,

    /// What each PQ output is, in the order of the PQ outputs. Every legacy transparent
    /// output is a payment.
    pq_outputs: Vec<PqPolicyOutput>,
}

/// Checks the PQ inputs and outputs of `pczt` against `policy`, for the cosigner `own`.
///
/// This function parses a copy of the transparent bundle of `pczt`, and then applies
/// [`verify_pq_policy_bundle`] to it. A caller that holds a parsed bundle calls
/// [`verify_pq_policy_bundle`] directly.
///
/// - Preconditions: the wallet accepted `policy` after
///   `PqWalletPolicy::check_own_keys`.
/// - Inputs: `pczt` is the PCZT to sign. `network` is its network. `policy` is the policy
///   that the wallet holds, and `own` is the wallet's cosigner in it.
/// - Outputs: the result of [`verify_pq_policy_bundle`] on the parsed bundle, or
///   [`PqPolicyError::Parser`] if the transparent bundle cannot be parsed.
/// - Side effects: none.
pub fn verify_pq_policy(
    pczt: &Pczt,
    network: NetworkType,
    policy: &PqWalletPolicy,
    own: &CosignerId,
) -> Result<PqPolicyVerification, PqPolicyError> {
    let bundle = pczt
        .transparent
        .clone()
        .into_parsed()
        .map_err(PqPolicyError::Parser)?;
    verify_pq_policy_bundle(&pczt.global, &bundle, network, policy, own)
}

/// Checks the PQ inputs and outputs of `bundle` against `policy`, for the cosigner `own`.
///
/// - Preconditions: the wallet accepted `policy` after
///   `PqWalletPolicy::check_own_keys`, so the policy's keys of `own` are the keys that the
///   wallet's seed derives.
/// - Inputs: `global` and `bundle` are the global fields and the transparent bundle of a
///   PCZT. `network` is the network of the wallet. `policy` is the policy that the wallet
///   holds, and `own` is the wallet's cosigner in it.
/// - Outputs: on success, every PQ input spends the coin of an address of `policy`, and
///   the signer may sign it with the returned selection. A PQ input passes if:
///   - its key-origin map has exactly one entry for `own`: an origin in the key tree of
///     ZIP 48 with the seed fingerprint, the account and the mode of `own`;
///   - the policy defines an address at the key index of that origin, and the entry's key
///     is the policy's key of `own` at that index;
///   - its coin has the commitment of that address, and its body is the threshold body of
///     that address, byte for byte.
///
///   A PQ output is [`PqPolicyOutput::Change`] only if its format, scheme and commitment
///   are those of a PQ coin that the transaction spends, which is then an address of the
///   policy. Every other PQ output is [`PqPolicyOutput::Payment`].
///
///   The errors are:
///   - [`PqPolicyError::WrongCoinType`] if the coin type of the PCZT is not that of
///     `network`;
///   - [`PqPolicyError::NotACosigner`] if `own` is not a cosigner of `policy`;
///   - [`PqPolicyError::NoPqInputs`] if `bundle` has no PQ input;
///   - [`PqPolicyError::MissingOwnOrigin`] or [`PqPolicyError::AmbiguousOwnOrigin`] if a
///     PQ input has no entry for `own`, or more than one;
///   - [`PqPolicyError::IndexNotDefined`] if the policy defines no address at the key
///     index of the entry;
///   - [`PqPolicyError::OwnKeyMismatch`] if the entry's key is not the policy's key;
///   - [`PqPolicyError::CoinNotPolicyAddress`] if the coin is not the address at that
///     index;
///   - [`PqPolicyError::MissingBody`] if the input has no body;
///   - [`PqPolicyError::BodyNotPolicyBody`] if the body is not the threshold body of the
///     address.
/// - Side effects: none.
///
/// This check does not cover the inputs and outputs of the other pools, or the fee.
pub fn verify_pq_policy_bundle(
    global: &Global,
    bundle: &Bundle<Zatoshis>,
    network: NetworkType,
    policy: &PqWalletPolicy,
    own: &CosignerId,
) -> Result<PqPolicyVerification, PqPolicyError> {
    if *global.coin_type() != network.coin_type() {
        return Err(PqPolicyError::WrongCoinType {
            global: *global.coin_type(),
            network: network.coin_type(),
        });
    }
    let own_cosigner = policy.cosigner(own).ok_or(PqPolicyError::NotACosigner)?;
    if bundle.pq_inputs().is_empty() {
        return Err(PqPolicyError::NoPqInputs);
    }
    let inputs = bundle
        .pq_inputs()
        .iter()
        .enumerate()
        .map(|(input, pq_input)| verify_input(input, pq_input, network, policy, own_cosigner))
        .collect::<Result<Vec<_>, _>>()?;
    // A parsed bundle holds only PQ coins and outputs of format 0 and the Bonsai scheme, so
    // an output has the format, the scheme and the commitment of a spent coin if it has its
    // commitment.
    let pq_outputs = bundle
        .pq_outputs()
        .iter()
        .map(|output| {
            let spent = inputs
                .iter()
                .find(|spent| *output.commitment() == spent.commitment);
            match spent {
                Some(spent) => PqPolicyOutput::Change(spent.index),
                None => PqPolicyOutput::Payment,
            }
        })
        .collect();
    Ok(PqPolicyVerification {
        input_indices: inputs.iter().map(|spent| spent.index).collect(),
        selections: inputs
            .iter()
            .enumerate()
            .map(|(input, spent)| (input, spent.own_key))
            .collect(),
        pq_outputs,
    })
}

/// A PQ input that spends the coin of an address of the policy.
struct PolicyInput {
    /// The key index of the address.
    index: PqKeyIndex,
    /// The own cosigner's key at that index.
    own_key: PublicKey,
    /// The commitment of the coin, which is the commitment of the address.
    commitment: Commitment,
}

/// Checks one PQ input against `policy`, for the wallet's cosigner `own_cosigner`.
///
/// - Preconditions: `own_cosigner` is a cosigner of `policy`.
/// - Inputs: `input` is the position of `pq_input` in the PQ inputs. `network` is the
///   network of the PCZT.
/// - Outputs: the key index of the spent address, the own key at that index, and the
///   commitment of the coin. The errors are the input errors of [`verify_pq_policy_bundle`].
/// - Side effects: none.
fn verify_input(
    input: usize,
    pq_input: &PqInput<Zatoshis>,
    network: NetworkType,
    policy: &PqWalletPolicy,
    own_cosigner: &Cosigner,
) -> Result<PolicyInput, PqPolicyError> {
    let own = own_cosigner.id();
    let own_entries = pq_input
        .key_origins()
        .iter()
        .filter_map(|(key, origin)| {
            PqKeyOrigin::from_pczt_origin(origin, own.seed_fingerprint(), network)
                .filter(|origin| {
                    origin.tree() == PqKeyTree::Zip48Threshold
                        && origin.account() == own.account()
                        && origin.mode() == own.mode()
                })
                .map(|origin| (PublicKey::from_array(*key), origin.index()))
        })
        .collect::<Vec<_>>();
    let (key, index) = match own_entries.as_slice() {
        [entry] => *entry,
        [] => return Err(PqPolicyError::MissingOwnOrigin { input }),
        _ => return Err(PqPolicyError::AmbiguousOwnOrigin { input }),
    };
    let body = policy
        .threshold_body(index)
        .ok_or(PqPolicyError::IndexNotDefined { input, index })?;
    if own_cosigner.key(index) != Some(&key) {
        return Err(PqPolicyError::OwnKeyMismatch { input });
    }
    let commitment = body.commitment();
    if *pq_input.commitment() != commitment {
        return Err(PqPolicyError::CoinNotPolicyAddress { input, index });
    }
    match pq_input.body() {
        None => return Err(PqPolicyError::MissingBody { input }),
        Some(input_body) if input_body[..] != body.to_body().0[..] => {
            return Err(PqPolicyError::BodyNotPolicyBody { input });
        }
        Some(_) => {}
    }
    Ok(PolicyInput {
        index,
        own_key: key,
        commitment,
    })
}

/// An error of [`verify_pq_policy`] and [`verify_pq_policy_bundle`].
///
/// Each error that names an input holds its position in the PQ inputs of the bundle.
#[derive(Debug)]
#[non_exhaustive]
pub enum PqPolicyError {
    /// The transparent bundle could not be parsed.
    Parser(ParseError),
    /// The coin type of the PCZT is not the coin type of the wallet's network.
    WrongCoinType {
        /// The coin type in the global fields of the PCZT.
        global: u32,
        /// The coin type of the wallet's network.
        network: u32,
    },
    /// The wallet's cosigner is not a cosigner of the policy.
    NotACosigner,
    /// The bundle has no PQ input.
    NoPqInputs,
    /// The key-origin map of the input has no entry for the wallet's cosigner.
    MissingOwnOrigin {
        /// The position of the input.
        input: usize,
    },
    /// The key-origin map of the input has more than one entry for the wallet's cosigner.
    AmbiguousOwnOrigin {
        /// The position of the input.
        input: usize,
    },
    /// The policy defines no address at the key index of the input's own entry.
    IndexNotDefined {
        /// The position of the input.
        input: usize,
        /// The key index of the entry.
        index: PqKeyIndex,
    },
    /// The key of the input's own entry is not the policy's key of the wallet's cosigner
    /// at the entry's key index.
    OwnKeyMismatch {
        /// The position of the input.
        input: usize,
    },
    /// The coin of the input is not the address of the policy at the key index of the
    /// input's own entry.
    CoinNotPolicyAddress {
        /// The position of the input.
        input: usize,
        /// The key index of the entry.
        index: PqKeyIndex,
    },
    /// The input has no body.
    MissingBody {
        /// The position of the input.
        input: usize,
    },
    /// The body of the input is not the threshold body of the address of the policy at the
    /// key index of the input's own entry.
    BodyNotPolicyBody {
        /// The position of the input.
        input: usize,
    },
}

impl fmt::Display for PqPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parser(e) => write!(f, "the transparent bundle cannot be parsed: {e:?}"),
            Self::WrongCoinType { global, network } => write!(
                f,
                "the PCZT has coin type {global}, but the wallet's network has coin type {network}"
            ),
            Self::NotACosigner => f.write_str("the wallet is not a cosigner of the policy"),
            Self::NoPqInputs => f.write_str("the PCZT has no post-quantum input"),
            Self::MissingOwnOrigin { input } => write!(
                f,
                "post-quantum input {input} has no key origin of the wallet's cosigner"
            ),
            Self::AmbiguousOwnOrigin { input } => write!(
                f,
                "post-quantum input {input} has several key origins of the wallet's cosigner"
            ),
            Self::IndexNotDefined { input, index } => write!(
                f,
                "post-quantum input {input} names key index {}, where the policy defines no address",
                index.to_u32()
            ),
            Self::OwnKeyMismatch { input } => write!(
                f,
                "post-quantum input {input} names a key that is not the wallet's key in the policy"
            ),
            Self::CoinNotPolicyAddress { input, index } => write!(
                f,
                "post-quantum input {input} does not spend the address of the policy at key index {}",
                index.to_u32()
            ),
            Self::MissingBody { input } => write!(f, "post-quantum input {input} has no body"),
            Self::BodyNotPolicyBody { input } => write!(
                f,
                "post-quantum input {input} has a body that is not the policy's threshold body"
            ),
        }
    }
}

impl core::error::Error for PqPolicyError {}

#[cfg(all(test, feature = "internal-tests"))]
mod tests {
    use alloc::{collections::BTreeMap, vec::Vec};

    use proptest::{collection, prelude::*};
    use transparent::bundle::pq::{PqKeyIndex, Scheme, bonsai::PublicKey};
    use zcash_keys::keys::transparent::pq::{
        PqKeyOrigin,
        zip48::{
            CosignerId, MAX_COSIGNERS, MIN_COSIGNERS, PqWalletPolicy,
            testing::{
                MAX_GENERATED_KEYS, arb_cosigner_id, arb_key_lists, arb_pq_wallet_policy, key_batch,
            },
        },
    };
    use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkConstants, NetworkType};

    use super::{PqPolicyError, PqPolicyOutput, verify_pq_policy};
    use crate::{
        Pczt,
        roles::creator::Creator,
        transparent::{PqInput, PqKeyOrigin as WireKeyOrigin, PqOutput},
    };

    /// The network of the test PCZTs.
    const NETWORK: NetworkType = NetworkType::Test;
    /// The value of each coin and output. The check does not read values.
    const VALUE: u64 = 1_000;

    fn key_index(index: u32) -> PqKeyIndex {
        PqKeyIndex::from_u32(index).unwrap()
    }

    /// The key-origin entry that the PCZT holds for the key of `id` at `index`.
    fn wire_origin(id: &CosignerId, index: PqKeyIndex) -> WireKeyOrigin {
        let origin =
            PqKeyOrigin::zip48_threshold(NETWORK, id.account(), index, Scheme::BONSAI, id.mode());
        WireKeyOrigin {
            seed_fingerprint: id.seed_fingerprint().to_bytes(),
            zip_number: u32::from(origin.tree().zip_number()),
            path: origin.registered_path(),
            scheme: Scheme::BONSAI.to_byte(),
            mode: id.mode().to_byte(),
        }
    }

    /// The PQ input at position `position` that spends the address of `policy` at `index`,
    /// with a key-origin entry for each cosigner.
    fn input(policy: &PqWalletPolicy, position: usize, index: PqKeyIndex) -> PqInput {
        let body = policy.threshold_body(index).unwrap().to_body().0;
        let key_position = usize::try_from(index.to_u32()).unwrap();
        let key_origins = policy
            .cosigners()
            .iter()
            .map(|cosigner| {
                let key = *cosigner.keys()[key_position].as_bytes();
                (key, wire_origin(cosigner.id(), index))
            })
            .collect();
        PqInput {
            prevout_txid: [u8::try_from(position).unwrap() + 1; 32],
            prevout_index: u32::try_from(position).unwrap(),
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: VALUE,
            format: 0,
            scheme: Scheme::BONSAI.to_byte(),
            commitment: *policy.commitment(index).unwrap().as_bytes(),
            body: Some(body),
            partial_signatures: BTreeMap::new(),
            key_origins,
            proprietary: BTreeMap::new(),
        }
    }

    /// A PQ output with the format `format`, the Bonsai scheme and the commitment
    /// `commitment`.
    fn output(format: u8, commitment: [u8; 32]) -> PqOutput {
        PqOutput {
            value: VALUE,
            format,
            scheme: Scheme::BONSAI.to_byte(),
            commitment,
            body: None,
            key_origins: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        }
    }

    /// A PCZT with the PQ inputs `inputs` and the PQ outputs `outputs`.
    fn pczt(inputs: Vec<PqInput>, outputs: Vec<PqOutput>) -> Pczt {
        let mut pczt =
            Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), NETWORK.coin_type())
                .unwrap()
                .build()
                .unwrap();
        pczt.transparent.pq_inputs = inputs;
        pczt.transparent.pq_outputs = outputs;
        pczt
    }

    /// A policy, the position of the wallet's cosigner in it, and the key indices of the
    /// addresses whose coins the PQ inputs spend.
    fn arb_spend() -> impl Strategy<Value = (PqWalletPolicy, usize, Vec<PqKeyIndex>)> {
        arb_pq_wallet_policy().prop_flat_map(|policy| {
            let cosigners = policy.cosigners().len();
            let addresses = policy.address_count();
            (
                Just(policy),
                0..cosigners,
                collection::vec((0..addresses).prop_map(key_index), 1..=3),
            )
        })
    }

    /// A policy that defines at least two addresses, and the position of the wallet's
    /// cosigner in it.
    fn arb_policy_with_two_addresses() -> impl Strategy<Value = (PqWalletPolicy, usize)> {
        arb_key_lists(MIN_COSIGNERS..=MAX_COSIGNERS, 2..=MAX_GENERATED_KEYS)
            .prop_flat_map(|lists| {
                let cosigners = lists.len();
                let max_required = u8::try_from(cosigners).unwrap();
                (Just(lists), 1..=max_required, 0..cosigners)
            })
            .prop_map(|(lists, required, own)| {
                let batches = lists
                    .iter()
                    .map(|(id, keys)| key_batch(*id, 0, keys))
                    .collect::<Vec<_>>();
                (PqWalletPolicy::new(required, &batches).unwrap(), own)
            })
    }

    /// The PQ inputs that spend the addresses of `policy` at `indices`.
    fn inputs(policy: &PqWalletPolicy, indices: &[PqKeyIndex]) -> Vec<PqInput> {
        indices
            .iter()
            .enumerate()
            .map(|(position, index)| input(policy, position, *index))
            .collect()
    }

    /// The key of the cosigner at `own` in `policy`, at `index`.
    fn own_key(policy: &PqWalletPolicy, own: usize, index: PqKeyIndex) -> PublicKey {
        policy.cosigners()[own].keys()[usize::try_from(index.to_u32()).unwrap()]
    }

    proptest! {
        #[test]
        fn a_pczt_that_spends_coins_of_the_policy_passes(
            (policy, own, indices) in arb_spend(),
            payment in any::<[u8; 32]>(),
        ) {
            let id = *policy.cosigners()[own].id();
            let change = *policy.commitment(indices[0]).unwrap().as_bytes();
            prop_assume!(payment != change);
            let pczt = pczt(
                inputs(&policy, &indices),
                vec![output(0, change), output(0, payment)],
            );
            let exp_selections = indices
                .iter()
                .enumerate()
                .map(|(position, index)| (position, own_key(&policy, own, *index)))
                .collect::<Vec<_>>();

            let verification = verify_pq_policy(&pczt, NETWORK, &policy, &id).unwrap();

            prop_assert_eq!(verification.input_indices(), &indices);
            prop_assert_eq!(verification.selections(), &exp_selections);
            prop_assert_eq!(
                verification.pq_outputs(),
                &vec![PqPolicyOutput::Change(indices[0]), PqPolicyOutput::Payment]
            );
        }

        #[test]
        fn an_output_to_an_unspent_address_of_the_policy_is_a_payment(
            (policy, own) in arb_policy_with_two_addresses(),
        ) {
            let id = *policy.cosigners()[own].id();
            // The input spends the address at index 0; the output pays the one at index 1.
            let unspent = *policy.commitment(key_index(1)).unwrap().as_bytes();
            let pczt = pczt(inputs(&policy, &[key_index(0)]), vec![output(0, unspent)]);

            let verification = verify_pq_policy(&pczt, NETWORK, &policy, &id).unwrap();

            prop_assert_eq!(verification.pq_outputs(), &vec![PqPolicyOutput::Payment]);
        }

        #[test]
        fn an_input_without_an_own_origin_fails((policy, own, indices) in arb_spend()) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            let key = *own_key(&policy, own, indices[0]).as_bytes();
            inputs[0].key_origins.remove(&key);

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            assert!(matches!(result, Err(PqPolicyError::MissingOwnOrigin { input: 0 })));
        }

        #[test]
        fn an_input_with_two_own_origins_fails(
            (policy, own, indices) in arb_spend(),
            extra in any::<[u8; 40]>(),
            extra_index in 0..1_000u32,
        ) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            prop_assume!(!inputs[0].key_origins.contains_key(&extra));
            inputs[0].key_origins.insert(extra, wire_origin(&id, key_index(extra_index)));

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            assert!(matches!(result, Err(PqPolicyError::AmbiguousOwnOrigin { input: 0 })));
        }

        #[test]
        fn an_own_origin_past_the_last_address_fails((policy, own, indices) in arb_spend()) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            let key = *own_key(&policy, own, indices[0]).as_bytes();
            let past = key_index(policy.address_count());
            inputs[0].key_origins.insert(key, wire_origin(&id, past));

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            assert!(matches!(
                result,
                Err(PqPolicyError::IndexNotDefined { input: 0, index }) if index == past
            ));
        }

        #[test]
        fn an_own_origin_with_another_key_fails(
            (policy, own, indices) in arb_spend(),
            stranger in any::<[u8; 40]>(),
        ) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            prop_assume!(!inputs[0].key_origins.contains_key(&stranger));
            let key = *own_key(&policy, own, indices[0]).as_bytes();
            let origin = inputs[0].key_origins.remove(&key).unwrap();
            inputs[0].key_origins.insert(stranger, origin);

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            assert!(matches!(result, Err(PqPolicyError::OwnKeyMismatch { input: 0 })));
        }

        #[test]
        fn a_coin_of_another_address_than_the_own_origin_fails(
            (policy, own) in arb_policy_with_two_addresses(),
        ) {
            let id = *policy.cosigners()[own].id();
            let (spent, other) = (key_index(0), key_index(1));
            let mut inputs = inputs(&policy, &[spent]);
            // The own entry names the key and the origin of `other`, but the coin and the
            // body are those of `spent`.
            let key = *own_key(&policy, own, spent).as_bytes();
            inputs[0].key_origins.remove(&key);
            inputs[0]
                .key_origins
                .insert(*own_key(&policy, own, other).as_bytes(), wire_origin(&id, other));

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            assert!(matches!(
                result,
                Err(PqPolicyError::CoinNotPolicyAddress { input: 0, index }) if index == other
            ));
        }

        #[test]
        fn an_input_without_a_body_fails((policy, own, indices) in arb_spend()) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            inputs[0].body = None;

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            assert!(matches!(result, Err(PqPolicyError::MissingBody { input: 0 })));
        }

        #[test]
        fn an_input_with_another_body_fails(
            (policy, own, indices) in arb_spend(),
            extra in any::<u8>(),
        ) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            // The body still pushes the policy's keys, but has a trailing byte.
            inputs[0].body.as_mut().unwrap().push(extra);

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            assert!(matches!(result, Err(PqPolicyError::BodyNotPolicyBody { input: 0 })));
        }

        #[test]
        fn a_wallet_that_is_no_cosigner_fails(
            (policy, _, indices) in arb_spend(),
            stranger in arb_cosigner_id(),
        ) {
            prop_assume!(policy.cosigners().iter().all(|cosigner| *cosigner.id() != stranger));
            let pczt = pczt(inputs(&policy, &indices), vec![]);

            let result = verify_pq_policy(&pczt, NETWORK, &policy, &stranger);

            assert!(matches!(result, Err(PqPolicyError::NotACosigner)));
        }

        #[test]
        fn a_pczt_of_another_network_fails((policy, own, indices) in arb_spend()) {
            let id = *policy.cosigners()[own].id();
            let mut pczt = pczt(inputs(&policy, &indices), vec![]);
            pczt.global.coin_type = NetworkType::Main.coin_type();

            let result = verify_pq_policy(&pczt, NETWORK, &policy, &id);

            assert!(matches!(
                result,
                Err(PqPolicyError::WrongCoinType { global, network })
                    if global == NetworkType::Main.coin_type()
                        && network == NETWORK.coin_type()
            ));
        }

        #[test]
        fn a_pczt_without_pq_inputs_fails((policy, own, _) in arb_spend()) {
            let id = *policy.cosigners()[own].id();

            let result = verify_pq_policy(&pczt(vec![], vec![]), NETWORK, &policy, &id);

            assert!(matches!(result, Err(PqPolicyError::NoPqInputs)));
        }
    }
}
