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
use zcash_keys::keys::zip273::{
    self, KeyTree,
    zip48::{Cosigner, CosignerId, WalletPolicy},
};
use zcash_protocol::{
    consensus::{NetworkConstants, NetworkType},
    value::Zatoshis,
};

use crate::{Pczt, common::Global};

/// What a PQ output of a verified PCZT is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqPolicyOutput {
    /// The output pays the address of the policy at this key index, whose coin a PQ input of
    /// the transaction spends.
    Change(PqKeyIndex),
    /// The output is a payment, also when it pays another address of the policy.
    Payment,
}

/// A PQ input that spends the coin of an address of the policy, with the key and the key
/// origin with which the wallet signs it.
#[derive(Clone, Debug, PartialEq, Eq, Getters)]
#[getset(get = "pub")]
pub struct PolicySpend {
    /// The key index of the address.
    index: PqKeyIndex,
    /// The wallet's key at that key index, which the input's entry for the wallet's cosigner
    /// names.
    own_key: PublicKey,
    /// The origin of `own_key`, as a signer registers it with `zip273::SeedSigner::register`.
    own_origin: zip273::KeyOrigin,
}

/// What a PQ input of a verified PCZT is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqPolicyInput {
    /// The input spends the coin of an address of the policy, and the wallet signs it.
    Policy(PolicySpend),
    /// The input has no key-origin entry of the wallet's cosigner, and its coin is not the
    /// coin of an address of the policy. The wallet does not sign it.
    Other,
}

/// What [`verify_pq_policy`] established about a PCZT.
#[derive(Clone, Debug, PartialEq, Eq, Getters)]
#[getset(get = "pub")]
pub struct PqPolicyVerification {
    /// What each PQ input is, in the order of the PQ inputs.
    inputs: Vec<PqPolicyInput>,

    /// What each PQ output is, in the order of the PQ outputs. Every legacy transparent
    /// output is a payment.
    pq_outputs: Vec<PqPolicyOutput>,

    /// The fee that the PCZT states for its V7 transaction, or `None` if it states no fee.
    fee: Option<Zatoshis>,
}

impl PqPolicyVerification {
    /// Returns the pair of the position and the wallet's key of each PQ input that spends a
    /// coin of the policy, in the order of the PQ inputs. These are the pairs that
    /// `Signer::sign_pq_keys` takes.
    pub fn selections(&self) -> Vec<(usize, PublicKey)> {
        self.inputs
            .iter()
            .enumerate()
            .filter_map(|(input, kind)| match kind {
                PqPolicyInput::Policy(spend) => Some((input, spend.own_key)),
                PqPolicyInput::Other => None,
            })
            .collect()
    }
}

/// Checks the PQ inputs and outputs of `pczt` against `policy`, for the cosigner `own`.
///
/// This function parses a copy of the transparent bundle of `pczt`, and then applies
/// [`verify_pq_policy_bundle`] to it. A caller that holds a parsed bundle calls
/// [`verify_pq_policy_bundle`] directly.
///
/// - Preconditions: the wallet accepted `policy` after
///   `WalletPolicy::check_own_keys`.
/// - Inputs: `pczt` is the PCZT to sign. `network` is the network of the wallet. `policy`
///   is the policy that the wallet holds, and `own` is the wallet's cosigner in it.
/// - Outputs: the result of [`verify_pq_policy_bundle`] on the parsed bundle, or
///   [`PqPolicyError::Parser`] if the transparent bundle cannot be parsed.
/// - Side effects: none.
pub fn verify_pq_policy(
    pczt: &Pczt,
    network: NetworkType,
    policy: &WalletPolicy,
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
///   `WalletPolicy::check_own_keys`, so the policy's keys of `own` are the keys that the
///   wallet's seed derives.
/// - Inputs: `global` and `bundle` are the global fields and the transparent bundle of a
///   PCZT. `network` is the network of the wallet. `policy` is the policy that the wallet
///   holds, and `own` is the wallet's cosigner in it.
/// - Outputs: on success, what each PQ input and each PQ output is, and the fee.
///
///   An entry for the wallet's cosigner is an entry of the key-origin map of a PQ input
///   whose origin is in the key tree of ZIP 48, and has the seed fingerprint, the account
///   and the key mode of `own`. A PQ input without an entry for the wallet's cosigner is
///   [`PqPolicyInput::Other`] if its coin is not the coin of an address of the policy. The
///   check reads only the commitment of the coin of such an input. A PQ input with an entry
///   for the wallet's cosigner is [`PqPolicyInput::Policy`] if:
///   - it has exactly one entry for the wallet's cosigner;
///   - the policy defines an address at the key index of that entry, and the entry's key is
///     the policy's key of `own` at that index;
///   - its coin has the commitment of that address, and it holds a body. A PQ input of
///     `bundle` holds only a body of its commitment, so that body is the threshold body
///     of the address.
///
///   Three conditions of this check add to the draft of ZIP 48 in zcash/zips#1542. The draft
///   asks for an entry with the signer's seed fingerprint. The check requires exactly one
///   entry for the wallet's cosigner, and it compares the account and the key mode of the
///   entry with those of `own`. The draft states its conditions for each input. The check
///   fails for the whole PCZT if a PQ input without an entry for the wallet's cosigner
///   spends the coin of an address of the policy. All three can only make the check fail.
///
///   The party that builds a PCZT chooses the key origins that each signer receives. Without
///   the third condition, that party could remove the entry for the wallet's cosigner from
///   an input that spends a coin of the policy. The signer would then report that coin as
///   the coin of another wallet, and a caller would show its user a smaller amount than the
///   policy spends.
///
///   A PQ output is [`PqPolicyOutput::Change`] only if its commitment is that of a coin of
///   the policy that a PQ input spends. Every other PQ output is
///   [`PqPolicyOutput::Payment`].
///
///   The errors are:
///   - [`PqPolicyError::WrongPolicyNetwork`] if the policy belongs to another network;
///   - [`PqPolicyError::WrongCoinType`] if the coin type of the PCZT is not that of
///     `network`;
///   - [`PqPolicyError::NotACosigner`] if `own` is not a cosigner of `policy`;
///   - [`PqPolicyError::MissingOwnOrigin`] if a PQ input without an entry for the wallet's
///     cosigner spends the coin of an address of the policy;
///   - [`PqPolicyError::AmbiguousOwnOrigin`] if a PQ input has more than one entry for the
///     wallet's cosigner;
///   - [`PqPolicyError::IndexNotDefined`] if the policy defines no address at the key index
///     of an entry for the wallet's cosigner;
///   - [`PqPolicyError::OwnKeyMismatch`] if the key of an entry for the wallet's cosigner is
///     not the policy's key;
///   - [`PqPolicyError::CoinNotPolicyAddress`] if the coin of an input with an entry for the
///     wallet's cosigner is not the address at the entry's key index;
///   - [`PqPolicyError::MissingBody`] if such an input has no body;
///   - [`PqPolicyError::NoPolicyInputs`] if no PQ input spends a coin of the policy.
/// - Side effects: none.
///
/// The check reads no legacy transparent input, and no input or output of the other pools.
/// It computes the commitment of each address of the policy only if a PQ input has no entry
/// for the wallet's cosigner.
pub fn verify_pq_policy_bundle(
    global: &Global,
    bundle: &Bundle<Zatoshis>,
    network: NetworkType,
    policy: &WalletPolicy,
    own: &CosignerId,
) -> Result<PqPolicyVerification, PqPolicyError> {
    if *global.coin_type() != network.coin_type() {
        return Err(PqPolicyError::WrongCoinType {
            global: *global.coin_type(),
            network: network.coin_type(),
        });
    }
    if network.coin_type() != policy.network().coin_type() {
        return Err(PqPolicyError::WrongPolicyNetwork);
    }
    let own_cosigner = policy.cosigner(own).ok_or(PqPolicyError::NotACosigner)?;
    let checked = bundle
        .pq_inputs()
        .iter()
        .enumerate()
        .map(|(input, pq_input)| verify_input(input, pq_input, network, policy, own_cosigner))
        .collect::<Result<Vec<_>, _>>()?;
    check_inputs_without_own_entry(bundle.pq_inputs(), &checked, policy)?;
    let spent_commitments = checked
        .iter()
        .flatten()
        .map(|(spend, commitment)| (spend.index, *commitment))
        .collect::<Vec<_>>();
    if spent_commitments.is_empty() {
        return Err(PqPolicyError::NoPolicyInputs);
    }
    // A parsed bundle holds only PQ coins and outputs of format 0 and the Bonsai scheme, so
    // an output has the format, the scheme and the commitment of a spent coin if it has its
    // commitment.
    let pq_outputs = bundle
        .pq_outputs()
        .iter()
        .map(|output| {
            let spent = spent_commitments
                .iter()
                .find(|(_, commitment)| output.commitment() == commitment);
            match spent {
                Some((index, _)) => PqPolicyOutput::Change(*index),
                None => PqPolicyOutput::Payment,
            }
        })
        .collect();
    let inputs = checked
        .into_iter()
        .map(|checked| match checked {
            Some((spend, _)) => PqPolicyInput::Policy(spend),
            None => PqPolicyInput::Other,
        })
        .collect();
    Ok(PqPolicyVerification {
        inputs,
        pq_outputs,
        fee: global.fee(),
    })
}

/// Checks one PQ input against `policy`, for the wallet's cosigner `own_cosigner`.
///
/// - Preconditions: `own_cosigner` is a cosigner of `policy`.
/// - Inputs: `input` is the position of `pq_input` in the PQ inputs. `network` is the
///   network of the wallet.
/// - Outputs: `None` if the input has no entry for the wallet's cosigner. Otherwise the
///   spend of the input and the commitment of its coin, or one of the input errors of
///   [`verify_pq_policy_bundle`].
/// - Side effects: none.
fn verify_input(
    input: usize,
    pq_input: &PqInput<Zatoshis>,
    network: NetworkType,
    policy: &WalletPolicy,
    own_cosigner: &Cosigner,
) -> Result<Option<(PolicySpend, Commitment)>, PqPolicyError> {
    let own = own_cosigner.id();
    let own_entries = pq_input
        .key_origins()
        .iter()
        .filter_map(|(key, origin)| {
            zip273::KeyOrigin::from_pczt_origin(origin, own.seed_fingerprint(), network)
                .filter(|origin| {
                    origin.tree() == KeyTree::Zip48Threshold
                        && origin.account() == own.account()
                        && origin.mode() == own.mode()
                })
                .map(|origin| (PublicKey::from_array(*key), origin))
        })
        .collect::<Vec<_>>();
    let (key, origin) = match own_entries.as_slice() {
        [entry] => *entry,
        [] => return Ok(None),
        _ => return Err(PqPolicyError::AmbiguousOwnOrigin { input }),
    };
    let index = origin.index();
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
    if pq_input.body().is_none() {
        return Err(PqPolicyError::MissingBody { input });
    }
    let spend = PolicySpend {
        index,
        own_key: key,
        own_origin: origin,
    };
    Ok(Some((spend, commitment)))
}

/// Checks that no PQ input without an entry for the wallet's cosigner spends the coin of an
/// address of `policy`.
///
/// - Preconditions: `checked` holds the result of [`verify_input`] for each input of
///   `pq_inputs`, in the same order.
/// - Inputs: `pq_inputs` are the PQ inputs of the bundle.
/// - Outputs: `Ok(())`, or [`PqPolicyError::MissingOwnOrigin`] for one input without an
///   entry for the wallet's cosigner whose coin has the commitment of an address of
///   `policy`.
/// - Side effects: none.
fn check_inputs_without_own_entry(
    pq_inputs: &[PqInput<Zatoshis>],
    checked: &[Option<(PolicySpend, Commitment)>],
    policy: &WalletPolicy,
) -> Result<(), PqPolicyError> {
    let without_own_entry = pq_inputs
        .iter()
        .zip(checked)
        .enumerate()
        .filter(|(_, (_, checked))| checked.is_none())
        .map(|(input, (pq_input, _))| (input, *pq_input.commitment()))
        .collect::<Vec<_>>();
    if without_own_entry.is_empty() {
        return Ok(());
    }
    let missing = policy
        .address_indices()
        .filter_map(|index| Some((index, policy.commitment(index)?)))
        .find_map(|(index, address)| {
            without_own_entry
                .iter()
                .find(|(_, commitment)| *commitment == address)
                .map(|(input, _)| (*input, index))
        });
    match missing {
        Some((input, index)) => Err(PqPolicyError::MissingOwnOrigin { input, index }),
        None => Ok(()),
    }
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
    /// The policy and the wallet use different ZIP 48 networks.
    WrongPolicyNetwork,
    /// The wallet's cosigner is not a cosigner of the policy.
    NotACosigner,
    /// No PQ input of the bundle spends a coin of the policy.
    NoPolicyInputs,
    /// The input spends the coin of an address of the policy, and its key-origin map has no
    /// entry for the wallet's cosigner.
    MissingOwnOrigin {
        /// The position of the input.
        input: usize,
        /// The key index of the address.
        index: PqKeyIndex,
    },
    /// The key-origin map of the input has more than one entry for the wallet's cosigner.
    AmbiguousOwnOrigin {
        /// The position of the input.
        input: usize,
    },
    /// The policy defines no address at the key index of the input's entry for the wallet's
    /// cosigner.
    IndexNotDefined {
        /// The position of the input.
        input: usize,
        /// The key index of the entry.
        index: PqKeyIndex,
    },
    /// The key of the input's entry for the wallet's cosigner is not the policy's key of the
    /// wallet's cosigner at the entry's key index.
    OwnKeyMismatch {
        /// The position of the input.
        input: usize,
    },
    /// The coin of the input is not the address of the policy at the key index of the
    /// input's entry for the wallet's cosigner.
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
}

impl fmt::Display for PqPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parser(e) => write!(f, "the transparent bundle cannot be parsed: {e:?}"),
            Self::WrongCoinType { global, network } => write!(
                f,
                "the PCZT has coin type {global}, but the wallet's network has coin type {network}"
            ),
            Self::WrongPolicyNetwork => f.write_str("the policy belongs to another network"),
            Self::NotACosigner => f.write_str("the wallet is not a cosigner of the policy"),
            Self::NoPolicyInputs => {
                f.write_str("no post-quantum input of the PCZT spends a coin of the policy")
            }
            Self::MissingOwnOrigin { input, index } => write!(
                f,
                "post-quantum input {input} spends the address of the policy at key index {}, and has no key origin of the wallet's cosigner",
                index.to_u32()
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
        }
    }
}

impl core::error::Error for PqPolicyError {}

#[cfg(all(test, feature = "internal-tests"))]
mod tests {
    use alloc::{collections::BTreeMap, vec::Vec};

    use blake2b_simd::Params;
    use proptest::{collection, prelude::*, sample};
    use transparent::bundle::pq::{PqKeyIndex, Scheme, bonsai::PublicKey};
    use zcash_keys::keys::zip273::{
        self,
        zip48::{
            CosignerId, MAX_COSIGNERS, MIN_COSIGNERS, WalletPolicy,
            testing::{
                KeyLists, MAX_GENERATED_KEYS, arb_cosigner_id, arb_key_lists, arb_wallet_policy,
                key_batch,
            },
        },
    };
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId, NetworkConstants, NetworkType},
        value::testing::arb_zatoshis,
    };

    use super::{
        ParseError, PolicySpend, PqPolicyError, PqPolicyInput, PqPolicyOutput, verify_pq_policy,
    };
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
        let origin = zip273::KeyOrigin::zip48_threshold(
            NETWORK,
            id.account(),
            index,
            Scheme::BONSAI,
            id.mode(),
        );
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
    fn input(policy: &WalletPolicy, position: usize, index: PqKeyIndex) -> PqInput {
        let body = policy.threshold_body(index).unwrap().to_body().0;
        let key_origins = policy
            .cosigners()
            .iter()
            .map(|cosigner| {
                let key = *cosigner.key(index).unwrap().as_bytes();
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

    /// The PQ input at position `position` that spends a single-key coin of another wallet,
    /// with the commitment `commitment` and no key-origin entry.
    fn foreign_input(position: usize, commitment: [u8; 32]) -> PqInput {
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
            commitment,
            body: None,
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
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
    fn arb_spend() -> impl Strategy<Value = (WalletPolicy, usize, Vec<PqKeyIndex>)> {
        arb_wallet_policy().prop_flat_map(|policy| {
            let cosigners = policy.cosigners().len();
            let addresses = policy.address_indices().collect::<Vec<_>>();
            (
                Just(policy),
                0..cosigners,
                collection::vec(sample::select(addresses), 1..=3),
            )
        })
    }

    fn test_policy(required: u8, lists: &KeyLists, start: usize) -> WalletPolicy {
        let ids = lists.iter().map(|(id, _)| *id).collect::<Vec<_>>();
        let batches = lists
            .iter()
            .rev()
            .map(|(id, keys)| key_batch(*id, start, keys))
            .collect::<Vec<_>>();
        WalletPolicy::new(NETWORK, required, &ids)
            .unwrap()
            .extend(&batches)
            .unwrap()
    }

    /// A policy that defines at least two addresses, and the position of the wallet's
    /// cosigner in it.
    fn arb_policy_with_two_addresses() -> impl Strategy<Value = (WalletPolicy, usize)> {
        arb_key_lists(MIN_COSIGNERS..=MAX_COSIGNERS, 2..=MAX_GENERATED_KEYS)
            .prop_flat_map(|lists| {
                let cosigners = lists.len();
                let max_required = u8::try_from(cosigners).unwrap();
                (Just(lists), 1..=max_required, 0..cosigners)
            })
            .prop_map(|(lists, required, own)| (test_policy(required, &lists, 0), own))
    }

    /// The PQ inputs that spend the addresses of `policy` at `indices`.
    fn inputs(policy: &WalletPolicy, indices: &[PqKeyIndex]) -> Vec<PqInput> {
        indices
            .iter()
            .enumerate()
            .map(|(position, index)| input(policy, position, *index))
            .collect()
    }

    /// The key of the cosigner at `own` in `policy`, at `index`.
    fn own_key(policy: &WalletPolicy, own: usize, index: PqKeyIndex) -> PublicKey {
        *policy.cosigners()[own].key(index).unwrap()
    }

    proptest! {
        #[test]
        fn a_pczt_that_spends_coins_of_the_policy_passes(
            (policy, own, indices) in arb_spend(),
            payment in any::<[u8; 32]>(),
            exp_fee in arb_zatoshis(),
        ) {
            let id = *policy.cosigners()[own].id();
            let change = *policy.commitment(indices[0]).unwrap().as_bytes();
            prop_assume!(payment != change);
            let mut pczt = pczt(
                inputs(&policy, &indices),
                vec![output(0, change), output(0, payment)],
            );
            pczt.global.fee = Some(exp_fee);
            let exp_inputs = indices
                .iter()
                .map(|index| {
                    PqPolicyInput::Policy(PolicySpend {
                        index: *index,
                        own_key: own_key(&policy, own, *index),
                        own_origin: zip273::KeyOrigin::zip48_threshold(
                            NETWORK,
                            id.account(),
                            *index,
                            Scheme::BONSAI,
                            id.mode(),
                        ),
                    })
                })
                .collect::<Vec<_>>();
            let exp_selections = indices
                .iter()
                .enumerate()
                .map(|(position, index)| (position, own_key(&policy, own, *index)))
                .collect::<Vec<_>>();

            let verification = verify_pq_policy(&pczt, NETWORK, &policy, &id).unwrap();

            prop_assert_eq!(verification.inputs(), &exp_inputs);
            prop_assert_eq!(verification.selections(), exp_selections);
            prop_assert_eq!(
                verification.pq_outputs(),
                &vec![PqPolicyOutput::Change(indices[0]), PqPolicyOutput::Payment]
            );
            prop_assert_eq!(verification.fee(), &Some(exp_fee));
        }

        #[test]
        fn a_one_of_two_policy_that_pays_change_to_its_address_passes(
            lists in arb_key_lists(MIN_COSIGNERS..=MIN_COSIGNERS, 1..=1),
            own in 0..MIN_COSIGNERS,
        ) {
            // The example of ZIP 48: a 1-of-2 body over the key of the signer and another
            // key, and an output to the address of that body.
            let policy = test_policy(1, &lists, 0);
            let id = lists[own].0;
            let address = *policy.commitment(key_index(0)).unwrap().as_bytes();
            let pczt = pczt(inputs(&policy, &[key_index(0)]), vec![output(0, address)]);

            let verification = verify_pq_policy(&pczt, NETWORK, &policy, &id).unwrap();

            prop_assert_eq!(verification.selections(), vec![(0, lists[own].1[0])]);
            prop_assert_eq!(
                verification.pq_outputs(),
                &vec![PqPolicyOutput::Change(key_index(0))]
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
        fn an_input_of_another_wallet_is_another_input(
            (policy, own, indices) in arb_spend(),
            foreign in any::<[u8; 32]>(),
        ) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            inputs.push(foreign_input(indices.len(), foreign));
            // An output to the commitment of the other wallet's coin is not change.
            let pczt = pczt(inputs, vec![output(0, foreign)]);

            let verification = verify_pq_policy(&pczt, NETWORK, &policy, &id).unwrap();

            prop_assert_eq!(verification.inputs().last(), Some(&PqPolicyInput::Other));
            prop_assert_eq!(verification.selections().len(), indices.len());
            prop_assert_eq!(verification.pq_outputs(), &vec![PqPolicyOutput::Payment]);
        }

        #[test]
        fn policy_identifier_matches_zip374_serialization(policy in arb_wallet_policy()) {
            // Encode real PCZT origins with Postcard independently of zcash_keys.
            let origins = policy.cosigners().iter()
                .map(|cosigner| wire_origin(cosigner.id(), PqKeyIndex::ZERO))
                .collect::<Vec<_>>();
            let testnet = 1u8;
            let format = 0u8;
            let fields = (testnet, format, Scheme::BONSAI.to_byte(), policy.required(), origins);
            let encoded = postcard::to_allocvec(&fields).unwrap();
            let exp_id = Params::new()
                .hash_length(32)
                .personal(b"ZcashZIP48PolID1")
                .hash(&encoded);
            let id = policy.identifier();

            prop_assert_eq!(id.as_bytes(), exp_id.as_bytes());
        }

        #[test]
        fn a_missing_own_origin_is_detected_after_a_gap(
            lists in arb_key_lists(MIN_COSIGNERS..=MAX_COSIGNERS, 1..=1),
            child in 1..=PqKeyIndex::MAX.to_u32(),
        ) {
            let id = lists[0].0;
            let index = key_index(child);
            let start = usize::try_from(child).unwrap();
            let policy = test_policy(1, &lists, start);
            let mut inputs = inputs(&policy, &[index]);
            inputs[0].key_origins.remove(own_key(&policy, 0, index).as_bytes());
            let tx = pczt(inputs, vec![]);
            let result = verify_pq_policy(&tx, NETWORK, &policy, &id);
            prop_assert!(matches!(result, Err(PqPolicyError::MissingOwnOrigin {
                input: 0, index: missing
            }) if missing == index), "unexpected result: {:?}", result);
        }

        #[test]
        fn policy_network_must_match_the_wallet(
            (policy, own, indices) in arb_spend(),
        ) {
            let ids = policy.cosigners().iter().map(|c| *c.id()).collect::<Vec<_>>();
            let other = WalletPolicy::new(NetworkType::Main, policy.required(), &ids).unwrap();
            let tx = pczt(inputs(&policy, &indices), vec![]);
            prop_assert!(matches!(verify_pq_policy(&tx, NETWORK, &other, &ids[own]),
                Err(PqPolicyError::WrongPolicyNetwork)));
            prop_assert!(verify_pq_policy(&tx, NetworkType::Regtest, &policy, &ids[own]).is_ok());
        }

        #[test]
        fn a_coin_of_the_policy_without_an_own_origin_fails(
            (policy, own, indices) in arb_spend(),
            stripped in any::<sample::Index>(),
        ) {
            let id = *policy.cosigners()[own].id();
            let stripped = stripped.index(indices.len());
            let mut inputs = inputs(&policy, &indices);
            // One input loses the entry of the wallet's cosigner, and keeps the entries of
            // the other cosigners. The other inputs keep every entry.
            let key = *own_key(&policy, own, indices[stripped]).as_bytes();
            inputs[stripped].key_origins.remove(&key);

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            prop_assert!(
                matches!(
                    result,
                    Err(PqPolicyError::MissingOwnOrigin { input, index })
                        if input == stripped && index == indices[stripped]
                ),
                "unexpected result: {:?}",
                result
            );
        }

        #[test]
        fn an_input_with_two_own_origins_fails(
            (policy, own, indices) in arb_spend(),
            extra_index in 0..1_000u32,
        ) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            // The entry of another cosigner's key, which the body pushes, names an origin of
            // the wallet's cosigner.
            let other = (own + 1) % policy.cosigners().len();
            let other_key = *own_key(&policy, other, indices[0]).as_bytes();
            inputs[0].key_origins.insert(other_key, wire_origin(&id, key_index(extra_index)));

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            prop_assert!(
                matches!(result, Err(PqPolicyError::AmbiguousOwnOrigin { input: 0 })),
                "unexpected result: {:?}",
                result
            );
        }

        #[test]
        fn an_own_origin_past_the_last_address_fails((policy, own, indices) in arb_spend()) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            let key = *own_key(&policy, own, indices[0]).as_bytes();
            let past = key_index(policy.address_indices().last().unwrap().to_u32() + 1);
            inputs[0].key_origins.insert(key, wire_origin(&id, past));

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            prop_assert!(
                matches!(
                    result,
                    Err(PqPolicyError::IndexNotDefined { input: 0, index }) if index == past
                ),
                "unexpected result: {:?}",
                result
            );
        }

        #[test]
        fn an_own_origin_on_the_key_of_another_cosigner_fails(
            (policy, own, indices) in arb_spend(),
        ) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            // The wallet's own origin moves to the entry of another cosigner's key, which the
            // body pushes, so the PCZT stays valid.
            let key = *own_key(&policy, own, indices[0]).as_bytes();
            let origin = inputs[0].key_origins.remove(&key).unwrap();
            let other = (own + 1) % policy.cosigners().len();
            let other_key = *own_key(&policy, other, indices[0]).as_bytes();
            inputs[0].key_origins.insert(other_key, origin);

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            prop_assert!(
                matches!(result, Err(PqPolicyError::OwnKeyMismatch { input: 0 })),
                "unexpected result: {:?}",
                result
            );
        }

        #[test]
        fn a_coin_of_another_address_than_the_own_origin_fails(
            (policy, own) in arb_policy_with_two_addresses(),
        ) {
            let id = *policy.cosigners()[own].id();
            let (spent, other) = (key_index(0), key_index(1));
            let mut inputs = inputs(&policy, &[spent]);
            // The entry for the wallet's cosigner names the key and the origin of `other`, but
            // the coin and the body are those of `spent`.
            let key = *own_key(&policy, own, spent).as_bytes();
            inputs[0].key_origins.remove(&key);
            inputs[0]
                .key_origins
                .insert(*own_key(&policy, own, other).as_bytes(), wire_origin(&id, other));

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            prop_assert!(
                matches!(
                    result,
                    Err(PqPolicyError::CoinNotPolicyAddress { input: 0, index }) if index == other
                ),
                "unexpected result: {:?}",
                result
            );
        }

        #[test]
        fn an_input_without_a_body_fails((policy, own, indices) in arb_spend()) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            inputs[0].body = None;

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            prop_assert!(
                matches!(result, Err(PqPolicyError::MissingBody { input: 0 })),
                "unexpected result: {:?}",
                result
            );
        }

        #[test]
        fn an_input_with_a_body_of_another_commitment_fails_to_parse(
            (policy, own, indices) in arb_spend(),
            extra in any::<u8>(),
        ) {
            let id = *policy.cosigners()[own].id();
            let mut inputs = inputs(&policy, &indices);
            // The body still pushes the policy's keys, but has a trailing byte.
            inputs[0].body.as_mut().unwrap().push(extra);

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            prop_assert!(
                matches!(result, Err(PqPolicyError::Parser(ParseError::WrongPqBody))),
                "unexpected result: {:?}",
                result
            );
        }

        #[test]
        fn a_wallet_that_is_no_cosigner_fails(
            (policy, _, indices) in arb_spend(),
            stranger in arb_cosigner_id(),
        ) {
            prop_assume!(policy.cosigners().iter().all(|cosigner| *cosigner.id() != stranger));
            let pczt = pczt(inputs(&policy, &indices), vec![]);

            let result = verify_pq_policy(&pczt, NETWORK, &policy, &stranger);

            prop_assert!(
                matches!(result, Err(PqPolicyError::NotACosigner)),
                "unexpected result: {:?}",
                result
            );
        }

        #[test]
        fn a_pczt_of_another_network_fails((policy, own, indices) in arb_spend()) {
            let id = *policy.cosigners()[own].id();
            let mut pczt = pczt(inputs(&policy, &indices), vec![]);
            pczt.global.coin_type = NetworkType::Main.coin_type();

            let result = verify_pq_policy(&pczt, NETWORK, &policy, &id);

            prop_assert!(
                matches!(
                    result,
                    Err(PqPolicyError::WrongCoinType { global, network })
                        if global == NetworkType::Main.coin_type()
                            && network == NETWORK.coin_type()
                ),
                "unexpected result: {:?}",
                result
            );
        }

        #[test]
        fn a_pczt_without_inputs_of_the_policy_fails(
            (policy, own, _) in arb_spend(),
            foreign in collection::vec(any::<[u8; 32]>(), 0..=2),
        ) {
            let id = *policy.cosigners()[own].id();
            let inputs = foreign
                .iter()
                .enumerate()
                .map(|(position, commitment)| foreign_input(position, *commitment))
                .collect();

            let result = verify_pq_policy(&pczt(inputs, vec![]), NETWORK, &policy, &id);

            prop_assert!(
                matches!(result, Err(PqPolicyError::NoPolicyInputs)),
                "unexpected result: {:?}",
                result
            );
        }
    }
}
