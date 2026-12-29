use std::collections::HashMap;

use sapling::note_encryption::{PreparedIncomingViewingKey, SaplingDomain};
use zcash_keys::keys::{OutgoingViewingKey, UnifiedFullViewingKey};
use zcash_note_encryption::{try_note_decryption, try_output_recovery_with_ovk};
use zcash_primitives::{
    transaction::Transaction, transaction::components::sapling::zip212_enforcement,
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight, NetworkUpgrade},
    memo::MemoBytes,
    value::Zatoshis,
};
use zip32::Scope;

use crate::data_api::DecryptedTransaction;

#[cfg(feature = "orchard")]
use orchard::note_encryption::{
    DomainVersion, IronwoodVersion, NoteEncryptionDomain, OrchardVersion,
};

/// A viewing-key operation that [`decrypt_transaction`] can attempt.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DecryptionOperation {
    /// Decrypt with the external incoming viewing key ([`TransferType::Incoming`]).
    ExternalIvk,
    /// Decrypt with the internal incoming viewing key ([`TransferType::AccountInternal`]).
    InternalIvk,
    /// Recover with any candidate outgoing viewing key, including internal keys
    /// and keys from other pools ([`TransferType::Outgoing`]).
    OutgoingRecovery,
}

impl DecryptionOperation {
    /// All operations, in the order in which [`decrypt_transaction`] attempts them.
    pub const ALL: &'static [Self] =
        &[Self::ExternalIvk, Self::InternalIvk, Self::OutgoingRecovery];
}

/// An enumeration of the possible relationships a TXO can have to the wallet.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TransferType {
    /// The output was received on one of the wallet's external addresses via decryption using the
    /// associated incoming viewing key, or at one of the wallet's transparent addresses.
    Incoming,
    /// The output is internal to a single wallet account, e.g. change: the recipient and the
    /// funder are the same wallet account. For shielded outputs, this corresponds to decryption
    /// using the account's internal incoming viewing key.
    AccountInternal,
    /// The output is internal to the wallet but spans accounts: a wallet account funded the
    /// transaction and a different wallet account received the output. Only produced for
    /// transparent outputs; shielded cross-account transfers are observed as separate `Outgoing`
    /// (from the funder) and `Incoming` (to the recipient) outputs.
    WalletInternal,
    /// The output was decrypted using one of the wallet's outgoing viewing keys, or was created
    /// in a transaction constructed by this wallet.
    Outgoing,
}

/// A decrypted shielded output.
pub struct DecryptedOutput<Note, AccountId> {
    index: usize,
    note: Note,
    value_pool: ShieldedPool,
    account: AccountId,
    memo: MemoBytes,
    transfer_type: TransferType,
}

impl<Note, AccountId> DecryptedOutput<Note, AccountId> {
    pub fn new(
        index: usize,
        note: Note,
        value_pool: ShieldedPool,
        account: AccountId,
        memo: MemoBytes,
        transfer_type: TransferType,
    ) -> Self {
        Self {
            index,
            note,
            value_pool,
            account,
            memo,
            transfer_type,
        }
    }

    /// The index of the output within the shielded outputs of the Sapling bundle or the actions of
    /// the Orchard bundle, depending upon the type of [`Self::note`].
    pub fn index(&self) -> usize {
        self.index
    }

    /// The note within the output.
    pub fn note(&self) -> &Note {
        &self.note
    }
    /// Returns the value pool to which the note contributes its value.
    pub fn value_pool(&self) -> ShieldedPool {
        self.value_pool
    }
    /// The account that decrypted the note.
    pub fn account(&self) -> &AccountId {
        &self.account
    }

    /// The memo bytes included with the note.
    pub fn memo(&self) -> &MemoBytes {
        &self.memo
    }

    /// Returns a [`TransferType`] value that is determined based upon what type of key was used to
    /// decrypt the transaction.
    pub fn transfer_type(&self) -> TransferType {
        self.transfer_type
    }
}

impl<A> DecryptedOutput<sapling::Note, A> {
    pub fn note_value(&self) -> Zatoshis {
        Zatoshis::from_u64(self.note.value().inner())
            .expect("Sapling note value is expected to have been validated by consensus.")
    }
}

#[cfg(feature = "orchard")]
impl<A> DecryptedOutput<orchard::note::Note, A> {
    pub fn note_value(&self) -> Zatoshis {
        Zatoshis::from_u64(self.note.value().inner())
            .expect("Orchard note value is expected to have been validated by consensus.")
    }
}

/// Returns every outgoing viewing key that a [ZIP 316]-compliant sender may have used to encrypt
/// the outgoing ciphertexts of a transaction funded from the account that `ufvk` belongs to.
///
/// A sender selects one `(external, internal)` OVK pair for the entire transaction, taken from the
/// protocol that the spent funds came from, and uses that pair for every shielded output of the
/// transaction irrespective of the pool each output lands in; an OVK is pool-agnostic input to the
/// outgoing-ciphertext KDF. The pool that funded a transaction cannot be determined from the
/// transaction alone, so recovery must try each key the account is able to produce: Orchard
/// external and internal, Sapling external and internal, and the transparent-derived pair.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316#usage-of-outgoing-viewing-keys
fn candidate_ovks(ufvk: &UnifiedFullViewingKey) -> Vec<OutgoingViewingKey> {
    // Candidates are ordered by the ZIP 316 preference order of the item that produced them, with
    // the external scope before the internal scope, so that the most likely candidate is tried
    // first; correctness does not depend upon the order.
    let mut ovks = Vec::with_capacity(6);

    #[cfg(feature = "orchard")]
    if let Some(fvk) = ufvk.orchard() {
        ovks.push(fvk.to_ovk(Scope::External).into());
        ovks.push(fvk.to_ovk(Scope::Internal).into());
    }

    if let Some(dfvk) = ufvk.sapling() {
        ovks.push(dfvk.to_ovk(Scope::External).into());
        ovks.push(dfvk.to_ovk(Scope::Internal).into());
    }

    #[cfg(feature = "transparent-inputs")]
    if let Some(pubkey) = ufvk.p2pkh() {
        let shielding_ovks = pubkey.ovks_for_shielding();
        ovks.push(shielding_ovks.external().as_bytes().into());
        ovks.push(shielding_ovks.internal().as_bytes().into());
    }

    ovks
}

#[derive(Clone, Copy)]
struct SelectedOperations {
    external: bool,
    internal: bool,
    outgoing: bool,
}

impl SelectedOperations {
    fn new(operations: &[DecryptionOperation]) -> Self {
        Self {
            external: operations.contains(&DecryptionOperation::ExternalIvk),
            internal: operations.contains(&DecryptionOperation::InternalIvk),
            outgoing: operations.contains(&DecryptionOperation::OutgoingRecovery),
        }
    }

    // Prepare keys once per account and bundle. A missing receiving key does not
    // rule out funding the payment from a different pool.
    fn prepare<Ivk, Ovk: From<OutgoingViewingKey>>(
        self,
        ufvk: &UnifiedFullViewingKey,
        mut prepare_ivk: impl FnMut(Scope) -> Option<Ivk>,
    ) -> DecryptionKeys<Ivk, Ovk> {
        let external = self
            .external
            .then(|| prepare_ivk(Scope::External))
            .flatten();
        let internal = self
            .internal
            .then(|| prepare_ivk(Scope::Internal))
            .flatten();
        let outgoing = if self.outgoing {
            candidate_ovks(ufvk).into_iter().map(Ovk::from).collect()
        } else {
            vec![]
        };
        DecryptionKeys {
            external,
            internal,
            outgoing,
        }
    }
}

struct DecryptionKeys<Ivk, Ovk> {
    external: Option<Ivk>,
    internal: Option<Ivk>,
    outgoing: Vec<Ovk>,
}

impl<Ivk, Ovk> DecryptionKeys<Ivk, Ovk> {
    // Classify by the first successful operation. Recovery can also succeed for
    // a payment to this account when the matching incoming trial was skipped.
    fn try_decrypt<T>(
        &self,
        mut decrypt: impl FnMut(&Ivk) -> Option<T>,
        recover: impl FnMut(&Ovk) -> Option<T>,
    ) -> Option<(T, TransferType)> {
        self.external
            .as_ref()
            .and_then(&mut decrypt)
            .map(|note| (note, TransferType::Incoming))
            .or_else(|| {
                self.internal
                    .as_ref()
                    .and_then(decrypt)
                    .map(|note| (note, TransferType::AccountInternal))
            })
            .or_else(|| {
                self.outgoing
                    .iter()
                    .find_map(recover)
                    .map(|note| (note, TransferType::Outgoing))
            })
    }
}

/// Decrypts shielded outputs using the selected viewing-key operations.
///
/// For each account and output, the first successful enabled operation determines
/// the [`TransferType`]. External incoming decryption precedes internal incoming
/// decryption, followed by outgoing recovery. Different accounts can match the
/// same output independently.
///
/// Selecting only [`DecryptionOperation::OutgoingRecovery`] can report a self-payment
/// as [`TransferType::Outgoing`] even when full decryption would report it as
/// [`TransferType::Incoming`]. Partial results cannot establish that the wallet
/// received nothing. Use [`DecryptionOperation::ALL`] for wallet storage and
/// [ZIP 318] classification.
///
/// [ZIP 318]: https://zips.z.cash/zip-0318
///
/// # Parameters
/// - `params`: The network parameters corresponding to the network the transaction
///   was created for.
/// - `mined_height`: The height at which the transaction was mined, or `None` for
///   unmined transactions.
/// - `chain_tip_height`: The current chain tip height, if known. This parameter
///   will be unused if `mined_height.is_some()`.
/// - `tx`: The transaction to decrypt.
/// - `ufvks`: The [`UnifiedFullViewingKey`]s to use in trial decryption, keyed
///   by the identifiers for the wallet accounts they correspond to.
/// - `operations`: Operations to attempt. Order and repetitions have no effect.
///   An empty slice skips all decryption and returns no outputs.
pub fn decrypt_transaction<'a, P: consensus::Parameters, AccountId: Copy>(
    params: &P,
    mined_height: Option<BlockHeight>,
    chain_tip_height: Option<BlockHeight>,
    tx: &'a Transaction,
    ufvks: &HashMap<AccountId, UnifiedFullViewingKey>,
    operations: &[DecryptionOperation],
) -> DecryptedTransaction<'a, Transaction, AccountId> {
    if operations.is_empty() {
        return DecryptedTransaction::new(
            mined_height,
            tx,
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
        );
    }
    let selected = SelectedOperations::new(operations);
    let zip212_enforcement = zip212_enforcement(
        params,
        // Height is block height for mined transactions, and the "mempool height" (chain height + 1)
        // for mempool transactions. We fall back to Sapling activation if we have no other
        // information.
        mined_height.unwrap_or_else(|| {
            chain_tip_height
                .map(|max_height| max_height + 1) // "mempool height"
                .or_else(|| params.activation_height(NetworkUpgrade::Sapling))
                // Fall back to the genesis block in regtest mode.
                .unwrap_or_else(|| BlockHeight::from(0))
        }),
    );
    let sapling_bundle = tx.sapling_bundle();
    let sapling_outputs =
        sapling_bundle
            .iter()
            .flat_map(|bundle| {
                ufvks.iter().flat_map(|(account, ufvk)| {
                    let account = *account;
                    let sapling_domain = SaplingDomain::new(zip212_enforcement);
                    let keys = selected.prepare(ufvk, |scope| {
                        ufvk.sapling()
                            .map(|dfvk| PreparedIncomingViewingKey::new(&dfvk.to_ivk(scope)))
                    });

                    bundle.shielded_outputs().iter().enumerate().filter_map(
                        move |(index, output)| {
                            keys.try_decrypt(
                                |ivk| try_note_decryption(&sapling_domain, ivk, output),
                                |ovk| {
                                    try_output_recovery_with_ovk(
                                        &sapling_domain,
                                        ovk,
                                        output,
                                        output.cv(),
                                        output.out_ciphertext(),
                                    )
                                },
                            )
                            .map(|((note, _, memo), transfer_type)| {
                                DecryptedOutput::new(
                                    index,
                                    note,
                                    ShieldedPool::Sapling,
                                    account,
                                    MemoBytes::from_bytes(&memo).expect("correct length"),
                                    transfer_type,
                                )
                            })
                        },
                    )
                })
            })
            .collect();

    // Trial-decrypt an Orchard-family (Orchard or Ironwood) bundle. The two bundle kinds are
    // protocol-equivalent for trial decryption: both are Orchard-shaped and use the account's
    // Orchard viewing keys. They differ only in the note plaintext version their domain accepts
    // (selected by `V`: version 2 for [`OrchardVersion`], version 3 for [`IronwoodVersion`]) and
    // in the value pool their notes belong to. Decrypting a bundle under the other kind's domain
    // would silently detect nothing.
    #[cfg(feature = "orchard")]
    fn decrypt_orchard_protocol_bundle<V: DomainVersion, AccountId: Copy>(
        ufvks: &HashMap<AccountId, UnifiedFullViewingKey>,
        bundle: &orchard::bundle::Bundle<
            orchard::bundle::Authorized,
            zcash_protocol::value::ZatBalance,
        >,
        pool: orchard::ValuePool,
        selected: SelectedOperations,
    ) -> impl Iterator<Item = DecryptedOutput<(orchard::Note, orchard::ValuePool), AccountId>> {
        let shielded_pool = crate::wallet::shielded_pool_for_value_pool(pool);
        ufvks.iter().flat_map(move |(account, ufvk)| {
            let account = *account;
            let keys = selected.prepare(ufvk, |scope| {
                ufvk.orchard()
                    .map(|fvk| orchard::keys::PreparedIncomingViewingKey::new(&fvk.to_ivk(scope)))
            });

            bundle
                .actions()
                .iter()
                .enumerate()
                .filter_map(move |(index, action)| {
                    let domain = NoteEncryptionDomain::<V>::for_action(action);
                    keys.try_decrypt(
                        |ivk| try_note_decryption(&domain, ivk, action),
                        |ovk| {
                            try_output_recovery_with_ovk(
                                &domain,
                                ovk,
                                action,
                                action.cv_net(),
                                &action.encrypted_note().out_ciphertext,
                            )
                        },
                    )
                    .map(|((note, _, memo), transfer_type)| {
                        DecryptedOutput::new(
                            index,
                            (note, pool),
                            shielded_pool,
                            account,
                            MemoBytes::from_bytes(&memo).expect("correct length"),
                            transfer_type,
                        )
                    })
                })
        })
    }

    #[cfg(feature = "orchard")]
    let orchard_outputs = tx
        .orchard_bundle()
        .iter()
        .flat_map(|bundle| {
            decrypt_orchard_protocol_bundle::<OrchardVersion, _>(
                ufvks,
                bundle,
                orchard::ValuePool::Orchard,
                selected,
            )
        })
        .collect();

    #[cfg(feature = "orchard")]
    let ironwood_outputs = tx
        .ironwood_bundle()
        .iter()
        .flat_map(|bundle| {
            decrypt_orchard_protocol_bundle::<IronwoodVersion, _>(
                ufvks,
                bundle,
                orchard::ValuePool::Ironwood,
                selected,
            )
        })
        .collect();

    DecryptedTransaction::new(
        mined_height,
        tx,
        sapling_outputs,
        #[cfg(feature = "orchard")]
        orchard_outputs,
        #[cfg(feature = "orchard")]
        ironwood_outputs,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use proptest::prelude::*;
    use rand_chacha::ChaChaRng;
    use rand_core::{CryptoRng, SeedableRng};
    use sapling::{
        Note as SaplingNote, PaymentAddress,
        bundle::{
            Authorized as SaplingAuthorized, Bundle as SaplingBundle, GrothProofBytes,
            OutputDescription,
        },
        keys::OutgoingViewingKey as SaplingOvk,
        note_encryption::sapling_note_encryption,
        util::generate_random_rseed,
        value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
    };
    use zcash_keys::keys::{
        OutgoingViewingKey, UnifiedFullViewingKey, testing::arb_unified_spending_key,
    };
    use zcash_note_encryption::Domain;
    use zcash_primitives::transaction::{
        Authorized, Transaction, TransactionData, TxVersion,
        components::sapling::zip212_enforcement,
    };
    use zcash_protocol::{
        ShieldedPool,
        consensus::{BlockHeight, BranchId, Network, NetworkUpgrade, Parameters},
        memo::MemoBytes,
        value::{
            COIN, Zatoshis,
            testing::{arb_zatoshis, zats},
        },
    };
    use zip32::Scope;

    use super::{
        DecryptionOperation::{self, ExternalIvk as E, InternalIvk as I, OutgoingRecovery as O},
        SaplingDomain, SelectedOperations,
        TransferType::{self, AccountInternal, Incoming, Outgoing},
        decrypt_transaction,
    };
    use crate::data_api::DecryptedTransaction;

    #[cfg(feature = "orchard")]
    use {
        nonempty::NonEmpty,
        orchard::{
            Action, Address, Anchor, Bundle, Note, NoteVersion, Proof, ValuePool,
            bundle::{Authorized as OrchardAuthorized, BundleVersion},
            keys::OutgoingViewingKey as OrchardOvk,
            note::{
                ExtractedNoteCommitment, Nullifier, RandomSeed, Rho, TransmittedNoteCiphertext,
            },
            note_encryption::{
                DomainVersion, IronwoodVersion, NoteEncryptionDomain, OrchardVersion,
            },
            primitives::redpallas::{Signature, SigningKey, SpendAuth, VerificationKey},
            value::{
                NoteValue as OrchardNoteValue, ValueCommitTrapdoor as OrchardTrapdoor,
                ValueCommitment as OrchardCommitment,
            },
        },
        zcash_note_encryption::NoteEncryption,
        zcash_protocol::value::ZatBalance,
    };

    /// A height at which ZIP 212 is fully enforced on the test network, so that the note
    /// plaintexts built here and the domain `decrypt_transaction` reconstructs agree.
    const MINED_HEIGHT: u32 = 2_000_000;

    // Each generated key pair exercises every selection or funding key with
    // real ciphertexts. Bound key derivation and trial decryption costs.
    const KEY_CASES: u32 = 8;

    // These identify independent accounts in the input map.
    const A: u32 = 0;
    const B: u32 = 1;

    // Each column is an output in bundle order. Foreign, receipt, ordinary change,
    // payment to B, external self-payment, recoverable internal payment.
    const IN: Option<TransferType> = Some(Incoming);
    const CHANGE: Option<TransferType> = Some(AccountInternal);
    const OUT: Option<TransferType> = Some(Outgoing);
    // Reordered selections with duplicate operations must yield these same records.
    const EXP_EXTERNAL_AND_OUTGOING: [Option<TransferType>; 6] = [None, IN, None, OUT, IN, OUT];
    const EXP_INTERNAL_AND_OUTGOING: [Option<TransferType>; 6] =
        [None, None, CHANGE, OUT, OUT, CHANGE];
    const CASES: &[(&[DecryptionOperation], [Option<TransferType>; 6])] = &[
        (&[], [None, None, None, None, None, None]),
        (&[E], [None, IN, None, None, IN, None]),
        (&[I], [None, None, CHANGE, None, None, CHANGE]),
        (&[O], [None, None, None, OUT, OUT, OUT]),
        (&[E, I], [None, IN, CHANGE, None, IN, CHANGE]),
        (&[E, O], EXP_EXTERNAL_AND_OUTGOING),
        (&[I, O], EXP_INTERNAL_AND_OUTGOING),
        (
            DecryptionOperation::ALL,
            [None, IN, CHANGE, OUT, IN, CHANGE],
        ),
    ];

    /// Every outgoing viewing key that a ZIP 316-compliant sender may select for a transaction
    /// funded from the account that `ufvk` belongs to, labelled by the item and scope it is
    /// derived from. Derived here directly from the UFVK's items, independently of the candidate
    /// set that `decrypt_transaction` builds.
    fn zip316_sender_ovks(ufvk: &UnifiedFullViewingKey) -> Vec<(&'static str, OutgoingViewingKey)> {
        let mut ovks: Vec<(&'static str, OutgoingViewingKey)> = Vec::new();

        #[cfg(feature = "orchard")]
        {
            let fvk = ufvk.orchard().expect("UFVK has an Orchard item");
            ovks.push(("Orchard external", fvk.to_ovk(Scope::External).into()));
            ovks.push(("Orchard internal", fvk.to_ovk(Scope::Internal).into()));
        }

        let dfvk = ufvk.sapling().expect("UFVK has a Sapling item");
        ovks.push(("Sapling external", dfvk.to_ovk(Scope::External).into()));
        ovks.push(("Sapling internal", dfvk.to_ovk(Scope::Internal).into()));

        #[cfg(feature = "transparent-inputs")]
        {
            let tfvk = ufvk.p2pkh().expect("UFVK has a transparent item");
            let shielding_ovks = tfvk.ovks_for_shielding();
            // Both halves of the pair become raw bytes as soon as they are used, so pin each half
            // against the accessor that names its scope: a key bound to the wrong scope here
            // cannot pass by relabelling both ends consistently.
            assert_eq!(
                shielding_ovks.external().as_bytes(),
                tfvk.external_ovk().as_bytes()
            );
            assert_eq!(
                shielding_ovks.internal().as_bytes(),
                tfvk.internal_ovk().as_bytes()
            );
            ovks.push((
                "transparent external",
                shielding_ovks.external().as_bytes().into(),
            ));
            ovks.push((
                "transparent internal",
                shielding_ovks.internal().as_bytes().into(),
            ));
        }

        ovks
    }

    fn arb_parties() -> impl Strategy<Value = (UnifiedFullViewingKey, UnifiedFullViewingKey)> {
        let account = || {
            arb_unified_spending_key(Network::TestNetwork)
                .prop_map(|usk| usk.to_unified_full_viewing_key())
        };
        (account(), account()).prop_filter("distinct accounts", |(a, b)| {
            a.sapling().unwrap().default_address() != b.sapling().unwrap().default_address()
        })
    }

    // Keep even the six-output sum in range. Distinct amounts and their text
    // memos make it possible to detect a mix-up between outputs or pools.
    fn output_data(base: Zatoshis, index: usize) -> (Zatoshis, MemoBytes) {
        let amount = base.into_u64() % COIN + index as u64 + 1;
        let text = amount.to_string();
        (
            zats(amount),
            MemoBytes::from_bytes(text.as_bytes()).unwrap(),
        )
    }

    fn decrypt<'a>(
        tx: &'a Transaction,
        keys: &HashMap<u32, UnifiedFullViewingKey>,
        operations: &[DecryptionOperation],
        mined: Option<BlockHeight>,
        tip: Option<BlockHeight>,
    ) -> DecryptedTransaction<'a, Transaction, u32> {
        let result = decrypt_transaction(&Network::TestNetwork, mined, tip, tx, keys, operations);
        assert!(std::ptr::eq(result.tx(), tx));
        assert_eq!(result.mined_height(), mined);
        result
    }

    // Exercise every possible stopping point, including an all-miss pass.
    // A result-only check would also pass if disabled operations ran eagerly.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(KEY_CASES))]

        #[test]
        fn only_selected_keys_are_tried_until_success(
            usk in arb_unified_spending_key(Network::TestNetwork),
        ) {
            let wallet = usk.to_unified_full_viewing_key();
            let candidates = zip316_sender_ovks(&wallet);
            for &(ops, _) in CASES {
                let mut prepared = vec![];
                let selected = SelectedOperations::new(ops);
                let keys = selected.prepare::<_, OutgoingViewingKey>(&wallet, |scope| {
                    prepared.push(scope);
                    Some(scope)
                });
                let mut exp_scopes = vec![];
                if ops.contains(&E) { exp_scopes.push(Scope::External); }
                if ops.contains(&I) { exp_scopes.push(Scope::Internal); }
                assert_eq!(prepared, exp_scopes);
                let exp_candidates = if ops.contains(&O) { candidates.as_slice() } else { &[] };
                let attempts = exp_scopes.len() + exp_candidates.len();
                for success in 0..=attempts {
                    let mut tried = vec![];
                    let mut recovered = vec![];
                    let result = keys.try_decrypt(
                        |scope| {
                            tried.push(*scope);
                            (tried.len() == success).then_some(())
                        },
                        |ovk| {
                            recovered.push(*ovk.as_ref());
                            (exp_scopes.len() + recovered.len() == success).then_some(())
                        },
                    );
                    // Zero means all trials fail. Otherwise the indicated trial succeeds.
                    let limit = if success == 0 { attempts } else { success };
                    let exp_ivks = &exp_scopes[..limit.min(exp_scopes.len())];
                    let exp_ovks: Vec<_> = exp_candidates.iter()
                        .take(limit.saturating_sub(exp_scopes.len()))
                        .map(|(_, ovk)| *ovk.as_ref()).collect();
                    assert_eq!(tried, exp_ivks);
                    assert_eq!(recovered, exp_ovks);
                    assert_eq!(result.is_some(), success != 0);
                }
            }
        }
    }

    /// Builds a V5 Sapling bundle with real ciphertexts and dummy proofs and signature.
    fn sapling_tx_paying(
        payments: &[(PaymentAddress, Option<OutgoingViewingKey>)],
        base: Zatoshis,
        rng: &mut impl CryptoRng,
    ) -> (Transaction, Vec<(SaplingNote, MemoBytes)>) {
        let enforcement =
            zip212_enforcement(&Network::TestNetwork, BlockHeight::from_u32(MINED_HEIGHT));
        let mut exp_outputs = vec![];
        let mut outputs = vec![];
        let mut total = Zatoshis::ZERO;
        for (index, &(recipient, ovk)) in payments.iter().enumerate() {
            let (amount, memo) = output_data(base, index);
            total = (total + amount).unwrap();
            let value = NoteValue::from_raw(amount.into_u64());
            let rseed = generate_random_rseed(enforcement, rng);
            let note = SaplingNote::from_parts(recipient, value, rseed);
            let cv = ValueCommitment::derive(value, ValueCommitTrapdoor::random(&mut *rng));
            let cmu = note.cmu();
            exp_outputs.push((note.clone(), memo.clone()));
            let encryptor =
                sapling_note_encryption(ovk.map(SaplingOvk::from), note, memo.into_bytes(), rng);
            let ephemeral_key = SaplingDomain::epk_bytes(encryptor.epk());
            let enc_ciphertext = encryptor.encrypt_note_plaintext();
            let out_ciphertext = encryptor.encrypt_outgoing_plaintext(&cv, &cmu, rng);
            outputs.push(OutputDescription::from_parts(
                cv,
                cmu,
                ephemeral_key,
                enc_ciphertext.0,
                out_ciphertext,
                [0u8; core::mem::size_of::<GrothProofBytes>()],
            ));
        }
        let bundle = SaplingBundle::from_parts(
            vec![],
            outputs,
            -total,
            SaplingAuthorized {
                binding_sig: redjubjub::Signature::from([0u8; 64]),
            },
        )
        .expect("the bundle has an output");

        let tx = TransactionData::<Authorized>::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            BlockHeight::from_u32(MINED_HEIGHT),
            None,
            None,
            Some(bundle),
            None,
        )
        .unwrap()
        .freeze()
        .expect("the transaction data is well-formed");
        (tx, exp_outputs)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(KEY_CASES))]

        #[test]
        fn sapling_selection_per_account(
            (a, b) in arb_parties(),
            foreign in any::<[u8; 32]>(),
            base in arb_zatoshis(),
            seed in any::<[u8; 32]>(),
        ) {
            let dfvk = a.sapling().unwrap();
            let external = dfvk.default_address().1;
            let internal = dfvk.change_address().1;
            let other = b.sapling().unwrap();
            let recipient = other.default_address().1;
            let x = Some(OutgoingViewingKey::from(foreign));
            let ae = Some(OutgoingViewingKey::from(dfvk.to_ovk(Scope::External)));
            let ai = Some(OutgoingViewingKey::from(dfvk.to_ovk(Scope::Internal)));
            let payments = [
                (recipient, x), (external, x), (internal, None),
                (recipient, ae), (external, ae), (internal, ai),
            ];
            let mut rng = ChaChaRng::from_seed(seed);
            let (tx, notes) = sapling_tx_paying(&payments, base, &mut rng);
            let height = Some(BlockHeight::from_u32(MINED_HEIGHT));
            let mut keys = HashMap::new();
            let empty = decrypt(&tx, &keys, DecryptionOperation::ALL, height, None);
            assert!(!empty.has_decrypted_outputs());
            for (id, key) in [(A, a), (B, b)] {
                keys.insert(id, key);
                let repeated = [
                    (&[O, E, O][..], EXP_EXTERNAL_AND_OUTGOING),
                    (&[O, I, O][..], EXP_INTERNAL_AND_OUTGOING),
                ];
                for &(ops, exp) in CASES.iter().chain(&repeated) {
                    let result = decrypt(&tx, &keys, ops, height, None);
                    #[cfg(feature = "orchard")]
                    {
                        assert!(result.orchard_outputs().is_empty());
                        assert!(result.ironwood_outputs().is_empty());
                    }
                    let mut exp_records: Vec<_> = exp.iter().enumerate()
                        .filter_map(|(i, ty)| ty.map(|t| (A, i, t))).collect();
                    if id == B && ops.contains(&E) {
                        exp_records.extend([(B, 0, Incoming), (B, 3, Incoming)]);
                    }
                    assert_eq!(result.has_decrypted_outputs(), !exp_records.is_empty());
                    let mut records = vec![];
                    for output in result.sapling_outputs() {
                        let index = output.index();
                        let (exp_note, exp_memo) = &notes[index];
                        assert_eq!(output.value_pool(), ShieldedPool::Sapling);
                        assert_eq!(output.note(), exp_note);
                        assert_eq!(output.note().recipient(), payments[index].0);
                        assert_eq!(output.note_value().into_u64(), exp_note.value().inner());
                        assert_eq!(output.memo(), exp_memo);
                        records.push((*output.account(), index, output.transfer_type()));
                    }
                    records.sort_by_key(|&(account, index, _)| (account, index));
                    assert_eq!(records, exp_records, "{ops:?}");
                }
            }

            // Post-ZIP 212 plaintexts are accepted starting at Canopy. An unmined
            // transaction uses tip + 1, while a mined height overrides the tip.
            let activation = Network::TestNetwork.activation_height(NetworkUpgrade::Canopy).unwrap();
            let before = Some(activation - 1);
            let mempool = decrypt(&tx, &keys, &[E], None, before);
            let mined = decrypt(&tx, &keys, &[E], before, before);
            let unknown = decrypt(&tx, &keys, &[E], None, None);
            assert_eq!(mempool.sapling_outputs().len(), 4);
            assert!(!mined.has_decrypted_outputs());
            assert!(!unknown.has_decrypted_outputs());
        }
    }

    #[cfg(feature = "orchard")]
    fn orchard_action<V: DomainVersion>(
        recipient: Address,
        ovk: OutgoingViewingKey,
        amount: Zatoshis,
        memo: &MemoBytes,
        rng: &mut impl CryptoRng,
    ) -> (Action<Signature<SpendAuth>>, Note) {
        let mut nf_bytes = [0u8; 32];
        rng.fill_bytes(&mut nf_bytes);
        let nf_old = loop {
            let nf = Nullifier::from_bytes(&nf_bytes);
            if nf.is_some().into() {
                break nf.unwrap();
            }
            rng.fill_bytes(&mut nf_bytes);
        };
        // `Rho::from_nf_old(nf)` is `Rho(nf.inner())`, which this reproduces through the
        // public byte encodings so that the domain reconstructed from the action's revealed
        // nullifier matches the one the note was created under.
        let rho = Rho::from_bytes(&nf_old.to_bytes()).expect("a nullifier is a canonical Rho");
        let rseed = loop {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            let rseed = RandomSeed::from_bytes(bytes, &rho);
            if rseed.is_some().into() {
                break rseed.unwrap();
            }
        };

        let value = OrchardNoteValue::from_raw(amount.into_u64());
        let note = Note::from_parts(recipient, value, rho, rseed, V::NOTE_VERSION)
            .expect("the note parts are consistent");
        let cmx = ExtractedNoteCommitment::from(note.commitment());
        let cv_net = OrchardCommitment::derive(
            OrchardNoteValue::from_raw(0) - value,
            OrchardTrapdoor::from_bytes([0u8; 32]).expect("zero is a canonical scalar"),
        );

        let encryptor = NoteEncryption::<NoteEncryptionDomain<V>>::new(
            Some(OrchardOvk::from(ovk)),
            note,
            *memo.as_array(),
        );
        let encrypted_note = TransmittedNoteCiphertext {
            epk_bytes: NoteEncryptionDomain::<V>::epk_bytes(encryptor.epk()).0,
            enc_ciphertext: encryptor.encrypt_note_plaintext(),
            out_ciphertext: encryptor.encrypt_outgoing_plaintext(&cv_net, &cmx, rng),
        };

        let rk = loop {
            let mut rk_bytes = [0u8; 32];
            rng.fill_bytes(&mut rk_bytes);
            if let Ok(sk) = SigningKey::<SpendAuth>::try_from(rk_bytes) {
                break VerificationKey::<SpendAuth>::from(&sk);
            }
        };

        let action = Action::from_parts(
            nf_old,
            rk,
            cmx,
            encrypted_note,
            cv_net,
            Signature::from([0u8; 64]),
        )
        .expect("the action parts are valid");

        (action, note)
    }

    // A bundle always has one target. An optional foreign action before it
    // makes the raw action index differ from the position in the result.
    #[cfg(feature = "orchard")]
    fn orchard_bundle<V: DomainVersion>(
        version: BundleVersion,
        target: (Address, OutgoingViewingKey),
        prefix: Option<(Address, OutgoingViewingKey)>,
        base: Zatoshis,
        rng: &mut impl CryptoRng,
    ) -> (Bundle<OrchardAuthorized, ZatBalance>, Note, MemoBytes) {
        assert_eq!(version.note_version(), V::NOTE_VERSION);
        let (amount, memo) = output_data(base, usize::from(prefix.is_some()));
        let (action, note) = orchard_action::<V>(target.0, target.1, amount, &memo, rng);
        let mut actions = NonEmpty::new(action);
        let mut total = amount;
        if let Some((recipient, ovk)) = prefix {
            let (extra, memo) = output_data(base, 2);
            let (first, _) = orchard_action::<V>(recipient, ovk, extra, &memo, rng);
            actions.insert(0, first);
            total = (total + extra).unwrap();
        }
        let proof = Proof::new(vec![0u8; Proof::expected_proof_size(actions.len())]);
        let bundle = Bundle::try_from_parts(
            actions,
            version.default_flags(),
            -total,
            Anchor::empty_tree(),
            OrchardAuthorized::from_parts(proof, Signature::from([0u8; 64])),
            version,
        )
        .expect("the bundle parts are valid");
        (bundle, note, memo)
    }

    #[cfg(feature = "orchard")]
    fn orchard_tx_paying(
        recipient: Address,
        ovk: OutgoingViewingKey,
        base: Zatoshis,
        rng: &mut impl CryptoRng,
    ) -> Transaction {
        let (bundle, _, _) = orchard_bundle::<OrchardVersion>(
            BundleVersion::orchard_v2(),
            (recipient, ovk),
            None,
            base,
            rng,
        );
        TransactionData::<Authorized>::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            BlockHeight::from_u32(MINED_HEIGHT),
            None,
            None,
            None,
            Some(bundle),
        )
        .unwrap()
        .freeze()
        .expect("the transaction data is well-formed")
    }

    // In these V5 fixtures B alone can receive the payment. Check both directions
    // of the outgoing gate even when the sender has no destination-pool item.
    fn check_recovery(
        tx: &Transaction,
        sender: &UnifiedFullViewingKey,
        ovk_label: &str,
        exp_output: Option<(ShieldedPool, Zatoshis)>,
    ) {
        let keys = HashMap::from([(A, sender.clone())]);
        let height = Some(BlockHeight::from_u32(MINED_HEIGHT));
        for ops in [DecryptionOperation::ALL, &[O], &[E], &[E, I]] {
            let result = decrypt(tx, &keys, ops, height, None);
            #[cfg(feature = "orchard")]
            assert!(
                result.ironwood_outputs().is_empty(),
                "{ovk_label} OVK, {ops:?}"
            );
            let exp = exp_output.filter(|_| ops.contains(&O));
            assert_eq!(
                result.has_decrypted_outputs(),
                exp.is_some(),
                "{ovk_label} OVK, {ops:?}"
            );
            let sapling = result
                .sapling_outputs()
                .iter()
                .map(|o| (o.value_pool(), o.transfer_type(), o.note_value()));
            #[cfg(feature = "orchard")]
            let outputs = sapling.chain(result.orchard_outputs().iter().map(|o| {
                (
                    o.value_pool(),
                    o.transfer_type(),
                    zats(o.note().0.value().inner()),
                )
            }));
            #[cfg(not(feature = "orchard"))]
            let outputs = sapling;
            let actual: Vec<_> = outputs.collect();
            let exp_records: Vec<_> = exp
                .map(|(pool, value)| (pool, Outgoing, value))
                .into_iter()
                .collect();
            assert_eq!(actual, exp_records, "{ovk_label} OVK, {ops:?}");
        }
    }

    #[cfg(feature = "orchard")]
    fn sapling_only(wallet: &UnifiedFullViewingKey) -> UnifiedFullViewingKey {
        UnifiedFullViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            None,
            wallet.sapling().cloned(),
            None,
        )
        .unwrap()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(KEY_CASES))]

        #[test]
        fn sapling_output_recovered_with_every_zip316_ovk(
            (wallet, other) in arb_parties(),
            base in arb_zatoshis(), seed in any::<[u8; 32]>(),
        ) {
            let recipient = other.sapling().unwrap().default_address().1;
            let mut rng = ChaChaRng::from_seed(seed);
            let exp_output = Some((ShieldedPool::Sapling, output_data(base, 0).0));
            for (label, ovk) in zip316_sender_ovks(&wallet) {
                let (tx, _) = sapling_tx_paying(&[(recipient, Some(ovk))], base, &mut rng);
                check_recovery(&tx, &wallet, label, exp_output);
            }
            #[cfg(feature = "orchard")]
            {
                let orchard_only = UnifiedFullViewingKey::new(
                    #[cfg(feature = "transparent-inputs")]
                    None,
                    None, wallet.orchard().cloned(),
                ).unwrap();
                let ovk = wallet.orchard().unwrap().to_ovk(Scope::Internal);
                let payment = (recipient, Some(OutgoingViewingKey::from(ovk)));
                let (tx, _) = sapling_tx_paying(&[payment], base, &mut rng);
                check_recovery(&tx, &orchard_only, "Orchard internal", exp_output);
            }
        }

        #[test]
        fn sapling_output_not_recovered_with_foreign_ovk(
            (wallet, other) in arb_parties(),
            base in arb_zatoshis(), seed in any::<[u8; 32]>(),
        ) {
            let dfvk = other.sapling().unwrap();
            let recipient = dfvk.default_address().1;
            let ovk = OutgoingViewingKey::from(dfvk.to_ovk(Scope::External));
            let mut rng = ChaChaRng::from_seed(seed);
            let (tx, _) = sapling_tx_paying(&[(recipient, Some(ovk))], base, &mut rng);
            check_recovery(&tx, &wallet, "foreign Sapling external", None);
        }
    }

    #[cfg(feature = "orchard")]
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(KEY_CASES))]

        #[test]
        fn orchard_action_recovered_with_every_zip316_ovk(
            (wallet, other) in arb_parties(),
            base in arb_zatoshis(), seed in any::<[u8; 32]>(),
        ) {
            let recipient = other.orchard().unwrap().address_at(0u32, Scope::External);
            let mut rng = ChaChaRng::from_seed(seed);
            let exp_output = Some((ShieldedPool::Orchard, output_data(base, 0).0));
            for (label, ovk) in zip316_sender_ovks(&wallet) {
                let tx = orchard_tx_paying(recipient, ovk, base, &mut rng);
                check_recovery(&tx, &wallet, label, exp_output);
            }
        }

        #[test]
        fn orchard_action_not_recovered_with_foreign_ovk(
            (wallet, other) in arb_parties(),
            base in arb_zatoshis(), seed in any::<[u8; 32]>(),
        ) {
            let fvk = other.orchard().unwrap();
            let recipient = fvk.address_at(0u32, Scope::External);
            let ovk = OutgoingViewingKey::from(fvk.to_ovk(Scope::External));
            let mut rng = ChaChaRng::from_seed(seed);
            let tx = orchard_tx_paying(recipient, ovk, base, &mut rng);
            check_recovery(&tx, &wallet, "foreign Orchard external", None);
        }

        #[test]
        fn orchard_action_recovered_by_ufvk_without_orchard_item(
            (wallet, other) in arb_parties(),
            base in arb_zatoshis(), seed in any::<[u8; 32]>(),
        ) {
            let recipient = other.orchard().unwrap().address_at(0u32, Scope::External);
            let ovk = OutgoingViewingKey::from(wallet.sapling().unwrap().to_ovk(Scope::External));
            let mut rng = ChaChaRng::from_seed(seed);
            let tx = orchard_tx_paying(recipient, ovk, base, &mut rng);
            let exp_output = Some((ShieldedPool::Orchard, output_data(base, 0).0));
            check_recovery(&tx, &sapling_only(&wallet), "Sapling external", exp_output);
        }

        #[test]
        fn v6_selection_keeps_pool_and_scope(
            (wallet, other) in arb_parties(),
            base in arb_zatoshis(), seed in any::<[u8; 32]>(),
        ) {
            let fvk = wallet.orchard().unwrap();
            let dfvk = wallet.sapling().unwrap();
            let other_fvk = other.orchard().unwrap();
            let recipient = other_fvk.address_at(0u32, Scope::External);
            let foreign = (recipient, OutgoingViewingKey::from(other_fvk.to_ovk(Scope::External)));
            let payment = |scope| (
                fvk.address_at(0u32, scope),
                OutgoingViewingKey::from(dfvk.to_ovk(scope)),
            );
            let external = payment(Scope::External);
            let internal = payment(Scope::Internal);
            let mut rng = ChaChaRng::from_seed(seed);
            let full = HashMap::from([(A, wallet.clone())]);
            let sender = HashMap::from([(A, sapling_only(&wallet))]);
            for external_in_orchard in [true, false] {
                // The external payment always follows a non-wallet action.
                // The other bundle starts at index zero independently.
                let (orchard, orchard_note, orchard_memo) = orchard_bundle::<OrchardVersion>(
                    BundleVersion::orchard_v3(),
                    if external_in_orchard { external } else { internal },
                    external_in_orchard.then_some(foreign), base, &mut rng,
                );
                let (ironwood, ironwood_note, ironwood_memo) = orchard_bundle::<IronwoodVersion>(
                    BundleVersion::ironwood_v3(),
                    if external_in_orchard { internal } else { external },
                    (!external_in_orchard).then_some(foreign), base, &mut rng,
                );
                let tx = TransactionData::<Authorized>::from_parts_v6(
                    BranchId::Nu6_3, 0, BlockHeight::from_u32(MINED_HEIGHT),
                    None, None, Some(orchard), Some(ironwood),
                ).freeze().unwrap();
                for (keys, can_receive) in [(&full, true), (&sender, false)] {
                    for &(ops, exp) in CASES {
                        let [.., exp_sent, exp_external_self, exp_internal_self] = exp;
                        let result = decrypt(&tx, keys, ops, None, None);
                        assert!(result.sapling_outputs().is_empty());
                        let mut any_match = false;
                        for (outputs, pool, tag, version, note, memo, is_external) in [
                            (result.orchard_outputs(), ShieldedPool::Orchard, ValuePool::Orchard,
                             NoteVersion::V2, orchard_note, &orchard_memo, external_in_orchard),
                            (result.ironwood_outputs(), ShieldedPool::Ironwood, ValuePool::Ironwood,
                             NoteVersion::V3, ironwood_note, &ironwood_memo, !external_in_orchard),
                        ] {
                            // A Sapling-only sender can recover both payments but receive neither.
                            let exp_type = match (can_receive, is_external) {
                                (false, _) => exp_sent,
                                (true, true) => exp_external_self,
                                (true, false) => exp_internal_self,
                            };
                            let exp_len = usize::from(exp_type.is_some());
                            assert_eq!(outputs.len(), exp_len, "{pool:?} {ops:?}");
                            if let Some(transfer) = exp_type {
                                any_match = true;
                                let output = &outputs[0];
                                let exp_recipient = if is_external { external.0 } else { internal.0 };
                                assert_eq!(*output.account(), A);
                                assert_eq!(output.index(), usize::from(is_external));
                                assert_eq!(output.value_pool(), pool);
                                assert_eq!(output.transfer_type(), transfer);
                                assert_eq!(output.note(), &(note, tag));
                                assert_eq!(output.note().0.recipient(), exp_recipient);
                                assert_eq!(output.note().0.version(), version);
                                assert_eq!(output.note().0.value(), note.value());
                                assert_eq!(output.memo(), memo);
                            }
                        }
                        assert_eq!(result.has_decrypted_outputs(), any_match);
                    }
                }
            }
        }
    }
}
