//! Functions for [ZIP 48] transparent multisig accounts.
//!
//! [ZIP 48]: https://zips.z.cash/zip-0048

use rusqlite::{OptionalExtension, named_params};
use zcash_client_backend::data_api::{Account as _, AccountBirthday, AccountSource, Zip48Cosigner};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_keys::keys::transparent::zip48;
use zcash_protocol::{consensus, zip315};
use zip32::fingerprint::SeedFingerprint;

use crate::{
    AccountUuid, GapLimits,
    error::{SqliteClientError, Zip48Error},
    wallet::{Account, ViewingKey, add_account, get_account_for_ufvk},
};

/// Adds an imported account whose UFVK has the P2SH viewing key item of `fvk` as its only
/// item, and records the key origins of `fvk` and the key of `cosigner` for it.
///
/// Returns [`Zip48Error::ForeignNetwork`] if `fvk` is not for the network of `params`,
/// [`Zip48Error::CosignerNotParticipant`] if `cosigner` does not hold a key of `fvk`, and
/// [`SqliteClientError::AccountCollision`] if any viewing key item of an existing account
/// matches the P2SH viewing key item of `fvk`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn import_account<P: consensus::Parameters + zip315::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_name: &str,
    fvk: &zip48::FullViewingKey,
    birthday: &AccountBirthday,
    key_source: Option<&str>,
    cosigner: Option<&Zip48Cosigner>,
    gap_limits: &GapLimits,
) -> Result<Account, SqliteClientError> {
    // The descriptor encodes the network through its key prefixes and ZIP 48 coin type, so it
    // can only be read back with parameters for the network of `fvk`.
    let descriptor = fvk.multipath_descriptor(params);
    zip48::FullViewingKey::parse_multipath_descriptor(&descriptor, params)
        .map_err(|e| SqliteClientError::Zip48(Zip48Error::ForeignNetwork(e)))?;

    let cosigner_index = cosigner
        .map(|cosigner| {
            fvk.participant_index(cosigner.key())
                .ok_or(SqliteClientError::Zip48(Zip48Error::CosignerNotParticipant))
        })
        .transpose()?
        .map(|index| u8::try_from(index).expect("a ZIP 48 account has at most 15 keys"));
    let cosigner_seed_fingerprint = cosigner.map(|cosigner| cosigner.seed_fingerprint().to_bytes());

    let ufvk = UnifiedFullViewingKey::from_p2sh(fvk.to_p2sh_full_viewing_key())
        .map_err(|e| SqliteClientError::Zip48(Zip48Error::ViewingKey(e)))?;

    // Unlike other imports, this never upgrades an existing account in place.
    if let Some(existing) = get_account_for_ufvk(conn, params, &ufvk)? {
        return Err(SqliteClientError::AccountCollision(existing.id()));
    }

    let account = add_account(
        conn,
        params,
        account_name,
        &AccountSource::Imported {
            derivation: None,
            key_source: key_source.map(|s| s.to_owned()),
        },
        ViewingKey::full(ufvk)?,
        birthday,
        gap_limits,
    )?;

    conn.execute(
        "INSERT INTO zip48_account_descriptors (
             account_id, multipath_descriptor, cosigner_index, cosigner_seed_fingerprint
         )
         VALUES (
             :account_id, :multipath_descriptor, :cosigner_index, :cosigner_seed_fingerprint
         )",
        named_params![
            ":account_id": account.internal_id().0,
            ":multipath_descriptor": descriptor,
            ":cosigner_index": cosigner_index,
            ":cosigner_seed_fingerprint": cosigner_seed_fingerprint,
        ],
    )?;

    Ok(account)
}

/// Returns the ZIP 48 full viewing key of the given account, or `None` if the account was
/// not imported with [`import_account`].
///
/// Returns [`SqliteClientError::AccountUnknown`] if the account does not exist.
pub(crate) fn get_full_viewing_key<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
) -> Result<Option<zip48::FullViewingKey>, SqliteClientError> {
    let (ufvk, descriptor) = conn
        .query_row(
            "SELECT a.ufvk, d.multipath_descriptor
             FROM accounts a
             LEFT JOIN zip48_account_descriptors d ON d.account_id = a.id
             WHERE a.uuid = :account_uuid",
            named_params![":account_uuid": account_uuid.0],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                ))
            },
        )
        .optional()?
        .ok_or(SqliteClientError::AccountUnknown)?;

    let Some(descriptor) = descriptor else {
        return Ok(None);
    };
    let fvk = zip48::FullViewingKey::parse_multipath_descriptor(&descriptor, params)
        .map_err(|e| SqliteClientError::Zip48(Zip48Error::UnparsableDescriptor(account_uuid, e)))?;

    // The account's viewing key must be exactly the P2SH viewing key item of the descriptor.
    let expected_ufvk = UnifiedFullViewingKey::from_p2sh(fvk.to_p2sh_full_viewing_key())
        .map_err(|_| SqliteClientError::Zip48(Zip48Error::DescriptorMismatch(account_uuid)))?
        .encode(params)?;
    if ufvk.as_ref() != Some(&expected_ufvk) {
        return Err(SqliteClientError::Zip48(Zip48Error::DescriptorMismatch(
            account_uuid,
        )));
    }

    Ok(Some(fvk))
}

/// Returns the key of the given account that the wallet holds, or `None` if the account was not
/// imported with [`import_account`], or was imported without a cosigner.
///
/// Returns [`SqliteClientError::AccountUnknown`] if the account does not exist, and
/// [`Zip48Error::InvalidStoredCosigner`] if the stored cosigner is not a key of the account.
pub(crate) fn get_cosigner<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    account_uuid: AccountUuid,
) -> Result<Option<Zip48Cosigner>, SqliteClientError> {
    let Some(fvk) = get_full_viewing_key(conn, params, account_uuid)? else {
        return Ok(None);
    };
    let (cosigner_index, seed_fingerprint) = conn.query_row(
        "SELECT d.cosigner_index, d.cosigner_seed_fingerprint
         FROM zip48_account_descriptors d
         JOIN accounts a ON a.id = d.account_id
         WHERE a.uuid = :account_uuid",
        named_params![":account_uuid": account_uuid.0],
        |row| {
            Ok((
                row.get::<_, Option<u8>>(0)?,
                row.get::<_, Option<[u8; 32]>>(1)?,
            ))
        },
    )?;

    match (cosigner_index, seed_fingerprint) {
        (None, None) => Ok(None),
        (Some(index), Some(seed_fingerprint)) => fvk
            .key_info()
            .get(usize::from(index))
            .map(|key| {
                let seed_fingerprint = SeedFingerprint::from_bytes(seed_fingerprint);
                Some(Zip48Cosigner::new(key.clone(), seed_fingerprint))
            })
            .ok_or(SqliteClientError::Zip48(Zip48Error::InvalidStoredCosigner(
                account_uuid,
            ))),
        (Some(_), None) | (None, Some(_)) => Err(SqliteClientError::Zip48(
            Zip48Error::InvalidStoredCosigner(account_uuid),
        )),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        collections::{BTreeMap, HashMap},
        convert::Infallible,
        num::NonZeroU8,
    };

    use ::transparent::{
        address::{Script, TransparentAddress},
        bundle::{Authorized, OutPoint, TxIn, TxOut},
    };
    use assert_matches::assert_matches;
    use sapling::zip32::ExtendedSpendingKey;
    use secrecy::Secret;
    use transparent::bundle::Bundle;
    use uuid::Uuid;
    use zcash_address::unified::{Encoding as _, Fvk, Ivk, Revision, Ufvk, Uitem, Uivk};
    use zcash_client_backend::{
        data_api::{
            Account as _, AccountBirthday, AccountSource, TransactionExpiry, WalletRead,
            WalletWrite, Zip48Cosigner,
            chain::ChainState,
            error::Error,
            testing::{
                AddressType, InitialChainState, TestBuilder, TestState,
                single_output_change_strategy,
            },
            wallet::{
                ConfirmationsPolicy, ProposeTransferErrT, TargetHeight,
                decrypt_and_store_transaction,
                input_selection::{GreedyInputSelector, SpendPolicy, TransparentSpendPolicy},
            },
        },
        fees::{
            ChangeError, ChangeValue, StandardFeeRule, TransparentChangePolicy,
            standard::SingleOutputChangeStrategy,
        },
        proposal::Proposal,
        wallet::{
            Exposure, GapMetadata, TransparentAddressMetadata, TransparentAddressSource,
            WalletTransparentOutput,
        },
    };
    use zcash_keys::keys::transparent::{
        NonHardenedChildIndex, TransparentKeyScope,
        window::SETTLEMENT_DEPTH,
        zip48::{self, AccountPrivKey},
    };
    use zcash_keys::{
        address::{Address, TransparentReceiver},
        encoding::AddressCodec,
        keys::{
            AddressGenerationError, ReceiverRequirement, UnifiedAddressRequest,
            UnifiedFullViewingKey, UnifiedIncomingViewingKey, UnifiedSpendingKey,
            transparent::gap_limits::GapLimits as KeysGapLimits,
        },
    };
    use zcash_primitives::{
        block::BlockHash,
        transaction::{
            TransactionData, TxVersion,
            fees::{
                FeeRule as _,
                transparent::{InputSize, OutputView as _, p2sh_input_serialized_len},
                zip317,
            },
        },
    };
    use zcash_protocol::{
        PoolType, ShieldedPool,
        consensus::{
            BlockHeight, BranchId, MainNetwork, NetworkUpgrade, Parameters as _, TestNetwork,
            ZIP212_GRACE_PERIOD,
        },
        local_consensus::LocalNetwork,
        value::{ZatBalance, Zatoshis},
        zip315::Epoch,
    };
    use zip32::fingerprint::SeedFingerprint;
    use zip321::{Payment, TransactionRequest};

    use crate::{
        AccountUuid, GapLimits, ReceivedNoteId,
        error::{SqliteClientError, Zip48Error},
        testing::{
            BlockCache,
            db::{TestDb, TestDbFactory},
        },
        wallet::{
            ViewingKey, add_account,
            tests::transparent_requests::{check_transparent_only_issuance, test_state},
            transparent::observations::tests::{paying_tx, store_tx},
        },
    };

    #[cfg(feature = "transparent-key-import")]
    use {
        zcash_client_backend::data_api::{
            CoinbaseFilter, InputSource as _, MaxSpendMode, TargetValue,
            locking::LockedInputPolicy, wallet::input_selection::LockFilter,
        },
        zcash_primitives::transaction::fees::transparent::{InputView as _, sighash_info_size},
    };

    #[cfg(feature = "pczt-tests")]
    use {
        crate::testing::db::test_rng,
        ::transparent::{
            bundle::pq,
            pczt::{Bip32Derivation, Bundle as PcztBundle, PqOutput, SignatureStatus},
            sighash::{SighashPolicy, SighashType, SignableInput as TransparentSignableInput},
        },
        bip32::ChildNumber,
        pczt::roles::{
            combiner::Combiner, creator::Creator, prover::Prover, signer::Signer,
            spend_finalizer::SpendFinalizer, tx_extractor::TransactionExtractor, updater::Updater,
            verifier::Verifier,
        },
        zcash_address::unified::{Address as EncodedUa, Receiver, Zip273Receiver, Zip273Scheme},
        zcash_client_backend::{
            data_api::{
                error::PcztError,
                testing::transparent::settle_payment_at,
                wallet::{
                    Zip48AccountAddress, Zip48OutputRecipient, add_zip48_cosigner_derivations,
                    expose_pczt_change,
                },
            },
            wallet::OvkPolicy,
        },
        zcash_keys::keys::transparent::{extract_zip_48_fields, zip48::CosignerDerivationError},
        zcash_primitives::transaction::{
            Transaction,
            builder::PcztParts,
            sighash::{PrecomputedSighashData, SignableInput},
        },
        zcash_proofs::prover::LocalTxProver,
        zcash_protocol::TxId,
        zcash_protocol::consensus::{NetworkConstants as _, NetworkType},
        zcash_script::{
            interpreter::{CallbackTransactionSignatureChecker, Flags},
            script::{self as zs_script, Evaluable as _},
            signature::{HashType, SignedOutputs},
        },
    };

    #[cfg(any(feature = "pczt-tests", feature = "transparent-key-import"))]
    use zcash_client_backend::data_api::testing::nu8_network;

    /// The key information vector of a testnet 2-of-3 ZIP 48 account.
    const TESTNET_KEY_INFO: [&str; 3] = [
        "[cdc1947d/48'/1'/0'/133000']tpubDE9EspXeCJu3ciVFfhjKm8GTkGgfBc8i1RsChvLntTNkx6viGEgCYseXMFV4YC3mAH21zzqhxyRmtknvSaKEaQQZm3vMG1srnKvT2dpmcGG",
        "[831865be/48'/1'/0'/133000']tpubDFPibc5SNFJaFdwvqLni6PKE6YMLGYdhgHLb5e1b6ffYDXtQzZXmexaTwYgL2Fw9MPbM3HBvnvrREbZMcWfFwmgVX11jVfyvpPhqiabNFGv",
        "[608a0a46/48'/1'/0'/133000']tpubDEXMyRMoyoLPXdS8FwG8a9Yw9uLE616eyBdAdBmFR8fw8bDnWSFHXDWuUwaCWCMWRXP35UTXw4haHmvQNsHBDvQTLW9H7t9b1JNXBiXr6df",
    ];

    /// The seed fingerprint recorded for the cosigner of the account of [`TESTNET_KEY_INFO`],
    /// whose seeds are not known.
    const COSIGNER_SEED_FINGERPRINT: [u8; 32] = [7; 32];

    /// The external (`/0/0`) address of the account of [`TESTNET_KEY_INFO`].
    const TESTNET_EXTERNAL_ADDRESS_0: &str = "t298oLtyAScXcjbJHQYmLyA9ogqvqjarEWt";

    /// An exposure depth that includes every exposed address.
    const ANY_EXPOSURE_DEPTH: u32 = u32::MAX;

    /// The number of addresses to reserve when a single one is needed.
    const SINGLE_ADDRESS: usize = 1;

    /// The transparent recipient of the payments proposed from the ZIP 48 account.
    const PAYMENT_RECIPIENT: TransparentAddress = TransparentAddress::PublicKeyHash([7; 20]);

    /// The internal (`/1/0`) address of the account of [`TESTNET_KEY_INFO`].
    const TESTNET_INTERNAL_ADDRESS_0: &str = "t2F3c1kD7q3zGDu5AckkGcoK5sSarh3hU91";

    /// The value of each test output received by the ZIP 48 account.
    const RECEIVED_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);

    /// The outpoints of the outputs funding the ZIP 48 account in the spending tests.
    const FUNDING_OUTPOINTS: [OutPoint; 2] = [OutPoint::new([5; 32], 0), OutPoint::new([6; 32], 0)];

    /// The amount by which the payment of the fee test exceeds [`RECEIVED_VALUE`], so that
    /// it spends two received outputs.
    const PAYMENT_EXCESS: Zatoshis = Zatoshis::const_from_u64(20_000);

    /// The seeds of the participants of a multisig that the wallets of the tests do not track.
    const OTHER_MULTISIG_SEEDS: [[u8; 32]; 3] = [[7; 32], [8; 32], [9; 32]];

    /// The number of P2SH recipients of the change sizing test: their 32-byte outputs total
    /// 2 bytes more than a multiple of the 34-byte ZIP 317 output grace size.
    const P2SH_RECIPIENT_COUNT: u32 = 16;

    /// The value paid to each recipient of the change tests.
    const P2SH_PAYMENT_VALUE: Zatoshis = Zatoshis::const_from_u64(5_000);

    /// The values paid to the transparent and to the shielded recipient in the spending tests.
    const TRANSPARENT_PAYMENT_VALUE: Zatoshis = Zatoshis::const_from_u64(50_000);
    const SHIELDED_PAYMENT_VALUE: Zatoshis = Zatoshis::const_from_u64(60_000);

    /// The seeds of the participants of the multisigs whose outputs the spending tests sign.
    #[cfg(feature = "pczt-tests")]
    const COSIGNER_SEEDS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];

    /// The number of signatures that the multisig of [`COSIGNER_SEEDS`] requires.
    #[cfg(feature = "pczt-tests")]
    const THRESHOLD: u8 = 2;

    /// The thresholds and numbers of participants of the multisigs that the spending test
    /// spends from, among [`COSIGNER_SEEDS`].
    #[cfg(feature = "pczt-tests")]
    const MULTISIG_SHAPES: [(u8, usize); 3] = [(2, 3), (1, 2), (3, 3)];

    /// The seed of a key that does not participate in the multisig of [`COSIGNER_SEEDS`].
    #[cfg(feature = "pczt-tests")]
    const OUTSIDER_SEED: [u8; 32] = [4; 32];

    /// The value paid from the change of a first spend, which leaves change again.
    #[cfg(feature = "pczt-tests")]
    const CHANGE_PAYMENT_VALUE: Zatoshis = Zatoshis::const_from_u64(20_000);

    /// The number of addresses of each scope among which the spending tests look up the
    /// derivation of a script.
    #[cfg(feature = "pczt-tests")]
    const ADDRESS_SEARCH_LIMIT: u32 = 20;

    /// The TEX recipient of a payment that a ZIP 48 account cannot make.
    const TEX_RECIPIENT: [u8; 20] = [8; 20];

    /// The outpoints of the outputs received by the ZIP 48 account in the receiving test, at
    /// its first and last external and internal gap addresses.
    const EXTERNAL_0_OUTPOINT: OutPoint = OutPoint::new([1; 32], 0);
    const INTERNAL_0_OUTPOINT: OutPoint = OutPoint::new([2; 32], 0);
    const EXTERNAL_LAST_OUTPOINT: OutPoint = OutPoint::new([3; 32], 0);
    const INTERNAL_LAST_OUTPOINT: OutPoint = OutPoint::new([4; 32], 0);

    /// The size of a gap window after receiving at its last address, in gap limits.
    const EXTENDED_WINDOWS: u32 = 2;

    /// The seed of the HD account whose addresses are compared with those of ZIP 48 accounts.
    const HD_SEED: [u8; 32] = [0; 32];

    /// Decodes a testnet transparent address.
    fn testnet_address(encoded: &str) -> TransparentAddress {
        TransparentAddress::decode(&TestNetwork, encoded).unwrap()
    }

    /// Renders a 2-of-n standard multipath descriptor over the given key information.
    fn descriptor_2_of(key_info: &[&str]) -> String {
        let keys = key_info
            .iter()
            .map(|k| format!("{k}/<0;1>/*"))
            .collect::<Vec<_>>();
        format!("sh(sortedmulti(2,{}))", keys.join(","))
    }

    /// The full viewing key of a testnet 2-of-3 ZIP 48 account.
    pub(crate) fn testnet_2_of_3_fvk() -> zip48::FullViewingKey {
        zip48::FullViewingKey::parse_multipath_descriptor(
            &descriptor_2_of(&TESTNET_KEY_INFO),
            &TestNetwork,
        )
        .unwrap()
    }

    fn account_count(st: &TestState<(), TestDb, LocalNetwork>) -> usize {
        st.wallet().get_account_ids().unwrap().len()
    }

    /// Returns the multipath descriptor of the ZIP 48 full viewing key stored for an account.
    fn stored_descriptor(
        st: &TestState<(), TestDb, LocalNetwork>,
        account: AccountUuid,
    ) -> Result<Option<String>, SqliteClientError> {
        st.wallet()
            .get_zip48_full_viewing_key(account)
            .map(|fvk| fvk.map(|fvk| fvk.multipath_descriptor(st.network())))
    }

    #[test]
    fn import_account_zip48() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();

        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, Some("cosigner"), None)
            .unwrap();

        assert_matches!(
            account.source(),
            AccountSource::Imported {
                derivation: None,
                key_source: Some(key_source),
            } if key_source == "cosigner"
        );
        let ufvk = account.ufvk().unwrap();
        assert_eq!(ufvk.p2sh(), Some(&fvk.to_p2sh_full_viewing_key()));
        assert_eq!(ufvk.p2pkh(), None);
        assert!(!ufvk.has_sapling());
        assert!(!ufvk.has_orchard());

        let stored = st.wallet().get_account(account.id()).unwrap().unwrap();
        assert_eq!(
            stored.ufvk().unwrap().encode(st.network()),
            ufvk.encode(st.network())
        );
        assert_matches!(
            stored.source(),
            AccountSource::Imported {
                derivation: None,
                ..
            }
        );

        let read_back = st
            .wallet()
            .get_zip48_full_viewing_key(account.id())
            .unwrap()
            .unwrap();
        assert!(read_back.is_equivalent(&fvk));
        assert_eq!(
            read_back.multipath_descriptor(st.network()),
            fvk.multipath_descriptor(st.network())
        );
    }

    #[test]
    fn zip48_default_address_metadata() {
        let (mut st, birthday) = test_state();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None, None)
            .unwrap();
        let external_0 = testnet_address(TESTNET_EXTERNAL_ADDRESS_0);
        let is_external_0 = |source: &TransparentAddressSource| {
            matches!(
                source,
                TransparentAddressSource::Zip48 {
                    scope: zip32::Scope::External,
                    address_index,
                } if *address_index == NonHardenedChildIndex::ZERO
            )
        };

        let receivers = st
            .wallet()
            .get_transparent_receivers(account.id(), true, true)
            .unwrap();
        assert_matches!(receivers.get(&external_0.into()), Some(m) if is_external_0(m.source()));
        assert_matches!(
            st.wallet().get_transparent_address_metadata(account.id(), &external_0.into()),
            Ok(Some(m)) if is_external_0(m.source())
        );
    }

    /// Returns the addresses of the given account's transparent receivers in `scope`, by index.
    fn receivers_in_scope(
        receivers: &HashMap<TransparentReceiver, TransparentAddressMetadata>,
        scope: zip32::Scope,
    ) -> BTreeMap<NonHardenedChildIndex, TransparentAddress> {
        receivers
            .iter()
            .filter_map(|(addr, meta)| match meta.source() {
                TransparentAddressSource::Zip48 {
                    scope: s,
                    address_index,
                } if *s == scope => addr.legacy().copied().map(|addr| (*address_index, addr)),
                _ => None,
            })
            .collect()
    }

    /// Returns the transparent receivers of `account` in the external and internal scopes.
    fn zip48_receivers<C>(
        st: &TestState<C, TestDb, LocalNetwork>,
        account: AccountUuid,
    ) -> (
        BTreeMap<NonHardenedChildIndex, TransparentAddress>,
        BTreeMap<NonHardenedChildIndex, TransparentAddress>,
    ) {
        let receivers = st
            .wallet()
            .get_transparent_receivers(account, true, true)
            .unwrap();
        let external = receivers_in_scope(&receivers, zip32::Scope::External);
        let internal = receivers_in_scope(&receivers, zip32::Scope::Internal);
        // Every receiver of the account is a ZIP 48 address.
        assert_eq!(external.len() + internal.len(), receivers.len());
        (external, internal)
    }

    /// Records an output of [`RECEIVED_VALUE`] to `address`, mined at the current chain tip.
    fn receive<C>(
        st: &mut TestState<C, TestDb, LocalNetwork>,
        address: &TransparentAddress,
        outpoint: OutPoint,
    ) {
        let height = st.wallet().chain_height().unwrap().unwrap();
        let output = WalletTransparentOutput::from_parts(
            outpoint,
            TxOut::new(RECEIVED_VALUE, address.script().into()),
            Some(height),
            None,
            None,
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&output)
            .unwrap();
    }

    fn child_index(index: u32) -> NonHardenedChildIndex {
        NonHardenedChildIndex::from_index(index).unwrap()
    }

    /// Returns the index of the last address of a window of `len` addresses starting at 0.
    fn last_index(len: u32) -> NonHardenedChildIndex {
        child_index(len.checked_sub(1).unwrap())
    }

    #[test]
    fn zip48_gap_addresses() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None, None)
            .unwrap();
        let gap_limits = KeysGapLimits::default();

        let (external, internal) = zip48_receivers(&st, account.id());
        for (scope, addresses, limit) in [
            (
                zip32::Scope::External,
                &external,
                gap_limits.external().get(),
            ),
            (
                zip32::Scope::Internal,
                &internal,
                gap_limits.internal().get(),
            ),
        ] {
            assert_eq!(addresses.len(), usize::try_from(limit).unwrap());
            for (index, address) in addresses {
                assert!(*index < child_index(limit));
                assert_eq!(*address, fvk.derive_address(scope, *index).0);
            }
        }
        assert_eq!(
            external.get(&NonHardenedChildIndex::ZERO),
            Some(&testnet_address(TESTNET_EXTERNAL_ADDRESS_0))
        );
        assert_eq!(
            internal.get(&NonHardenedChildIndex::ZERO),
            Some(&testnet_address(TESTNET_INTERNAL_ADDRESS_0))
        );

        // The BIP 44 addresses of an account derived from a seed keep their BIP 44 metadata.
        let (derived, _) = st
            .wallet_mut()
            .import_account_hd(
                "hd",
                &Secret::new(HD_SEED.to_vec()),
                zip32::AccountId::ZERO,
                &birthday,
                None,
            )
            .unwrap();
        let receivers = st
            .wallet()
            .get_transparent_receivers(derived.id(), true, true)
            .unwrap();
        let legacy = receivers
            .iter()
            .filter(|(receiver, _)| receiver.legacy().is_some())
            .collect::<Vec<_>>();
        assert!(!legacy.is_empty());
        for (_, meta) in legacy {
            assert_matches!(meta.source(), TransparentAddressSource::Derived { .. });
        }
    }

    #[test]
    fn zip48_received_outputs() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .build();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None, None)
            .unwrap();
        let gap_limits = KeysGapLimits::default();

        // Scan a block paying someone else, so that the wallet can summarize its balance.
        let not_our_key = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        let (tip, _, _) =
            st.generate_next_block(&not_our_key, AddressType::DefaultExternal, RECEIVED_VALUE);
        st.scan_cached_blocks(tip, 1);

        let external_0 = testnet_address(TESTNET_EXTERNAL_ADDRESS_0);
        let internal_0 = testnet_address(TESTNET_INTERNAL_ADDRESS_0);
        receive(&mut st, &external_0, EXTERNAL_0_OUTPOINT);
        receive(&mut st, &internal_0, INTERNAL_0_OUTPOINT);

        let balances = st
            .wallet()
            .get_transparent_balances(
                account.id(),
                TargetHeight::from(tip + 1),
                ConfirmationsPolicy::MIN,
                &st.full_spend_authority(),
            )
            .unwrap();
        for address in [&external_0, &internal_0] {
            assert_matches!(
                balances.get(&(*address).into()),
                Some((_, balance)) if balance.spendable_value() == RECEIVED_VALUE
            );
        }
        let summary = st
            .wallet()
            .get_wallet_summary(ConfirmationsPolicy::MIN, &st.full_spend_authority())
            .unwrap()
            .unwrap();
        assert_eq!(
            summary.account_balances()[&account.id()]
                .unshielded_balance()
                .total(),
            (RECEIVED_VALUE + RECEIVED_VALUE).unwrap()
        );
        assert_matches!(
            st.wallet().get_transparent_address_metadata(account.id(), &internal_0.into()),
            Ok(Some(m)) if matches!(
                m.source(),
                TransparentAddressSource::Zip48 { scope: zip32::Scope::Internal, address_index }
                    if *address_index == NonHardenedChildIndex::ZERO
            )
        );

        // Receiving at the last address of each window extends it by a full gap limit.
        let (external, internal) = zip48_receivers(&st, account.id());
        let external_last = last_index(gap_limits.external().get());
        let internal_last = last_index(gap_limits.internal().get());
        receive(&mut st, &external[&external_last], EXTERNAL_LAST_OUTPOINT);
        receive(&mut st, &internal[&internal_last], INTERNAL_LAST_OUTPOINT);

        let (external, internal) = zip48_receivers(&st, account.id());
        for (scope, addresses, limit) in [
            (
                zip32::Scope::External,
                &external,
                gap_limits.external().get(),
            ),
            (
                zip32::Scope::Internal,
                &internal,
                gap_limits.internal().get(),
            ),
        ] {
            let extended = EXTENDED_WINDOWS * limit;
            assert_eq!(addresses.len(), usize::try_from(extended).unwrap());
            let last = last_index(extended);
            assert_eq!(
                addresses.get(&last),
                Some(&fvk.derive_address(scope, last).0)
            );
        }
    }

    #[test]
    fn zip48_mined_receipt_extends_gap() {
        /// The outpoint that the paying transaction spends, which is not the wallet's.
        const FOREIGN_OUTPOINT: OutPoint = OutPoint::new([8; 32], 0);

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .build();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
            None,
        );
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None, None)
            .unwrap();
        let account = account.id();
        let gap_limits = KeysGapLimits::default();
        let external_last = last_index(gap_limits.external().get());
        let address = fvk.derive_address(zip32::Scope::External, external_last).0;

        // Scan a block paying someone else, so that the wallet knows the chain tip.
        let not_our_key = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        let (tip, _, _) =
            st.generate_next_block(&not_our_key, AddressType::DefaultExternal, RECEIVED_VALUE);
        st.scan_cached_blocks(tip, 1);

        // A mined transaction from someone else pays the last address of the external window.
        let height = tip + 1;
        let branch_id = BranchId::for_height(st.network(), height);
        let transparent_bundle = Some(Bundle::from_legacy_parts(
            vec![TxIn::from_parts(
                FOREIGN_OUTPOINT,
                Script::default(),
                u32::MAX,
            )],
            vec![TxOut::new(RECEIVED_VALUE, address.script().into())],
            Authorized,
        ));
        let data = match TxVersion::suggested_for_branch(branch_id) {
            TxVersion::V7 => TransactionData::from_parts_v7(
                branch_id,
                0,
                height + 1,
                ZatBalance::zero(),
                |prevout| (*prevout == FOREIGN_OUTPOINT).then_some(RECEIVED_VALUE),
                Zatoshis::ZERO,
                Zatoshis::ZERO,
                transparent_bundle,
                None,
                None,
                None,
            ),
            version => TransactionData::from_parts(
                version,
                branch_id,
                0,
                height + 1,
                transparent_bundle,
                None,
                None,
                None,
            ),
        };
        let tx = data.unwrap().freeze().unwrap();
        let (mined_height, _) = st.generate_next_block_from_tx(0, &tx);
        st.scan_cached_blocks(mined_height, 1);
        let network = *st.network();
        decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, Some(mined_height)).unwrap();

        // The output is the account's, and the window extends by a full gap limit.
        let balances = st
            .wallet()
            .get_transparent_balances(
                account,
                TargetHeight::from(mined_height + 1),
                ConfirmationsPolicy::MIN,
                &st.full_spend_authority(),
            )
            .unwrap();
        assert_matches!(
            balances.get(&address.into()),
            Some((_, balance)) if balance.total() == RECEIVED_VALUE
        );
        let (external, _) = zip48_receivers(&st, account);
        let extended = EXTENDED_WINDOWS * gap_limits.external().get();
        assert_eq!(external.len(), usize::try_from(extended).unwrap());
    }

    #[test]
    fn zip48_next_available_address() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None, None)
            .unwrap();
        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();

        // The default address, at index 0, is exposed on import.
        assert_matches!(
            st.wallet().get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252)
            ),
            Ok(Some(ua))
                if ua.transparent().and_then(TransparentReceiver::legacy)
                    == Some(&testnet_address(TESTNET_EXTERNAL_ADDRESS_0))
        );

        let first_unexposed = st
            .wallet()
            .get_transparent_receivers(account.id(), false, false)
            .unwrap()
            .into_values()
            .filter(|meta| meta.exposure() == Exposure::Unknown)
            .filter_map(|meta| meta.address_index())
            .min()
            .unwrap();
        let (ua, index) = st
            .wallet_mut()
            .get_next_available_address(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
            )
            .unwrap()
            .unwrap();
        assert_eq!(index, first_unexposed.into());
        let expected = fvk
            .derive_address(zip32::Scope::External, first_unexposed)
            .0;
        assert_eq!(
            ua.transparent().and_then(TransparentReceiver::legacy),
            Some(&expected)
        );

        // It is now the last generated address.
        assert_matches!(
            st.wallet().get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252)
            ),
            Ok(Some(last)) if last == ua
        );

        let shielded = UnifiedAddressRequest::unsafe_custom(
            ReceiverRequirement::Allow,
            ReceiverRequirement::Require,
            ReceiverRequirement::Require,
        );
        assert_matches!(
            st.wallet_mut()
                .get_next_available_address(account.id(), shielded),
            Err(SqliteClientError::AddressGeneration(
                AddressGenerationError::ReceiverTypeNotSupported(_)
            ))
        );
    }

    #[test]
    fn zip48_next_available_address_for_a_request_that_allows_transparent() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None, None)
            .unwrap();
        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();

        let allows_transparent = UnifiedAddressRequest::unsafe_custom(
            ReceiverRequirement::Allow,
            ReceiverRequirement::Omit,
            ReceiverRequirement::Allow,
        );
        let mut indices = vec![];
        for request in [UnifiedAddressRequest::ALLOW_ALL, allows_transparent] {
            let (ua, index) = assert_matches!(
                st.wallet_mut().get_next_available_address(account.id(), request),
                Ok(Some(found)) => found
            );
            let child_index = NonHardenedChildIndex::try_from(index).unwrap();
            let expected = fvk.derive_address(zip32::Scope::External, child_index).0;
            assert_eq!(
                ua.transparent().and_then(TransparentReceiver::legacy),
                Some(&expected)
            );
            indices.push(child_index);
        }

        // Each call exposes the address it returns, so the second is at a later index.
        assert!(indices[0] < indices[1]);
    }

    #[test]
    fn zip48_internal_address_reservation() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None, None)
            .unwrap();
        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();
        let internal_limit = KeysGapLimits::default().internal().get();

        // The whole internal window can be reserved, in index order.
        let reserved = st
            .wallet_mut()
            .reserve_next_n_internal_addresses(
                account.id(),
                usize::try_from(internal_limit).unwrap(),
                TransactionExpiry::NEVER,
            )
            .unwrap();
        for (expected_index, (address, meta)) in (0..internal_limit).map(child_index).zip(&reserved)
        {
            assert_matches!(
                meta.source(),
                TransparentAddressSource::Zip48 { scope: zip32::Scope::Internal, address_index }
                    if *address_index == expected_index
            );
            assert_eq!(
                *address,
                fvk.derive_address(zip32::Scope::Internal, expected_index).0
            );
        }
        assert_eq!(
            reserved.first().map(|(address, _)| *address),
            Some(testnet_address(TESTNET_INTERNAL_ADDRESS_0))
        );
        assert_matches!(
            st.wallet_mut().reserve_next_n_internal_addresses(
                account.id(),
                SINGLE_ADDRESS,
                TransactionExpiry::NEVER
            ),
            Err(SqliteClientError::ReachedGapLimit(
                TransparentKeyScope::INTERNAL,
                _
            ))
        );

        // An output received at the last reserved address advances the window once it has
        // SETTLEMENT_DEPTH confirmations. This wallet has no block cache, so the test moves the
        // chain tip.
        let (last_address, _) = reserved.last().unwrap();
        let received_at = st.wallet().chain_height().unwrap().unwrap();
        receive(&mut st, last_address, INTERNAL_LAST_OUTPOINT);
        st.wallet_mut()
            .update_chain_tip(received_at + (SETTLEMENT_DEPTH - 1))
            .unwrap();
        assert_matches!(
            st.wallet_mut()
                .reserve_next_n_internal_addresses(
                    account.id(),
                    SINGLE_ADDRESS,
                    TransactionExpiry::NEVER,
                )
                .as_deref(),
            Ok([(_, meta)]) if matches!(
                meta.source(),
                TransparentAddressSource::Zip48 { scope: zip32::Scope::Internal, address_index }
                    if *address_index == child_index(internal_limit)
            )
        );
    }

    #[test]
    fn expose_internal_addresses_beyond_the_gap_window() {
        let fvk = testnet_2_of_3_fvk();
        let (mut st, account) = funded_zip48_account(&fvk);
        let internal_limit = KeysGapLimits::default().internal().get();
        let internal = |index| fvk.derive_address(zip32::Scope::Internal, index).0;
        let beyond_window = child_index(internal_limit + 2);
        // One gap limit beyond the tracked addresses once `beyond_window` is.
        let beyond_search = child_index(beyond_window.index() + internal_limit + 1);
        assert_matches!(
            st.wallet()
                .get_transparent_address_metadata(account, &internal(beyond_window).into()),
            Ok(None)
        );

        // Addresses that the account does not derive, or derives out of reach, are not
        // recognized.
        let foreign = [
            fvk.derive_address(zip32::Scope::External, NonHardenedChildIndex::ZERO)
                .0,
            other_2_of_3_fvk()
                .derive_address(zip32::Scope::Internal, NonHardenedChildIndex::ZERO)
                .0,
            internal(beyond_search),
        ];
        for (addresses, recognized) in [
            (vec![internal(beyond_window)], beyond_window),
            (
                vec![internal(NonHardenedChildIndex::ZERO)],
                NonHardenedChildIndex::ZERO,
            ),
        ] {
            let addresses = [addresses, foreign.to_vec()].concat();
            assert_eq!(
                st.wallet_mut()
                    .expose_internal_addresses(account, &addresses, TransactionExpiry::NEVER)
                    .unwrap(),
                [Some(recognized), None, None, None]
            );
        }

        // Both recognized addresses are exposed, and so are not reserved for other change.
        for index in [beyond_window, NonHardenedChildIndex::ZERO] {
            assert_matches!(
                st.wallet().get_transparent_address_metadata(account, &internal(index).into()),
                Ok(Some(meta)) if matches!(meta.exposure(), Exposure::Exposed { .. })
                    && meta.address_index() == Some(index)
            );
        }
        assert_matches!(
            st.wallet_mut()
                .reserve_next_n_internal_addresses(
                    account,
                    SINGLE_ADDRESS,
                    TransactionExpiry::NEVER,
                )
                .as_deref(),
            Ok([(address, _)]) if *address == internal(child_index(1))
        );
        // The addresses between the window and the one recognized beyond it are tracked.
        assert_matches!(
            st.wallet()
                .get_transparent_address_metadata(account, &internal(child_index(internal_limit)).into()),
            Ok(Some(meta)) if meta.exposure() == Exposure::Unknown
        );
        assert_matches!(
            st.wallet()
                .get_transparent_address_metadata(account, &internal(beyond_search).into()),
            Ok(None)
        );
    }

    #[test]
    fn expose_internal_addresses_beyond_the_gap_does_not_move_the_gap_start() {
        let fvk = testnet_2_of_3_fvk();
        let (mut st, account) = funded_zip48_account(&fvk);
        let internal_limit = KeysGapLimits::default().internal().get();
        let internal = |index| fvk.derive_address(zip32::Scope::Internal, index).0;
        let used = child_index(internal_limit + 2);

        // The wallet stored a mined transaction that paid `used` before it tracked `used`, as a
        // cosigner's wallet does when the coordinator allocated that change address.
        let height = st.wallet().chain_height().unwrap().unwrap();
        {
            let network = *st.network();
            let conn = st.wallet().db().conn.unchecked_transaction().unwrap();
            store_tx(
                &conn,
                &network,
                &paying_tx(
                    internal(used),
                    RECEIVED_VALUE.into_u64(),
                    INTERNAL_LAST_OUTPOINT,
                ),
                Some(u32::from(height)),
            );
            conn.commit().unwrap();
        }

        assert_eq!(
            st.wallet_mut()
                .expose_internal_addresses(account, &[internal(used)], TransactionExpiry::NEVER)
                .unwrap(),
            [Some(used)]
        );
        // `used` lies after the last index of the window, which starts at 0.
        assert_matches!(
            st.wallet().get_transparent_address_metadata(account, &internal(used).into()),
            Ok(Some(meta)) if matches!(
                meta.exposure(),
                Exposure::Exposed {
                    gap_metadata: GapMetadata::BeyondGap { gap_limit },
                    ..
                } if gap_limit == internal_limit
            )
        );

        // The wallet recognizes, tracks and exposes `used`. The indices below `used` are unused
        // and number at least the internal gap limit, so, as BIP 44 specifies, the gap start
        // stays at 0 and the wallet tracks no address after `used`.
        for offset in [1, internal_limit, internal_limit + 1] {
            assert_matches!(
                st.wallet().get_transparent_address_metadata(
                    account,
                    &internal(child_index(used.index() + offset)).into()
                ),
                Ok(None)
            );
        }
    }

    #[test]
    fn expose_internal_addresses_rejects_several_change_addresses() {
        let fvk = testnet_2_of_3_fvk();
        let (mut st, account) = funded_zip48_account(&fvk);
        let internal = |index| fvk.derive_address(zip32::Scope::Internal, index).0;
        let beyond_window = child_index(KeysGapLimits::default().internal().get());

        for addresses in [
            [
                internal(NonHardenedChildIndex::ZERO),
                internal(child_index(1)),
            ],
            [
                internal(NonHardenedChildIndex::ZERO),
                internal(beyond_window),
            ],
        ] {
            assert_matches!(
                st.wallet_mut().expose_internal_addresses(
                    account,
                    &addresses,
                    TransactionExpiry::NEVER
                ),
                Err(SqliteClientError::MultipleChangeAddresses)
            );
        }

        // Nothing was exposed or tracked.
        assert_matches!(
            st.wallet()
                .get_transparent_address_metadata(account, &internal(NonHardenedChildIndex::ZERO).into()),
            Ok(Some(meta)) if meta.exposure() == Exposure::Unknown
        );
        assert_matches!(
            st.wallet()
                .get_transparent_address_metadata(account, &internal(beyond_window).into()),
            Ok(None)
        );
    }

    #[test]
    fn expose_internal_addresses_is_atomic() {
        let fvk = testnet_2_of_3_fvk();
        let (mut st, account) = funded_zip48_account(&fvk);
        let beyond_window = fvk
            .derive_address(
                zip32::Scope::Internal,
                child_index(KeysGapLimits::default().internal().get()),
            )
            .0;
        st.wallet()
            .db()
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER fail_exposure
                 BEFORE UPDATE OF exposed_at_height ON addresses
                 BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
            )
            .unwrap();

        assert_matches!(
            st.wallet_mut().expose_internal_addresses(
                account,
                &[beyond_window],
                TransactionExpiry::NEVER
            ),
            Err(SqliteClientError::DbError(_))
        );
        // The address that was generated before the failure is not tracked.
        assert_matches!(
            st.wallet()
                .get_transparent_address_metadata(account, &beyond_window.into()),
            Ok(None)
        );
    }

    #[test]
    fn zip48_account_has_no_ephemeral_addresses() {
        let (mut st, birthday) = test_state();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None, None)
            .unwrap();

        assert_matches!(
            st.wallet_mut().reserve_next_n_ephemeral_addresses(
                account.id(),
                SINGLE_ADDRESS,
                TransactionExpiry::NEVER
            ),
            Err(SqliteClientError::AddressGeneration(
                AddressGenerationError::UnsupportedTransparentKeyScope(
                    TransparentKeyScope::EPHEMERAL
                )
            ))
        );
        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();
        assert_matches!(
            st.wallet().get_ephemeral_transparent_receivers(
                account.id(),
                ANY_EXPOSURE_DEPTH,
                false
            ),
            Ok(receivers) if receivers.is_empty()
        );
    }

    /// The errors of [`propose`].
    type ProposeErr = ProposeTransferErrT<
        TestDb,
        Infallible,
        GreedyInputSelector<TestDb>,
        SingleOutputChangeStrategy<TestDb>,
    >;

    /// Returns a wallet with a ZIP 48 account for `fvk`, which has received an output of
    /// [`RECEIVED_VALUE`] at each of its first [`FUNDING_OUTPOINTS`]`.len()` external addresses.
    ///
    /// The chain starts once NU5 is active and ZIP 212 is enforced, as a PCZT with shielded
    /// outputs requires.
    fn funded_zip48_account(
        fvk: &zip48::FullViewingKey,
    ) -> (TestState<BlockCache, TestDb, LocalNetwork>, AccountUuid) {
        funded_zip48_account_on(fvk, TestBuilder::<(), ()>::DEFAULT_NETWORK)
    }

    /// Returns the wallet of [`funded_zip48_account`] on `network`.
    fn funded_zip48_account_on(
        fvk: &zip48::FullViewingKey,
        network: LocalNetwork,
    ) -> (TestState<BlockCache, TestDb, LocalNetwork>, AccountUuid) {
        let initial_chain_state = |network: &LocalNetwork| {
            let birthday_height = std::cmp::max(
                network.activation_height(NetworkUpgrade::Nu5).unwrap(),
                network.activation_height(NetworkUpgrade::Canopy).unwrap() + ZIP212_GRACE_PERIOD,
            );
            ChainState::empty(birthday_height - 1, BlockHash([0; 32]))
        };
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_initial_chain_state(|_, network| InitialChainState {
                chain_state: initial_chain_state(network),
                prior_sapling_roots: vec![],
                #[cfg(feature = "orchard")]
                prior_orchard_roots: vec![],
            })
            .build();
        let birthday = AccountBirthday::from_parts(initial_chain_state(st.network()), None);
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", fvk, &birthday, None, None)
            .unwrap();

        // Scan a block paying someone else, so that the wallet knows the chain tip.
        let not_our_key = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        let (tip, _, _) =
            st.generate_next_block(&not_our_key, AddressType::DefaultExternal, RECEIVED_VALUE);
        st.scan_cached_blocks(tip, 1);

        for (index, outpoint) in (0..).map(child_index).zip(FUNDING_OUTPOINTS) {
            receive(
                &mut st,
                &fvk.derive_address(zip32::Scope::External, index).0,
                outpoint,
            );
        }
        (st, account.id())
    }

    /// Proposes paying `request` from `account` under `change_policy`, spending transparent
    /// funds.
    fn propose(
        st: &mut TestState<BlockCache, TestDb, LocalNetwork>,
        account: AccountUuid,
        request: TransactionRequest,
        change_policy: TransparentChangePolicy,
    ) -> Result<Proposal<StandardFeeRule, ReceivedNoteId>, ProposeErr> {
        st.propose_transfer_with_policy(
            account,
            &GreedyInputSelector::new(),
            &single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling)
                .with_transparent_change_policy(change_policy),
            request,
            ConfirmationsPolicy::MIN,
            &SpendPolicy::default().with_transparent(TransparentSpendPolicy::any_account_addr()),
        )
    }

    /// Returns the serialized size of an output paying `address`.
    fn output_size(address: TransparentAddress) -> usize {
        TxOut::new(Zatoshis::ZERO, address.script().into()).serialized_size()
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn spendable_outputs_reject_unparsable_standalone_redeem_script() {
        /// An `OP_PUSHDATA1` that lacks its length byte, which no script parser accepts.
        const UNPARSABLE_SCRIPT: [u8; 1] = [0x4c];
        /// The outpoint of the output received at the standalone address.
        const STANDALONE_OUTPOINT: OutPoint = OutPoint::new([7; 32], 0);

        let (mut st, account) = funded_zip48_account(&testnet_2_of_3_fvk());
        let (address, redeem_script) =
            other_2_of_3_fvk().derive_address(zip32::Scope::External, NonHardenedChildIndex::ZERO);
        st.wallet_mut()
            .import_standalone_transparent_script(account, redeem_script)
            .unwrap();
        receive(&mut st, &address, STANDALONE_OUTPOINT);
        // The authority names the script of each standalone address, so it must be read while the
        // stored scripts can be parsed.
        let spend_authority = st.full_spend_authority();
        st.wallet()
            .db()
            .conn
            .execute(
                "UPDATE addresses SET imported_transparent_receiver_script = ?1
                 WHERE cached_transparent_receiver_address = ?2",
                rusqlite::params![&UNPARSABLE_SCRIPT[..], address.encode(st.network())],
            )
            .unwrap();

        let target_height = TargetHeight::from(st.wallet().chain_height().unwrap().unwrap() + 1);
        let lock_filter = LockFilter::Policy(&LockedInputPolicy::Exclude);
        assert_matches!(
            st.wallet().get_spendable_transparent_outputs_for_addresses(
                &[address.into()],
                target_height,
                ConfirmationsPolicy::MIN,
                zcash_client_backend::data_api::wallet::SpendPurpose::Shielding,
                CoinbaseFilter::AllTransparentOutputs,
                lock_filter,
                &spend_authority,
            ),
            Err(SqliteClientError::UnparsableRedeemScript(_))
        );
        assert_matches!(
            st.wallet().select_spendable_transparent_outputs(
                account,
                target_height,
                TxVersion::suggested_for_height(st.network(), BlockHeight::from(target_height)),
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
                TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                usize::MAX,
                &StandardFeeRule::Zip317,
                lock_filter,
                &spend_authority,
            ),
            Err(SqliteClientError::UnparsableRedeemScript(_))
        );
    }

    #[test]
    fn zip48_transfer_fee_sizes_p2sh_inputs() {
        let fvk = testnet_2_of_3_fvk();
        let (mut st, account) = funded_zip48_account(&fvk);

        // A payment that no single funding output covers.
        let payment_value = (RECEIVED_VALUE + PAYMENT_EXCESS).unwrap();
        let request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Transparent(PAYMENT_RECIPIENT).to_zcash_address(st.network()),
            payment_value,
        )])
        .unwrap();
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();

        // The fee is that of ZIP 317 for the size of 2-of-3 P2SH multisig inputs, paying a
        // P2PKH output and change.
        let step = proposal.steps().first();
        assert_eq!(step.transparent_inputs().len(), FUNDING_OUTPOINTS.len());
        let input_sizes = (0..)
            .map(child_index)
            .take(FUNDING_OUTPOINTS.len())
            .map(|index| {
                let redeem_script = fvk.derive_address(zip32::Scope::External, index).1;
                InputSize::Legacy(p2sh_input_serialized_len(&redeem_script.weaken()).unwrap())
            });
        let change_address = fvk
            .derive_address(zip32::Scope::Internal, NonHardenedChildIndex::ZERO)
            .0;
        let expected_fee = zip317::FeeRule::standard()
            .fee_required(
                st.network(),
                BlockHeight::from(proposal.min_target_height()),
                input_sizes,
                [PAYMENT_RECIPIENT, change_address].map(output_size),
                0,
                0,
                0,
                0,
            )
            .unwrap();
        assert_eq!(step.balance().fee_required(), expected_fee);
        let funded = (RECEIVED_VALUE + RECEIVED_VALUE).unwrap();
        assert_eq!(
            step.balance().proposed_change(),
            [ChangeValue::legacy_transparent(
                ((funded - payment_value).unwrap() - expected_fee).unwrap()
            )]
        );
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn zip48_gather_preserves_legacy_size_and_applies_v7_overhead() {
        let fvk = testnet_2_of_3_fvk();
        let (st, account) = funded_zip48_account_on(&fvk, nu8_network());
        let target_height = TargetHeight::from(st.wallet().chain_height().unwrap().unwrap() + 1);
        let outputs = st
            .wallet()
            .select_spendable_transparent_outputs(
                account,
                target_height,
                TxVersion::V7,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
                TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                usize::MAX,
                &StandardFeeRule::Zip317,
                LockFilter::Policy(&LockedInputPolicy::Exclude),
                &st.full_spend_authority(),
            )
            .unwrap();
        assert_eq!(outputs.len(), FUNDING_OUTPOINTS.len());
        for (index, output) in outputs.iter().enumerate() {
            let legacy_size = p2sh_input_serialized_len(
                &fvk.derive_address(
                    zip32::Scope::External,
                    child_index(u32::try_from(index).unwrap()),
                )
                .1
                .weaken(),
            )
            .unwrap();
            assert_eq!(
                output.serialized_size(TxVersion::V6),
                InputSize::Legacy(legacy_size)
            );
            assert_eq!(
                output.serialized_size(TxVersion::V7),
                InputSize::Legacy(legacy_size + sighash_info_size(TxVersion::V7))
            );
        }
    }

    #[test]
    #[cfg(feature = "transparent-key-import")]
    fn zip48_gather_stops_at_the_target_for_the_transaction_version() {
        // Eight 2-of-3 inputs cost 15 input actions at their size in version 6 and 16 at their
        // size in v7. A target of the value of eight inputs less the fee of 15 actions is met by
        // eight inputs for v6, and needs a ninth for v7.
        const SPENT_INPUTS: u64 = 8;
        const V6_INPUT_ACTIONS: u64 = 15;
        let funded_inputs = usize::try_from(SPENT_INPUTS).unwrap() + 1;

        let fvk = testnet_2_of_3_fvk();
        let (mut st, account) = funded_zip48_account_on(&fvk, nu8_network());
        let address = fvk.derive_address(zip32::Scope::External, child_index(0));
        for n in FUNDING_OUTPOINTS.len()..funded_inputs {
            receive(
                &mut st,
                &address.0,
                OutPoint::new([u8::try_from(n).unwrap(); 32], 1),
            );
        }
        let target_height = TargetHeight::from(st.wallet().chain_height().unwrap().unwrap() + 1);
        let height = BlockHeight::from(target_height);
        assert!(st.network().is_nu_active(NetworkUpgrade::Nu8, height));

        // The input sizes put the two versions on either side of an action boundary.
        let legacy_size = p2sh_input_serialized_len(&address.1.weaken()).unwrap();
        let actions = |input_size: usize| {
            (usize::try_from(SPENT_INPUTS).unwrap() * input_size)
                .div_ceil(zip317::REVISION_3_INPUT_BYTES_PER_ACTION)
        };
        assert_eq!(
            actions(legacy_size),
            usize::try_from(V6_INPUT_ACTIONS).unwrap()
        );
        assert_eq!(
            actions(legacy_size + sighash_info_size(TxVersion::V7)),
            usize::try_from(V6_INPUT_ACTIONS).unwrap() + 1
        );

        let target = ((RECEIVED_VALUE * SPENT_INPUTS).unwrap()
            - (zip317::marginal_fee(st.network(), height) * V6_INPUT_ACTIONS).unwrap())
        .unwrap();
        let gather = |version| {
            st.wallet()
                .select_spendable_transparent_outputs(
                    account,
                    target_height,
                    version,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    None,
                    TargetValue::AtLeast(target),
                    usize::MAX,
                    &StandardFeeRule::Zip317,
                    LockFilter::Policy(&LockedInputPolicy::Exclude),
                    &st.full_spend_authority(),
                )
                .unwrap()
                .len()
        };
        assert_eq!(
            gather(TxVersion::V6),
            usize::try_from(SPENT_INPUTS).unwrap()
        );
        assert_eq!(gather(TxVersion::V7), funded_inputs);
    }

    /// Returns the full viewing key of a 2-of-3 multisig that the wallets of the tests do not
    /// track.
    fn other_2_of_3_fvk() -> zip48::FullViewingKey {
        zip48::FullViewingKey::standard(
            NonZeroU8::new(2).unwrap(),
            OTHER_MULTISIG_SEEDS
                .iter()
                .map(|seed| {
                    AccountPrivKey::from_seed(&TestNetwork, seed, zip32::AccountId::ZERO)
                        .unwrap()
                        .to_account_pubkey()
                })
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn zip48_change_is_sized_as_p2sh() {
        let fvk = testnet_2_of_3_fvk();
        let (mut st, account) = funded_zip48_account(&fvk);

        // Payments to P2SH addresses whose outputs total 2 bytes more than a multiple of the
        // ZIP 317 output grace size, so that sizing the change output as a P2PKH one (2 bytes
        // longer than a P2SH one) would add a logical action.
        let other = other_2_of_3_fvk();
        let recipients = (0..P2SH_RECIPIENT_COUNT)
            .map(|i| {
                other
                    .derive_address(zip32::Scope::External, child_index(i))
                    .0
            })
            .collect::<Vec<_>>();
        let request = TransactionRequest::new(
            recipients
                .iter()
                .map(|address| {
                    Payment::without_memo(
                        Address::Transparent(*address).to_zcash_address(st.network()),
                        P2SH_PAYMENT_VALUE,
                    )
                })
                .collect(),
        )
        .unwrap();
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();

        let step = proposal.steps().first();
        let input_size = InputSize::Legacy(
            p2sh_input_serialized_len(
                &fvk.derive_address(zip32::Scope::External, NonHardenedChildIndex::ZERO)
                    .1
                    .weaken(),
            )
            .unwrap(),
        );
        let fee_with_change = |change_address: TransparentAddress| {
            zip317::FeeRule::standard()
                .fee_required(
                    st.network(),
                    BlockHeight::from(proposal.min_target_height()),
                    vec![input_size.clone(); step.transparent_inputs().len()],
                    recipients
                        .iter()
                        .copied()
                        .chain([change_address])
                        .map(output_size),
                    0,
                    0,
                    0,
                    0,
                )
                .unwrap()
        };
        let change_address = fvk
            .derive_address(zip32::Scope::Internal, NonHardenedChildIndex::ZERO)
            .0;
        assert_eq!(
            step.balance().fee_required(),
            fee_with_change(change_address)
        );
        assert_ne!(
            step.balance().fee_required(),
            fee_with_change(PAYMENT_RECIPIENT)
        );
    }

    #[test]
    fn zip48_unreceivable_change_is_rejected() {
        let (mut st, account) = funded_zip48_account(&testnet_2_of_3_fvk());

        // Shielded change, as a payment to a shielded recipient requires under these policies.
        let not_our_key = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        let request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Sapling(Box::new(not_our_key.default_address().1))
                .to_zcash_address(st.network()),
            P2SH_PAYMENT_VALUE,
        )])
        .unwrap();
        for policy in [
            TransparentChangePolicy::ShieldChange,
            TransparentChangePolicy::TransparentChangeAllowed,
        ] {
            assert_matches!(
                propose(&mut st, account, request.clone(), policy),
                Err(Error::Change(ChangeError::UnsupportedChangePool(
                    PoolType::SAPLING
                )))
            );
        }

        // An ephemeral output, which a payment to a TEX address requires.
        let request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Tex(TEX_RECIPIENT).to_zcash_address(st.network()),
            P2SH_PAYMENT_VALUE,
        )])
        .unwrap();
        assert_matches!(
            propose(
                &mut st,
                account,
                request,
                TransparentChangePolicy::TransparentChangeAllowed
            ),
            Err(Error::Change(ChangeError::UnsupportedChangePool(
                PoolType::LEGACY_TRANSPARENT
            )))
        );
    }

    /// A request paying [`PAYMENT_RECIPIENT`] and a Sapling address that the wallets of the
    /// tests do not track.
    fn transparent_and_shielded_request(
        st: &TestState<BlockCache, TestDb, LocalNetwork>,
    ) -> TransactionRequest {
        let not_our_key = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        TransactionRequest::new(vec![
            Payment::without_memo(
                Address::Transparent(PAYMENT_RECIPIENT).to_zcash_address(st.network()),
                TRANSPARENT_PAYMENT_VALUE,
            ),
            Payment::without_memo(
                Address::Sapling(Box::new(not_our_key.default_address().1))
                    .to_zcash_address(st.network()),
                SHIELDED_PAYMENT_VALUE,
            ),
        ])
        .unwrap()
    }

    #[test]
    fn zip48_change_is_transparent_with_shielded_recipients() {
        let (mut st, account) = funded_zip48_account(&testnet_2_of_3_fvk());
        let request = transparent_and_shielded_request(&st);

        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeFromTransparentInputs,
        )
        .unwrap();

        let step = proposal.steps().first();
        assert_eq!(step.payment_pools().len(), 2);
        assert_matches!(
            step.balance().proposed_change(),
            [change] if change.output_pool() == PoolType::LEGACY_TRANSPARENT && !change.is_ephemeral()
        );
    }

    /// Returns the private keys of the participants of a `threshold`-of-`seeds.len()` multisig,
    /// and its full viewing key.
    #[cfg(feature = "pczt-tests")]
    fn signing_multisig(
        threshold: u8,
        seeds: &[[u8; 32]],
    ) -> (Vec<AccountPrivKey>, zip48::FullViewingKey) {
        let keys = seeds
            .iter()
            .map(|seed| AccountPrivKey::from_seed(&TestNetwork, seed, zip32::AccountId::ZERO))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let fvk = zip48::FullViewingKey::standard(
            NonZeroU8::new(threshold).unwrap(),
            keys.iter().map(AccountPrivKey::to_account_pubkey).collect(),
        )
        .unwrap();
        (keys, fvk)
    }

    /// Returns the scope and index at which `fvk` derives the address to which `script_pubkey`
    /// pays, among the first [`ADDRESS_SEARCH_LIMIT`] addresses of each scope.
    #[cfg(feature = "pczt-tests")]
    fn address_path(
        fvk: &zip48::FullViewingKey,
        script_pubkey: &[u8],
    ) -> (zip32::Scope, NonHardenedChildIndex) {
        [zip32::Scope::External, zip32::Scope::Internal]
            .into_iter()
            .flat_map(|scope| (0..ADDRESS_SEARCH_LIMIT).map(move |i| (scope, child_index(i))))
            .find(|(scope, index)| {
                fvk.derive_address(*scope, *index).0.script().to_bytes() == script_pubkey
            })
            .unwrap()
    }

    /// Checks that the scriptSig of each transparent input of `tx`, built from `pczt`, satisfies
    /// the script of the coin it spends.
    #[cfg(feature = "pczt-tests")]
    fn check_transparent_scripts(pczt: &pczt::Pczt, tx: &Transaction) {
        let sighash_data = PrecomputedSighashData::new_zip244_with_context(
            pczt.clone().into_effects().unwrap(),
            &(),
            &pczt.transparent_signing_context().unwrap(),
        )
        .unwrap();
        let bundle = tx.transparent_bundle().unwrap();
        for (index, (txin, input)) in bundle
            .vin()
            .iter()
            .zip(pczt.transparent().inputs())
            .enumerate()
        {
            let coin_script = Script(zs_script::Code(input.script_pubkey().clone()));
            let sighasher = |script_code: &zs_script::Code, hash_type: &HashType| {
                let hash_type = match (hash_type.signed_outputs(), hash_type.anyone_can_pay()) {
                    (SignedOutputs::All, false) => SighashType::ALL,
                    _ => return None,
                };
                let script_code = Script(script_code.clone());
                let signable_input = TransparentSignableInput::from_inputs(
                    bundle.vin(),
                    hash_type,
                    index,
                    &script_code,
                    &coin_script,
                    Zatoshis::from_u64(*input.value()).unwrap(),
                )
                .unwrap();
                sighash_data
                    .signature_hash(&SignableInput::Transparent(signable_input))
                    .ok()
                    .map(|sighash| *sighash.as_ref())
            };
            let checker = CallbackTransactionSignatureChecker {
                sighash: &sighasher,
                lock_time: tx.lock_time().into(),
                is_final: txin.sequence() == u32::MAX,
            };
            assert_eq!(
                zs_script::Raw::from_raw_parts(
                    txin.script_sig().0.to_bytes(),
                    input.script_pubkey().clone()
                )
                .eval(Flags::all(), &checker),
                Ok(true)
            );
        }
    }

    /// Signs a copy of `pczt` with `key`, for each input spending from the address of the
    /// multisig at the given path, as a signer of `network`.
    #[cfg(feature = "pczt-tests")]
    fn sign(
        pczt: &pczt::Pczt,
        network: NetworkType,
        key: &AccountPrivKey,
        input_paths: &[(zip32::Scope, NonHardenedChildIndex)],
    ) -> pczt::Pczt {
        let mut signer = Signer::new(pczt.clone(), network).unwrap();
        for (index, (scope, address_index)) in input_paths.iter().enumerate() {
            signer
                .sign_transparent(index, &key.derive_signing_key(*scope, *address_index))
                .unwrap();
        }
        signer.finish()
    }

    /// Proves `pczt`, combines it with the `signed` copies, and extracts and stores the
    /// resulting transaction, which is checked to be valid. Returns its ID.
    #[cfg(feature = "pczt-tests")]
    fn finish_and_store(
        st: &mut TestState<BlockCache, TestDb, LocalNetwork>,
        pczt: pczt::Pczt,
        signed: Vec<pczt::Pczt>,
    ) -> TxId {
        let prover = LocalTxProver::bundled();
        let proven = Prover::new(pczt)
            .expect("valid PCZT")
            .create_sapling_proofs(test_rng(), &prover, &prover)
            .unwrap()
            .finish();
        let combined = Combiner::new([vec![proven], signed].concat())
            .combine()
            .unwrap();

        // The finalized P2SH script signatures are valid.
        let finalized = SpendFinalizer::new(combined.clone())
            .finalize_spends()
            .unwrap();
        let (spend_vk, output_vk) = prover.verifying_keys();
        let tx = TransactionExtractor::new(finalized.clone())
            .with_sapling(&spend_vk, &output_vk)
            .extract(test_rng())
            .unwrap();
        check_transparent_scripts(&finalized, &tx);

        let txid = st
            .extract_and_store_transaction_from_pczt(combined)
            .unwrap();
        assert_eq!(txid, tx.txid());
        txid
    }

    /// Creates a PCZT for `proposal` from `account`, and checks the redeem scripts it carries.
    ///
    /// Returns the PCZT, the path of the address that each input spends from, and the internal
    /// address index of its change.
    #[cfg(feature = "pczt-tests")]
    #[allow(clippy::type_complexity)]
    fn create_pczt(
        st: &mut TestState<BlockCache, TestDb, LocalNetwork>,
        account: AccountUuid,
        fvk: &zip48::FullViewingKey,
        proposal: &Proposal<StandardFeeRule, ReceivedNoteId>,
    ) -> (
        pczt::Pczt,
        Vec<(zip32::Scope, NonHardenedChildIndex)>,
        NonHardenedChildIndex,
    ) {
        let pczt = st
            .create_pczt_from_proposal::<Infallible, _, Infallible>(
                account,
                OvkPolicy::Discard,
                proposal,
                None,
            )
            .unwrap();

        // Each input carries the redeem script of the address it spends from, and no
        // derivation, which only its participants can add. The change output pays an internal
        // address of the account, and carries its redeem script.
        let mut input_paths = vec![];
        let mut change_indices = vec![];
        Verifier::new(pczt.clone())
            .expect("valid PCZT")
            .with_transparent::<Infallible, _>(|bundle| {
                for input in bundle.inputs() {
                    let (scope, index) = address_path(fvk, &input.script_pubkey().to_bytes());
                    let redeem_script = fvk.derive_address(scope, index).1;
                    assert_eq!(input.redeem_script(), &Some(redeem_script.weaken()));
                    assert!(input.bip32_derivation().is_empty());
                    input_paths.push((scope, index));
                }
                for output in bundle.outputs() {
                    if let Some(redeem_script) = output.redeem_script() {
                        let (scope, index) = address_path(fvk, &output.script_pubkey().to_bytes());
                        assert_eq!(scope, zip32::Scope::Internal);
                        assert_eq!(redeem_script, &fvk.derive_address(scope, index).1);
                        assert_eq!(*output.value(), change_value(proposal));
                        change_indices.push(index);
                    }
                }
                Ok(())
            })
            .unwrap();
        let change_index = assert_matches!(change_indices[..], [index] => index);
        (pczt, input_paths, change_index)
    }

    /// Spends `proposal` from `account` through a PCZT that a threshold of `keys` sign.
    ///
    /// Returns the ID of the transaction, and the internal address index of its change.
    #[cfg(feature = "pczt-tests")]
    fn spend_via_pczt(
        st: &mut TestState<BlockCache, TestDb, LocalNetwork>,
        account: AccountUuid,
        keys: &[AccountPrivKey],
        fvk: &zip48::FullViewingKey,
        proposal: &Proposal<StandardFeeRule, ReceivedNoteId>,
    ) -> (TxId, NonHardenedChildIndex) {
        let (pczt, input_paths, change_index) = create_pczt(st, account, fvk, proposal);
        let threshold = usize::from(fvk.to_p2sh_full_viewing_key().threshold().get());
        let network = st.network().network_type();
        let signed = keys
            .iter()
            .take(threshold)
            .map(|key| sign(&pczt, network, key, &input_paths))
            .collect();
        (finish_and_store(st, pczt, signed), change_index)
    }

    /// Mines the transaction `txid`, and checks that the account received `change_value` at
    /// its internal address `change_index`, spendable with one confirmation.
    #[cfg(feature = "pczt-tests")]
    fn check_change_received(
        st: &mut TestState<BlockCache, TestDb, LocalNetwork>,
        account: AccountUuid,
        fvk: &zip48::FullViewingKey,
        txid: TxId,
        change_index: NonHardenedChildIndex,
        change_value: Zatoshis,
    ) {
        let change_address = fvk.derive_address(zip32::Scope::Internal, change_index).0;
        assert_matches!(
            st.wallet().get_transparent_address_metadata(account, &change_address.into()),
            Ok(Some(meta)) if matches!(
                meta.source(),
                TransparentAddressSource::Zip48 { scope: zip32::Scope::Internal, address_index }
                    if *address_index == change_index
            ) && matches!(meta.exposure(), Exposure::Exposed { .. })
        );
        let (height, _) = st.generate_next_block_including(txid);
        st.scan_cached_blocks(height, 1);
        // Scanning the block does not record this transparent-only transaction as mined, so the
        // test sets its status; a payment spends the change only once it is mined.
        st.wallet_mut()
            .set_transaction_status(
                txid,
                zcash_client_backend::data_api::TransactionStatus::Mined(height),
            )
            .unwrap();
        assert_matches!(
            st.wallet()
                .get_transparent_balances(
                    account,
                    TargetHeight::from(height + 1),
                    ConfirmationsPolicy::MIN,
                &st.full_spend_authority(),)
                .unwrap()
                .get(&change_address.into()),
            Some((_, balance)) if balance.spendable_value() == change_value
        );
    }

    /// Returns the value of the single change output of `proposal`.
    #[cfg(feature = "pczt-tests")]
    fn change_value(proposal: &Proposal<StandardFeeRule, ReceivedNoteId>) -> Zatoshis {
        assert_matches!(
            proposal.steps().first().balance().proposed_change(),
            [change] if change.output_pool() == PoolType::LEGACY_TRANSPARENT => change.value()
        )
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_spend_via_pczt() {
        for (threshold, participants) in MULTISIG_SHAPES {
            let (keys, fvk) = signing_multisig(threshold, &COSIGNER_SEEDS[..participants]);
            let (mut st, account) = funded_zip48_account(&fvk);
            let request = transparent_and_shielded_request(&st);
            let proposal = propose(
                &mut st,
                account,
                request,
                TransparentChangePolicy::TransparentChangeFromTransparentInputs,
            )
            .unwrap();

            let (txid, change_index) = spend_via_pczt(&mut st, account, &keys, &fvk, &proposal);
            assert_eq!(change_index, NonHardenedChildIndex::ZERO);
            check_change_received(
                &mut st,
                account,
                &fvk,
                txid,
                change_index,
                change_value(&proposal),
            );
        }
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_spend_change_via_pczt() {
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account(&fvk);
        let transparent_request = |st: &TestState<_, _, _>, value| {
            TransactionRequest::new(vec![Payment::without_memo(
                Address::Transparent(PAYMENT_RECIPIENT).to_zcash_address(st.network()),
                value,
            )])
            .unwrap()
        };

        // Spend every funding output, leaving only the change.
        let request = transparent_request(&st, (RECEIVED_VALUE + PAYMENT_EXCESS).unwrap());
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();
        let (txid, first_change) = spend_via_pczt(&mut st, account, &keys, &fvk, &proposal);
        check_change_received(
            &mut st,
            account,
            &fvk,
            txid,
            first_change,
            change_value(&proposal),
        );

        // Spend the change, from the internal address, with change to the next one.
        let request = transparent_request(&st, CHANGE_PAYMENT_VALUE);
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();
        let change_address = fvk.derive_address(zip32::Scope::Internal, first_change).0;
        assert_matches!(
            proposal.steps().first().transparent_inputs(),
            [input] if input.recipient_address() == &change_address
        );
        let (txid, second_change) = spend_via_pczt(&mut st, account, &keys, &fvk, &proposal);
        assert_eq!(second_change, child_index(1));
        check_change_received(
            &mut st,
            account,
            &fvk,
            txid,
            second_change,
            change_value(&proposal),
        );
    }

    /// Returns the ZIP 48 paths that the only derivation of each input and output of `pczt`
    /// records for `seed_fp`, or `None` for those without derivations.
    #[cfg(feature = "pczt-tests")]
    #[allow(clippy::type_complexity)]
    fn derivation_paths(
        st: &TestState<BlockCache, TestDb, LocalNetwork>,
        pczt: &pczt::Pczt,
        seed_fp: &SeedFingerprint,
    ) -> (
        Vec<Option<(zip32::Scope, NonHardenedChildIndex)>>,
        Vec<Option<(zip32::Scope, NonHardenedChildIndex)>>,
    ) {
        let coin_type = ChildNumber::new(st.network().coin_type(), true).unwrap();
        let path = |derivations: &BTreeMap<[u8; 33], Bip32Derivation>| match derivations
            .values()
            .collect::<Vec<_>>()[..]
        {
            [] => None,
            [derivation] => {
                let (account, scope, index) =
                    extract_zip_48_fields(derivation, seed_fp, coin_type).unwrap();
                assert_eq!(account, zip32::AccountId::ZERO);
                Some((scope, index))
            }
            _ => panic!("more than one derivation"),
        };
        let mut paths = (vec![], vec![]);
        Verifier::new(pczt.clone())
            .expect("valid PCZT")
            .with_transparent::<Infallible, _>(|bundle| {
                paths.0 = bundle
                    .inputs()
                    .iter()
                    .map(|input| path(input.bip32_derivation()))
                    .collect();
                paths.1 = bundle
                    .outputs()
                    .iter()
                    .map(|output| path(output.bip32_derivation()))
                    .collect();
                Ok(())
            })
            .unwrap();
        paths
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_cosigners_add_their_derivations() {
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account(&fvk);

        // The creator's wallet has observed a settled output at the last internal address of
        // its initial gap window, and so allocates change beyond the window of the cosigners'
        // wallets, which have not.
        let internal_limit = KeysGapLimits::default().internal().get();
        let received_at = st.wallet().chain_height().unwrap().unwrap();
        receive(
            &mut st,
            &fvk.derive_address(zip32::Scope::Internal, last_index(internal_limit))
                .0,
            INTERNAL_LAST_OUTPOINT,
        );
        settle_payment_at::<TestDbFactory>(&mut st, received_at);
        let request = transparent_and_shielded_request(&st);
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeFromTransparentInputs,
        )
        .unwrap();
        let (pczt, input_paths, change_index) = create_pczt(&mut st, account, &fvk, &proposal);
        assert_eq!(change_index, child_index(internal_limit));
        let change_address = fvk.derive_address(zip32::Scope::Internal, change_index).0;

        // A threshold of participants each add their derivations to their own copy using their
        // own wallet, which tracks the same account, and sign it with the keys that the
        // derivations name.
        let signed = keys
            .iter()
            .zip(COSIGNER_SEEDS)
            .take(usize::from(THRESHOLD))
            .map(|(key, seed)| {
                let (mut cosigner_st, cosigner_account) = funded_zip48_account(&fvk);
                let seed_fp = SeedFingerprint::from_seed(&seed).unwrap();
                let (updated, recipients) = add_zip48_cosigner_derivations(
                    cosigner_st.wallet(),
                    cosigner_account,
                    pczt.clone(),
                    &key.to_account_pubkey(),
                    &seed_fp,
                )
                .unwrap()
                .into_parts();
                let change = Zip48OutputRecipient::Account(Zip48AccountAddress::new(
                    zip32::Scope::Internal,
                    change_index,
                    None,
                ));
                assert_eq!(recipients, [Zip48OutputRecipient::Foreign, change]);

                // The change, beyond the cosigner's window, is exposed in its wallet only once
                // the cosigner accepts the PCZT.
                assert_matches!(
                    cosigner_st
                        .wallet()
                        .get_transparent_address_metadata(cosigner_account, &change_address.into()),
                    Ok(None)
                );
                assert_eq!(
                    expose_pczt_change(cosigner_st.wallet_mut(), cosigner_account, &updated)
                        .unwrap(),
                    Some(change_index)
                );
                assert_matches!(
                    cosigner_st
                        .wallet()
                        .get_transparent_address_metadata(cosigner_account, &change_address.into()),
                    Ok(Some(meta)) if matches!(meta.exposure(), Exposure::Exposed { .. })
                );

                let (inputs, outputs) = derivation_paths(&cosigner_st, &updated, &seed_fp);
                assert_eq!(
                    inputs,
                    input_paths.iter().copied().map(Some).collect::<Vec<_>>()
                );
                assert_eq!(
                    outputs,
                    [None, Some((zip32::Scope::Internal, change_index))]
                );
                let paths = inputs.into_iter().flatten().collect::<Vec<_>>();
                let network = cosigner_st.network().network_type();
                sign(&updated, network, key, &paths)
            })
            .collect();

        finish_and_store(&mut st, pczt, signed);
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_cosigner_derivations_reject_other_scripts() {
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account(&fvk);

        // A payment to an internal address of another multisig, as swapped change would be.
        let other_change = other_2_of_3_fvk()
            .derive_address(zip32::Scope::Internal, NonHardenedChildIndex::ZERO)
            .0;
        let request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Transparent(other_change).to_zcash_address(st.network()),
            TRANSPARENT_PAYMENT_VALUE,
        )])
        .unwrap();
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();
        let (pczt, _, change_index) = create_pczt(&mut st, account, &fvk, &proposal);
        let key = keys[0].to_account_pubkey();
        let seed_fp = SeedFingerprint::from_seed(&COSIGNER_SEEDS[0]).unwrap();

        let (cosigner_st, cosigner_account) = funded_zip48_account(&fvk);
        let change_address = fvk.derive_address(zip32::Scope::Internal, change_index).0;

        // A key that does not participate is rejected before anything is recorded.
        assert_matches!(
            add_zip48_cosigner_derivations(
                cosigner_st.wallet(),
                cosigner_account,
                pczt.clone(),
                &AccountPrivKey::from_seed(&TestNetwork, &OUTSIDER_SEED, zip32::AccountId::ZERO)
                    .unwrap()
                    .to_account_pubkey(),
                &SeedFingerprint::from_seed(&OUTSIDER_SEED).unwrap(),
            ),
            Err(Error::Pczt(PcztError::Zip48CosignerDerivation(
                CosignerDerivationError::NotParticipant
            )))
        );
        assert_matches!(
            cosigner_st
                .wallet()
                .get_transparent_address_metadata(cosigner_account, &change_address.into()),
            Ok(Some(meta)) if meta.exposure() == Exposure::Unknown
        );

        // The other multisig's address is reported as an external payment.
        let (_, recipients) = add_zip48_cosigner_derivations(
            cosigner_st.wallet(),
            cosigner_account,
            pczt.clone(),
            &key,
            &seed_fp,
        )
        .unwrap()
        .into_parts();
        assert_eq!(
            recipients,
            [
                Zip48OutputRecipient::Foreign,
                Zip48OutputRecipient::Account(Zip48AccountAddress::new(
                    zip32::Scope::Internal,
                    change_index,
                    None
                ))
            ]
        );

        // Inputs that do not spend from the account.
        let (keys, other_fvk) = signing_multisig(THRESHOLD, &OTHER_MULTISIG_SEEDS);
        let (other_st, other_account) = funded_zip48_account(&other_fvk);
        assert_matches!(
            add_zip48_cosigner_derivations(
                other_st.wallet(),
                other_account,
                pczt,
                &keys[0].to_account_pubkey(),
                &SeedFingerprint::from_seed(&OTHER_MULTISIG_SEEDS[0]).unwrap(),
            ),
            Err(Error::AddressNotRecognized(_))
        );
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_cosigner_derivations_reject_own_derivation_on_foreign_output() {
        /// The public key that the planted derivations name. Its bytes are arbitrary; the
        /// check under test reads only the seed fingerprint of each derivation.
        const PLANTED_PUBKEY: [u8; 33] = [0x02; 33];

        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account(&fvk);

        // A payment to another multisig, which the creator labels with a derivation.
        let foreign = other_2_of_3_fvk()
            .derive_address(zip32::Scope::Internal, NonHardenedChildIndex::ZERO)
            .0;
        let request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Transparent(foreign).to_zcash_address(st.network()),
            TRANSPARENT_PAYMENT_VALUE,
        )])
        .unwrap();
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();
        let (pczt, _, _) = create_pczt(&mut st, account, &fvk, &proposal);
        let foreign_index = 0;
        let plant = |seed: &[u8; 32]| {
            let derivation = Bip32Derivation::parse(
                SeedFingerprint::from_seed(seed).unwrap().to_bytes(),
                vec![],
            )
            .unwrap();
            Updater::new(pczt.clone())
                .expect("valid PCZT")
                .update_transparent_with(|mut updater| {
                    updater.update_output_with(foreign_index, |mut output| {
                        output.set_bip32_derivation(PLANTED_PUBKEY, derivation);
                        Ok(())
                    })
                })
                .unwrap()
                .finish()
        };

        let (cosigner_st, cosigner_account) = funded_zip48_account(&fvk);
        let verify = |pczt| {
            add_zip48_cosigner_derivations(
                cosigner_st.wallet(),
                cosigner_account,
                pczt,
                &keys[0].to_account_pubkey(),
                &SeedFingerprint::from_seed(&COSIGNER_SEEDS[0]).unwrap(),
            )
        };

        // A derivation from another seed is left for its Signer.
        assert_matches!(verify(plant(&OUTSIDER_SEED)), Ok(_));
        // A derivation from the cosigner's own seed is rejected.
        assert_matches!(
            verify(plant(&COSIGNER_SEEDS[0])),
            Err(Error::Pczt(PcztError::ForeignOutputDerivation { output_index }))
                if output_index == foreign_index
        );
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_cosigner_derivations_reject_several_change_outputs() {
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account(&fvk);
        let internal = |index| fvk.derive_address(zip32::Scope::Internal, index).0;

        // A payment to an internal address of the account, next to the change.
        let paid_index = child_index(1);
        let request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Transparent(internal(paid_index)).to_zcash_address(st.network()),
            TRANSPARENT_PAYMENT_VALUE,
        )])
        .unwrap();
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();
        let pczt = st
            .create_pczt_from_proposal::<Infallible, _, Infallible>(
                account,
                OvkPolicy::Discard,
                &proposal,
                None,
            )
            .unwrap();

        let (cosigner_st, cosigner_account) = funded_zip48_account(&fvk);
        assert_matches!(
            add_zip48_cosigner_derivations(
                cosigner_st.wallet(),
                cosigner_account,
                pczt,
                &keys[0].to_account_pubkey(),
                &SeedFingerprint::from_seed(&COSIGNER_SEEDS[0]).unwrap(),
            ),
            Err(Error::DataSource(
                SqliteClientError::MultipleChangeAddresses
            ))
        );

        // Neither internal address is exposed in the cosigner's wallet.
        for index in [NonHardenedChildIndex::ZERO, paid_index] {
            assert_matches!(
                cosigner_st
                    .wallet()
                    .get_transparent_address_metadata(cosigner_account, &internal(index).into()),
                Ok(Some(meta)) if meta.exposure() == Exposure::Unknown
            );
        }
    }

    /// Returns the signatures and required signatures of each transparent input of `pczt`,
    /// and whether all of them are complete.
    #[cfg(feature = "pczt-tests")]
    fn signature_status(pczt: &pczt::Pczt) -> (Vec<(u8, u8)>, bool) {
        let status = pczt
            .transparent_signature_status(SighashPolicy::ALL_ONLY)
            .unwrap();
        (
            status
                .iter()
                .map(|input| (input.signatures(), input.required()))
                .collect(),
            status.iter().all(SignatureStatus::is_complete),
        )
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_signature_status() {
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account(&fvk);
        let request = transparent_and_shielded_request(&st);
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeFromTransparentInputs,
        )
        .unwrap();
        let (pczt, input_paths, _) = create_pczt(&mut st, account, &fvk, &proposal);
        let status = |signatures| {
            (
                vec![(signatures, THRESHOLD); input_paths.len()],
                signatures >= THRESHOLD,
            )
        };
        assert_eq!(signature_status(&pczt), status(0));

        // Each cosigner's copy carries only its own signatures.
        let network = st.network().network_type();
        let signed = keys
            .iter()
            .take(usize::from(THRESHOLD))
            .map(|key| sign(&pczt, network, key, &input_paths))
            .collect::<Vec<_>>();
        for copy in &signed {
            assert_eq!(signature_status(copy), status(1));
        }

        let combined = Combiner::new(signed.clone()).combine().unwrap();
        assert_eq!(signature_status(&combined), status(THRESHOLD));
        assert_matches!(SpendFinalizer::new(combined).finalize_spends(), Ok(_));
        finish_and_store(&mut st, pczt, signed);
    }

    /// Returns the copies of `pczt` to which each of the first [`THRESHOLD`] participants of
    /// `fvk` added its derivations, using its own wallet, and then its signatures.
    #[cfg(feature = "pczt-tests")]
    fn cosigned_copies(
        pczt: &pczt::Pczt,
        keys: &[AccountPrivKey],
        fvk: &zip48::FullViewingKey,
        input_paths: &[(zip32::Scope, NonHardenedChildIndex)],
    ) -> Vec<pczt::Pczt> {
        keys.iter()
            .zip(COSIGNER_SEEDS)
            .take(usize::from(THRESHOLD))
            .map(|(key, seed)| {
                let (cosigner_st, cosigner_account) = funded_zip48_account(fvk);
                let (updated, _) = add_zip48_cosigner_derivations(
                    cosigner_st.wallet(),
                    cosigner_account,
                    pczt.clone(),
                    &key.to_account_pubkey(),
                    &SeedFingerprint::from_seed(&seed).unwrap(),
                )
                .unwrap()
                .into_parts();
                let network = cosigner_st.network().network_type();
                sign(&updated, network, key, input_paths)
            })
            .collect()
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_pczt_txid_is_stable_across_cosigners() {
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account(&fvk);
        let request = transparent_and_shielded_request(&st);
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeFromTransparentInputs,
        )
        .unwrap();
        let (pczt, input_paths, _) = create_pczt(&mut st, account, &fvk, &proposal);
        let txid = pczt.txid().unwrap();

        let signed = cosigned_copies(&pczt, &keys, &fvk, &input_paths);
        for copy in &signed {
            assert_eq!(copy.txid().unwrap(), txid);
        }
        let combined = Combiner::new(signed.clone()).combine().unwrap();
        assert_eq!(combined.txid().unwrap(), txid);

        // A PCZT for another payment from the same funds has another id.
        let other_request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Transparent(PAYMENT_RECIPIENT).to_zcash_address(st.network()),
            TRANSPARENT_PAYMENT_VALUE,
        )])
        .unwrap();
        let other_proposal = propose(
            &mut st,
            account,
            other_request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();
        let (other_pczt, _, _) = create_pczt(&mut st, account, &fvk, &other_proposal);
        assert_ne!(other_pczt.txid().unwrap(), txid);

        assert_eq!(finish_and_store(&mut st, pczt, signed), txid);
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_signature_status_and_txid_on_v6_transactions() {
        // A network on which NU6.3, and so the v6 transaction format, is active from NU5.
        let nu5 = TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activation_height(NetworkUpgrade::Nu5)
            .expect("the default test network activates NU5");
        let network = TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, nu5)
            .expect("the activation heights are in activation order");
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account_on(&fvk, network);
        let request = transparent_and_shielded_request(&st);
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeFromTransparentInputs,
        )
        .unwrap();
        let (pczt, input_paths, _) = create_pczt(&mut st, account, &fvk, &proposal);
        assert_eq!(
            pczt.clone().into_effects().unwrap().version(),
            TxVersion::V6
        );
        let txid = pczt.txid().unwrap();

        let signed = cosigned_copies(&pczt, &keys, &fvk, &input_paths);
        let combined = Combiner::new(signed.clone()).combine().unwrap();
        assert_eq!(
            signature_status(&combined),
            (vec![(THRESHOLD, THRESHOLD); input_paths.len()], true)
        );
        assert_eq!(finish_and_store(&mut st, pczt, signed), txid);
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_cosigner_derivations_report_reused_change() {
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account(&fvk);
        let (mut cosigner_st, cosigner_account) = funded_zip48_account(&fvk);

        // Two wallets in the same state each create a PCZT, and allocate the same change.
        let create = |st: &mut TestState<BlockCache, TestDb, LocalNetwork>, account| {
            let request = transparent_and_shielded_request(st);
            let proposal = propose(
                st,
                account,
                request,
                TransparentChangePolicy::TransparentChangeFromTransparentInputs,
            )
            .unwrap();
            create_pczt(st, account, &fvk, &proposal)
        };
        let (pczt, _, change_index) = create(&mut st, account);
        let (_, _, cosigner_change_index) = create(&mut cosigner_st, cosigner_account);
        assert_eq!(change_index, cosigner_change_index);

        // The cosigner learns that the other PCZT reuses its change.
        let (_, recipients) = add_zip48_cosigner_derivations(
            cosigner_st.wallet(),
            cosigner_account,
            pczt,
            &keys[1].to_account_pubkey(),
            &SeedFingerprint::from_seed(&COSIGNER_SEEDS[1]).unwrap(),
        )
        .unwrap()
        .into_parts();
        let chain_tip = cosigner_st.wallet().chain_height().unwrap();
        assert_eq!(
            recipients,
            [
                Zip48OutputRecipient::Foreign,
                Zip48OutputRecipient::Account(Zip48AccountAddress::new(
                    zip32::Scope::Internal,
                    change_index,
                    chain_tip,
                ))
            ]
        );
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_cosigner_derivations_do_not_reserve_change() {
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (mut st, account) = funded_zip48_account(&fvk);
        let (mut cosigner_st, cosigner_account) = funded_zip48_account(&fvk);
        let key = keys[1].to_account_pubkey();
        let seed_fp = SeedFingerprint::from_seed(&COSIGNER_SEEDS[1]).unwrap();

        // The cosigner verifies as many PCZTs as its gap window has internal addresses, each
        // paying change to a different one, and accepts none of them.
        for _ in 0..KeysGapLimits::default().internal().get() {
            let request = transparent_and_shielded_request(&st);
            let proposal = propose(
                &mut st,
                account,
                request,
                TransparentChangePolicy::TransparentChangeFromTransparentInputs,
            )
            .unwrap();
            let (pczt, _, _) = create_pczt(&mut st, account, &fvk, &proposal);
            add_zip48_cosigner_derivations(
                cosigner_st.wallet(),
                cosigner_account,
                pczt,
                &key,
                &seed_fp,
            )
            .unwrap();
        }

        // The cosigner can still reserve change for a PCZT that it creates.
        let request = transparent_and_shielded_request(&cosigner_st);
        let proposal = propose(
            &mut cosigner_st,
            cosigner_account,
            request,
            TransparentChangePolicy::TransparentChangeFromTransparentInputs,
        )
        .unwrap();
        let (_, _, change_index) = create_pczt(&mut cosigner_st, cosigner_account, &fvk, &proposal);
        assert_eq!(change_index, NonHardenedChildIndex::ZERO);
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_proposal_cannot_be_created_with_a_spending_key() {
        let (mut st, account) = funded_zip48_account(&testnet_2_of_3_fvk());
        let request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Transparent(PAYMENT_RECIPIENT).to_zcash_address(st.network()),
            TRANSPARENT_PAYMENT_VALUE,
        )])
        .unwrap();
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();

        // No unified spending key corresponds to a ZIP 48 account, so a key that the wallet
        // does not know is not recognized.
        let seed = Secret::new(vec![0u8; 32]);
        let usk = UnifiedSpendingKey::from_seed(st.network(), &[0u8; 32], zip32::AccountId::ZERO)
            .unwrap();
        assert_matches!(
            st.create_proposed_transactions::<Infallible, _, Infallible, _>(
                &usk,
                OvkPolicy::Sender,
                &proposal,
            ),
            Err(Error::KeyNotRecognized)
        );

        // The key of another account of the wallet does not own the ZIP 48 inputs.
        let birthday_height = st.wallet().get_account_birthday(account).unwrap();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(birthday_height - 1, BlockHash([0; 32])),
            None,
        );
        let (_, usk) = st
            .wallet_mut()
            .import_account_hd("hd", &seed, zip32::AccountId::ZERO, &birthday, None)
            .unwrap();
        assert_matches!(
            st.create_proposed_transactions::<Infallible, _, Infallible, _>(
                &usk,
                OvkPolicy::Sender,
                &proposal,
            ),
            Err(Error::AddressNotRecognized(_))
        );
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_pczt_requires_an_outgoing_viewing_key_policy() {
        let (mut st, account) = funded_zip48_account(&testnet_2_of_3_fvk());
        let request = transparent_and_shielded_request(&st);
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeFromTransparentInputs,
        )
        .unwrap();

        // The account has no outgoing viewing key for its shielded outputs.
        assert_matches!(
            st.create_pczt_from_proposal::<Infallible, _, Infallible>(
                account,
                OvkPolicy::Sender,
                &proposal,
                None,
            ),
            Err(Error::KeyNotAvailable(PoolType::LEGACY_TRANSPARENT))
        );
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_transparent_spend_needs_no_outgoing_viewing_key() {
        let (mut st, account) = funded_zip48_account(&testnet_2_of_3_fvk());
        let request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Transparent(PAYMENT_RECIPIENT).to_zcash_address(st.network()),
            TRANSPARENT_PAYMENT_VALUE,
        )])
        .unwrap();
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();

        assert_matches!(
            st.create_pczt_from_proposal::<Infallible, _, Infallible>(
                account,
                OvkPolicy::Sender,
                &proposal,
                None,
            ),
            Ok(_)
        );
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn pq_pczt_reserves_zip48_transparent_change() {
        let fvk = testnet_2_of_3_fvk();
        let (mut st, account) = funded_zip48_account_on(&fvk, nu8_network());
        let recipient = EncodedUa::try_from_items(
            Revision::R2,
            vec![Uitem::Data(Receiver::Zip273(Zip273Receiver::from_parts(
                Zip273Scheme::BONSAI,
                [0x5a; 32],
            )))],
        )
        .unwrap();
        let address = zcash_address::ZcashAddress::try_from_encoded(
            &recipient.encode(&st.network().network_type()),
        )
        .unwrap();
        let request = TransactionRequest::new(vec![Payment::without_memo(
            address,
            TRANSPARENT_PAYMENT_VALUE,
        )])
        .unwrap();
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeFromTransparentInputs,
        )
        .unwrap();
        let exp_change_value = change_value(&proposal);
        assert!(exp_change_value > Zatoshis::ZERO);
        let exp_change_address = fvk
            .derive_address(zip32::Scope::Internal, NonHardenedChildIndex::ZERO)
            .0;
        let exp_change = TxOut::new(exp_change_value, exp_change_address.script().into());

        let pczt = st
            .create_pczt_from_proposal::<Infallible, _, Infallible>(
                account,
                OvkPolicy::Discard,
                &proposal,
                None,
            )
            .unwrap();
        let effects = pczt.into_effects().unwrap();
        assert_eq!(effects.version(), TxVersion::V7);
        let bundle = effects.transparent_bundle().unwrap();
        assert_eq!(bundle.vout(), &[exp_change]);
        assert_eq!(bundle.pq_outputs().len(), 1);

        // Drafting the PCZT reserves its change address; the next reservation skips index zero.
        let exp_next_index = child_index(1);
        let reserved = st
            .wallet_mut()
            .reserve_next_n_internal_addresses(account, SINGLE_ADDRESS, TransactionExpiry::NEVER)
            .unwrap();
        assert_matches!(
            reserved.as_slice(),
            [(_, metadata)] if matches!(
                metadata.source(),
                TransparentAddressSource::Zip48 {
                    scope: zip32::Scope::Internal,
                    address_index,
                } if *address_index == exp_next_index
            )
        );
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_cosigner_derivations_reject_pq_outputs() {
        let (keys, fvk) = signing_multisig(THRESHOLD, &COSIGNER_SEEDS);
        let (st, account) = funded_zip48_account_on(&fvk, nu8_network());
        let receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [0x5a; 32]);
        let output = PqOutput::parse(
            u64::from(TRANSPARENT_PAYMENT_VALUE),
            pq::Format::V0.to_byte(),
            receiver.scheme().to_u8(),
            *receiver.commitment(),
            None,
            BTreeMap::new(),
            None,
            BTreeMap::new(),
        )
        .unwrap();
        let bundle = PcztBundle::parse_with_pq(vec![], vec![], vec![], vec![output]).unwrap();
        let network = *st.network();
        let target = network.activation_height(NetworkUpgrade::Nu8).unwrap();
        let parts = PcztParts::from_parts(
            network,
            TxVersion::V7,
            BranchId::Nu8,
            0,
            target,
            Some(bundle),
            None,
            None,
            None,
        );
        let pczt = Creator::build_from_parts(parts).unwrap();
        let key = keys[0].to_account_pubkey();
        let seed_fp = SeedFingerprint::from_seed(&COSIGNER_SEEDS[0]).unwrap();
        let result = add_zip48_cosigner_derivations(st.wallet(), account, pczt, &key, &seed_fp);
        assert_matches!(result, Err(Error::Pczt(PcztError::PqReceiverNotSupported)));
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn orchard_payment_with_pq_receiver_can_create_pczt() {
        let (mut st, zip48_account) = funded_zip48_account_on(&testnet_2_of_3_fvk(), nu8_network());
        let birthday_height = st.wallet().get_account_birthday(zip48_account).unwrap();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(birthday_height - 1, BlockHash([0; 32])),
            None,
        );
        let (account, _) = st
            .wallet_mut()
            .import_account_hd(
                "hd",
                &Secret::new(HD_SEED.to_vec()),
                zip32::AccountId::ZERO,
                &birthday,
                None,
            )
            .unwrap();
        let account = account.id();
        st.scan_cached_blocks(birthday_height, 1);
        let funding_address = st
            .wallet()
            .get_transparent_receivers(account, false, false)
            .unwrap()
            .keys()
            .find_map(|receiver| receiver.legacy().copied())
            .unwrap();
        receive(&mut st, &funding_address, OutPoint::new([9; 32], 0));
        let sk: orchard::keys::SpendingKey =
            Option::from(orchard::keys::SpendingKey::from_bytes([0x2a; 32])).unwrap();
        let orchard = orchard::keys::FullViewingKey::from(&sk)
            .address_at(0u32, zip32::Scope::External)
            .to_raw_address_bytes();
        let recipient = EncodedUa::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Receiver::Orchard(orchard)),
                Uitem::Data(Receiver::Zip273(Zip273Receiver::from_parts(
                    Zip273Scheme::BONSAI,
                    [0x5a; 32],
                ))),
            ],
        )
        .unwrap();
        let address = zcash_address::ZcashAddress::try_from_encoded(
            &recipient.encode(&st.network().network_type()),
        )
        .unwrap();
        let request = TransactionRequest::new(vec![
            Payment::new(
                address,
                Some(TRANSPARENT_PAYMENT_VALUE),
                Some(zcash_protocol::memo::MemoBytes::empty()),
                None,
                None,
                vec![],
            )
            .unwrap(),
        ])
        .unwrap();
        let proposal = propose(
            &mut st,
            account,
            request,
            TransparentChangePolicy::TransparentChangeAllowed,
        )
        .unwrap();
        assert_eq!(
            proposal.steps().first().payment_pools().get(&0),
            Some(&PoolType::IRONWOOD)
        );
        assert_matches!(
            st.create_pczt_from_proposal::<Infallible, _, Infallible>(
                account,
                OvkPolicy::Discard,
                &proposal,
                None,
            ),
            Ok(_)
        );
    }

    #[test]
    fn import_account_zip48_rejects_equivalent_keys() {
        let (mut st, birthday) = test_state();
        let [a, b, c] = TESTNET_KEY_INFO;
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None, None)
            .unwrap();

        // The same keys in another order.
        let permuted = zip48::FullViewingKey::parse_multipath_descriptor(
            &descriptor_2_of(&[c, a, b]),
            &TestNetwork,
        )
        .unwrap();
        assert_matches!(
            st.wallet_mut().import_account_zip48("permuted", &permuted, &birthday, None, None),
            Err(SqliteClientError::AccountCollision(id)) if id == account.id()
        );
        // The collision is detected through the account's P2SH viewing key item.
        let permuted_ufvk =
            UnifiedFullViewingKey::from_p2sh(permuted.to_p2sh_full_viewing_key()).unwrap();
        assert_matches!(
            st.wallet().get_account_for_ufvk(&permuted_ufvk),
            Ok(Some(found)) if found.id() == account.id()
        );

        // The same keys under another key origin.
        let refingerprinted = a.replacen("cdc1947d", "00000000", 1);
        let other_origin = zip48::FullViewingKey::parse_multipath_descriptor(
            &descriptor_2_of(&[&refingerprinted, b, c]),
            &TestNetwork,
        )
        .unwrap();
        assert_matches!(
            st.wallet_mut().import_account_zip48("other origin", &other_origin, &birthday, None, None),
            Err(SqliteClientError::AccountCollision(id)) if id == account.id()
        );

        // The account's UFVK imported directly.
        let ufvk = account.ufvk().unwrap().clone();
        assert_matches!(
            st.wallet_mut().import_account_ufvk(
                "ufvk",
                &ufvk,
                &birthday,
                None,
                None
            ),
            Err(SqliteClientError::AccountCollision(id)) if id == account.id()
        );

        assert_eq!(account_count(&st), 1);
    }

    #[test]
    fn import_account_zip48_rejects_other_network() {
        let (mut st, birthday) = test_state();
        let key_info = [1, 2].map(|seed| {
            AccountPrivKey::from_seed(&MainNetwork, &[seed; 32], zip32::AccountId::ZERO)
                .unwrap()
                .to_account_pubkey()
                .key_info_expression(&MainNetwork)
        });
        let mainnet_fvk = zip48::FullViewingKey::parse_multipath_descriptor(
            &descriptor_2_of(&[&key_info[0], &key_info[1]]),
            &MainNetwork,
        )
        .unwrap();

        assert_matches!(
            st.wallet_mut()
                .import_account_zip48("mainnet", &mainnet_fvk, &birthday, None, None),
            Err(SqliteClientError::Zip48(Zip48Error::ForeignNetwork(_)))
        );
        assert_eq!(account_count(&st), 0);
    }

    /// Returns the cosigner that holds `key`, with [`COSIGNER_SEED_FINGERPRINT`].
    fn testnet_cosigner(key: zip48::AccountPubKey) -> Zip48Cosigner {
        Zip48Cosigner::new(key, SeedFingerprint::from_bytes(COSIGNER_SEED_FINGERPRINT))
    }

    #[test]
    fn import_account_zip48_records_the_cosigner() {
        let fvk = testnet_2_of_3_fvk();
        let [a, b, c] = TESTNET_KEY_INFO;
        for (index, (key, key_info)) in fvk.key_info().iter().zip([a, b, c]).enumerate() {
            let (mut st, birthday) = test_state();
            let exp_cosigner = testnet_cosigner(key.clone());

            // An import succeeds when the wallet and the descriptor disagree about the
            // fingerprint of the master key.
            let (_, xpub) = key_info.split_once('/').unwrap();
            let other_origin = zip48::AccountPubKey::parse_key_info_expression(
                &format!("[00000000/{xpub}"),
                &TestNetwork,
            )
            .unwrap();
            assert_ne!(other_origin.key_info_expression(&TestNetwork), key_info);
            let given = testnet_cosigner(other_origin);

            let account = st
                .wallet_mut()
                .import_account_zip48("multisig", &fvk, &birthday, None, Some(&given))
                .unwrap();

            let cosigner = st.wallet().get_zip48_cosigner(account.id()).unwrap();
            assert_eq!(cosigner, Some(exp_cosigner), "cosigner {index}");
            // Key equality ignores the key origin. The recorded key has the origin that the
            // descriptor gives it, not the origin in the cosigner that the import was given.
            assert_eq!(
                cosigner.map(|c| c.key().key_info_expression(&TestNetwork)),
                Some(key_info.to_string()),
                "cosigner {index}"
            );
            assert_matches!(
                account.source(),
                AccountSource::Imported {
                    derivation: None,
                    ..
                }
            );
        }
    }

    #[test]
    fn get_zip48_cosigner_without_a_recorded_cosigner() {
        let (mut st, birthday) = test_state();
        let ufvk = UnifiedSpendingKey::from_seed(st.network(), &HD_SEED, zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let other_account = st
            .wallet_mut()
            .import_account_ufvk("ufvk", &ufvk, &birthday, None, None)
            .unwrap();
        let watched = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None, None)
            .unwrap();

        assert_matches!(st.wallet().get_zip48_cosigner(other_account.id()), Ok(None));
        assert_matches!(st.wallet().get_zip48_cosigner(watched.id()), Ok(None));
        assert_matches!(
            st.wallet()
                .get_zip48_cosigner(AccountUuid::from_uuid(Uuid::nil())),
            Err(SqliteClientError::AccountUnknown)
        );
    }

    #[test]
    fn import_account_zip48_rejects_a_cosigner_outside_the_account() {
        let (mut st, birthday) = test_state();
        let outsider = AccountPrivKey::from_seed(&TestNetwork, &HD_SEED, zip32::AccountId::ZERO)
            .unwrap()
            .to_account_pubkey();
        let cosigner = testnet_cosigner(outsider);

        assert_matches!(
            st.wallet_mut().import_account_zip48(
                "multisig",
                &testnet_2_of_3_fvk(),
                &birthday,
                None,
                Some(&cosigner)
            ),
            Err(SqliteClientError::Zip48(Zip48Error::CosignerNotParticipant))
        );
        assert_eq!(account_count(&st), 0);
    }

    /// A descriptor can claim a derivation path from which its keys are not derived. A signer
    /// that followed that path would not find the wallet's key.
    #[test]
    fn import_account_zip48_rejects_a_cosigner_at_another_derivation_path() {
        let (mut st, birthday) = test_state();
        let own_key = testnet_2_of_3_fvk().key_info().first().clone();
        let cosigner = testnet_cosigner(own_key);
        let other_account = TESTNET_KEY_INFO.map(|key| key.replacen("/0'/", "/1'/", 1));
        let [a, b, c] = other_account.each_ref().map(String::as_str);
        let fvk = zip48::FullViewingKey::parse_multipath_descriptor(
            &descriptor_2_of(&[a, b, c]),
            &TestNetwork,
        )
        .unwrap();
        assert!(fvk.is_equivalent(&testnet_2_of_3_fvk()));

        assert_matches!(
            st.wallet_mut().import_account_zip48(
                "multisig",
                &fvk,
                &birthday,
                None,
                Some(&cosigner)
            ),
            Err(SqliteClientError::Zip48(Zip48Error::CosignerNotParticipant))
        );
        assert_eq!(account_count(&st), 0);
    }

    #[test]
    fn get_zip48_cosigner_detects_corruption() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let cosigner = testnet_cosigner(fvk.key_info().first().clone());
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None, Some(&cosigner))
            .unwrap();

        // The index after the last key of the account.
        st.wallet()
            .db()
            .conn
            .execute(
                "UPDATE zip48_account_descriptors SET cosigner_index = ?1",
                [fvk.key_info().len()],
            )
            .unwrap();

        assert_matches!(
            st.wallet().get_zip48_cosigner(account.id()),
            Err(SqliteClientError::Zip48(Zip48Error::InvalidStoredCosigner(id)))
                if id == account.id()
        );
    }

    #[test]
    fn import_account_zip48_is_atomic() {
        let (mut st, birthday) = test_state();
        st.wallet()
            .db()
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER fail_descriptor_insert
                 BEFORE INSERT ON zip48_account_descriptors
                 BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
            )
            .unwrap();

        assert_matches!(
            st.wallet_mut().import_account_zip48(
                "multisig",
                &testnet_2_of_3_fvk(),
                &birthday,
                None,
                None
            ),
            Err(SqliteClientError::DbError(_))
        );
        assert_eq!(account_count(&st), 0);
    }

    #[test]
    fn non_zip48_accounts_are_unaffected() {
        let (mut st, birthday) = test_state();
        let seed = Secret::new(vec![0u8; 32]);
        let ufvk = UnifiedSpendingKey::from_seed(st.network(), &[0u8; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let account = st
            .wallet_mut()
            .import_account_ufvk("ufvk", &ufvk, &birthday, None, None)
            .unwrap();
        let (derived, _) = st
            .wallet_mut()
            .import_account_hd(
                "hd",
                &seed,
                zip32::AccountId::ZERO.next().unwrap(),
                &birthday,
                None,
            )
            .unwrap();

        assert_matches!(stored_descriptor(&st, account.id()), Ok(None));
        assert_matches!(stored_descriptor(&st, derived.id()), Ok(None));
        assert_matches!(
            stored_descriptor(&st, AccountUuid::from_uuid(Uuid::nil())),
            Err(SqliteClientError::AccountUnknown)
        );

        // A ZIP 48 account can be imported alongside them.
        let zip48_account = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None, None)
            .unwrap();
        assert_matches!(stored_descriptor(&st, zip48_account.id()), Ok(Some(_)));
        assert_eq!(account_count(&st), 3);
    }

    /// Returns the UIVK carrying exactly the given items.
    fn uivk_from_items(
        st: &TestState<(), TestDb, LocalNetwork>,
        items: Vec<Ivk>,
    ) -> UnifiedIncomingViewingKey {
        let uivk = Uivk::try_from_items(Revision::R2, items.into_iter().map(Uitem::Data).collect())
            .unwrap();
        UnifiedIncomingViewingKey::decode(st.network(), &uivk.encode(&st.network().network_type()))
            .unwrap()
    }

    /// Adds an IVK-only account, as no public API does.
    fn add_ivk_account(
        st: &mut TestState<(), TestDb, LocalNetwork>,
        uivk: UnifiedIncomingViewingKey,
        birthday: &AccountBirthday,
    ) -> Result<crate::wallet::Account, SqliteClientError> {
        st.wallet_mut().db_mut().transactionally(|wdb| {
            add_account(
                wdb.conn.0,
                &wdb.params,
                "ivk",
                &AccountSource::Imported {
                    derivation: None,
                    key_source: None,
                },
                ViewingKey::incoming(uivk)?,
                birthday,
                &GapLimits::default(),
            )
        })
    }

    fn sapling_test_ufvk(st: &TestState<(), TestDb, LocalNetwork>) -> UnifiedFullViewingKey {
        UnifiedSpendingKey::from_seed(st.network(), &[0u8; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
    }

    #[test]
    fn zip48_account_is_not_extended() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None, None)
            .unwrap();

        // A UFVK carrying the account's P2SH viewing key item and a Sapling item.
        let sapling = sapling_test_ufvk(&st).sapling().unwrap().to_bytes();
        let extended = UnifiedFullViewingKey::parse(
            &Ufvk::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(Fvk::P2sh(fvk.to_p2sh_full_viewing_key().to_bytes())),
                    Uitem::Data(Fvk::Sapling(sapling)),
                ],
            )
            .unwrap(),
        )
        .unwrap();
        assert_matches!(
            st.wallet_mut().import_account_ufvk(
                "extended",
                &extended,
                &birthday,
                None,
                None
            ),
            Err(SqliteClientError::AccountCollision(id)) if id == account.id()
        );

        let stored = st.wallet().get_account(account.id()).unwrap().unwrap();
        assert!(!stored.ufvk().unwrap().has_sapling());
        assert_matches!(stored_descriptor(&st, account.id()), Ok(Some(_)));
    }

    #[test]
    fn import_account_zip48_rejects_ivk_account() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let p2sh_ivk = fvk
            .to_p2sh_full_viewing_key()
            .to_incoming_viewing_key()
            .unwrap()
            .to_bytes();
        let sapling_ivk = sapling_test_ufvk(&st)
            .to_unified_incoming_viewing_key()
            .unwrap()
            .sapling()
            .as_ref()
            .unwrap()
            .to_bytes();

        // An IVK-only account, then upgraded to carry the P2SH incoming viewing key item.
        let sapling_only = uivk_from_items(&st, vec![Ivk::Sapling(sapling_ivk)]);
        let with_p2sh = uivk_from_items(
            &st,
            vec![Ivk::P2sh(p2sh_ivk.clone()), Ivk::Sapling(sapling_ivk)],
        );
        let account = add_ivk_account(&mut st, sapling_only, &birthday).unwrap();
        let upgraded = add_ivk_account(&mut st, with_p2sh, &birthday).unwrap();
        assert_eq!(upgraded.id(), account.id());
        let p2sh_ivk_cached: Option<Vec<u8>> = st
            .wallet()
            .db()
            .conn
            .query_row(
                "SELECT p2sh_ivk_item_cache FROM accounts WHERE uuid = :uuid",
                rusqlite::named_params![":uuid": account.id().expose_uuid()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(p2sh_ivk_cached, Some(p2sh_ivk));

        assert_matches!(
            st.wallet_mut().import_account_zip48("multisig", &fvk, &birthday, None, None),
            Err(SqliteClientError::AccountCollision(id)) if id == account.id()
        );
        let stored = st.wallet().get_account(account.id()).unwrap().unwrap();
        assert_matches!(stored.ufvk(), None);
        assert_matches!(stored_descriptor(&st, account.id()), Ok(None));
    }

    #[test]
    fn get_zip48_full_viewing_key_detects_corruption() {
        let (mut st, birthday) = test_state();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None, None)
            .unwrap();
        let [a, b, _] = TESTNET_KEY_INFO;

        let tamper =
            |st: &TestState<(), TestDb, LocalNetwork>, sql: &str, value: Option<String>| {
                st.wallet()
                    .db()
                    .conn
                    .execute(sql, rusqlite::params![value])
                    .unwrap();
            };
        let set_descriptor = "UPDATE zip48_account_descriptors SET multipath_descriptor = ?1";
        let original = stored_descriptor(&st, account.id()).unwrap();
        let original_ufvk = account.ufvk().unwrap().encode(st.network()).unwrap();

        // A descriptor for another policy.
        tamper(&st, set_descriptor, Some(descriptor_2_of(&[a, b])));
        assert_matches!(
            stored_descriptor(&st, account.id()),
            Err(SqliteClientError::Zip48(Zip48Error::DescriptorMismatch(id))) if id == account.id()
        );

        // An unparsable descriptor.
        tamper(&st, set_descriptor, Some("sh(multi(2))".to_owned()));
        assert_matches!(
            stored_descriptor(&st, account.id()),
            Err(SqliteClientError::Zip48(Zip48Error::UnparsableDescriptor(id, _)))
                if id == account.id()
        );
        tamper(&st, set_descriptor, original);

        // No UFVK.
        tamper(&st, "UPDATE accounts SET ufvk = ?1", None);
        assert_matches!(
            stored_descriptor(&st, account.id()),
            Err(SqliteClientError::Zip48(Zip48Error::DescriptorMismatch(id))) if id == account.id()
        );
        tamper(&st, "UPDATE accounts SET ufvk = ?1", Some(original_ufvk));
        assert_matches!(stored_descriptor(&st, account.id()), Ok(Some(_)));
    }

    #[test]
    fn delete_account_removes_descriptor() {
        let (mut st, birthday) = test_state();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None, None)
            .unwrap();
        st.wallet_mut().delete_account(account.id()).unwrap();

        let descriptors: i64 = st
            .wallet()
            .db()
            .conn
            .query_row(
                "SELECT COUNT(*) FROM zip48_account_descriptors",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(descriptors, 0);
    }

    /// A ZIP 48 account serves every request that allows a transparent receiver from the
    /// transparent issue window.
    #[test]
    fn zip48_account_serves_transparent_allowing_requests_from_the_issue_window() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None, None)
            .unwrap();
        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();
        check_transparent_only_issuance(&st, account.id(), |index| {
            fvk.derive_address(zip32::Scope::External, index).0
        });
    }
}
