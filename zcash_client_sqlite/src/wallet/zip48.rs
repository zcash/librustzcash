//! Functions for [ZIP 48] transparent multisig accounts.
//!
//! [ZIP 48]: https://zips.z.cash/zip-0048

use rusqlite::{OptionalExtension, named_params};
use zcash_client_backend::data_api::{
    Account as _, AccountBirthday, AccountPurpose, AccountSource,
};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_keys::keys::transparent::zip48;
use zcash_protocol::consensus;

use crate::{
    AccountUuid, GapLimits,
    error::{SqliteClientError, Zip48Error},
    wallet::{Account, ViewingKey, add_account, get_account_for_ufvk},
};

/// Adds a view-only account whose UFVK has the P2SH viewing key item of `fvk` as its only
/// item, and records the key origins of `fvk` for it.
///
/// Returns [`Zip48Error::ForeignNetwork`] if `fvk` is not for the network of `params`, and
/// [`SqliteClientError::AccountCollision`] if any viewing key item of an existing account
/// matches the P2SH viewing key item of `fvk`.
pub(crate) fn import_account<P: consensus::Parameters>(
    conn: &rusqlite::Transaction,
    params: &P,
    account_name: &str,
    fvk: &zip48::FullViewingKey,
    birthday: &AccountBirthday,
    key_source: Option<&str>,
    gap_limits: &GapLimits,
) -> Result<Account, SqliteClientError> {
    // The descriptor encodes the network through its key prefixes and ZIP 48 coin type, so it
    // can only be read back with parameters for the network of `fvk`.
    let descriptor = fvk.multipath_descriptor(params);
    zip48::FullViewingKey::parse_multipath_descriptor(&descriptor, params)
        .map_err(|e| SqliteClientError::Zip48(Zip48Error::ForeignNetwork(e)))?;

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
            purpose: AccountPurpose::ViewOnly,
            key_source: key_source.map(|s| s.to_owned()),
        },
        ViewingKey::Full(Box::new(ufvk)),
        birthday,
        gap_limits,
    )?;

    conn.execute(
        "INSERT INTO zip48_account_descriptors (account_id, multipath_descriptor)
         VALUES (:account_id, :multipath_descriptor)",
        named_params![
            ":account_id": account.internal_id().0,
            ":multipath_descriptor": descriptor,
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

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        collections::{BTreeMap, HashMap},
        convert::Infallible,
        num::NonZeroU8,
    };

    use ::transparent::{
        address::{Script, TransparentAddress},
        bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    };
    use assert_matches::assert_matches;
    use sapling::zip32::ExtendedSpendingKey;
    use secrecy::Secret;
    use uuid::Uuid;
    use zcash_address::unified::{Encoding as _, Fvk, Ivk, Revision, Ufvk, Uitem, Uivk};
    use zcash_client_backend::{
        data_api::{
            Account as _, AccountBirthday, AccountPurpose, AccountSource, WalletRead, WalletWrite,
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
            Exposure, TransparentAddressMetadata, TransparentAddressSource, WalletTransparentOutput,
        },
    };
    use zcash_keys::keys::transparent::{
        NonHardenedChildIndex, TransparentKeyScope,
        zip48::{self, AccountPrivKey},
    };
    use zcash_keys::{
        address::Address,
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
        value::Zatoshis,
    };
    use zip321::{Payment, TransactionRequest};

    use crate::{
        AccountUuid, GapLimits, ReceivedNoteId,
        error::{SqliteClientError, Zip48Error},
        testing::{
            BlockCache,
            db::{TestDb, TestDbFactory},
        },
        wallet::{ViewingKey, add_account},
    };

    #[cfg(feature = "pczt-tests")]
    use zcash_client_backend::{
        data_api::{
            CoinbaseFilter, InputSource as _,
            wallet::input_selection::{LockFilter, LockedInputPolicy},
        },
        fees::TransactionBalance,
        wallet::OvkPolicy,
    };

    /// The key information vector of a testnet 2-of-3 ZIP 48 account.
    const TESTNET_KEY_INFO: [&str; 3] = [
        "[cdc1947d/48'/1'/0'/133000']tpubDE9EspXeCJu3ciVFfhjKm8GTkGgfBc8i1RsChvLntTNkx6viGEgCYseXMFV4YC3mAH21zzqhxyRmtknvSaKEaQQZm3vMG1srnKvT2dpmcGG",
        "[831865be/48'/1'/0'/133000']tpubDFPibc5SNFJaFdwvqLni6PKE6YMLGYdhgHLb5e1b6ffYDXtQzZXmexaTwYgL2Fw9MPbM3HBvnvrREbZMcWfFwmgVX11jVfyvpPhqiabNFGv",
        "[608a0a46/48'/1'/0'/133000']tpubDEXMyRMoyoLPXdS8FwG8a9Yw9uLE616eyBdAdBmFR8fw8bDnWSFHXDWuUwaCWCMWRXP35UTXw4haHmvQNsHBDvQTLW9H7t9b1JNXBiXr6df",
    ];

    /// The external (`/0/0`) address of the account of [`TESTNET_KEY_INFO`].
    const TESTNET_EXTERNAL_ADDRESS_0: &str = "t298oLtyAScXcjbJHQYmLyA9ogqvqjarEWt";

    /// An exposure depth that includes every exposed address.
    const ANY_EXPOSURE_DEPTH: u32 = u32::MAX;

    /// The number of addresses to reserve when a single one is needed.
    const SINGLE_ADDRESS: usize = 1;

    /// The value of the output received by the ZIP 48 account in the spending test.
    #[cfg(feature = "pczt-tests")]
    const FUNDING_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000_000);

    /// The outpoint of the output received by the ZIP 48 account in the spending test.
    #[cfg(feature = "pczt-tests")]
    const FUNDING_OUTPOINT: OutPoint = OutPoint::fake();

    /// The transparent recipient of the payments proposed from the ZIP 48 account.
    const PAYMENT_RECIPIENT: TransparentAddress = TransparentAddress::PublicKeyHash([7; 20]);

    /// The value of the payment proposed from the ZIP 48 account in the spending test.
    #[cfg(feature = "pczt-tests")]
    const PAYMENT_VALUE: Zatoshis = Zatoshis::const_from_u64(400_000);

    /// The index of the payment in the transaction request of the spending test.
    #[cfg(feature = "pczt-tests")]
    const PAYMENT_INDEX: usize = 0;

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

    fn test_state() -> (TestState<(), TestDb, LocalNetwork>, AccountBirthday) {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );
        (st, birthday)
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
            .import_account_zip48("multisig", &fvk, &birthday, Some("cosigner"))
            .unwrap();

        assert_matches!(
            account.source(),
            AccountSource::Imported {
                purpose: AccountPurpose::ViewOnly,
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
        assert_eq!(stored.purpose(), AccountPurpose::ViewOnly);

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
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None)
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
        assert_matches!(receivers.get(&external_0), Some(m) if is_external_0(m.source()));
        assert_matches!(
            st.wallet().get_transparent_address_metadata(account.id(), &external_0),
            Ok(Some(m)) if is_external_0(m.source())
        );
    }

    /// Returns the addresses of the given account's transparent receivers in `scope`, by index.
    fn receivers_in_scope(
        receivers: &HashMap<TransparentAddress, TransparentAddressMetadata>,
        scope: zip32::Scope,
    ) -> BTreeMap<NonHardenedChildIndex, TransparentAddress> {
        receivers
            .iter()
            .filter_map(|(addr, meta)| match meta.source() {
                TransparentAddressSource::Zip48 {
                    scope: s,
                    address_index,
                } if *s == scope => Some((*address_index, *addr)),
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
            .import_account_zip48("multisig", &fvk, &birthday, None)
            .unwrap();
        let gap_limits = KeysGapLimits::default();

        let (external, internal) = zip48_receivers(&st, account.id());
        for (scope, addresses, limit) in [
            (zip32::Scope::External, &external, gap_limits.external()),
            (zip32::Scope::Internal, &internal, gap_limits.internal()),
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

        // The addresses of an account derived from a seed keep their BIP 44 metadata.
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
        assert!(!receivers.is_empty());
        for meta in receivers.values() {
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
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None)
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
            )
            .unwrap();
        for address in [&external_0, &internal_0] {
            assert_matches!(
                balances.get(address),
                Some((_, balance)) if balance.spendable_value() == RECEIVED_VALUE
            );
        }
        let summary = st
            .wallet()
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .unwrap();
        assert_eq!(
            summary.account_balances()[&account.id()]
                .unshielded_balance()
                .total(),
            (RECEIVED_VALUE + RECEIVED_VALUE).unwrap()
        );
        assert_matches!(
            st.wallet().get_transparent_address_metadata(account.id(), &internal_0),
            Ok(Some(m)) if matches!(
                m.source(),
                TransparentAddressSource::Zip48 { scope: zip32::Scope::Internal, address_index }
                    if *address_index == NonHardenedChildIndex::ZERO
            )
        );

        // Receiving at the last address of each window extends it by a full gap limit.
        let (external, internal) = zip48_receivers(&st, account.id());
        let external_last = last_index(gap_limits.external());
        let internal_last = last_index(gap_limits.internal());
        receive(&mut st, &external[&external_last], EXTERNAL_LAST_OUTPOINT);
        receive(&mut st, &internal[&internal_last], INTERNAL_LAST_OUTPOINT);

        let (external, internal) = zip48_receivers(&st, account.id());
        for (scope, addresses, limit) in [
            (zip32::Scope::External, &external, gap_limits.external()),
            (zip32::Scope::Internal, &internal, gap_limits.internal()),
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
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None)
            .unwrap();
        let account = account.id();
        let gap_limits = KeysGapLimits::default();
        let external_last = last_index(gap_limits.external());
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
        let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts(
            TxVersion::suggested_for_branch(branch_id),
            branch_id,
            0,
            height + 1,
            Some(Bundle {
                vin: vec![TxIn::from_parts(
                    FOREIGN_OUTPOINT,
                    Script::default(),
                    u32::MAX,
                )],
                vout: vec![TxOut::new(RECEIVED_VALUE, address.script().into())],
                authorization: Authorized,
            }),
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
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
            )
            .unwrap();
        assert_matches!(
            balances.get(&address),
            Some((_, balance)) if balance.total() == RECEIVED_VALUE
        );
        let (external, _) = zip48_receivers(&st, account);
        let extended = EXTENDED_WINDOWS * gap_limits.external();
        assert_eq!(external.len(), usize::try_from(extended).unwrap());
    }

    #[test]
    fn zip48_next_available_address() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None)
            .unwrap();
        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();

        // The default address, at index 0, is exposed on import.
        assert_matches!(
            st.wallet().get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys
            ),
            Ok(Some(ua))
                if ua.transparent() == Some(&testnet_address(TESTNET_EXTERNAL_ADDRESS_0))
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
            .get_next_available_address(account.id(), UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .unwrap();
        assert_eq!(index, first_unexposed.into());
        let expected = fvk
            .derive_address(zip32::Scope::External, first_unexposed)
            .0;
        assert_eq!(ua.transparent(), Some(&expected));

        // It is now the last generated address.
        assert_matches!(
            st.wallet().get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys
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
    fn zip48_internal_address_reservation() {
        let (mut st, birthday) = test_state();
        let fvk = testnet_2_of_3_fvk();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &fvk, &birthday, None)
            .unwrap();
        st.wallet_mut().update_chain_tip(birthday.height()).unwrap();
        let internal_limit = KeysGapLimits::default().internal();

        // The whole internal window can be reserved, in index order.
        let reserved = st
            .wallet_mut()
            .reserve_next_n_internal_addresses(
                account.id(),
                usize::try_from(internal_limit).unwrap(),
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
            st.wallet_mut()
                .reserve_next_n_internal_addresses(account.id(), SINGLE_ADDRESS),
            Err(SqliteClientError::ReachedGapLimit(
                TransparentKeyScope::INTERNAL,
                _
            ))
        );

        // An output received at the last reserved address advances the window.
        let (last_address, _) = reserved.last().unwrap();
        receive(&mut st, last_address, INTERNAL_LAST_OUTPOINT);
        assert_matches!(
            st.wallet_mut()
                .reserve_next_n_internal_addresses(account.id(), SINGLE_ADDRESS)
                .as_deref(),
            Ok([(_, meta)]) if matches!(
                meta.source(),
                TransparentAddressSource::Zip48 { scope: zip32::Scope::Internal, address_index }
                    if *address_index == child_index(internal_limit)
            )
        );
    }

    #[test]
    fn zip48_account_has_no_ephemeral_addresses() {
        let (mut st, birthday) = test_state();
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None)
            .unwrap();

        assert_matches!(
            st.wallet_mut()
                .reserve_next_n_ephemeral_addresses(account.id(), SINGLE_ADDRESS),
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
        let initial_chain_state = |network: &LocalNetwork| {
            let birthday_height = std::cmp::max(
                network.activation_height(NetworkUpgrade::Nu5).unwrap(),
                network.activation_height(NetworkUpgrade::Canopy).unwrap() + ZIP212_GRACE_PERIOD,
            );
            ChainState::empty(birthday_height - 1, BlockHash([0; 32]))
        };
        let mut st = TestBuilder::new()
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
            .import_account_zip48("multisig", fvk, &birthday, None)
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
                InputSize::Known(p2sh_input_serialized_len(&redeem_script.weaken()).unwrap())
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
            [ChangeValue::transparent(
                ((funded - payment_value).unwrap() - expected_fee).unwrap()
            )]
        );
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
        let input_size = InputSize::Known(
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
                PoolType::TRANSPARENT
            )))
        );
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn zip48_outputs_cannot_be_spent_yet() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .build();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None)
            .unwrap();

        // Scan a block paying someone else, so that the wallet knows the chain tip.
        let not_our_key = ExtendedSpendingKey::master(&[])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key();
        let (tip, _, _) =
            st.generate_next_block(&not_our_key, AddressType::DefaultExternal, FUNDING_VALUE);
        st.scan_cached_blocks(tip, 1);

        let external_0 = testnet_address(TESTNET_EXTERNAL_ADDRESS_0);
        let output = WalletTransparentOutput::from_parts(
            FUNDING_OUTPOINT,
            TxOut::new(FUNDING_VALUE, external_0.script().into()),
            Some(tip),
            None,
            None,
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&output)
            .unwrap();

        // The output is spendable as far as input selection is concerned.
        assert_matches!(
            st.wallet()
                .get_spendable_transparent_outputs(
                    &external_0,
                    TargetHeight::from(tip + 1),
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    LockFilter::Policy(&LockedInputPolicy::Exclude),
                )
                .as_deref(),
            Ok([utxo]) if utxo.outpoint() == &FUNDING_OUTPOINT
        );
        let request = TransactionRequest::new(vec![Payment::without_memo(
            Address::Transparent(PAYMENT_RECIPIENT).to_zcash_address(st.network()),
            PAYMENT_VALUE,
        )])
        .unwrap();

        // A proposal that spends it, with the remainder as fee.
        let utxo = WalletTransparentOutput::from_parts(
            FUNDING_OUTPOINT,
            TxOut::new(FUNDING_VALUE, external_0.script().into()),
            Some(tip),
            None,
            None,
            None,
        )
        .unwrap();
        let proposal = Proposal::single_step(
            request,
            BTreeMap::from([(PAYMENT_INDEX, PoolType::TRANSPARENT)]),
            vec![utxo],
            None,
            tip,
            TransactionBalance::new(vec![], (FUNDING_VALUE - PAYMENT_VALUE).unwrap()).unwrap(),
            StandardFeeRule::Zip317,
            TargetHeight::from(tip + 1),
            ConfirmationsPolicy::MIN,
            // is_shielding
            false,
            // ironwood_active
            false,
        )
        .unwrap();

        // Building a transaction that spends it is not supported.
        assert_matches!(
            st.create_pczt_from_proposal::<Infallible, _, Infallible>(
                account.id(),
                OvkPolicy::Sender,
                &proposal,
                None,
            ),
            Err(Error::ProposalNotSupported)
        );
    }

    #[test]
    fn import_account_zip48_rejects_equivalent_keys() {
        let (mut st, birthday) = test_state();
        let [a, b, c] = TESTNET_KEY_INFO;
        let account = st
            .wallet_mut()
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None)
            .unwrap();

        // The same keys in another order.
        let permuted = zip48::FullViewingKey::parse_multipath_descriptor(
            &descriptor_2_of(&[c, a, b]),
            &TestNetwork,
        )
        .unwrap();
        assert_matches!(
            st.wallet_mut().import_account_zip48("permuted", &permuted, &birthday, None),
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
            st.wallet_mut().import_account_zip48("other origin", &other_origin, &birthday, None),
            Err(SqliteClientError::AccountCollision(id)) if id == account.id()
        );

        // The account's UFVK imported directly.
        let ufvk = account.ufvk().unwrap().clone();
        assert_matches!(
            st.wallet_mut().import_account_ufvk(
                "ufvk",
                &ufvk,
                &birthday,
                AccountPurpose::ViewOnly,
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
                .import_account_zip48("mainnet", &mainnet_fvk, &birthday, None),
            Err(SqliteClientError::Zip48(Zip48Error::ForeignNetwork(_)))
        );
        assert_eq!(account_count(&st), 0);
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
            .import_account_ufvk("ufvk", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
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
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None)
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
                    purpose: AccountPurpose::ViewOnly,
                    key_source: None,
                },
                ViewingKey::Incoming(Box::new(uivk)),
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
            .import_account_zip48("multisig", &fvk, &birthday, None)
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
                AccountPurpose::ViewOnly,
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
            st.wallet_mut().import_account_zip48("multisig", &fvk, &birthday, None),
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
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None)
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
            .import_account_zip48("multisig", &testnet_2_of_3_fvk(), &birthday, None)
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
}
