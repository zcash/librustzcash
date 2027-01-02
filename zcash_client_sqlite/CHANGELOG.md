# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Future releases are
indicated by the `PLANNED` status in order to make it possible to correctly
represent the transitive `semver` implications of changes within the enclosing
workspace.

## [Unreleased]

## [0.25.0-pre.0] - 2026-12-31

### Added
- `zcash_client_sqlite::error`:
  - `SqliteClientError::{AccountBirthdayAfterKeyBirthday, UnsupportedViewingKey,
    UnsupportedViewingKeyItem}`
  - `Zip48Error::{CosignerNotParticipant, InvalidStoredCosigner}`
- `zcash_client_sqlite::pool_migration::sapling_ironwood`
- `zcash_client_sqlite::wallet::init::WalletMigrator::pending_migrations`

### Changed
- Migrated to `zcash_protocol 0.13.0-pre.0`, `zcash_address 0.16.0-pre.0`,
  `zcash_primitives 0.33.0-pre.0`, `zcash_keys 0.19.0-pre.0`, `pczt 0.12.0-pre.0`,
  `zcash_client_backend 0.27.0-pre.0`, `zcash_pool_migration 0.4.0-pre.0`,
  `sapling-crypto 0.10.1`, `rusqlite 0.42`, `schemerz-rusqlite 0.420`.
- MSRV is now 1.92.
- The following now require `P` to implement `zcash_protocol::zip315::Parameters` in
  addition to `zcash_protocol::consensus::Parameters`. The network types of
  `zcash_protocol` implement it. An application that defines its own network type must
  implement it for that type.
  - The implementations of `WalletRead`, `WalletTest` and `WalletWrite` for
    `WalletDb<_, P, _, _>`
  - `zcash_client_sqlite::wallet::init::init_wallet_db`
  - `zcash_client_sqlite::wallet::init::WalletMigrator::init_or_migrate`
  - `zcash_client_sqlite::zewif::import_wallet`
- The default address of a new account has the default receivers of the epoch that
  `zcash_protocol::zip315::Parameters::epoch` returns for the account birthday. On
  Mainnet and Testnet, the default address of an account whose birthday is at or
  after NU8 activation has no Sapling receiver, unless the viewing key of the
  account has no Orchard item.
- `zcash_client_sqlite::WalletDb::import_account_ufvk` now returns
  `SqliteClientError::AccountBirthdayAfterKeyBirthday` if the supplied birthday
  or the birthday retained on upgrade is later than the UFVK's birthday height.
  Use the key's birthday height or an earlier height.
- `zcash_client_sqlite::WalletDb` now returns an error when it imports or loads an
  account whose UFVK holds a post-quantum P2SH item (typecode `0x04`). It previously
  stored the account without the post-quantum receivers of that item. The error is
  `SqliteClientError::UnsupportedViewingKeyItem`, or
  `SqliteClientError::UnsupportedViewingKey` if `zcash_keys` cannot derive an incoming
  viewing key from the UFVK.
- The methods of `zcash_client_sqlite::pool_migration::orchard_ironwood::PoolMigrations`
  take and return `zcash_pool_migration::engine::MigrationState<OrchardToIronwood>`.
  Reading a migration fails with `Error::Corrupt` if a stored nullifier is not a
  canonical Orchard nullifier.
- For a transparent outpoint with the wrong pool, `OutputLockStore::lock_outputs`
  returns `LockError::LockFailure` and `OutputLockStore::unlock_output` returns
  `Ok(false)`.
- The `output_pool` column of the `v_tx_outputs` view, and the `pool` column of the
  `v_received_outputs` and `v_received_output_spends` views, hold `5` for a
  post-quantum transparent output, where they held `0`. Code `0` now means a legacy
  transparent output only. A migration changes the stored pool of each existing sent
  post-quantum output to `5`.
- The `v_migration_transactions` and `v_transactions_with_pending_migrations` views also
  report the scheduled transactions of Sapling to Ironwood migrations. A transaction
  that is not built yet, in the state `planned`, has no row. A transaction that spends a
  note of the migration itself stays in that state until the note is mined, and can
  return to it when the wallet is truncated, by a reorg or by a rewind on an unchanged
  chain. `v_migration_transactions` has a new `crossing` column, which is
  `orchard_ironwood` or `sapling_ironwood`: the submodule of
  `zcash_client_sqlite::pool_migration` whose store reads the migration of the row.
- Schema: a migration renames the `orchard_change` column of the
  `orchard_ironwood_migration_transactions` table to `source_change`. Its values do not
  change. A query that reads the column directly must use the new name.
- Schema: the `scan_queue` table stores `ScanPriority::PriorityRecovery` as priority
  code 45.

### Fixed
- `zcash_client_sqlite::pool_migration::orchard_ironwood::PoolMigrations::take_transaction_for_broadcast`
  records a broadcast migration transaction in the wallet with its scheduled
  height as its target height. It previously recorded the height one above it.
- The progress that `WalletRead::get_wallet_summary` reports no longer counts
  Orchard notes as expected in blocks before NU5 activation. Previously a wallet
  that had no Orchard tree sizes for such blocks could report recovery as
  incomplete after it had scanned every block below the recover-until height.
- The progress that `WalletRead::get_wallet_summary` reports now counts Ironwood
  notes, for both scanning and recovery. Previously it counted only Sapling and
  Orchard notes, so progress could appear complete while blocks that contain
  Ironwood notes were still unscanned.
- The recovery progress that `WalletRead::get_wallet_summary` reports is now
  complete once the wallet has scanned every block below the recover-until height.
  Previously it could remain incomplete until the wallet also scanned the block at
  the recover-until height.
- The progress that `WalletRead::get_wallet_summary` reports now uses a corrected
  estimate of the notes in unscanned blocks, for a pool with fewer than two
  complete subtrees. Previously the estimate was slightly too high.
- `WalletDb`'s implementation of `WalletRead::get_account_ids` now returns the
  accounts in the order in which they were created. Previously the order was
  unspecified, and an account could precede one created before it.
- An import that adds an item to the viewing key of an existing account now updates
  the addresses of the account. A migration does the same for each account that an
  earlier version upgraded.
  - If a new Sapling item changes the default address, the wallet records that
    address as an exposed address of the account. Previously,
    `WalletRead::list_addresses` omitted the address, and
    `WalletWrite::get_next_available_address` could return it as a new address.
  - If the key gains a transparent item, the wallet watches the transparent
    addresses of the account, including the transparent receiver of the default
    address. Previously, the wallet did not detect payments to them.
  - If the key gains a list of post-quantum P2SH receivers,
    `WalletWrite::get_next_available_address` does not return the receiver that the
    default address holds.
## [0.24.0] - 2026-12-16

### Added
- `zcash_client_sqlite::error`:
  - `SqliteClientError::{PqHistoryFilterMismatch, PqReceiverConflict, PqReceiverGap,
    PqReceiverMismatch, PqReceiversNotProvisioned, PqSpendingKeyMismatch,
    PqSpendingKeyModeMismatch, PqWindowFull, PruneAboveWalletBirthday,
    UnparsableRedeemScript, UnsupportedStoredAddressScope, Zip48Address}`
  - `SqliteClientError::{InvalidStoredPublicKeyLength, StandaloneAddressesNotSupported}`,
    with the `transparent-inputs` feature
  - `SqliteClientError::{MultipleChangeAddresses, Zip48}` and `Zip48Error`, with the
    `zip-48` feature
  - `Zip48AddressError`
- `zcash_client_sqlite::wallet::init::WalletMigrationError::{RepeatedP2shPublicKey,
  UnparsableViewingKey}`
- `zcash_client_sqlite::WalletDb::anchor_retention`
- `pq_spent` and `pq_received` columns on `v_transactions` and
  `v_transactions_with_pending_migrations`.
- A `zip-48` feature, under which `WalletDb` implements the `zip-48` methods of
  `WalletRead` and `WalletWrite`.
- The `pq-transparent` feature. With it, when `init_wallet_db` or `WalletMigrator`
  receives the wallet seed, it answers the post-quantum receiver request of each account
  that the seed derives: it stores each requested post-quantum P2SH receiver, and records
  the public key of that receiver. It also registers the public key of each stored
  post-quantum receiver of a seed-derived account that has none, so that coins sent to
  that receiver become spendable; a stored receiver that the seed does not derive at its
  key index remains without a key, and the call logs a warning for it and completes.
  `WalletDb::create_account` and `WalletDb::import_account_hd` answer the post-quantum
  receiver request of the account that they add in the same way.
- The test-only `pq-transparent-tests` feature, which enables tests that derive
  post-quantum transparent keys.

### Changed
- Migrated to `orchard 0.17.0`, `pczt 0.11.0`, `sapling-crypto 0.10.0`,
  `zcash_address 0.15.1`, `zcash_client_backend 0.26.0`, `zcash_encoding 0.6.0`,
  `zcash_keys 0.18.1`, `zcash_pool_migration 0.3.0`, `zcash_primitives 0.32.1`,
  `zcash_protocol 0.12.1`, `zcash_script 0.7.1`, and `zcash_transparent 0.13.1`.
- MSRV is now 1.91.
- The `transparent-key-import` feature now enables `zcash_script/descriptor` and
  `bip32/secp256k1-ffi`.
- `zcash_client_sqlite::pool_migration::orchard_ironwood::FinalizeError` no longer
  implements `UnwindSafe` or `RefUnwindSafe`.
- `WalletDb`'s `WalletWrite::prune_scan_queue_below` returns
  `SqliteClientError::PruneAboveWalletBirthday`, and leaves the scan queue
  unchanged, when `height` is above the wallet birthday.
- `WalletDb`'s implementation of `WalletWrite::put_blocks` reports a note
  commitment tree conflict as `PutBlocksError::Continuity` rather than as
  `SqliteClientError::PutBlocksCommitmentTree`, which now carries only other
  note commitment tree errors.
- `WalletDb`'s implementation of `WalletWrite::put_blocks` reports a block at
  an already-scanned height whose hash differs from the stored hash as
  `PutBlocksError::Continuity(ScanError::BlockHashMismatch)` rather than as
  `SqliteClientError::BlockConflict`, so
  `zcash_client_backend::data_api::chain::scan_cached_blocks` reports it as
  `Error::Scan(ScanError::BlockHashMismatch)`.
- `WalletWrite::update_chain_tip`, and any operation that disturbs the wallet's
  anchor — `rewind_to_chain_state`, `truncate_to_height`,
  `truncate_to_chain_state`, or importing an account whose birthday is below the
  prior wallet birthday — gives the queued ranges of the chain-tip pruning
  window `ScanPriority::Anchor` priority, so `suggest_scan_ranges` returns them
  ahead of every range other than `Verify` ranges. `Scanned`, `Verify`, and
  `Ignored` ranges keep their priority.
- The spendability rule for shielded notes now uses a per-note
  `witness_settled_height` column on `*_received_notes` (replacing the prior
  boolean `witness_stabilized` flag). The stored value is the note's settled
  height: every block from the note's own block through it has been scanned. A
  note is spendable when it has a settled height; no `scan_queue` range above
  `Scanned` priority overlaps the portion of the chain-tip pruning window at or
  below the anchor height the confirmations policy implies at the current chain
  tip (a not-yet-scanned tip extension strictly above that anchor does not
  suspend spendability); no such range overlaps the blocks above the settled
  height, through the earlier of the chosen anchor height and the end of the
  note's shard; the chosen anchor's tree root is constructable; and the note has
  met its confirmations-policy threshold. A truncation of wallet data (`rewind_to_chain_state`,
  `truncate_to_height`, or `truncate_to_chain_state`) clears any settled height
  above the truncation height; affected notes become spendable again once the
  wallet rescans the blocks above their remaining settled height.
  `rewind_to_chain_state` first advances each settled height through the blocks
  already scanned. Migration to this schema is automatic.
- `WalletWrite::put_blocks` creates note commitment tree checkpoints only within
  `PRUNING_DEPTH` blocks of the chain tip, and creates one at every scanned
  height in that window whether or not the block carries a shielded output.
  Scanning older blocks no longer creates checkpoints, and a wallet that is
  synced to the tip always holds a checkpoint at the anchor height its
  confirmations policy implies.
- `WalletRead::get_target_and_anchor_heights`, and the anchor used by
  `get_wallet_summary`, `propose_transfer`, and `propose_shielding`, now
  returns the highest checkpoint at or below `min_confirmations` below the
  target only when every block between that checkpoint and that depth has
  been scanned, so that the anchor's tree state is the state at that depth;
  otherwise it returns `None`. It previously returned that checkpoint
  unconditionally. A wallet whose scanned height lags the chain tip by
  `min_confirmations` blocks or more therefore reports no spendable shielded
  balance, and proposals fail with `ScanRequired`, until it has scanned to
  that depth.
- Public items of `zcash_client_sqlite` that take or return
  `TransparentKeyScope`, `NonHardenedChildIndex` or other transparent key
  types now use the types in `zcash_keys::keys::transparent` instead of the
  types of the same names in `zcash_transparent::keys`. Update imports from
  `zcash_transparent::keys::X` to `zcash_keys::keys::transparent::X`.
- `WalletDb`'s note and transparent output selection, `get_wallet_summary`'s
  uneconomic balance buckets, and `check_witnesses` classify a note or output as
  uneconomic when its value is at or below the ZIP 317 marginal fee in effect at
  the target height (`zcash_primitives::transaction::fees::zip317::marginal_fee`:
  1000 zatoshis once the ZIP 2009 fee reduction is in effect). Previously the
  threshold was always 5000 zatoshis.
- The Orchard -> Ironwood migration store persists
  `zcash_pool_migration::engine::MigrationTransaction::orchard_change`; rows that
  predate the column read back as `None`. For a pending migration transfer,
  `v_migration_transactions`' `value_received` and
  `v_transactions_with_pending_migrations`' `total_received` include that change, `fee`
  and `fee_paid` are the per-note fee buffer net of it, and `has_change` is `1` when it
  is present. Previously the received value was the crossing value, the fee the whole
  buffer, and `has_change` always `0`.
- For an account whose unified viewing key has a P2SH viewing key item:
  - `WalletDb` reports derived transparent addresses with the source `TransparentAddressSource::Zip48`.
  - `WalletWrite::reserve_next_n_ephemeral_addresses` returns `SqliteClientError::AddressGeneration(AddressGenerationError::UnsupportedTransparentKeyScope(_))`.
- For an account whose unified viewing key has a P2SH viewing key item:
  - `WalletDb` generates and tracks the external and internal ZIP 48 gap addresses of the account. Before, it tracked only the default address of the account.
  - `WalletWrite::get_next_available_address` returns the next unexposed external ZIP 48 address.
  - `WalletRead::get_last_generated_address_matching` accepts a P2SH receiver where the request requires a transparent receiver.
  - If two accounts carry the same P2SH viewing key item, only the account that was added first generates and tracks its addresses.
- `WalletDb::select_spendable_transparent_outputs` and `WalletDb::get_spendable_transparent_outputs` report the serialized size of an input that spends an output received at a ZIP 48 address of an account, from the redeem script that the P2SH viewing key item of the account derives for the address. Before, they left the input size unknown. They return `SqliteClientError::Zip48Address` if that redeem script cannot be derived.
- The `zip48_account_descriptors` migration fails with `WalletMigrationError::RepeatedP2shPublicKey` if the unified viewing key of an account has a P2SH viewing key item that holds the same public key more than once. `zcash_keys` no longer decodes such a key. Remove the account with an earlier version of this crate before the upgrade.
- The functions that read the metadata of a stored standalone transparent address return `SqliteClientError::UnparsableRedeemScript`, `SqliteClientError::InvalidStoredPublicKeyLength` or `SqliteClientError::StandaloneAddressesNotSupported` in place of `SqliteClientError::CorruptedData`.
- The wallet issues and reserves transparent addresses of every key scope only within the ZIP 333 window over payments with `zcash_keys::keys::transparent::window::SETTLEMENT_DEPTH` confirmations. A mined payment that is not yet settled no longer lets `WalletWrite::get_next_available_address`, `WalletWrite::reserve_next_n_ephemeral_addresses` or `WalletWrite::reserve_next_n_internal_addresses` issue addresses past the previous window; they return `SqliteClientError::ReachedGapLimit` until the payment settles. The `GapMetadata` that the wallet reports for an exposed transparent address now places it relative to that settled window. The index at `NonHardenedChildIndex::MAX` can now be issued.
- The wallet releases a reserved internal or ephemeral address once no mined transaction pays it, the block at the expiry height of its reserving transaction has `zcash_keys::keys::transparent::window::SETTLEMENT_DEPTH` confirmations, and every stored transaction that pays it has a non-zero expiry height with `SETTLEMENT_DEPTH` confirmations and was reported unmined, through `WalletWrite::set_transaction_status`, at a chain tip at or above that expiry height. To obtain these reports, `WalletRead::transaction_data_requests` returns `TransactionDataRequest::GetStatus` for each such unmined transaction once the chain tip reaches its expiry height. A reservation made before this release is never released. An address passed to `WalletWrite::mark_transparent_addresses_exposed` is never released.
- `WalletWrite::get_next_available_address` with a request that requires a post-quantum P2SH receiver now issues the first unissued receiver of the ZIP 333 issue window among those stored with `WalletWrite::store_pq_p2sh_receivers`, as a post-quantum-only Unified Address, whether or not the account's UIVK carries a post-quantum list; it previously returned `AddressGeneration(ReceiverTypeNotSupported(PQ_P2SH))` for an account whose UIVK has no such list. It returns `SqliteClientError::PqReceiversNotProvisioned` when the wallet lacks receivers of the window, `SqliteClientError::PqWindowFull` when every receiver of the window is issued, and `AddressGeneration(ReceiverTypeNotSupported(ORCHARD))` for a request that also requires an Orchard receiver. `WalletRead::get_last_generated_address_matching` now also selects among the issued post-quantum-only Unified Addresses, and returns the key index of such an address as its diversifier index. For a request that requires a post-quantum P2SH receiver, it no longer returns `BadAccountData` for an account whose UIVK has no post-quantum list. `WalletRead::list_addresses` now includes exposed post-quantum-only addresses.
- `zcash_client_sqlite::WalletDb` implementations of transparent receiver-facing `InputSource` and `WalletRead` methods now accept or return `zcash_keys::address::TransparentReceiver`.
- `zcash_client_sqlite::SqliteClientError::AddressNotRecognized` now carries a `zcash_keys::address::TransparentReceiver` instead of a `TransparentAddress`.
- `zcash_client_sqlite::WalletDb`: `WalletWrite::put_received_transparent_utxo` previously returned `SqliteClientError::AddressNotRecognized` for every post-quantum output. It now stores an output that pays a post-quantum P2SH receiver of the wallet. The unshielded balances of `WalletRead::get_wallet_summary`, `WalletRead::get_transparent_balances` (with `TransparentKeyOrigin::Pq`) and the `v_transactions` and `v_tx_outputs` views include such outputs. `InputSource::get_unspent_transparent_output` does not return them, and `InputSource::select_spendable_transparent_outputs` does not select them.
- `WalletDb::get_wallet_summary` and `WalletDb::get_transparent_balances` report
  post-quantum transparent funds separately from legacy transparent funds. A confirmed
  post-quantum coin counts as spendable when the wallet holds the public key of its
  receiver; otherwise an economically relevant, unlocked post-quantum coin is reported as
  pending spendability. Spending a post-quantum P2SH receipt before coinbase maturity
  requires evidence that its funding transaction was not coinbase; a UTXO reply alone
  does not establish this.
- `zcash_client_sqlite::WalletDb`:
  - `WalletRead::transaction_data_requests` now also returns a `TransactionsInvolvingAddress` request for the mined history of each watched post-quantum receiver, from the account birthday or the end of the history already checked. With the `spend-index` feature it also returns a `GetSpendingTx` request for each stored post-quantum coin whose spend is unknown.
  - `WalletRead::transaction_data_requests` requests no history of a post-quantum receiver below the NU8 activation height, and none on a network where NU8 does not activate. Each `TransactionsInvolvingAddress` request for a post-quantum receiver runs from the first unchecked height at or above the later of the account birthday and the NU8 activation height to the chain tip.
  - `WalletRead::get_transparent_receivers` returns the post-quantum P2SH receivers that the wallet watches for the account.
  - `WalletWrite::schedule_next_check` previously returned `None` for a post-quantum receiver. It now schedules the next check of the receiver's history.
  - `WalletWrite::notify_address_checked` previously made no update for a post-quantum receiver. It now records that the receiver's history is checked up to `as_of_height`, if the request starts at or before the first unchecked block. It returns `SqliteClientError::PqHistoryFilterMismatch` for a request that is not for mined transactions and all outputs.
- ZIP 333 outputs are selectable after the signer’s public key and mode are registered. Receiver-only wallets continue to track these outputs without selecting them for spending. Sent transactions record ZIP 333 change and spend links, and immediately credit outputs that pay a known post-quantum receiver of any wallet account.
- `WalletDb::get_address_for_index`, with the `transparent-inputs` feature: a request that requires a post-quantum P2SH receiver, which the account's UIVK lacks at the given index, now returns the post-quantum-only address of the receiver stored at that key index with `store_pq_p2sh_receivers`, instead of an error. The issue window does not apply: the receiver of any stored key index is given out.

### Removed
- The `zip-233` feature flag. The ZIP 233 APIs of `zcash_primitives` no longer require it.

### Fixed
- `WalletWrite::put_blocks`, `WalletWrite::store_decrypted_tx`,
  `WalletWrite::set_transaction_status`, and
  `WalletWrite::put_received_transparent_utxo` now extend the scan queue when
  they learn of a block above the known chain tip, so the queue stays
  contiguous from the wallet birthday to the tip. Previously a range scanned
  above the queue's coverage, or a transaction or transparent output mined
  above the known tip, left the intervening heights absent from the queue and
  from `suggest_scan_ranges`.
- `WalletDb`'s implementation of `WalletRead::find_account_for_address` now
  returns the account whose viewing key derives a given Sapling address, even
  if the wallet has not generated that address. Previously it returned
  `Ok(None)` unless the address was a receiver of an address that the wallet
  had generated.
- `WalletDb`'s implementation of `WalletRead::find_account_for_address` now
  returns the account that controls the P2PKH address with the same public key
  hash as a given TEX address. Previously it returned `Ok(None)` for every TEX
  address.
- `WalletWrite::put_received_transparent_utxo` now queues the transaction that
  created the output for enhancement, where the wallet does not hold its data,
  and queues the output for spend detection.
- With `transparent-inputs`, the wallet now detects transparent funds received
  at, or spent from, an address that was added to the wallet after the
  transaction was stored. Previously a transaction was checked only against
  the addresses that the wallet held when it stored the transaction. A
  migration applies the check to the transactions that an existing wallet
  already stores.
- With `transparent-inputs`, when the wallet detects that an account received
  or spent transparent funds in a block below the account's birthday, it now
  lowers the birthday to that block's height.
  `WalletRead::suggest_scan_ranges` then returns the blocks from the new
  birthday (or Sapling activation, if later) up to the previous birthday,
  including blocks that were already scanned. The migration that checks stored
  transactions can lower a birthday in this way.
- The wallet now records the sending account for the outputs of a transaction
  that it stored before learning that one of its accounts funded it.
  Previously `v_tx_outputs.from_account_uuid` and
  `v_received_outputs.sent_note_id` stayed `NULL` for such outputs, so a
  transfer between two accounts of one wallet appeared as a receipt from an
  unknown sender. A migration corrects the transactions that an existing
  wallet already stores.
- `WalletDb`'s implementations of `WalletRead::get_transaction` and
  `LowLevelWalletRead::get_unknown_fee_spenders_of` now return an unmined
  transaction exactly as stored when its stored expiry height is missing or
  zero. Previously they rebuilt such a transaction from its parts, which
  dropped the Ironwood bundle of a v6 transaction and replaced the consensus
  branch ID that a v5 or later transaction commits to. The returned
  transaction then had a different txid, and `WalletWrite::store_decrypted_tx`
  could record a wrong fee for it.
- A one-time migration queues missing transaction enhancement and spend detection for transparent outputs already stored by the wallet.
- `WalletDb::select_spendable_transparent_outputs` reports the serialized size of an input that spends an output received at a standalone P2SH address, as `get_spendable_transparent_outputs` does. Before, a proposal that spent such an output failed with `FeeError::UnknownP2shInputs`. Both functions now return `SqliteClientError::UnparsableRedeemScript` if the stored redeem script of the address cannot be parsed. Before, they left the input size unknown.
- `WalletDb`'s implementation of `WalletWrite::get_next_available_address` now
  returns the next unexposed address of an account whose viewing key has only a
  transparent item when the request allows, but does not require, a transparent
  receiver, as `UnifiedAddressRequest::ALLOW_ALL` does. Previously it returned
  `AddressGenerationError::NoSatisfiableReceiver` for such a request.
- `zcash_client_sqlite::zewif` seed fingerprint decoding now rejects Bech32m encodings with nonzero or excess (> 4 bits) trailing padding bits.
- When the lowest used transparent address index of an account and key scope is at or above the gap limit, the gap now starts at index 0, as BIP 44 specifies: the wallet issues addresses only below the gap limit and no longer derives addresses after that used index. Previously the gap started after the used index.
- Transparent addresses past the end of the gap are now reported with `GapMetadata::BeyondGap` instead of `GapMetadata::InGap` with a position at or past the gap limit.
- Without the `spend-index` feature, `WalletRead::transaction_data_requests` now requests a search for the spend of a transparent output only when that output is due for one. Before, another wallet output of the same transaction could make it due, also when its address was ephemeral.
- `zcash_client_sqlite::zewif::import_wallet` now checks every seed and every standalone transparent spending key in the secret store before it delivers any entry to the `SecretSink`. If one of these entries is invalid, or does not match the fingerprint or public key that the document records for it, the sink receives no entry.
- `zcash_client_sqlite::zewif::import_wallet` now returns `ZewifImportError::TransparentKeyMismatch` for a standalone transparent key whose recorded public key is compressed but whose WIF encoding marks the key as uncompressed. It previously registered the compressed address of such a key.
- `zcash_client_sqlite::WalletDb` selects transparent and ZIP 333 outputs for a payment only once each output has the trusted or untrusted confirmations that `ConfirmationsPolicy` requires of it, even when `allow_zero_conf_shielding` is `true`. A transparent output is trusted if it was received at an internal receiver, if its transaction spends an output of the same account, or if its transaction is marked as trusted; trusted outputs, such as the wallet's own ZIP 333 change, no longer wait for the untrusted confirmations.
- `zcash_client_sqlite::WalletDb`'s `WalletRead::get_wallet_summary`, `WalletRead::get_transparent_balances` and `WalletDb::get_wallet_snapshot` report a transparent or post-quantum output as spendable only once a payment can spend it, that is, once the output has the confirmations that `ConfirmationsPolicy` requires of it for `SpendPurpose::Payment`, whatever `allow_zero_conf_shielding`; they previously reported every such output as spendable at once when `allow_zero_conf_shielding` was `true`, and a trusted output only at the untrusted depth otherwise.
- `zcash_client_sqlite::WalletDb`'s `WalletRead::get_wallet_summary`, `WalletRead::get_transparent_balances` and `WalletDb::get_wallet_snapshot` report the value of a transparent or post-quantum change output (an output that the wallet sent to itself, or received at an internal receiver) that lacks only the confirmations that a payment requires of it in `Balance::change_pending_confirmation`, which was previously zero for transparent funds, and the value of any other output that is not yet spendable in `Balance::value_pending_spendability`.
- `zcash_client_sqlite::WalletDb`'s `WalletRead::get_transparent_balances` no longer reports a legacy transparent output that lacks the required confirmations as spendable.
- `zcash_client_sqlite::WalletDb`'s `WalletRead::get_transparent_balances` reports the value of a coinbase output that has not reached coinbase maturity as `Balance::value_pending_spendability`, as the wallet summary does, rather than as spendable.
- `zcash_client_sqlite::WalletDb`'s implementation of `WalletRead::get_received_outputs` reports the confirmations that a transparent or ZIP 333 output requires for the requested `SpendPurpose`; it previously reported them for a shielding transaction only, and treated every transparent output as one that the wallet had not sent to itself. An output whose transaction spends an output of the same account is trusted, so a payment requires the trusted confirmations of it.
- `WalletDb`'s implementation of `WalletRead::get_received_outputs` no longer returns the outputs of a transaction that the wallet sent to recipients outside the wallet.

## [0.23.0] - 2026-10-21

### Added
- `WalletDb` implements
  `zcash_client_backend::data_api::InputSource::get_change_receivers`, from the
  items of the account's unified incoming viewing key.
- `WalletDb` implements
  `zcash_client_backend::data_api::WalletWrite::set_account_name`.
- `zcash_client_sqlite::error::SqliteClientError::UnifiedEncoding`
- `WalletDb` implements the storage-trait methods newly added to
  `zcash_client_backend`: `WalletWrite::queue_rescan` and, behind
  `transparent-inputs`, `WalletRead::{get_unspent_transparent_outpoints,
  get_transparent_receiver_accounts}` and
  `ll::LowLevelWalletWrite::track_block_transparent_spends`.
- `WalletSnapshot` and `WalletDb::get_wallet_snapshot`.
- `zewif::ZewifImportReport::transactions_deferred_no_chain_tip`

### Changed
- Migrated to `bip0039 0.14`, `bip32 0.6`, `group 0.14`,
  `incrementalmerkletree 0.9`, `jubjub 0.11`, `orchard 0.16`, `pczt 0.10.0`,
  `rand_core 0.10`, `sapling-crypto 0.9`, `schemerz 0.3`,
  `schemerz-rusqlite 0.371`, `secp256k1 0.33`, `shardtree 0.8`,
  `zcash_address 0.14.0`, `zcash_client_backend 0.25.0`, `zcash_keys 0.17.0`,
  `zcash_pool_migration 0.2.0`, `zcash_primitives 0.31.0`,
  `zcash_proofs 0.31.0`, `zcash_protocol 0.11.0`, `zcash_script 0.6`,
  `zcash_transparent 0.11.0`, and `zip32 0.3`.
- MSRV is now 1.89
- `SqliteClientError` has a new variant `DivergedCheckpoints { pool, height }`.
  When a pool's note commitment tree has checkpoints above and below the
  truncation height but none at it, truncating or rewinding the wallet now
  fails with this variant instead of `SqliteClientError::CorruptedData`.
- `zcash_client_sqlite::pool_migration::orchard_ironwood::PoolMigrations::take_transaction_for_broadcast`
  takes an additional `rng` first argument that implements `rand_core::{Rng, CryptoRng}`.
- The `R` parameter of `WalletDb` must now implement `rand_core::Rng` in place
  of `rand_core::RngCore` wherever it previously required the latter.
- The types in `zcash_client_sqlite::util` (`Clock`, `SystemClock`, and
  `util::testing::FixedClock`) are now re-exports of the same-named types in
  `zcash_client_backend::util`.
- `WalletWrite::import_account_ufvk` accepts a transparent-only unified full
  viewing key; it previously failed with
  `AddressGenerationError::NoSatisfiableReceiver`. The resulting account's
  default address is a transparent-only ZIP 316 Revision 2 (`tu`) Unified
  Address.
- `WalletDb::put_blocks` records the transparent outputs that pay a wallet
  account and the spends of the wallet's transparent outputs, for blocks
  scanned from both compact and full block data. A spend observed before the
  output it spends has been discovered is resolved when that output is
  discovered.
- `zewif::ZewifImportReport::transactions_without_wallet_relevance` no longer
  counts transactions deferred to the post-import rescan for lack of a chain
  tip; these are counted by `transactions_deferred_no_chain_tip`.
- Unified addresses and viewing keys written to the wallet database now support
  ZIP 316 Revision 2. They are encoded at Revision 0 when Revision 0 can
  represent them, and at Revision 2 otherwise. Rows written earlier are not
  re-encoded.
- `WalletRead::list_addresses` now also returns the transparent receiver that
  the wallet tracks at the index of an exposed unified address that omits it,
  as an `Address::Transparent` entry with that diversifier index.
- `WalletDb::check_witnesses` now requires `P: consensus::Parameters`.
- A transaction whose expiry height the wallet does not know is now assumed to
  expire after the default expiry delta for the mempool height at which the wallet
  first observed it (120 blocks from NU7 activation onward), instead of after 40
  blocks. This determines when the wallet stops counting such a transaction's
  spends, and how long it keeps requesting the transaction's status. Without the
  `spend-index` feature, the block range that the wallet requests when it searches
  for a spend of a non-ephemeral transparent output likewise uses the default
  expiry delta for the range's start height.
- `WalletWrite::put_received_transparent_utxo` now records an unmined output as
  first observed at the mempool height (the block after the chain tip), instead
  of at the chain tip.
- From NU7 activation, the wallet retains anchor checkpoints on the scaled ZIP 318
  anchor grid (every 432 blocks rather than every 144).

### Fixed
- The `full_account_ids` migration no longer rejects a wallet whose stored UFVK
  is encoded at a different ZIP 316 revision from the one the migration derives.
- Upgrading a wallet database whose `support_zcashd_wallet_import` migration
  ran before 2025-09-16 no longer fails with `NOT NULL constraint failed:
  accounts_new.zcashd_legacy_address_index`.
- Reading back a stored unmined transaction with a zero expiry height (such as
  a coinbase transaction imported from a zcashd wallet before any chain scan)
  no longer fails with a "Consensus branch ID not known" error when the wallet
  has a view of the chain tip.
- `zewif::import_wallet` now establishes the wallet's view of the chain tip
  from the document (the maximum of its export height and its transactions'
  mined heights, clamped to the wallet birthday) whenever at least one account
  was imported and account import itself did not establish one. A document
  whose accounts all had birthdays at or below Sapling activation previously
  had every transaction deferred to the post-import rescan.
- The `v_tx_outputs` view now includes its documented `diversifier_index_be`
  column; queries naming it previously failed with "no such column".
- The `v_transactions` and `v_transactions_with_pending_migrations` views no
  longer multiply a sending account's row by the number of distinct groups the
  transaction's outputs were received into, where a group is an account of the
  wallet and the outputs no account of the wallet received form one further
  group. `account_balance_delta`, `total_spent`, `total_received`,
  `received_note_count`, `spent_note_count`, and the received-note contribution
  to `memo_count` were each scaled by that count; `sent_note_count` reported
  the notes of the largest single group instead of all of them.
- `wallet::init::init_wallet_db` and `wallet::init::WalletMigrator::init_or_migrate`
  no longer fail on wallets containing accounts imported by UIVK.
- `WalletDb`'s implementation of
  `zcash_client_backend::data_api::ll::LowLevelWalletRead::get_unknown_fee_spenders_of`
  now returns only transactions that spend a transparent output of the given
  transaction. It previously returned every transaction with an unknown fee
  that spends any transparent output received by the wallet.

## [0.22.0] - 2026-08-18

### Added
- `zcash_client_sqlite`:
  - `WalletDb::transactionally_with_extension`, which performs wallet
    operations and writes to application-owned `ext_`-prefixed tables (created
    via `WalletMigrator::with_external_migrations`) atomically in one database
    transaction, and `ExtensionTransaction`, the restricted statement executor
    it provides to the closure. `ExtensionTransaction::{execute, query_row}`
    run under a SQLite authorizer that permits reads of any table, permits
    `INSERT`/`UPDATE`/`DELETE` only against `ext_`-prefixed tables, and denies
    everything else, including DDL, `PRAGMA`, `ATTACH`/`DETACH`, and
    transaction control.
  - `WalletDb::{with_anchor_retention_interval, set_anchor_retention_interval}`,
    which configure the interval on which note commitment tree checkpoints are
    retained as durable anchors. The setting governs the grid the next pool
    migration is planned against; the grid an in-flight migration was committed
    under is recorded with it and keeps being retained.
  - `WalletDb::{get_unspent_ironwood_notes_at_historical_height,
    generate_ironwood_witnesses_at_historical_height}`
  - `WalletDb` implements the storage-trait methods `zcash_client_backend
    0.24.0` adds, including `WalletRead::get_wallet_recover_until`,
    `WalletWrite::{prune_scan_queue_below, reserve_next_n_internal_addresses,
    import_standalone_transparent_pubkeys}`, the `OutputLockStore` methods, and
    `WalletCommitmentTrees::{get_sapling_subtree_root, get_orchard_subtree_root,
    get_ironwood_subtree_root, with_ironwood_tree_mut}`.
- `zcash_client_sqlite::error`:
  - `SqliteClientError::{PutBlocksCommitmentTree, TruncateCommitmentTree,
    FeeRuleError, BackendError}` and the `BackendError` the last wraps. The
    first two record the shielded pool and, respectively, the block range being
    added or the height being truncated to when a note commitment tree error
    occurs; both cases previously surfaced as the generic `CommitmentTree`
    variant.
- `zcash_client_sqlite::pool_migration`, which implements `zcash_pool_migration`'s
  `PoolMigrationRead` / `PoolMigrationWrite` store traits over tables in the
  wallet database, persisting each account's in-progress Orchard -> Ironwood
  (ZIP 318) migration. Requires the `orchard` feature.
  - `orchard_ironwood::PoolMigrations`, constructed by
    `PoolMigrations::for_account(params, clock, conn, account)`, with
    `migration_lock_owners`, `take_transaction_for_broadcast`,
    `cancel_migration`, `latest_migration`, `list_migrations`, and
    `get_migration_by_id`.
  - `orchard_ironwood::{Error, FinalizeError}`
  - `{MigrationUuid, MigrationSummary, CancelOutcome}`
- `zcash_client_sqlite::wallet::init::migrations`:
  - Release-state constants for every published version whose migration-graph
    state had none: `V_0_7_0`, `V_0_8_0_RC1`, `V_0_8_0_RC4`, `V_0_8_0_RC5`,
    `V_0_8_1`, `V_0_20_0`, `V_0_22_0_RC1`, `V_0_22_0_RC2`, `V_0_22_0_RC5`, and
    `V_0_22_0_RC6`.
  - `ids` module, behind the `unstable` feature, exposing the identifier of
    each individual internal migration, so that an external migration can be
    anchored against unreleased schema. These identifiers are unstable; move
    the anchor to the release constant that covers it once that release exists.
- `zcash_client_sqlite::zewif`, behind the new `zewif` feature, for importing
  wallets from the Zcash Wallet Interchange Format. `import_wallet` ingests a
  ZeWIF document into an initialized `WalletDb` in a single transaction,
  delivering encountered spending-key material to a caller-supplied
  `SecretSink` (`DiscardSecrets` drops it) and returning a `ZewifImportReport`
  (including `addresses_never_exposed`); failures are reported as
  `ZewifImportError`. The report is detailed by `ImportedAccount`,
  `SkippedAccount`, `AccountSkipReason`, `SkippedTransparentKey`,
  `TransparentKeySkipReason`, and `BirthdayBasis`.
- Schema and views:
  - Persistence of the Ironwood value pool, behind the `orchard` feature.
    Migrations add the `ironwood_received_notes` and
    `ironwood_received_note_spends` tables, the Ironwood note commitment tree
    tables and views, the `ironwood_commitment_tree_size` and
    `ironwood_action_count` columns on `blocks`, and a `note_version` column on
    `orchard_received_notes` (existing rows backfilled as version 2); the
    `v_received_outputs` and `v_received_output_spends` views carry Ironwood
    notes under pool code 4, so they appear in `v_transactions`,
    `v_tx_outputs`, and the balances derived from them. Scan-range planning
    extends suggested ranges to complete Ironwood subtrees from NU6.3.
  - Support for `WalletWrite::import_standalone_transparent_address` (under the
    `transparent-key-import` feature): a watch-only transparent address is
    stored as a `key_scope = -1` row of the `addresses` table with neither
    imported-material column set, admitted by a migration that relaxes the
    table's constraint. Importing the corresponding pubkey or redeem script
    with `WalletWrite::import_standalone_transparent_pubkey` /
    `import_standalone_transparent_script` upgrades such a row in place.
    Outputs received by an address imported without key material contribute to
    the account balance but are excluded from spendable-output selection.
  - A `zip318_kind` column on the `transactions` table and on `v_transactions`,
    recording how each transaction classifies against ZIP 318 so that a wallet
    can label a pool-migration transaction without a migration plan. Both the
    pool-migration store and `WalletWrite::store_transactions_to_be_sent`
    classify a transaction as they store it, and enhancement classifies it once
    it has mined. The column defaults to the code for NOT CLASSIFIED, which a
    client must render as "no label yet" rather than as "not a migration
    transaction": rows written before the column existed keep the default and
    need the transaction rescanned.
  - A `pool_crossing_value` column on `v_transactions`, non-`NULL` exactly for
    a wholly-shielded wallet-internal transaction that moved the account's own
    funds into a pool it spent nothing from, carrying the amount that crossed.
    Use `pool_crossing_value IS NOT NULL` as the classification predicate, and
    present that value as the migrated amount: `account_balance_delta` for such
    a transaction is just the negated fee, and `total_spent` / `total_received`
    overstate the crossing whenever the transaction also returns change to a
    pool it spent from.
  - The `v_migration_transactions` view: one row per scheduled pool-migration
    transaction, with its identity, kind, lifecycle state, scheduled and expiry
    heights, values, and ZIP 318 classification code.
  - The `v_transactions_with_pending_migrations` view: `v_transactions` plus
    the scheduled migration transactions projected into the same column shape.
    `v_transactions` itself is unchanged.
  - A migration adding `lock_expiry_height` and `lock_owner` columns to the
    `sapling_received_notes`, `orchard_received_notes`,
    `ironwood_received_notes`, and `transparent_received_outputs` tables,
    backing the note locking that `zcash_client_backend`'s proposal-creation
    functions perform.
  - A `UNIQUE` index on `addresses.cached_transparent_receiver_address`, making
    account-by-transparent-address lookups index-backed and enforcing that each
    transparent receiver belongs to at most one address record. The migration
    that adds it resolves pre-existing duplicates in place — within one account
    by keeping a canonical record and repointing received outputs to it, across
    accounts by derivation from each account's viewing key — and aborts on a
    cross-account duplicate that no unique record can be verified for.
- The additive `ignore-expensive-tests` feature, which compiles expensive tests
  but marks them ignored for broad `--all-features` runs.
- `zcash_client_sqlite::testing`:
  - `db::TestDbFactory::file_backed`, and `db::TestDb::{conn, conn_mut}` for
    tests that open a sibling store over the wallet database's own connection.

### Changed
- MSRV is now 1.88
- Migrated to `zcash_protocol 0.10.5`, `zcash_address 0.13.0`,
  `zcash_transparent 0.10.0`, `zip321 0.9.0`, `zcash_keys 0.16.1`,
  `zcash_primitives 0.30.1`, `zcash_proofs 0.30.0`, `orchard 0.15`,
  `shardtree 0.7`, `zcash_client_backend 0.24.0`, `zcash_pool_migration 0.1.0`.
- The `orchard` feature is now enabled by default. Consumers that require a
  smaller feature set should disable default features and enable only the
  features they need.
- Every public error enum in this crate is now `#[non_exhaustive]`; a `match`
  over any of them must include a wildcard arm: `error::SqliteClientError`,
  `FsBlockDbError`, `pool_migration::orchard_ironwood::Error`,
  `wallet::commitment_tree::Error`, `wallet::init::WalletMigrationError`, and
  `zewif::ZewifImportError`.
- `zcash_client_sqlite`:
  - `WalletWrite::store_transactions_to_be_sent` upserts each transaction's
    sent-output records, so storing a transaction the wallet has already
    recorded replaces that record instead of failing.
  - `WalletWrite::truncate_to_height` and `rewind_to_chain_state` accept a
    target that a pool's note commitment tree checkpoints do not cover,
    whenever the truncation leaves that pool's tree in a consistent state: an
    empty or lagging tree is left untouched, and a tree whose checkpoints all
    postdate the target is reset to the roots of subtrees completed at or below
    it. A rewind that would destroy witness data the rescan will not re-create
    is refused as `RequestedRewindInvalid`, and a pool with checkpoints both
    above and below the target but none at it is still reported as corruption.
    Callers that relied on `RequestedRewindInvalid` for an uncovered height
    should note that the truncation now succeeds. Truncation additionally rolls
    every stored pool migration back to the height truncated to, in the same
    database transaction, so an application calling
    `MigrationState::truncate_to_height` from a reorg hook should stop.
  - Behind the `spend-index` feature,
    `WalletRead::transaction_data_requests` emits
    `TransactionDataRequest::GetSpendingTx` for transparent spend detection
    instead of `TransactionsInvolvingAddress`. The latter is still emitted for
    ephemeral-address discovery, and for spend detection when `spend-index` is
    disabled.
  - `testing::db::TestDbFactory::default` and `testing::BlockCache::default`
    use isolated in-memory SQLite databases.
- The `zip-233` feature also enables `zcash_client_backend/zip-233`, and the
  `pczt-tests` feature also enables this crate's `orchard` and
  `transparent-inputs` features.

### Fixed
- `zcash_client_sqlite`:
  - Note selection draws the oldest eligible notes first, ordering by note
    commitment tree position. Notes were previously drawn in scan-discovery
    order, which for a restored wallet prefers its most recently discovered —
    typically newest — notes.
  - Transaction status requests are generated from explicit, durable
    observation intent. A sent transaction is queried by txid only when this
    wallet cannot observe one of its shielded spends or outputs; intent remains
    dormant while a transaction is mined and becomes active again after a chain
    rewind. Redundant requests previously synthesized for wallet-observable
    shielded transactions are no longer produced.
  - Value in immature transparent coinbase outputs is reported as pending
    spendability in wallet-summary account balances, rather than counted as
    spendable before the output reaches coinbase maturity.
- `zcash_client_sqlite::wallet::init::migrations`:
  - `V_0_8_0` held the leaf state of the 0.8.1 release rather than 0.8.0's. The
    constant now records the true 0.8.0 state, and the 0.8.1 state it
    previously held is the new `V_0_8_1`. An external migration anchored on
    `V_0_8_0` now anchors one migration earlier in the graph, which cannot
    invalidate its ordering.
- Schema and views:
  - The `to_address` column of `v_tx_outputs` reports a transparent output
    received by the wallet at the transparent receiver address itself rather
    than at a unified address containing that receiver, and for an output the
    wallet created, the recipient address recorded at construction time takes
    precedence over the receiving address.

## [0.21.1] - 2026-06-19

### Fixed
- Fixed a bug in `WalletDb::delete_account` that caused it to fail with
  `rusqlite::Error::InvalidParameterName(":address")` when the account being
  deleted was referenced by a `sent_notes` row via its `to_account_id` column
  (for example, after an internal transfer to an address belonging to the
  account being deleted). The `sent_notes` update statement bound a parameter
  named `:address` while the SQL expected `:to_address`.

## [0.21.0] - 2026-06-02

### Changed
- Migrated to `zcash_protocol 0.9.0`, `zcash_address 0.12.0`, `zcash_transparent 0.8.0`, `zip321 0.8.0`, `zcash_keys 0.14.0`, `zcash_primitives 0.28.0`, `zcash_proofs 0.28.0`.

### Fixed
- Updated to crate versions that fix an Orchard soundness vulnerability
  (GHSA-ww9q-8r59-xv46) and Orchard non-canonical proof size issue
  (GHSA-2x4w-pxqw-58v9).

## [0.20.2] - 2026-05-07

### Fixed
- Scan-progress accounting (`subtree_scan_progress`) no longer counts outputs
  from blocks whose enclosing scan-queue range has been re-queued for
  scanning. Previously, a wallet that had scanned blocks and then re-queued
  the corresponding range (for example as a consequence of adding a new
  account whose birthday lies within already-scanned territory) would
  over-report scan progress, because the re-queued blocks remained in the
  `blocks` table and were still counted as scanned.

## [0.20.1] - 2026-05-06

### Fixed
- This release fixes a bug in progress estimation that can occur when rewinding
  to a height prior to any existing wallet birthday as a consequence of adding
  an account.

## [0.20.0] - 2026-04-27

### Added
- The following columns have been added to the exposed `v_tx_outputs` view:
  - `transaction_id`
  - `tx_mined_height`
  - `tx_trust_status`
  - `recipient_key_scope`
- `zcash_client_sqlite::TxRef`
- `impl<'a> Borrow<rusqlite::Transaction<'a>> for zcash_client_sqlite::SqlTransaction<'a>`
- `impl zcash_client_backend::data_api::ll::LowLevelWalletRead for WalletDb`
- `impl zcash_client_backend::data_api::ll::LowLevelWalletWrite for WalletDb`
- `impl Hash for zcash_client_sqlite::{ReceivedNoteId, UtxoId, TxRef}`
- `impl {PartialOrd, Ord} for zcash_client_sqlite::UtxoId`
- `impl zcash_keys::keys::transparent::gap_limits::AddressStore for WalletDb`
  (behind the `transparent-inputs` feature flag)
- `zcash_client_sqlite::AccountRef` is now public.
- `impl<'conn, P, CL, R> WalletWrite for WalletDb<SqlTransaction<'conn>, P, CL, R>` to
  enable calling `WalletWrite` methods inside `WalletDb::transactionally` (amortizing the
  database transaction overhead).
- `WalletDb::get_unspent_orchard_notes_at_historical_height` returns all Orchard
  notes that existed and were unspent at a given height.
- `WalletDb::generate_orchard_witnesses_at_historical_height` generates Merkle
  witnesses at a historical height using an ephemeral in-memory
  `shardtree::store::memory::MemoryShardStore`.
- Two new `orchard`-gated variants have been added to
  `zcash_client_sqlite::error::SqliteClientError` to surface the failure modes
  of `WalletDb::generate_orchard_witnesses_at_historical_height`:
  - `HistoricalFrontierInvalid(shardtree::error::InsertionError)` —
    the caller-supplied frontier is inconsistent with the shard data
    reconstructed from the wallet at the requested height.
  - `HistoricalWitnessUnavailable { position, height }` — no witness can be
    produced for the specified position at the specified height (the wallet
    most likely has not synced through that height).
  Shard-read failures continue to surface via the existing
  `SqliteClientError::CommitmentTree` variant.

### Changed
- Migrated to `sapling-crypto 0.7`, `orchard 0.13`, `zcash_encoding 0.4`,
  `zcash_protocol 0.8`, `zcash_address 0.11`, `zip321 0.7`, `zcash_transparent 0.7`,
  `zcash_primitives 0.27`, `zcash_proofs 0.27`, `zcash_keys 0.13`, `pczt 0.6`,
  `zcash_client_backend 0.22`
- The `accounts` table now stores IVK item caches instead of FVK item caches for
  collision detection. A new `p2sh_ivk_item_cache` column is reserved for future
  ZIP 316 Revision 2 P2SH support.
- Account collision detection now uses IVK-based matching, which catches collisions
  between FVK-imported and IVK-imported accounts. Importing an FVK over an existing
  IVK-only account is treated as a capability upgrade if the existing IVK items are
  a subset of those derivable from the new FVK.
- The `InputSource::get_spendable_transparent_outputs` implementation now
  accepts an `output_filter: TransparentOutputFilter` parameter. When set to
  `CoinbaseOnly`, the SQL query restricts results to outputs from coinbase
  transactions (identified by `tx_index = 0`).
- Migrated to `orchard 0.13`, `sapling-crypto 0.7`.
- Renamed `zcash_client_sqlite::error::PubkeyImportConflict` to
  `zcash_client_sqlite::error::StandaloneImportConflict`
- P2SH UTXOs returned by `get_spendable_transparent_outputs` now include a
  precomputed input size for accurate ZIP 317 fee estimation.
- Added a `witness_stabilized` column to the `sapling_received_notes` and
  `orchard_received_notes` tables. The column is set to 1 at the end of each
  scan batch (and once as a backfill by the `witness_stabilized_notes`
  migration) for notes whose containing shard is fully Scanned and whose
  `subtree_end_height` has received at least `PRUNING_DEPTH` confirmations.

### Removed
- `zcash_client_sqlite::GapLimits` use `zcash_keys::keys::transparent::GapLimits` instead.
- `zcash_client_sqlite::UtxoId` contents are now private.
- The inadvertently-exposed `zcash_client_sqlite::chain::migrations::blockmeta::init`
  module has been removed from the public API.

### Fixed
- `get_transparent_balances` no longer fails for standalone transparent addresses
  that have no `TransparentKeyScope`. Previously, it would error when encountering
  a `KeyScope` that could not be converted to a `TransparentKeyScope`.
- Notes are now consistently treated as having "uneconomic value" if their value is less
  than **or equal to** the marginal fee. Previously, some call sites only considered
  note uneconomic if their value was less than the marginal fee.
- `zcash_client_sqlite::WalletDb::update_chain_tip` now correctly handles tips prior to
  Sapling activation.

## [0.19.5] - 2026-03-10

### Fixed
- The following APIs no longer crash in certain regtest mode configurations with
  fewer NUs active:
  - `WalletDb::{create_account, import_account_hd, import_account_ufvk}`
  - `WalletDb::get_wallet_summary`
  - `WalletDb::truncate_to_height`

## [0.18.12, 0.19.4] - 2026-02-26

### Fixed
- Updated to `shardtree 0.6.2` to fix a note commitment tree corruption bug.

## [0.19.3] - 2026-02-19

### Fixed
- Migration no longer crashes in regtest mode.

## [0.18.11, 0.19.2] - 2026-01-30

### Fixed
- Migration no longer fails for wallets last written with certain older versions
  of the crate.

## [0.18.10, 0.19.1] - 2025-11-25

### Fixed
- Fixes a SQL bug that causes unspent note metadata queries to fail.

## [0.19.0] - 2025-11-05

### Added
- `zcash_client_sqlite::wallet::init::migrations::V_0_19_0`

### Changed
- MSRV is now 1.85.1.
- Migrated to `zcash_protocol 0.7`, `zcash_address 0.10`, `zip321 0.6`,
  `zcash_transparent 0.6`, `zcash_primitives 0.26`, `zcash_proofs 0.26`,
  `prost 0.14`, `rusqlite 0.37`.
- The implementation of `zcash_client_backend::WalletWrite` for `WalletDb` has
  additional type constraints. The `R` type parameter is now constrained to
  types that implement `RngCore`.
- The default gap limit for ephemeral address generation has been changed from
  5 addresses to 10. Now that ephemeral addresses are being used for more
  single-use-address use cases than just transactions sending to TEX addresses,
  the case that there will be a series of unused addresses (for example, for
  swap refunds) becomes more common.

### Fixed
- A bug was fixed in `WalletDb::get_transaction` that could cause transaction
  retrieval to return an error instead of `None` for transactions for which the
  raw transaction data was not available.

## [0.18.9] - 2025-10-22

### Fixed
- Fixes a problem whereby dust-valued transparent outputs in the wallet could
  disrupt shielding operations.
- Fixes a bug wherein `WalletDb::get_transparent_balances` was returning
  balance for ephemeral addresses, contradicting its documented requirements.

## [0.18.8] - YANKED

## [0.18.7] - 2025-10-16

### Fixed
- Fixes a data persistence error that could result in a violation of the
  `transactions.min_observed_consistency` constraint.

## [0.18.6] - 2025-10-16

### Fixed
- Fulfilled transaction enhancement requests are now deleted once it is
  determined that there is no wallet involvement with the transaction.

## [0.18.5] - 2025-10-14

### Changed
- This release regularizes our approach to determining when outputs belonging
  to the wallet are unspent. We now track the block height at which we first
  observe a transaction; for transactions discovered by scanning the mempool
  and transactions generated by the wallet, this is equivalent to the mempool
  "height".
- This release introduces a more robust approach to the management of
  transaction status requests. It ensures that we continue to query for
  transaction status for a given transaction until we have positive
  confirmation that either:
    - the transaction has definitely expired, or
    - if expiry information is unavailable, that the transaction has not been
      mined for at least 140 blocks since the block height at which we first
      observed the transaction.

## [0.18.4] - 2025-10-08

### Fixed
- This modifies balance calculation to explicitly ignore balance held in
  ephemeral addresses. This will be altered in a future release; at present,
  the only use of ephemeral addresses is as interstitial addresses in TEX
  address transfers, and so it is safe to ignore these funds. Funds would only
  appear in the case of a partial TEX transfer failure or funds being returned
  to a TEX address, which would not be detected by normal scanning but which
  could be detected by the new mempool detection logic implemented by Zashi.

## [0.18.3] - 2025-09-30

### Changed
- The `zcash_client_sqlite` implementation of `WalletWrite::update_chain_tip`
  now ensures that a transaction status request is queued for any transactions
  for which we do not have mined-height information and which are known to be
  unexpired.
- Transaction status requests are no longer deleted until the transaction in
  question is positively known to be expired.

## [0.18.2] - 2025-09-28

### Changed
- The `zcash_client_sqlite` implementation of `InputSource::get_unspent_transparent_output`
  now correctly selects transparent UTXOs with zero confirmations.

## [0.18.1] - 2025-09-25

### Fixed
- This fixes a bug in zcash_client_sqlite-0.18.0 that could result in
  underreporting of wallet balance.

## [0.18.0] - YANKED

### Added
- A `zcashd-compat` feature flag has been added in service of being able to
  import data from the zcashd `wallet.dat` format. For additional information
  refer to the `zcash_client_backend 0.20.0` release notes.
- `zcash_client_sqlite::wallet::init::migrations::V_0_18_0`

### Changed
- Migrated to `zcash_protocol 0.6`, `zcash_address 0.9`, `zip321 0.5`,
  `zcash_transparent 0.5`, `zcash_primitives 0.25`, `zcash_proofs 0.25`,
  `zcash_keys 0.11`, `zcash_client_backend 0.20`.
- Added dependency `secp256k1` when the `transparent-inputs` feature flag
  is enabled.
- `zcash_client_sqlite::error::SqliteClientError`:
  - An `IneligibleNotes` variant has been added. It is produced when
    `spendable_notes` is called with `TargetValue::MaxSpendable`
    and there are funds that haven't been confirmed and all spendable notes
    can't be selected.
  - A `PubkeyImportConflict` variant has been added. It is produced when
    a call to `WalletWrite::import_standalone_transparent_pubkey` attempts
    to import a transparent pubkey to an account when that pubkey is already
    managed by a different account.
- The `v_tx_outputs` view now includes an additional `diversifier_index_be`
  column, containing the diversifier index (or transparent change-level BIP 44
  index) of the receiving address as a BLOB in big-endian order for received
  outputs. In addition, the `to_address` field is now populated both for sent
  and received outputs; for received outputs, it corresponds to the wallet
  address at which the output was received. For wallet-internal outputs,
  `to_address` and `diversifier_index_be` will be `NULL`.
- `WalletDb::get_tx_height` will now return heights for transactions detected
  via UTXOs, before their corresponding block has been scanned for shielded
  details.

## [0.17.3] - 2025-08-29

### Fixed
- This release fixes possible false positive in the way that the
  `expired_unmined` column of the `v_transactions` view is computed. It now
  checks against the `mined_height` field of the UTXO, instead of joining
  against the `blocks` table to determine whether the UTXO has expired unmined;
  after this change, the corresponding block need not have been scanned in
  order to correctly determine whether the UTXO actually expired.

## [0.16.4, 0.17.2] - 2025-08-19

### Fixed
- `TransactionDataRequest::GetStatus` requests for txids that do not
  correspond to unexpired transactions in the transactions table are now
  deleted from the status check queue when `set_transaction_status` is
  called with a status of either `TxidNotRecognized` or `NotInMainChain`.
- This release fixes a bug that caused transparent UTXO value to be
  double_counted in the wallet summary, contributing to both spendable and
  pending balance, when queried with `min_confirmations == 0`.
- Transaction fees are now restored when possible by calls to
  `WalletDb::store_decrypted_tx`.

## [0.16.3, 0.17.1] - 2025-06-17

### Fixed
- `TransactionDataRequest`s will no longer be generated for coinbase inputs
  (which are represented as having the all-zeros txid).

## [0.17.0] - 2025-05-30

### Added
- `zcash_client_sqlite::wallet::init::WalletMigrator`
- `zcash_client_sqlite::wallet::init::migrations`
- `zcash_client_sqlite::WalletDb::params`

### Changed
- Migrated to `zcash_address 0.8`, `zip321 0.4`, `zcash_transparent 0.3`,
  `zcash_primitives 0.23`, `zcash_proofs 0.23`, `zcash_keys 0.9`, `pczt 0.3`,
  `zcash_client_backend 0.19`
- `zcash_client_sqlite::wallet::init::WalletMigrationError::`
  - Variants `WalletMigrationError::CommitmentTree` and
    `WalletMigrationError::Other` now `Box` their contents.

## [0.16.2] - 2025-04-02

### Fixed
- This release fixes a migration error that could cause some wallets
  to crash on startup due to an attempt to associate a received transparent
  output with an address that does not exist in the wallet's `addresses`
  table.

## [0.16.1] - 2025-03-26

### Fixed
- This release fixes a migration error that could cause some wallets
  to crash on startup due to an attempt to derive a unified address with
  a Sapling receiver at an index for which no Sapling receiver can exist.

## [0.16.0] - 2025-03-19

### Added
- `zcash_client_sqlite::WalletDb::with_gap_limits`
- `zcash_client_sqlite::GapLimits`
- `zcash_client_sqlite::util`
- `zcash_client_sqlite::schedule_ephemeral_address_checks` has been added under
  the `transparent-inputs` feature flag.
- `zcash_client_sqlite::wallet::transparent::SchedulingError`

### Changed
- Updated to `zcash_keys 0.8`, `zcash_client_backend 0.18`
- `zcash_client_sqlite::WalletDb` has added fields and type parameters:
    - a `clock` field and corresponding type parameter. Tests that make use of
      `WalletDb` now use a `zcash_client_sqlite::util::FixedClock` for this
      field value.
    - an `rng` field and corresponding type parameter. Tests that make use of
      `WalletDb` now use a `ChaChaRng` value initialized with the all-zeros
      seed for this field value.
    - the following methods have been changed to accept additional parameters
      as a result of these changes:
      - `WalletDb::for_path`
      - `WalletDb::from_connection`
      - `wallet::init::init_wallet_db` has additional type constraints
- `zcash_client_sqlite::WalletDb::get_address_for_index` now returns some of
  its failure modes via `Err(SqliteClientError::AddressGeneration)` instead of
  `Ok(None)`.
- `zcash_client_sqlite::error::SqliteClientError` variants have changed:
  - The `EphemeralAddressReuse` variant has been removed and replaced
    by a new generalized `AddressReuse` error variant.
  - The `ReachedGapLimit` variant no longer includes the account UUID
    for the account that reached the limit in its payload. In addition
    to the transparent address index, it also contains the key scope
    involved when the error was encountered.
  - A new `DiversifierIndexReuse` variant has been added.
  - A new `Scheduling` variant has been added.
- Each row returned from the `v_received_outputs` view now exposes an
  internal identifier for the address that received that output. This should
  be ignored by external consumers of this view.

## [0.15.0] - 2025-02-21

### Added
- `zcash_client_sqlite::WalletDb::from_connection`
- `zcash_client_sqlite::WalletDb::check_witnesses`
- `zcash_client_sqlite::WalletDb::queue_rescans`

### Changed
- MSRV is now 1.81.0.
- Migrated to `bip32 =0.6.0-pre.1`, `nonempty 0.11`.`incrementalmerkletree 0.8`,
  `shardtree 0.6`, `orchard 0.11`, `sapling-crypto 0.5`, `zcash_encoding 0.3`,
  `zcash_protocol 0.5`, `zcash_address 0.7`, `zcash_transparent 0.2`,
  `zcash_primitives 0.22`, `zcash_keys 0.7`, `zcash_client_backend 0.17`.
- `zcash_client_sqlite::wallet::init::init_wallet_db` now has an additional
  generic parameter, enabling it to be used with wallets constructed via
  `WalletDb::from_connection`.
- The `v_transactions` view has added columns `total_spent` and `total_received`.

## [0.14.0] - 2024-12-16

### Added
- `zcash_client_sqlite::AccountUuid`

### Changed
- Migrated to `sapling-crypto 0.4`, `zcash_keys 0.6`, `zcash_primitives 0.21`,
  `zcash_proofs 0.21`, `zcash_client_backend 0.16`
- The `v_transactions` view has been modified:
  - The `account_id` column has been replaced with `account_uuid`.
- The `v_tx_outputs` view has been modified:
  - The `from_account_id` column has been replaced with `from_account_uuid`.
  - The `to_account_id` column has been replaced with `to_account_uuid`.
- The `WalletRead` and `InputSource` impls for `WalletDb` now set the `AccountId`
  associated type to `AccountUuid`.
- Variants of `SqliteClientError` have changed:
  - The `AccountCollision` and `ReachedGapLimit` now carry `AccountUuid` values
    instead of `AccountId`s.
  - `SqliteClientError::AccountIdDiscontinuity` has been removed as it is now
    unused.
  - `SqliteClientError::AccountIdOutOfRange` has been renamed to
    `Zip32AccountIndexOutOfRange`.

### Removed
- `zcash_client_sqlite::AccountId` (use `AccountUuid` instead).

## [0.13.0] - 2024-11-14

### Added
- Exposed `AccountId::from_u32` and `AccountId::as_u32` conversions under the
  `unstable` feature flag.

### Changed
- MSRV is now 1.77.0.
- Migrated to `zcash_primitives 0.20`, `zcash_keys 0.5`,
  `zcash_client_backend 0.15`.
- Migrated from `schemer` to our fork `schemerz`.
- Migrated to `rusqlite 0.32`.
- `error::SqliteClientError` has additional variant `NoteFilterInvalid`

### Fixed
- `zcash_client_sqlite::WalletDb`'s implementation of
  `zcash_client_backend::data_api::WalletRead::get_wallet_summary` has been
  fixed to take account of `min_confirmations` for transparent balances.
  (Previously, it would treat transparent balances as though
  `min_confirmations` were `1` even if it was set to a higher value.)
  Note that this implementation treats `min_confirmations == 0` the same
  as `min_confirmations == 1` for both shielded and transparent TXOs.
  It also does not currently distinguish between pending change and
  non-change; the pending value is all counted as non-change (issue
  [#1592](https://github.com/zcash/librustzcash/issues/1592)).

## [0.12.2] - 2024-10-21

### Fixed
- Fixes an error in determining the minimum checkpoint height to which it's
  possible to rewind in the case of a reorg, when no other truncation height
  information is available.

## [0.12.1] - 2024-10-10

### Fixed
- An error in scan progress computation was fixed. As part of this fix, wallet
  summary information is now only returned in the case that some note
  commitment tree size information can be determined, either from subtree root
  download or from downloaded block data. NOTE: The recovery progress ratio may
  be present as `0:0` in the case that the recovery range contains no notes;
  this was not adequately documented in the previous release.

## [0.12.0] - 2024-10-04

### Added
- `impl WalletTest for WalletDb` is now available under the `test-dependencies`
  feature flag.

### Changed
- Migrated to `zcash_client_backend 0.14`, `orchard 0.10`,
  `sapling-crypto 0.3`, `shardtree 0.5`, `zcash_address 0.6`,
  `zcash_primitives 0.19`, `zcash_proofs 0.19`, `zcash_protocol 0.4`.
- `zcash_client_sqlite::error::SqliteClientError::RequestedRewindInvalid`
  is now a structured variant.

## [0.11.2] - 2024-08-21

### Changed
- The `v_tx_outputs` view was modified slightly to support older versions of
  `sqlite`. Queries to the exposed `v_tx_outputs` and `v_transactions` views
  are supported for SQLite versions back to `3.19.x`.
- `zcash_client_sqlite::wallet::init::WalletMigrationError` has an additional
  variant, `DatabaseNotSupported`. The `init_wallet_db` function now checks
  that the sqlite version in use is compatible with the features required by
  the wallet and returns this error if not. SQLite version `3.35` or higher
  is required for use with `zcash_client_sqlite`.

## [0.11.1] - 2024-08-21

### Fixed
- The dependencies of the `tx_retrieval_queue` migration have been fixed to
  enable migrating wallets containing certain kinds of transactions.

## [0.11.0] - 2024-08-20

`zcash_client_sqlite` now provides capabilities for the management of ephemeral
transparent addresses in support of the creation of ZIP 320 transaction pairs.

In addition, `zcash_client_sqlite` now provides improved tracking of transparent
wallet history in support of the API changes in `zcash_client_backend 0.13`,
and the `v_transactions` view has been modified to provide additional metadata
about the relationship of each transaction to the wallet, in particular whether
or not the transaction represents a wallet-internal shielding operation.

### Changed
- MSRV is now 1.70.0.
- Updated dependencies:
  - `zcash_address 0.4`
  - `zcash_client_backend 0.13`
  - `zcash_encoding 0.2.1`
  - `zcash_keys 0.3`
  - `zcash_primitives 0.16`
  - `zcash_protocol 0.2`
- `zcash_client_sqlite::error::SqliteClientError` has a new `ReachedGapLimit` and
  `EphemeralAddressReuse` variants when the "transparent-inputs" feature is enabled.
- `zcash_client_sqlite::error::SqliteClientError` has changed variants:
  - Removed `HdwalletError`.
  - Added `AccountCollision`.
  - Added `TransparentDerivation`.
- The `v_transactions` view has been modified:
  - The `block` column has been renamed to `mined_height`.
  - A `spent_note_count` column has been added.
  - An `is_shielding` column has been added, which is true for transactions where the
    spends from the wallet are all transparent, and the outputs to the wallet are all
    shielded.
- The `v_tx_outputs` view has been modified:
  - The result can now include transparent outputs with unknown height.

### Fixed
- The `to_address` column of the `v_tx_outputs` view is now `NULL` for
  transparent outputs received by the wallet. This column is only intended to
  contain addresses for outputs sent to external recipients. The fix aligns
  received transparent outputs with received shielded outputs (which have always
  returned `NULL`).

## [0.10.3] - 2024-04-08

### Added
- Added a migration to ensure that the default address for existing wallets is
  upgraded to include an Orchard receiver.

### Fixed
- A bug in the SQL query for `WalletDb::get_account_birthday` was fixed.

## [0.10.2] - 2024-03-27

### Fixed
- A bug in the SQL query for `WalletDb::get_unspent_transparent_output` was fixed.

## [0.10.1] - 2024-03-25

### Fixed
- The `sent_notes` table's `received_note` constraint was excessively restrictive
 after zcash/librustzcash#1306. Any databases that have migrations from
 zcash_client_sqlite 0.10.0 applied should be wiped and restored from seed.
 In order to ensure that the incorrect migration is not used, the migration
 id for the `full_account_ids` migration has been changed from
 `0x1b104345_f27e_42da_a9e3_1de22694da43` to `0x6d02ec76_8720_4cc6_b646_c4e2ce69221c`

## [0.10.0] - 2024-03-25

This version was yanked, use 0.10.1 instead.

### Added
- A new `orchard` feature flag has been added to make it possible to
  build client code without `orchard` dependendencies.
- `zcash_client_sqlite::AccountId`
- `zcash_client_sqlite::wallet::Account`
- `impl From<zcash_keys::keys::AddressGenerationError> for SqliteClientError`

### Changed
- Many places that `AccountId` appeared in the API changed from
  using `zcash_primitives::zip32::AccountId` to using an opaque `zcash_client_sqlite::AccountId`
  type.
  - The enum variant `zcash_client_sqlite::error::SqliteClientError::AccountUnknown`
    no longer has a `zcash_primitives::zip32::AccountId` data value.
  - Changes to the implementation of the `WalletWrite` trait:
    - `create_account` function returns a unique identifier for the new account (as before),
      except that this ID no longer happens to match the ZIP-32 account index.
      To get the ZIP-32 account index, use the new `WalletRead::get_account` function.
  - Two columns in the `transactions` view were renamed. They refer to the primary key field in the `accounts` table, which no longer equates to a ZIP-32 account index.
    - `to_account` -> `to_account_id`
    - `from_account` -> `from_account_id`
- `zcash_client_sqlite::error::SqliteClientError` has changed variants:
  - Added `AddressGeneration`
  - Added `UnknownZip32Derivation`
  - Added `BadAccountData`
  - Removed `DiversifierIndexOutOfRange`
  - Removed `InvalidNoteId`
- `zcash_client_sqlite::wallet`:
  - `init::WalletMigrationError` has added variants:
    - `WalletMigrationError::AddressGeneration`
    - `WalletMigrationError::CannotRevert`
    - `WalletMigrationError::SeedNotRelevant`
- The `v_transactions` and `v_tx_outputs` views now include Orchard notes.

## [0.9.1] - 2024-03-09

### Fixed
- Documentation now correctly builds with all feature flags.

## [0.9.0] - 2024-03-01

### Changed
- Migrated to `orchard 0.7`, `zcash_primitives 0.14`, `zcash_client_backend 0.11`.
- `zcash_client_sqlite::error::SqliteClientError` has new error variants:
  - `SqliteClientError::UnsupportedPoolType`
  - `SqliteClientError::BalanceError`
  - The `Bech32DecodeError` variant has been replaced with a more general
    `DecodingError` type.

## [0.8.1] - 2023-10-18

### Fixed
- Fixed a bug in `v_transactions` that was omitting value from identically-valued notes

## [0.8.0] - 2023-09-25

### Notable Changes
- The `v_transactions` and `v_tx_outputs` views have changed in terms of what
  columns are returned, and which result columns may be null. Please see the
  `Changed` section below for additional details.

### Added
- `zcash_client_sqlite::commitment_tree` Types related to management of note
  commitment trees using the `shardtree` crate.
- A new default-enabled feature flag `multicore`. This allows users to disable
  multicore support by setting `default_features = false` on their
  `zcash_primitives`, `zcash_proofs`, and `zcash_client_sqlite` dependencies.
- `zcash_client_sqlite::ReceivedNoteId`
- `zcash_client_sqlite::wallet::commitment_tree` A new module containing a
  sqlite-backed implementation of `shardtree::store::ShardStore`.
- `impl zcash_client_backend::data_api::WalletCommitmentTrees for WalletDb`

### Changed
- MSRV is now 1.65.0.
- Bumped dependencies to `hdwallet 0.4`, `incrementalmerkletree 0.5`, `bs58 0.5`,
  `prost 0.12`, `rusqlite 0.29`, `schemer-rusqlite 0.2.2`, `time 0.3.22`,
  `tempfile 3.5`, `zcash_address 0.3`, `zcash_note_encryption 0.4`,
  `zcash_primitives 0.13`, `zcash_client_backend 0.10`.
- Added dependencies on `shardtree 0.0`, `zcash_encoding 0.2`, `byteorder 1`
- A `CommitmentTree` variant has been added to `zcash_client_sqlite::wallet::init::WalletMigrationError`
- `min_confirmations` parameter values are now more strongly enforced. Previously,
  a note could be spent with fewer than `min_confirmations` confirmations if the
  wallet did not contain enough observed blocks to satisfy the `min_confirmations`
  value specified; this situation is now treated as an error.
- `zcash_client_sqlite::error::SqliteClientError` has new error variants:
  - `SqliteClientError::AccountUnknown`
  - `SqliteClientError::BlockConflict`
  - `SqliteClientError::CacheMiss`
  - `SqliteClientError::ChainHeightUnknown`
  - `SqliteClientError::CommitmentTree`
  - `SqliteClientError::NonSequentialBlocks`
- `zcash_client_backend::FsBlockDbError` has a new error variant:
  - `FsBlockDbError::CacheMiss`
- `zcash_client_sqlite::FsBlockDb::write_block_metadata` now overwrites any
  existing metadata entries that have the same height as a new entry.
- The `v_transactions` and `v_tx_outputs` views no longer return the
  internal database identifier for the transaction. The `txid` column should
  be used instead. The `tx_index`, `expiry_height`, `raw`, `fee_paid`, and
  `expired_unmined` columns will be null for received transparent
  transactions, in addition to the other columns that were previously
  permitted to be null.

### Removed
- The empty `wallet::transact` module has been removed.
- `zcash_client_sqlite::NoteId` has been replaced with `zcash_client_sqlite::ReceivedNoteId`
  as the `SentNoteId` variant is now unused following changes to
  `zcash_client_backend::data_api::WalletRead`.
- `zcash_client_sqlite::wallet::init::{init_blocks_table, init_accounts_table}`
  have been removed. `zcash_client_backend::data_api::WalletWrite::create_account`
  should be used instead; the initialization of the note commitment tree
  previously performed by `init_blocks_table` is now handled by passing an
  `AccountBirthday` containing the note commitment tree frontier as of the
  end of the birthday height block to `create_account` instead.
- `zcash_client_sqlite::DataConnStmtCache` has been removed in favor of using
  `rusqlite` caching for prepared statements.
- `zcash_client_sqlite::prepared` has been entirely removed.

### Fixed
- Fixed an off-by-one error in the `BlockSource` implementation for the SQLite-backed
 `BlockDb` block database which could result in blocks being skipped at the start of
 scan ranges.
- `zcash_client_sqlite::{BlockDb, FsBlockDb}::with_blocks` now return an error
  if `from_height` is set to a block height that does not exist in the cache.
- `WalletDb::get_transaction` no longer returns an error when called on a transaction
  that has not yet been mined, unless the transaction's consensus branch ID cannot be
  determined by other means.
- Fixed an error in `v_transactions` wherein received transparent outputs did not
  result in a transaction entry appearing in the transaction history.

## [0.7.1] - 2023-05-17

### Fixed
- Fixes a potential crash that could occur when attempting to read a memo from
  sqlite when the memo value is `NULL`. At present, we return the empty memo
  in this case; in the future, the `get_memo` API will be updated to reflect
  the potential absence of memo data.

## [0.7.0] - 2023-04-28
### Changed
- Bumped dependencies to `zcash_client_backend 0.9`.

### Removed
- The following deprecated types and methods have been removed from the public API:
  - `wallet::ShieldedOutput`
  - `wallet::block_height_extrema`
  - `wallet::get_address`
  - `wallet::get_all_nullifiers`
  - `wallet::get_balance`
  - `wallet::get_balance_at`
  - `wallet::get_block_hash`
  - `wallet::get_commitment_tree`
  - `wallet::get_nullifiers`
  - `wallet::get_received_memo`
  - `wallet::get_rewind_height`
  - `wallet::get_sent_memo`
  - `wallet::get_spendable_sapling_notes`
  - `wallet::get_transaction`
  - `wallet::get_tx_height`
  - `wallet::get_unified_full_viewing_keys`
  - `wallet::get_witnesses`
  - `wallet::insert_block`
  - `wallet::insert_witnesses`
  - `wallet::is_valid_account_extfvk`
  - `wallet::mark_sapling_note_spent`
  - `wallet::put_tx_data`
  - `wallet::put_tx_meta`
  - `wallet::prune_witnesses`
  - `wallet::select_spendable_sapling_notes`
  - `wallet::update_expired_notes`
  - `wallet::transact::get_spendable_sapling_notes`
  - `wallet::transact::select_spendable_sapling_notes`

## [0.6.0] - 2023-04-15
### Added
- SQLite view `v_tx_outputs`, exposing the history of transaction outputs sent
  from and received by the wallet. See `zcash_client_sqlite::wallet` for view
  documentation.

### Fixed
- In a previous crate release, `WalletDb` was modified to start tracking Sapling
  change notes in both the `sent_notes` and `received_notes` tables, as a form
  of double-entry accounting. This broke assumptions in the `v_transactions`
  SQLite view, and also left the `sent_notes` table in an inconsistent state. A
  migration has been added to this release which fixes the `sent_notes` table to
  consistently store Sapling change notes.
- The SQLite view `v_transactions` had several bugs independently from the above
  issue, and has been rewritten. See `zcash_client_sqlite::wallet` for view
  documentation.

### Changed
- Bumped dependencies to `group 0.13`, `jubjub 0.10`, `zcash_primitives 0.11`,
  `zcash_client_backend 0.8`.
- The dependency on `zcash_primitives` no longer enables the `multicore` feature
  by default in order to support compilation under `wasm32-wasi`. Users of other
  platforms may need to include an explicit dependency on `zcash_primitives`
  without `default-features = false` or otherwise explicitly enable the
  `zcash_primitives/multicore` feature if they did not already depend
  upon `zcash_primitives` with default features enabled.

### Removed
- SQLite views `v_tx_received` and `v_tx_sent` (use `v_tx_outputs` instead).

## [0.5.0] - 2023-02-01
### Added
- `zcash_client_sqlite::FsBlockDb::rewind_to_height` rewinds the BlockMeta Db
 to the specified height following the same logic as homonymous functions on
 `WalletDb`. This function does not delete the files referenced by the rows
 that might be present and are deleted by this function call.
- `zcash_client_sqlite::FsBlockDb::find_block`
- `zcash_client_sqlite::chain`:
  - `impl {Clone, Copy, Debug, PartialEq, Eq} for BlockMeta`

### Changed
- MSRV is now 1.60.0.
- Bumped dependencies to `zcash_primitives 0.10`, `zcash_client_backend 0.7`.
- `zcash_client_backend::FsBlockDbError`:
  - Renamed `FsBlockDbError::{DbError, FsError}` to `FsBlockDbError::{Db, Fs}`.
  - Added `FsBlockDbError::MissingBlockPath`.
  - `impl fmt::Display for FsBlockDbError`

## [0.4.2] - 2022-12-13
### Fixed
- `zcash_client_sqlite::WalletDb::get_transparent_balances` no longer returns an
  error if the wallet has no UTXOs.

## [0.4.1] - 2022-12-06
### Added
- `zcash_client_sqlite::DataConnStmtCache::advance_by_block` now generates a
  `tracing` span, which can be used for profiling.

## [0.4.0] - 2022-11-12
### Added
- Implementations of `zcash_client_backend::data_api::WalletReadTransparent`
  and `WalletWriteTransparent` have been added. These implementations
  are available only when the `transparent-inputs` feature flag is
  enabled.
- New error variants:
  - `SqliteClientError::TransparentAddress`, to support handling of errors in
    transparent address decoding.
  - `SqliteClientError::RequestedRewindInvalid`, to report when requested
    rewinds exceed supported bounds.
  - `SqliteClientError::DiversifierIndexOutOfRange`, to report when the space
    of available diversifier indices has been exhausted.
  - `SqliteClientError::AccountIdDiscontinuity`, to report when a user attempts
    to initialize the accounts table with a noncontiguous set of account identifiers.
  - `SqliteClientError::AccountIdOutOfRange`, to report when the maximum account
    identifier has been reached.
  - `SqliteClientError::Protobuf`, to support handling of errors in serialized
    protobuf data decoding.
- An `unstable` feature flag; this is added to parts of the API that may change
  in any release. It enables `zcash_client_backend`'s `unstable` feature flag.
- New summary views that may be directly accessed in the sqlite database.
  The structure of these views should be considered unstable; they may
  be replaced by accessors provided by the data access API at some point
  in the future:
  - `v_transactions`
  - `v_tx_received`
  - `v_tx_sent`
- `zcash_client_sqlite::wallet::init::WalletMigrationError`
- A filesystem-backed `BlockSource` implementation
  `zcash_client_sqlite::FsBlockDb`. This block source expects blocks to be
  stored on disk in individual files named following the pattern
  `<blockmeta_root>/blocks/<blockheight>-<blockhash>-compactblock`. A SQLite
  database stored at `<blockmeta_root>/blockmeta.sqlite`stores metadata for
  this block source.
  - `zcash_client_sqlite::chain::init::init_blockmeta_db` creates the required
    metadata cache database.
- Implementations of `PartialEq`, `Eq`, `PartialOrd`, and `Ord` for `NoteId`

### Changed
- Various **BREAKING CHANGES** have been made to the database tables. These will
  require migrations, which may need to be performed in multiple steps. Migrations
  will now be automatically performed for any user using
  `zcash_client_sqlite::wallet::init_wallet_db` and it is recommended to use this
  method to maintain the state of the database going forward.
  - The `extfvk` column in the `accounts` table has been replaced by a `ufvk`
    column. Values for this column should be derived from the wallet's seed and
    the account number; the Sapling component of the resulting Unified Full
    Viewing Key should match the old value in the `extfvk` column.
  - The `address` and `transparent_address` columns of the `accounts` table have
    been removed.
    - A new `addresses` table stores Unified Addresses, keyed on their `account`
      and `diversifier_index`, to enable storing diversifed Unified Addresses.
    - Transparent addresses for an account should be obtained by extracting the
      transparent receiver of a Unified Address for the account.
  - A new non-null column, `output_pool` has been added to the `sent_notes`
    table to enable distinguishing between Sapling and transparent outputs
    (and in the future, outputs to other pools). Values for this column should
    be assigned by inference from the address type in the stored data.
- MSRV is now 1.56.1.
- Bumped dependencies to `ff 0.12`, `group 0.12`, `jubjub 0.9`,
  `zcash_primitives 0.9`, `zcash_client_backend 0.6`.
- Renamed the following to use lower-case abbreviations (matching Rust
  naming conventions):
  - `zcash_client_sqlite::BlockDB` to `BlockDb`
  - `zcash_client_sqlite::WalletDB` to `WalletDb`
  - `zcash_client_sqlite::error::SqliteClientError::IncorrectHRPExtFVK` to
    `IncorrectHrpExtFvk`.
- The SQLite implementations of `zcash_client_backend::data_api::WalletRead`
  and `WalletWrite` have been updated to reflect the changes to those
  traits.
- `zcash_client_sqlite::wallet`:
  - `get_spendable_notes` has been renamed to `get_spendable_sapling_notes`.
  - `select_spendable_notes` has been renamed to `select_spendable_sapling_notes`.
  - `get_spendable_sapling_notes` and `select_spendable_sapling_notes` have also
    been changed to take a parameter that permits the caller to specify a set of
    notes to exclude from consideration.
  - `init_wallet_db` has been modified to take the wallet seed as an argument so
    that it can correctly perform migrations that require re-deriving key
    material. In particular for this upgrade, the seed is used to derive UFVKs
    to replace the currently stored Sapling ExtFVKs (without losing information)
    as part of the migration process.

### Removed
- The following functions have been removed from the public interface of
  `zcash_client_sqlite::wallet`. Prefer methods defined on
  `zcash_client_backend::data_api::{WalletRead, WalletWrite}` instead.
  - `get_extended_full_viewing_keys` (use `WalletRead::get_unified_full_viewing_keys` instead).
  - `insert_sent_note` (use `WalletWrite::store_sent_tx` instead).
  - `insert_sent_utxo` (use `WalletWrite::store_sent_tx` instead).
  - `put_sent_note` (use `WalletWrite::store_decrypted_tx` instead).
  - `put_sent_utxo` (use `WalletWrite::store_decrypted_tx` instead).
  - `delete_utxos_above` (use `WalletWrite::rewind_to_height` instead).
- `zcash_client_sqlite::with_blocks` (use
  `zcash_client_backend::data_api::BlockSource::with_blocks` instead).
- `zcash_client_sqlite::error::SqliteClientError` variants:
  - `SqliteClientError::IncorrectHrpExtFvk`
  - `SqliteClientError::Base58`
  - `SqliteClientError::BackendError`

### Fixed
- The `zcash_client_backend::data_api::WalletRead::get_address` implementation
  for `zcash_client_sqlite::WalletDb` now correctly returns `Ok(None)` if the
  account identifier does not correspond to a known account.

### Deprecated
- A number of public API methods that are used internally to support the
  `zcash_client_backend::data_api::{WalletRead, WalletWrite}` interfaces have
  been deprecated, and will be removed from the public API in a future release.
  Users should depend upon the versions of these methods exposed via the
  `zcash_client_backend::data_api` traits mentioned above instead.
  - Deprecated in `zcash_client_sqlite::wallet`:
    - `get_address`
    - `is_valid_account_extfvk`
    - `get_balance`
    - `get_balance_at`
    - `get_sent_memo`
    - `block_height_extrema`
    - `get_tx_height`
    - `get_block_hash`
    - `get_rewind_height`
    - `get_commitment_tree`
    - `get_witnesses`
    - `get_nullifiers`
    - `insert_block`
    - `put_tx_meta`
    - `put_tx_data`
    - `mark_sapling_note_spent`
    - `put_receiverd_note`
    - `insert_witness`
    - `prune_witnesses`
    - `update_expired_notes`
    - `get_address`
  - Deprecated in `zcash_client_sqlite::wallet::transact`:
    - `get_spendable_sapling_notes`
    - `select_spendable_sapling_notes`

## [0.3.0] - 2021-03-26
This release contains a major refactor of the APIs to leverage the new Data
Access API in the `zcash_client_backend` crate. API names are almost all the
same as before, but have been reorganized.

### Added
- `zcash_client_sqlite::BlockDB`, a read-only wrapper for the SQLite connection
  to the block cache database.
- `zcash_client_sqlite::WalletDB`, a read-only wrapper for the SQLite connection
  to the wallet database.
- `zcash_client_sqlite::DataConnStmtCache`, a read-write wrapper for the SQLite
  connection to the wallet database. Returned by `WalletDB::get_update_ops`.
- `zcash_client_sqlite::NoteId`

### Changed
- MSRV is now 1.47.0.
- APIs now take `&BlockDB` and `&WalletDB<P>` arguments, instead of paths to the
  block cache and wallet databases.
- The library no longer uses the `mainnet` feature flag to specify the network
  type. APIs now take a `P: zcash_primitives::consensus::Parameters` variable.

### Removed
- `zcash_client_sqlite::address` module (moved to `zcash_client_backend`).

### Fixed
- Shielded transactions created by the wallet that have no change output (fully
  spending their input notes) are now correctly detected as mined when scanning
  compact blocks.
- Unshielding transactions created by the wallet (with a transparent recipient
  address) that have no change output no longer cause a panic.

## [0.2.1] - 2020-10-24
### Fixed
- `transact::create_to_address` now correctly reconstructs notes from the data
  DB after Canopy activation (zcash/librustzcash#311). This is critcal to correct
  operation of spends after Canopy.

## [0.2.0] - 2020-09-09
### Changed
- MSRV is now 1.44.1.
- Bumped dependencies to `ff 0.8`, `group 0.8`, `jubjub 0.5.1`, `protobuf 2.15`,
  `rusqlite 0.24`, `zcash_primitives 0.4`, `zcash_client_backend 0.4`.

## [0.1.0] - 2020-08-24
Initial release.
