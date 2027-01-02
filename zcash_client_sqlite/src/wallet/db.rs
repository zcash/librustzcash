//! Documentation about the wallet database structure.
//!
//! The database structure is managed by [`crate::wallet::init::WalletMigrator`], which
//! applies migrations (defined in `crate::wallet::init::migrations`) that produce the
//! current structure.
//!
//! The SQL code in this module's constants encodes the current database structure, as
//! represented internally by SQLite. We do not use these constants at runtime; instead we
//! check the output of the migrations in `crate::wallet::init::tests::verify_schema`, to
//! pin the expected database structure.

// The constants in this module are only used in tests, but `#[cfg(test)]` prevents them
// from showing up in `cargo doc --document-private-items`.
#![allow(dead_code)]

use zcash_client_backend::data_api::scanning::ScanPriority;
use zcash_protocol::consensus::{NetworkUpgrade, Parameters};

use crate::wallet::scanning::priority_code;

/// Stores information about the accounts that the wallet is tracking.
///
/// An account corresponds to a logical "bucket of funds" that has its own balance within the
/// wallet and for which spending operations should treat received value as interchangeable,
/// excepting situations where care must be taken to avoid publicly linking addresses within the
/// account or where turnstile-crossings may have privacy implications.
///
/// ### Columns
///
/// - `id`: Internal primary key for the account record.
/// - `name`: A human-readable reference for the account. This column is present merely as a
///   convenience for front-ends and debugging; it has no stable semantics and values are not
///   required to be unique.
/// - `uuid`: A wallet-instance-specific identifier for the account. This identifier will remain
///   stable for the lifetime of the wallet database, but is not expected or required to be
///   stable across wallet restores and it should not be stored in external backup formats.
/// - `account_kind`: 0 for accounts derived from a mnemonic seed, 1 for imported accounts
///   for which derivation path information may not be available. This column may be removed in the
///   future; the distinction between whether an account is derived or imported is better
///   represented by the presence or absence of HD seed fingerprint and HD account index data.
/// - `hd_seed_fingerprint`: If this account contains funds in keys obtained via HD derivation,
///   the ZIP 32 fingerprint of the root HD seed. If this column is non-null, `hd_account_index`
///   must also be non-null.
/// - `hd_account_index`: If this account contains funds in keys obtained via HD derivation,
///   the BIP 44 account-level component of the HD derivation path. If this column is non-null,
///   `hd_seed_fingerprint` must also be non-null.
/// - `ufvk`: The unified full viewing key for the account, if known.
/// - `uivk`: The unified incoming viewing key for the account.
/// - `orchard_ivk_item_cache`: The serialized representation of the Orchard IVK item derived
///   from the account's viewing key, if any. Used for collision detection.
/// - `sapling_ivk_item_cache`: The serialized representation of the Sapling IVK item derived
///   from the account's viewing key, if any. Used for collision detection.
/// - `p2pkh_ivk_item_cache`: The serialized representation of the transparent P2PKH IVK item
///   derived from the account's viewing key, if any. Used for collision detection.
/// - `p2sh_ivk_item_cache`: The serialized representation of a P2SH IVK item derived from
///   the account's viewing key, if any. At most one of `p2pkh_ivk_item_cache` and
///   `p2sh_ivk_item_cache` may be non-NULL.
/// - `birthday_height`: The minimum block height among blocks that may potentially contain
///   shielded funds belonging to the account.
/// - `birthday_sapling_tree_size`: A cache of the size of the Sapling note commitment tree
///   as of the start of the birthday block.
/// - `birthday_orchard_tree_size`: A cache of the size of the Orchard note commitment tree
///   as of the start of the birthday block.
/// - `birthday_ironwood_tree_size`: A cache of the size of the Ironwood note commitment tree
///   as of the start of the birthday block. This is `NULL` if the wallet does not know the size.
/// - `recover_until_height`: The boundary between recovery and regular scanning for this account.
///   Unscanned blocks up to and excluding this height are counted towards recovery progress. It
///   is initially set via the `AccountBirthday` parameter of the `WalletWrite::import_account_*`
///   methods (usually to the chain tip height at which account recovery was initiated), and may
///   in future be automatically updated by the backend if the wallet is offline for an extended
///   period (to keep the scan progress percentage accurate to what actually needs scanning).
/// - `zcash_legacy_address_index`: This column is only potentially populated for wallets imported
///   from a `zcashd` `wallet.dat` file, for "standalone" Sapling addresses (each of which
///   corresponds to an independent account) derived after the introduction of mnemonic seed
///   derivation in the `4.7.0` `zcashd` release. This column will only be non-negative in
///   the case that the `hd_account_index` column has the value `0x7FFFFFFF`, in accordance with
///   how post-v4.7.0 Sapling addresses were produced by the `z_getnewaddress` RPC method.
///   This relationship is not currently enforced by a CHECK constraint; such a constraint should
///   be added the next time that the `accounts` table is deleted and re-created to support a
///   SQLite-breaking change to the columns of the table.
pub(super) const TABLE_ACCOUNTS: &str = r#"
CREATE TABLE "accounts" (
    id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    uuid BLOB NOT NULL,
    account_kind INTEGER NOT NULL DEFAULT 0,
    key_source TEXT,
    hd_seed_fingerprint BLOB,
    hd_account_index INTEGER,
    ufvk TEXT,
    uivk TEXT NOT NULL,
    orchard_ivk_item_cache BLOB,
    sapling_ivk_item_cache BLOB,
    p2pkh_ivk_item_cache BLOB,
    p2sh_ivk_item_cache BLOB,
    birthday_height INTEGER NOT NULL,
    birthday_sapling_tree_size INTEGER,
    birthday_orchard_tree_size INTEGER,
    recover_until_height INTEGER,
    zcashd_legacy_address_index INTEGER NOT NULL DEFAULT -1,
    birthday_ironwood_tree_size INTEGER,
    CHECK (
      (
        account_kind = 0
        AND hd_seed_fingerprint IS NOT NULL
        AND hd_account_index IS NOT NULL
        AND ufvk IS NOT NULL
      )
      OR
      (
        account_kind = 1
        AND (hd_seed_fingerprint IS NULL) = (hd_account_index IS NULL)
      )
    ),
    CHECK (
      NOT (p2pkh_ivk_item_cache IS NOT NULL AND p2sh_ivk_item_cache IS NOT NULL)
    )
)"#;
pub(super) const INDEX_ACCOUNTS_UUID: &str =
    r#"CREATE UNIQUE INDEX accounts_uuid ON accounts (uuid)"#;
pub(super) const INDEX_ACCOUNTS_UFVK: &str =
    r#"CREATE UNIQUE INDEX accounts_ufvk ON accounts (ufvk)"#;
pub(super) const INDEX_ACCOUNTS_UIVK: &str =
    r#"CREATE UNIQUE INDEX accounts_uivk ON accounts (uivk)"#;
pub(super) const INDEX_HD_ACCOUNT: &str = r#"CREATE UNIQUE INDEX hd_account ON accounts (hd_seed_fingerprint, hd_account_index, zcashd_legacy_address_index)"#;
pub(super) const INDEX_ACCOUNTS_ORCHARD_IVK: &str =
    r#"CREATE UNIQUE INDEX accounts_orchard_ivk ON accounts (orchard_ivk_item_cache)"#;
pub(super) const INDEX_ACCOUNTS_SAPLING_IVK: &str =
    r#"CREATE UNIQUE INDEX accounts_sapling_ivk ON accounts (sapling_ivk_item_cache)"#;
pub(super) const INDEX_ACCOUNTS_P2PKH_IVK: &str =
    r#"CREATE UNIQUE INDEX accounts_p2pkh_ivk ON accounts (p2pkh_ivk_item_cache)"#;
pub(super) const INDEX_ACCOUNTS_P2SH_IVK: &str =
    r#"CREATE UNIQUE INDEX accounts_p2sh_ivk ON accounts (p2sh_ivk_item_cache)"#;

/// Stores the [ZIP 48] full viewing key of each account that was imported as a ZIP 48
/// transparent multisig account.
///
/// Such an account's `ufvk` has a P2SH viewing key item as its only item. That item omits the
/// key origin (fingerprint and derivation path) of each participant's key, which is retained
/// here.
///
/// ### Columns
///
/// - `account_id`: the ZIP 48 account.
/// - `multipath_descriptor`: the full viewing key serialized as a [BIP 389] multipath
///   descriptor, as produced by `zip48::FullViewingKey::multipath_descriptor`. Arbitrary BIP 389
///   multipath descriptors are not supported, only the subset accepted by
///   `zip48::FullViewingKey::parse_multipath_descriptor`.
/// - `cosigner_index`: the position in `multipath_descriptor` of the participant's key that the
///   wallet holds, or NULL if the wallet has no record of holding one.
/// - `cosigner_seed_fingerprint`: the ZIP 32 fingerprint of the seed from which the key at
///   `cosigner_index` is derived. NULL if and only if `cosigner_index` is NULL.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
/// [BIP 389]: https://github.com/bitcoin/bips/blob/master/bip-0389.mediawiki
pub(super) const TABLE_ZIP48_ACCOUNT_DESCRIPTORS: &str = r#"
CREATE TABLE zip48_account_descriptors (
    account_id INTEGER NOT NULL PRIMARY KEY
        REFERENCES accounts(id) ON DELETE CASCADE,
    multipath_descriptor TEXT NOT NULL,
    cosigner_index INTEGER
        CHECK (cosigner_index >= 0),
    cosigner_seed_fingerprint BLOB
        CHECK ((cosigner_seed_fingerprint IS NULL) = (cosigner_index IS NULL)
            AND (cosigner_seed_fingerprint IS NULL OR (
                typeof(cosigner_seed_fingerprint) = 'blob'
                AND length(cosigner_seed_fingerprint) = 32
            )))
)"#;

/// Stores the threshold of the policy of each policy account.
///
/// A policy is a `WalletPolicy`: the network, the threshold and the ordered cosigners of a
/// threshold wallet of the draft Revision 1 of [ZIP 48], with the public keys known for each
/// cosigner. A policy account is the account that stores one policy. The network of the policy is
/// the network of the wallet. [`TABLE_THRESHOLD_POLICY_COSIGNERS`] and
/// [`TABLE_THRESHOLD_POLICY_KEYS`] hold the cosigners and the public keys.
///
/// ### Columns
///
/// - `account_id`: the policy account.
/// - `required`: the number of signatures that a spend from an address of the policy requires.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
pub(super) const TABLE_THRESHOLD_POLICY_ACCOUNTS: &str = r#"
CREATE TABLE threshold_policy_accounts (
    account_id INTEGER NOT NULL PRIMARY KEY
        REFERENCES accounts(id) ON DELETE CASCADE,
    required INTEGER NOT NULL
)"#;

/// Stores the cosigners of the policy of each policy account.
///
/// ### Columns
///
/// - `account_id`: the policy account.
/// - `position`: the place of the cosigner in the ordered list of cosigners of the policy,
///   counted from 0.
/// - `seed_fingerprint`: the ZIP 32 fingerprint of the seed of the cosigner.
/// - `hd_account_index`: the ZIP 32 account index that the cosigner chose for the policy.
/// - `key_mode`: the Bonsai key mode of the keys of the cosigner: 0 for regular keys, 1 for
///   high-volume keys.
pub(super) const TABLE_THRESHOLD_POLICY_COSIGNERS: &str = r#"
CREATE TABLE threshold_policy_cosigners (
    account_id INTEGER NOT NULL
        REFERENCES threshold_policy_accounts(account_id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    seed_fingerprint BLOB NOT NULL CHECK (
        typeof(seed_fingerprint) = 'blob'
        AND length(seed_fingerprint) = 32
    ),
    hd_account_index INTEGER NOT NULL,
    key_mode INTEGER NOT NULL CHECK (key_mode IN (0, 1)),
    PRIMARY KEY (account_id, position)
)"#;

/// Stores the contributions of the policy of each policy account. A contribution is one public
/// key at one position and one child.
///
/// A policy has an address at each child at which every position has a contribution. The
/// `addresses` table holds the post-quantum P2SH receiver of that address in the external
/// post-quantum key scope (`key_scope = -2`), with `pq_key_index` equal to the child.
///
/// ### Columns
///
/// - `account_id`: the policy account.
/// - `position`: the position of the cosigner of the key, as in
///   [`TABLE_THRESHOLD_POLICY_COSIGNERS`].
/// - `key_index`: the child: the child index of the key in the key tree of the cosigner.
/// - `public_key`: the Bonsai public key.
pub(super) const TABLE_THRESHOLD_POLICY_KEYS: &str = r#"
CREATE TABLE threshold_policy_keys (
    account_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    key_index INTEGER NOT NULL,
    public_key BLOB NOT NULL CHECK (
        typeof(public_key) = 'blob'
        AND length(public_key) = 40
    ),
    PRIMARY KEY (account_id, position, key_index),
    FOREIGN KEY (account_id, position)
        REFERENCES threshold_policy_cosigners(account_id, position) ON DELETE CASCADE
)"#;

/// Stores addresses that have been generated from accounts in the wallet.
///
/// ### Columns
///
/// - `account_id`: the account whose IVK was used to derive this address.
/// - `diversifier_index_be`: the diversifier index at which this address was derived.
///   This may be null for imported standalone addresses.
/// - `key_scope`: the BIP 44 change-level index at which this address was derived, or a
///   negative value for an address that has no BIP 44 change-level index: `-1` for imported
///   standalone transparent addresses (P2PKH or P2SH), and `-2` for the external scope of
///   post-quantum keys.
/// - `address`: The Unified, Sapling, or transparent address. For Unified and Sapling addresses,
///   only external-key scoped addresses should be stored in this table; for purely transparent
///   addresses, this may be an internal-scope (change) address, so that we can provide
///   compatibility with HD-derived change addresses produced by transparent-only wallets.
/// - `transparent_child_index`: the diversifier index in integer form, if it is in the range of a  `u31`
///   (i.e. a non-hardened transparent address index). It is used for gap limit handling, and is set
///   whenever a transparent address at a given index should be scanned at receive time. This
///   includes:
///   - Unified Addresses with transparent receivers (at any valid index).
///   - Unified Addresses without transparent receivers, but within the gap limit of potential
///     sequential transparent addresses.
///   - Transparent change addresses.
///   - ZIP 320 ephemeral addresses.
///
///   This column exists because the diversifier index is stored as a byte array, meaning that we
///   cannot use SQL integer operations on it for gap limit calculations, and thus need it as an
///   integer as well.
/// - `cached_transparent_receiver_address`: the transparent address derived from the same
///   viewing key and at the same diversifier index as `address`. This may be the same as `address`
///   in the case of an internal-scope transparent change address or a ZIP 320 interstitial
///   address, and it may be a receiver within `address` in the case of a Unified Address with
///   transparent receiver. It is cached directly in the table to make account lookups for
///   transparent outputs more efficient, enabling joins to [`TABLE_TRANSPARENT_RECEIVED_OUTPUTS`].
/// - `exposed_at_height`: Our best knowledge as to when this address was first exposed to the
///   wider ecosystem.
///   - For user-generated addresses, this is the chain tip height at the time that the address was
///     generated by an explicit request by the user or reserved for use in a ZIP 320 transaction.
///     These heights are not recoverable from chain.
///   - In the case of an address with its first use discovered in a transaction obtained by scanning
///     the chain, this will be set to the mined height of that transaction. In recover from seed
///     cases, this is what user-generated addresses will be assigned.
/// - `receiver_flags`: A set of bitflags that describes which receiver types are included in
///   `address`. See the documentation of [`ReceiverFlags`] for details.
/// - `transparent_receiver_next_check_time`: The Unix epoch time at which a client should next
///   check to determine whether any new UTXOs have been received by the cached transparent receiver
///   address. At present, this will ordinarily be populated only for ZIP 320 ephemeral addresses.
/// - `imported_transparent_receiver_pubkey`: The 33-byte pubkey corresponding to the
///   `cached_transparent_receiver_address` value, for imported transparent P2PKH addresses that
///   were not obtained via derivation from an HD seed associated with the account. This is only
///   set for imported addresses (key_scope = -1).
/// - `imported_transparent_receiver_script`: The serialized redeem script for an imported
///   standalone P2SH address. When present, `cached_transparent_receiver_address` holds the P2SH
///   address derived from this script. This is only set for imported addresses (key_scope = -1).
/// - `reservation_expiry_height`: for an internal-scope or ephemeral-scope address that the
///   wallet reserved, the expiry height of the transaction that reserved it, which is positive.
///   NULL means that the reservation is never released. The wallet ignores this column on
///   other rows.
/// - `pq_key_index`: for a row in the external post-quantum key scope (`key_scope = -2`), the
///   [ZIP 333] key index of its receiver, which equals its diversifier index. For a row of an
///   account in [`TABLE_THRESHOLD_POLICY_ACCOUNTS`], the child of the policy that has the receiver.
///   NULL on every other row.
/// - `cached_pq_p2sh_receiver`: for a row with `key_scope = -2`, the post-quantum P2SH receiver
///   of `address`: the scheme byte followed by the 32-byte commitment. NULL on every other row.
/// - `pq_history_end`: for a row with `key_scope = -2`, the exclusive end height of the
///   contiguous range, from the later of the account birthday and the NU8 activation height, over
///   which the receiver's mined history has been retrieved and stored. NULL when no such range is
///   recorded, and on every other row. The trigger `reset_pq_history_on_birthday_change` sets it
///   to NULL for each receiver of an account whose birthday height decreases.
/// - `imported_transparent_receiver_pubkey_custody`: whether the application holds the spending
///   key for `imported_transparent_receiver_pubkey`: `0` when it holds the spending key, and `1`
///   when it holds only the public key. The wallet ignores this column on a row whose
///   `imported_transparent_receiver_pubkey` is NULL.
///
/// At most one of `imported_transparent_receiver_pubkey` and
/// `imported_transparent_receiver_script` may be set. An imported row (key_scope = -1) with
/// neither set is a standalone transparent address imported without key material: the wallet
/// watches for outputs received by `cached_transparent_receiver_address`, but cannot spend
/// them unless the corresponding pubkey or redeem script is subsequently imported.
///
/// [`ReceiverFlags`]: crate::wallet::encoding::ReceiverFlags
/// [ZIP 333]: https://zips.z.cash/zip-0333
pub(super) const TABLE_ADDRESSES: &str = r#"
CREATE TABLE "addresses" (
    id INTEGER NOT NULL PRIMARY KEY,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    key_scope INTEGER NOT NULL,
    diversifier_index_be BLOB,
    address TEXT NOT NULL,
    transparent_child_index INTEGER,
    cached_transparent_receiver_address TEXT,
    exposed_at_height INTEGER,
    receiver_flags INTEGER NOT NULL,
    transparent_receiver_next_check_time INTEGER,
    imported_transparent_receiver_pubkey BLOB,
    imported_transparent_receiver_script BLOB,
    reservation_expiry_height INTEGER CHECK (reservation_expiry_height > 0),
    pq_key_index INTEGER,
    cached_pq_p2sh_receiver BLOB,
    pq_history_end INTEGER
        CHECK (pq_history_end IS NULL OR pq_key_index IS NOT NULL),
    pq_public_key BLOB CHECK (pq_public_key IS NULL OR (
        pq_key_index IS NOT NULL AND typeof(pq_public_key) = 'blob'
        AND length(pq_public_key) = 40
    )),
    pq_key_mode INTEGER CHECK ((pq_key_mode IS NULL) = (pq_public_key IS NULL)
        AND (pq_key_mode IS NULL OR pq_key_mode IN (0, 1))),
    imported_transparent_receiver_pubkey_custody INTEGER NOT NULL DEFAULT 1
        CHECK (imported_transparent_receiver_pubkey_custody IN (0, 1)),
    UNIQUE (account_id, key_scope, diversifier_index_be),
    UNIQUE (imported_transparent_receiver_pubkey),
    UNIQUE (imported_transparent_receiver_script),
    UNIQUE (cached_pq_p2sh_receiver),
    CONSTRAINT ck_addr_transparent_index_consistency CHECK (
        (transparent_child_index IS NULL OR diversifier_index_be < x'0000000F00000000000000')
        AND (
            -- no transparent receiver: all transparent columns are absent
            (
                cached_transparent_receiver_address IS NULL
                AND transparent_child_index IS NULL
                AND imported_transparent_receiver_pubkey IS NULL
                AND imported_transparent_receiver_script IS NULL
            )
            OR (
                cached_transparent_receiver_address IS NOT NULL
                -- a transparent receiver has a child index iff it was derived
                AND ((transparent_child_index IS NULL) == (key_scope = -1))
                -- at most one kind of imported key material
                AND NOT (
                    imported_transparent_receiver_pubkey IS NOT NULL
                    AND imported_transparent_receiver_script IS NOT NULL
                )
                -- imported key material appears only on imported (key_scope = -1) rows
                AND (
                    key_scope = -1 OR (
                        imported_transparent_receiver_pubkey IS NULL
                        AND imported_transparent_receiver_script IS NULL
                    )
                )
            )
        )
    ),
    CONSTRAINT ck_addr_foreign_or_diversified CHECK (
        (diversifier_index_be IS NULL) == (key_scope = -1)
    ),
    CONSTRAINT ck_addr_pq_consistency CHECK (
        (
            -- a post-quantum (key_scope = -2) row has an integer key index below 2^31
            -- that equals its diversifier index, a 33-byte receiver, and no
            -- transparent receiver
            key_scope = -2
            AND typeof(pq_key_index) = 'integer'
            AND pq_key_index >= 0 AND pq_key_index < 2147483648
            AND typeof(diversifier_index_be) = 'blob'
            AND hex(diversifier_index_be) = printf('%022X', pq_key_index)
            AND typeof(cached_pq_p2sh_receiver) = 'blob'
            AND length(cached_pq_p2sh_receiver) = 33
            AND transparent_child_index IS NULL
            AND cached_transparent_receiver_address IS NULL
        )
        OR (
            -- no other row has either post-quantum column
            key_scope != -2
            AND pq_key_index IS NULL
            AND cached_pq_p2sh_receiver IS NULL
        )
    )
)"#;
pub(super) const INDEX_ADDRESSES_ACCOUNTS: &str = r#"
CREATE INDEX idx_addresses_accounts ON addresses (
    account_id ASC
)"#;
pub(super) const INDEX_ADDRESSES_CACHED_TRANSPARENT_RECEIVER_ADDRESS: &str = r#"
CREATE UNIQUE INDEX idx_addresses_cached_transparent_receiver_address ON addresses (
    cached_transparent_receiver_address ASC
)"#;
pub(super) const INDEX_ADDRESSES_INDICES: &str = r#"
CREATE INDEX idx_addresses_indices ON addresses (
    diversifier_index_be ASC
)"#;
pub(super) const INDEX_ADDRESSES_PUBKEYS: &str = r#"
CREATE INDEX idx_addresses_pubkeys ON addresses (
    imported_transparent_receiver_pubkey ASC
)"#;
pub(super) const INDEX_ADDRESSES_T_INDICES: &str = r#"
CREATE INDEX idx_addresses_t_indices ON addresses (
    transparent_child_index ASC
)"#;
pub(super) const INDEX_ADDRESSES_PQ_INDICES: &str = r#"
CREATE INDEX idx_addresses_pq_indices ON addresses (
    pq_key_index ASC
)"#;

/// Stores information about every block that the wallet has scanned.
///
/// Note that this table does not contain any rows for blocks that the wallet might have
/// observed partial information about (for example, a transparent output fetched and
/// stored in [`TABLE_TRANSPARENT_RECEIVED_OUTPUTS`]). This may change in future.
pub(super) const TABLE_BLOCKS: &str = "
CREATE TABLE blocks (
    height INTEGER PRIMARY KEY,
    hash BLOB NOT NULL,
    time INTEGER NOT NULL,
    sapling_tree BLOB NOT NULL ,
    sapling_commitment_tree_size INTEGER,
    orchard_commitment_tree_size INTEGER,
    sapling_output_count INTEGER,
    orchard_action_count INTEGER,
    ironwood_commitment_tree_size INTEGER,
    ironwood_action_count INTEGER)";

/// Stores the wallet's transactions.
///
/// Any transactions that the wallet observes as being associated with one of the accounts in
/// [`TABLE_ACCOUNTS`] may be tracked in this table. As a result, this table may contain
/// data that is not recoverable from the chain (for example, transactions created by the
/// wallet that expired before being mined).
///
/// When an account is deleted, all transactions that are associated with that account in some way
/// that are not associated with any *other* account in the wallet must be first be deleted before
/// the account deletion operation is allowed to proceed.
///
/// ### Columns
/// - `created`: The time at which the transaction was created as a string in the format
///   `yyyy-MM-dd HH:mm:ss.fffffffzzz`.
/// - `block`: stores the height (in the wallet's chain view) of the mined block containing the
///   transaction. It is `NULL` for transactions that have not yet been observed in scanned blocks,
///   including transactions in the mempool or that have expired.
/// - `mined_height`: stores the height (in the wallet's chain view) of the mined block containing
///   the transaction. It is present to allow the block height for a retrieved transaction to be
///   stored without requiring that the entire block containing the transaction be scanned; the
///   foreign key constraint on `block` prevents that column from being populated prior to complete
///   scanning of the block. This is constrained to be equal to the `block` column if `block` is
///   non-null.
/// - `tx_index`: the index of the transaction within the block.
/// - `expiry_height`: stores the maximum height at which the transaction may be mined, if known.
/// - `raw`: the original serialized byte representation of the transaction, if it has been
///   retrieved.
/// - `fee`: the fee paid to send the transaction, if known. This should be present for all
///   transactions constructed by this wallet.
/// - `target_height`: stores the target height for which the transaction was constructed, if
///   known. This will ordinarily be null for transactions discovered via chain scanning; it
///   will only be set for transactions created using this wallet specifically, and not any
///   other wallet that uses the same seed (including previous installations of the same
///   wallet application.)
/// - `min_observed_height`: the mempool height at the time that the wallet observed the
///   transaction, or the mined height of the transaction, whichever is less.
/// - `confirmed_unmined_at_height`: the maximum block height at which the wallet has observed
///   positive proof that the transaction has not been mined in a block. Must be NULL if
///   `mined_height` is not null.
/// - `trust_status`: A flag indicating whether the transaction should be considered "trusted".
///   When set to `1`, outputs of this transaction will be considered spendable with `trusted`
///   confirmations instead of `untrusted` confirmations.
/// - `zip318_kind`: how the transaction classifies against ZIP 318, encoded by
///   [`Zip318Classification::to_code`]. The default, `0`, means NOT CLASSIFIED, and is what a row
///   holds until the wallet has decrypted the transaction; it is deliberately distinct from the
///   code for "nonconforming", which is a decision that the transaction is not a ZIP 318 one. A
///   client must render the default as no label, never as "not a migration". Rows written before
///   this column existed keep the default and need the transaction rescanned.
///
/// [`Zip318Classification::to_code`]: zcash_protocol::zip318::Zip318Classification::to_code
pub(super) const TABLE_TRANSACTIONS: &str = r#"
CREATE TABLE "transactions" (
    id_tx INTEGER PRIMARY KEY,
    txid BLOB NOT NULL UNIQUE,
    created TEXT,
    block INTEGER,
    mined_height INTEGER,
    tx_index INTEGER,
    expiry_height INTEGER,
    raw BLOB,
    fee INTEGER,
    target_height INTEGER,
    min_observed_height INTEGER NOT NULL,
    confirmed_unmined_at_height INTEGER,
    trust_status INTEGER,
    zip318_kind INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (block) REFERENCES blocks(height),
    CONSTRAINT height_consistency CHECK (
        block IS NULL OR mined_height = block
    ),
    CONSTRAINT min_observed_consistency CHECK (
        mined_height IS NULL OR min_observed_height <= mined_height
    ),
    CONSTRAINT confirmed_unmined_consistency CHECK (
        confirmed_unmined_at_height IS NULL OR mined_height IS NULL
    )
)"#;

/// Stores the Sapling notes received by the wallet.
///
/// Note spentness is tracked in [`TABLE_SAPLING_RECEIVED_NOTE_SPENDS`].
///
/// ### Columns
/// - `transaction_id`: a foreign key reference to the transaction that contained this output
/// - `output_index`: the index of this Sapling output in the transaction
/// - `account_id`: a foreign key reference to the account whose ivk decrypted this output
/// - `diversifier`: the diversifier used to construct the note
/// - `value`: the value of the note
/// - `rcm`: the random commitment trapdoor for the note
/// - `nf`: the nullifier that will be exposed when the note is spent
/// - `is_change`: a flag indicating whether the note was received in a transaction where
///   the receiving account also spent notes.
/// - `memo`: the memo output associated with the note, if known
/// - `commitment_tree_position`: the 0-based index of the note in the leaves of the note
///   commitment tree.
/// - `recipient_key_scope`: the ZIP 32 key scope of the key that decrypted this output,
///   encoded as `0` for external scope and `1` for internal scope.
/// - `address_id`: a foreign key to the address that this note was sent to; null in the
///   case that the note was sent to an internally-scoped address (we never store addresses
///   containing internal Sapling receivers in the `addresses` table).
pub(super) const TABLE_SAPLING_RECEIVED_NOTES: &str = r#"
CREATE TABLE "sapling_received_notes" (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    output_index INTEGER NOT NULL,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    diversifier BLOB NOT NULL,
    value INTEGER NOT NULL,
    rcm BLOB NOT NULL,
    nf BLOB UNIQUE,
    is_change INTEGER NOT NULL,
    memo BLOB,
    commitment_tree_position INTEGER,
    recipient_key_scope INTEGER,
    address_id INTEGER
        REFERENCES addresses(id) ON DELETE CASCADE,
    lock_expiry_height INTEGER,
    lock_owner BLOB,
    witness_settled_height INTEGER,
    UNIQUE (transaction_id, output_index)
)"#;
pub(super) const INDEX_SAPLING_RECEIVED_NOTES_ACCOUNT: &str = r#"
CREATE INDEX idx_sapling_received_notes_account ON sapling_received_notes (
    account_id ASC
)"#;
pub(super) const INDEX_SAPLING_RECEIVED_NOTES_ADDRESS: &str = r#"
CREATE INDEX idx_sapling_received_notes_address ON sapling_received_notes (
    address_id ASC
)"#;
pub(super) const INDEX_SAPLING_RECEIVED_NOTES_TX: &str = r#"
CREATE INDEX idx_sapling_received_notes_tx ON sapling_received_notes (
    transaction_id ASC
)"#;
pub(super) const INDEX_SAPLING_RECEIVED_NOTES_WITNESS_SETTLED_HEIGHT: &str = r#"
CREATE INDEX idx_sapling_received_notes_witness_settled_height ON sapling_received_notes (
    witness_settled_height
)"#;

/// A junction table between received Sapling notes and the transactions that spend them.
///
/// Only one mined transaction can spend a note. However, transactions created by the
/// wallet may expire before being mined, and the wallet still tracks the fact that the
/// user created the transaction. The junction table enables the "spent-in" relationship
/// between notes and expired transactions to be preserved; note spent-ness is determined
/// by joining this table with [`TABLE_TRANSACTIONS`] and then filtering out transactions
/// where either `transactions.block` is non-null, or `transactions.expiry_height` is not
/// greater than the wallet's view of the chain tip.
pub(super) const TABLE_SAPLING_RECEIVED_NOTE_SPENDS: &str = r#"
CREATE TABLE "sapling_received_note_spends" (
    sapling_received_note_id INTEGER NOT NULL
        REFERENCES sapling_received_notes(id) ON DELETE CASCADE,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    UNIQUE (sapling_received_note_id, transaction_id)
)"#;
pub(super) const INDEX_SAPLING_RNS_NOTE: &str = r#"
CREATE INDEX idx_sapling_received_note_spends_note_id ON sapling_received_note_spends (
    sapling_received_note_id ASC
)"#;
pub(super) const INDEX_SAPLING_RNS_TX: &str = r#"
CREATE INDEX idx_sapling_received_note_spends_transaction_id ON sapling_received_note_spends (
    transaction_id ASC
)"#;

/// Stores the Orchard notes received by the wallet.
///
/// Note spentness is tracked in [`TABLE_ORCHARD_RECEIVED_NOTE_SPENDS`].
///
/// ### Columns
/// - `transaction_id`: a foreign key reference to the transaction that contained this output
/// - `action_index`: the index of the Orchard action that produced this note in the transaction
/// - `account_id`: a foreign key reference to the account whose ivk decrypted this output
/// - `diversifier`: the diversifier used to construct the note
/// - `value`: the value of the note
/// - `rho`: the rho value used to derive the nullifier of the note
/// - `rseed`: the rseed value used to generate the note
/// - `nf`: the nullifier that will be exposed when the note is spent
/// - `is_change`: a flag indicating whether the note was received in a transaction where
///   the receiving account also spent notes.
/// - `memo`: the memo output associated with the note, if known
/// - `commitment_tree_position`: the 0-based index of the note in the leaves of the note
///   commitment tree.
/// - `recipient_key_scope`: the ZIP 32 key scope of the key that decrypted this output,
///   encoded as `0` for external scope and `1` for internal scope.
/// - `address_id`: a foreign key to the address that this note was sent to; null in the
///   case that the note was sent to an internally-scoped address (we never store addresses
///   containing internal Orchard receivers in the `addresses` table).
/// - `note_version`: the version of the note plaintext from which this note was obtained,
///   matching the note plaintext lead byte. The Orchard note encryption domain accepts only
///   version 2 note plaintexts, so this is always 2; the version is recorded rather than
///   assumed because it determines how the note commitment trapdoor is derived from `rseed`.
pub(super) const TABLE_ORCHARD_RECEIVED_NOTES: &str = r#"
CREATE TABLE "orchard_received_notes" (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    action_index INTEGER NOT NULL,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    diversifier BLOB NOT NULL,
    value INTEGER NOT NULL,
    rho BLOB NOT NULL,
    rseed BLOB NOT NULL,
    nf BLOB UNIQUE,
    is_change INTEGER NOT NULL,
    memo BLOB,
    commitment_tree_position INTEGER,
    recipient_key_scope INTEGER,
    address_id INTEGER
        REFERENCES addresses(id) ON DELETE CASCADE,
    note_version INTEGER NOT NULL DEFAULT 2,
    lock_expiry_height INTEGER,
    lock_owner BLOB,
    witness_settled_height INTEGER,
    UNIQUE (transaction_id, action_index)
)"#;
pub(super) const INDEX_ORCHARD_RECEIVED_NOTES_ACCOUNT: &str = r#"
CREATE INDEX idx_orchard_received_notes_account ON orchard_received_notes (
    account_id ASC
)"#;
pub(super) const INDEX_ORCHARD_RECEIVED_NOTES_ADDRESS: &str = r#"
CREATE INDEX idx_orchard_received_notes_address ON orchard_received_notes (
    address_id ASC
)"#;
pub(super) const INDEX_ORCHARD_RECEIVED_NOTES_TX: &str = r#"
CREATE INDEX idx_orchard_received_notes_tx ON orchard_received_notes (
    transaction_id ASC
)"#;
pub(super) const INDEX_ORCHARD_RECEIVED_NOTES_WITNESS_SETTLED_HEIGHT: &str = r#"
CREATE INDEX idx_orchard_received_notes_witness_settled_height ON orchard_received_notes (
    witness_settled_height
)"#;

/// A junction table between received Orchard notes and the transactions that spend them.
///
/// Thie plays the same role for Orchard notes as does [`TABLE_SAPLING_RECEIVED_NOTE_SPENDS`] for
/// Sapling notes; see its documentation for details.
pub(super) const TABLE_ORCHARD_RECEIVED_NOTE_SPENDS: &str = r#"
CREATE TABLE "orchard_received_note_spends" (
    orchard_received_note_id INTEGER NOT NULL
        REFERENCES orchard_received_notes(id) ON DELETE CASCADE,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    UNIQUE (orchard_received_note_id, transaction_id)
)"#;
pub(super) const INDEX_ORCHARD_RNS_NOTE: &str = r#"
CREATE INDEX idx_orchard_received_note_spends_note_id ON orchard_received_note_spends (
    orchard_received_note_id ASC
)"#;
pub(super) const INDEX_ORCHARD_RNS_TX: &str = r#"
CREATE INDEX idx_orchard_received_note_spends_transaction_id ON orchard_received_note_spends (
    transaction_id ASC
)"#;

/// Stores the Ironwood notes received by the wallet.
///
/// Ironwood notes ([ZIP 2005], NU6.3) are Orchard-protocol notes obtained from version 3 note
/// plaintexts, carried by the Ironwood bundle of a transaction and committed to the Ironwood
/// note commitment tree. They are stored separately from `orchard_received_notes` because the
/// two pools have distinct note commitment trees, and because an Orchard action and an Ironwood
/// action in the same transaction may share an action index.
///
/// The columns have the same semantics as those of the `orchard_received_notes` table; see
/// [`TABLE_ORCHARD_RECEIVED_NOTES`] for details. Note spentness is tracked in
/// [`TABLE_IRONWOOD_RECEIVED_NOTE_SPENDS`].
///
/// [ZIP 2005]: https://zips.z.cash/zip-2005
pub(super) const TABLE_IRONWOOD_RECEIVED_NOTES: &str = "
CREATE TABLE ironwood_received_notes (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    action_index INTEGER NOT NULL,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    diversifier BLOB NOT NULL,
    value INTEGER NOT NULL,
    rho BLOB NOT NULL,
    rseed BLOB NOT NULL,
    nf BLOB UNIQUE,
    is_change INTEGER NOT NULL,
    memo BLOB,
    commitment_tree_position INTEGER,
    recipient_key_scope INTEGER,
    address_id INTEGER
        REFERENCES addresses(id) ON DELETE CASCADE,
    note_version INTEGER NOT NULL,
    lock_expiry_height INTEGER,
    lock_owner BLOB,
    witness_settled_height INTEGER,
    UNIQUE (transaction_id, action_index)
)";
pub(super) const INDEX_IRONWOOD_RECEIVED_NOTES_ACCOUNT: &str = "
CREATE INDEX idx_ironwood_received_notes_account ON ironwood_received_notes (
    account_id ASC
)";
pub(super) const INDEX_IRONWOOD_RECEIVED_NOTES_ADDRESS: &str = "
CREATE INDEX idx_ironwood_received_notes_address ON ironwood_received_notes (
    address_id ASC
)";
pub(super) const INDEX_IRONWOOD_RECEIVED_NOTES_TX: &str = "
CREATE INDEX idx_ironwood_received_notes_tx ON ironwood_received_notes (
    transaction_id ASC
)";
pub(super) const INDEX_IRONWOOD_RECEIVED_NOTES_WITNESS_SETTLED_HEIGHT: &str = "
CREATE INDEX idx_ironwood_received_notes_witness_settled_height ON ironwood_received_notes (
    witness_settled_height
)";

/// A junction table between received Ironwood notes and the transactions that spend them.
///
/// This plays the same role for Ironwood notes as [`TABLE_SAPLING_RECEIVED_NOTE_SPENDS`] does
/// for Sapling notes; see its documentation for details.
pub(super) const TABLE_IRONWOOD_RECEIVED_NOTE_SPENDS: &str = "
CREATE TABLE ironwood_received_note_spends (
    ironwood_received_note_id INTEGER NOT NULL
        REFERENCES ironwood_received_notes(id) ON DELETE CASCADE,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    UNIQUE (ironwood_received_note_id, transaction_id)
)";
pub(super) const INDEX_IRONWOOD_RNS_NOTE: &str = "
CREATE INDEX idx_ironwood_received_note_spends_note_id ON ironwood_received_note_spends (
    ironwood_received_note_id ASC
)";
pub(super) const INDEX_IRONWOOD_RNS_TX: &str = "
CREATE INDEX idx_ironwood_received_note_spends_transaction_id ON ironwood_received_note_spends (
    transaction_id ASC
)";

// The in-progress Orchard -> Ironwood pool migration (ZIP 318). The table DDL and store live in the
// `crate::pool_migration` module; these golden copies track the normalized schema those tables
// install into `wallet.db`. Every structured value is stored in typed columns and child tables; the
// only `BLOB` is the pre-signed transaction (`pczt`), which is already-versioned, unstructured bytes.

/// One row per migration an account has run: its status, identity, and the scalar fields of its
/// denomination plan. The crossing values are the ordered list in
/// `orchard_ironwood_migration_crossing_values`.
///
/// - `id`: the key the child tables join on; stable for the record's life (the parent row is
///   updated in place) and never exposed outside the store. External identity is `uuid`.
/// - `account_id`: the owning `accounts` row (`ON DELETE CASCADE`). Unique among NON-TERMINAL
///   rows (`INDEX_ORCHARD_IRONWOOD_MIGRATIONS_ACCOUNT`): at most one migration is in progress
///   per account, while terminal records accumulate as retained history.
/// - `status`: the migration's lifecycle status, by wire name.
/// - `note_split_*`: the denomination plan's scalar fields, in zatoshis.
/// - `anchor_bucket_interval`: the anchor-retention grid, in blocks, the migration was committed
///   against. Its transfers anchor to boundaries of this grid and are provable only while the
///   wallet retains those checkpoints.
/// - `replan_threshold`: the integer percent of planned transfer value above which
///   unsatisfiable value triggers an immediate replan; stamped at commit.
/// - `uuid`: the migration's stable identity, distinct per record and preserved across every
///   rewrite; the only identifier exposed outside the store.
/// - `committed_height`: the chain height known to the wallet when the record was first
///   persisted; `NULL` when there was none, or for rows that predate the column.
///
/// The `DEFAULT`s on `anchor_bucket_interval` (144, [`AnchorBucketInterval::ZIP_318`]),
/// `replan_threshold` (20, [`ReplanThreshold::DEFAULT`]), and `uuid` (empty blob, backfilled by
/// the `orchard_ironwood_migration_history` migration) exist only so this DDL matches the stored
/// schema text left by the `ADD COLUMN` migrations that introduced those columns; the store
/// binds all three explicitly.
///
/// [`AnchorBucketInterval::ZIP_318`]: zcash_protocol::zip318::AnchorBucketInterval::ZIP_318
/// [`ReplanThreshold::DEFAULT`]: zcash_pool_migration::satisfiability::ReplanThreshold::DEFAULT
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATIONS: &str = "
CREATE TABLE orchard_ironwood_migrations (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    note_split_fee_buffer INTEGER NOT NULL,
    note_split_change INTEGER,
    note_split_prep_fees INTEGER NOT NULL,
    note_split_total_input INTEGER NOT NULL,
    note_split_total_migratable INTEGER NOT NULL,
    anchor_bucket_interval INTEGER NOT NULL DEFAULT 144,
    replan_threshold INTEGER NOT NULL DEFAULT 20,
    uuid BLOB NOT NULL DEFAULT X'',
    committed_height INTEGER
)";
/// The denomination crossing values (an ordered list of zatoshi amounts). The funding-note values
/// have no table of their own: each is its crossing value plus the denomination fee buffer.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_CROSSING_VALUES: &str = "
CREATE TABLE orchard_ironwood_migration_crossing_values (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
)";
/// The inputs of each preparation transaction (`source` is `wallet` or `prior`), keyed by the
/// transaction's `(layer, tx_index)` grid coordinate. The layers/transactions grid has no tables
/// of its own: every transaction a real plan produces has at least one input and one output (and
/// no layer is empty), so the grid is implied by the input and output rows.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_INPUTS: &str = "
CREATE TABLE orchard_ironwood_migration_prep_inputs (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    source TEXT NOT NULL,
    wallet_index INTEGER,
    prior_layer INTEGER,
    prior_transaction INTEGER,
    prior_output INTEGER,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
)";
/// The outputs of each preparation transaction (`role` is `funding`, `intermediate`, or `change`),
/// keyed like the inputs.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_OUTPUTS: &str = "
CREATE TABLE orchard_ironwood_migration_prep_outputs (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    role TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
)";
/// The preparation plan's direct-funding wallet notes (used as a funding note with no preparation).
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING: &str = "
CREATE TABLE orchard_ironwood_migration_prep_direct_funding (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    wallet_index INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
)";
/// One row per migration transaction. `transfer_id` is the transaction's ordinal WITHIN its
/// migration (a `MigrationTransferId`), not a transaction ID — it is created as `tx_id` by the
/// released `orchard_ironwood_migration_tables` DDL and renamed here by the
/// `orchard_ironwood_migration_unsatisfiability` schema migration, which is why this text is the
/// renamed one rather than the created one. `kind` is `preparation` or `transfer`; `pczt` is
/// the pre-signed transaction (an opaque, already-versioned `BLOB`); `state` is the lifecycle
/// discriminant, with the hex consensus transaction ID in `txid` (`NULL` until broadcast) and
/// `mined_height`. `lock_owner` records the `LockOwner` under which this
/// transaction's notes are locked, if any. `unsatisfiable_at` is the height of the chain state a
/// spent-input observation rests on, when the transaction has been determined unsatisfiable, and
/// `unsatisfiable_kind` the wire name of WHICH observation that was (`inputs_spent`,
/// `inputs_invalidated`, `anchor_invalidated`, or `inherited` for a mark that arrived through the
/// dependency closure); the two are `NULL` together or non-`NULL` together, and a row where they
/// disagree is rejected as corrupt. `broadcast_failure_at` is the chain tip an application
/// observed from a node that REJECTED a broadcast of this transaction, standing until the engine
/// adjudicates that rejection against the wallet's own view, and independent of the
/// unsatisfiability columns in both directions. `source_change` is the zatoshi value the
/// transaction returns to the source pool as change, `NULL` when it produces none (which
/// every row stored before the column existed reads as). `pczt` is `NULL` exactly while `state`
/// is `planned` (the transaction is not yet built), and a planned row has no `txid`. Dependencies
/// are edges in `orchard_ironwood_migration_transaction_deps`, and the real-spend nullifiers
/// cached from the stored PCZT are rows of `orchard_ironwood_migration_spend_nullifiers`.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTIONS: &str = "
CREATE TABLE orchard_ironwood_migration_transactions (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    transfer_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    kind_layer INTEGER,
    kind_index INTEGER,
    kind_crossing INTEGER,
    pczt BLOB,
    scheduled_height INTEGER NOT NULL,
    expiry_height INTEGER NOT NULL,
    anchor_boundary INTEGER,
    state TEXT NOT NULL,
    txid BLOB,
    mined_height INTEGER,
    lock_owner BLOB,
    unsatisfiable_at INTEGER,
    unsatisfiable_kind TEXT,
    broadcast_failure_at INTEGER,
    source_change INTEGER,
    PRIMARY KEY (migration_id, transfer_id),
    CHECK ((state = 'planned') = (pczt IS NULL)),
    CHECK (state <> 'planned' OR txid IS NULL)
)";
/// The dependency edges between migration transactions: `transfer_id` depends on
/// `depends_on_transfer_id`, in `ordinal` order. Both columns are ordinals within the migration
/// named by `migration_id`, and both were created as `tx_id` / `depends_on_tx_id` by the released
/// `orchard_ironwood_migration_tables` DDL and renamed by the
/// `orchard_ironwood_migration_unsatisfiability` schema migration.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTION_DEPS: &str = "
CREATE TABLE orchard_ironwood_migration_transaction_deps (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    depends_on_transfer_id INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES orchard_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
/// The nullifiers of each migration transaction's REAL spends, cached from its stored PCZT so the
/// pool-migration state machine never has to parse one: `transfer_id` names the transaction within
/// the migration, `ordinal` the nullifier's position in that transaction's list, and `nullifier`
/// the 32-byte value (the width is a `CHECK`, since no other length can have been written here). A
/// transaction with no rows here has an empty cache, which only a `mined` transaction may have:
/// the `orchard_ironwood_migration_unsatisfiability` schema migration, which populates this table
/// for transactions committed before it existed, exempts exactly those rows.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_SPEND_NULLIFIERS: &str = "
CREATE TABLE orchard_ironwood_migration_spend_nullifiers (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    nullifier BLOB NOT NULL CHECK (length(nullifier) = 32),
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES orchard_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
/// Where each built preparation transaction placed the notes it mints for later transactions of
/// the migration: `transfer_id` names the transaction, `ordinal` the note's position in the
/// preparation plan's list of the transaction's funding and intermediate outputs, and `position`
/// its output position in the built transaction. A transaction with no rows here records none
/// (a transfer, a transaction not yet built, or one committed before this table existed).
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_MINTED_OUTPUTS: &str = "
CREATE TABLE orchard_ironwood_migration_minted_outputs (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES orchard_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
pub(super) const INDEX_ORCHARD_IRONWOOD_MIGRATION_TX_DUE: &str = "
CREATE INDEX idx_orchard_ironwood_migration_tx_due ON orchard_ironwood_migration_transactions (
    state, scheduled_height
)";
/// Enforces at most one PENDING migration per account: uniqueness is scoped to the non-terminal
/// rows, so terminal migrations accumulate as retained history. The predicate's status list is
/// generated from `MigrationStatus::terminal` wherever this index is created; this golden copy is
/// held to it by `canonical_pool_migration_ddl_matches_the_migration_path`.
pub(super) const INDEX_ORCHARD_IRONWOOD_MIGRATIONS_ACCOUNT: &str = "
CREATE UNIQUE INDEX idx_orchard_ironwood_migrations_account ON orchard_ironwood_migrations (
    account_id
) WHERE status NOT IN ('complete', 'failed', 'superseded', 'cancelled')";

// The in-progress Sapling -> Ironwood pool migration. The store is the one of the Orchard -> Ironwood
// migration, over tables of the same shape: see the constants above for what they hold.

/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATIONS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATIONS: &str = "
CREATE TABLE sapling_ironwood_migrations (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    note_split_fee_buffer INTEGER NOT NULL,
    note_split_change INTEGER,
    note_split_prep_fees INTEGER NOT NULL,
    note_split_total_input INTEGER NOT NULL,
    note_split_total_migratable INTEGER NOT NULL,
    anchor_bucket_interval INTEGER NOT NULL DEFAULT 144,
    replan_threshold INTEGER NOT NULL DEFAULT 20,
    uuid BLOB NOT NULL DEFAULT X'',
    committed_height INTEGER
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_CROSSING_VALUES`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_CROSSING_VALUES: &str = "
CREATE TABLE sapling_ironwood_migration_crossing_values (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_INPUTS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_INPUTS: &str = "
CREATE TABLE sapling_ironwood_migration_prep_inputs (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    source TEXT NOT NULL,
    wallet_index INTEGER,
    prior_layer INTEGER,
    prior_transaction INTEGER,
    prior_output INTEGER,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_OUTPUTS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_OUTPUTS: &str = "
CREATE TABLE sapling_ironwood_migration_prep_outputs (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    role TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING: &str = "
CREATE TABLE sapling_ironwood_migration_prep_direct_funding (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    wallet_index INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTIONS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_TRANSACTIONS: &str = "
CREATE TABLE sapling_ironwood_migration_transactions (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    transfer_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    kind_layer INTEGER,
    kind_index INTEGER,
    kind_crossing INTEGER,
    pczt BLOB,
    scheduled_height INTEGER NOT NULL,
    expiry_height INTEGER NOT NULL,
    anchor_boundary INTEGER,
    state TEXT NOT NULL,
    txid BLOB,
    mined_height INTEGER,
    lock_owner BLOB,
    unsatisfiable_at INTEGER,
    unsatisfiable_kind TEXT,
    broadcast_failure_at INTEGER,
    source_change INTEGER,
    PRIMARY KEY (migration_id, transfer_id),
    CHECK ((state = 'planned') = (pczt IS NULL)),
    CHECK (state <> 'planned' OR txid IS NULL)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTION_DEPS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_TRANSACTION_DEPS: &str = "
CREATE TABLE sapling_ironwood_migration_transaction_deps (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    depends_on_transfer_id INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES sapling_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_SPEND_NULLIFIERS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_SPEND_NULLIFIERS: &str = "
CREATE TABLE sapling_ironwood_migration_spend_nullifiers (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    nullifier BLOB NOT NULL CHECK (length(nullifier) = 32),
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES sapling_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_MINTED_OUTPUTS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_MINTED_OUTPUTS: &str = "
CREATE TABLE sapling_ironwood_migration_minted_outputs (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES sapling_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
/// The [`INDEX_ORCHARD_IRONWOOD_MIGRATION_TX_DUE`] of the Sapling -> Ironwood migration.
pub(super) const INDEX_SAPLING_IRONWOOD_MIGRATION_TX_DUE: &str = "
CREATE INDEX idx_sapling_ironwood_migration_tx_due ON sapling_ironwood_migration_transactions (
    state, scheduled_height
)";
/// The [`INDEX_ORCHARD_IRONWOOD_MIGRATIONS_ACCOUNT`] of the Sapling -> Ironwood migration.
pub(super) const INDEX_SAPLING_IRONWOOD_MIGRATIONS_ACCOUNT: &str = "
CREATE UNIQUE INDEX idx_sapling_ironwood_migrations_account ON sapling_ironwood_migrations (
    account_id
) WHERE status NOT IN ('complete', 'failed', 'superseded', 'cancelled')";

/// Stores the transparent outputs received by the wallet.
///
/// Originally this table only stored the current UTXO set (as of latest refresh), and the
/// table was cleared prior to loading in the latest UTXO set. We now upsert instead of
/// insert into the database, meaning that spent outputs are left in the database. This
/// makes it similar to the `*_received_notes` tables in that it can store history.
/// Depending upon how transparent TXOs for the wallet are discovered, the following
/// may be true:
/// - The table may have incomplete contents for recovered-from-seed wallets.
/// - The table may have inconsistent contents for seeds loaded into multiple wallets
///   simultaneously.
/// - The wallet's transparent balance may be incorrect prior to "transaction enhancement"
///   (downloading the full transaction containing the transparent output spend).
///
/// ### Columns:
/// - `id`: Primary key
/// - `transaction_id`: Reference to the transaction in which this TXO was created
/// - `output_index`: The output index of this TXO in the transaction referred to by `transaction_id`.
///   The outpoint numbering of a transaction counts its legacy transparent outputs first, and then
///   its post-quantum outputs.
/// - `account_id`: The account that controls spend authority for this TXO
/// - `address`: The address to which this TXO was sent. We store this address to make querying
///   for UTXOs for a single address easier, because when shielding we always select UTXOs
///   for only a single address at a time to prevent linking addresses in the shielding
///   transaction.
/// - `script`: For a legacy output (`coin_kind = 0`), the full txout script. For a post-quantum
///   output (`coin_kind = 1`), the post-quantum P2SH receiver that the output pays: the scheme
///   byte followed by the 32-byte commitment.
/// - `value_zat`: The value of the TXO in zatoshis
/// - `max_observed_unspent_height`: The maximum block height at which this TXO was observed to be
///   a member of the UTXO set as of the end of the block.
/// - `address_id`: a foreign key to the address that this note was sent to; non-null because
///   we can only find transparent outputs for known addresses (and therefore we must record
///   both internal and external addresses in the `addresses` table). For a post-quantum output, the
///   address is the row with `key_scope = -2` that holds the receiver of the output.
/// - `coin_kind`: `0` for a legacy transparent output, and `1` for a post-quantum output.
pub(super) const TABLE_TRANSPARENT_RECEIVED_OUTPUTS: &str = r#"
CREATE TABLE "transparent_received_outputs" (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    output_index INTEGER NOT NULL,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    script BLOB NOT NULL,
    value_zat INTEGER NOT NULL,
    max_observed_unspent_height INTEGER,
    address_id INTEGER NOT NULL
        REFERENCES addresses(id) ON DELETE CASCADE,
    lock_expiry_height INTEGER,
    lock_owner BLOB,
    coin_kind INTEGER NOT NULL DEFAULT 0 CHECK (
        coin_kind = 0
        OR (coin_kind = 1 AND typeof(script) = 'blob' AND length(script) = 33)
    ),
    UNIQUE (transaction_id, output_index)
)"#;
pub(super) const INDEX_TRANSPARENT_RECEIVED_OUTPUTS_ACCOUNT: &str = r#"
CREATE INDEX idx_transparent_received_outputs_account ON transparent_received_outputs (
    account_id
)"#;
pub(super) const INDEX_TRANSPARENT_RECEIVED_OUTPUTS_ADDRESS: &str = r#"
CREATE INDEX idx_transparent_received_outputs_address ON transparent_received_outputs (
    address_id
)"#;
pub(super) const INDEX_TRANSPARENT_RECEIVED_OUTPUTS_TX: &str = r#"
CREATE INDEX idx_transparent_received_outputs_tx ON transparent_received_outputs (
    transaction_id
)"#;
pub(super) const INDEX_TRANSPARENT_RECEIVED_OUTPUTS_VALUE_ZAT: &str = r#"
CREATE INDEX idx_transparent_received_outputs_value_zat ON transparent_received_outputs (
    value_zat DESC
)"#;

/// A junction table between received transparent outputs and the transactions that spend them.
///
/// This plays the same role for transparent TXOs as does [`TABLE_SAPLING_RECEIVED_NOTE_SPENDS`]
/// for Sapling notes. However, [`TABLE_TRANSPARENT_RECEIVED_OUTPUTS`] differs from
/// [`TABLE_SAPLING_RECEIVED_NOTES`] and [`TABLE_ORCHARD_RECEIVED_NOTES`] in that an
/// associated `transactions` record may have its `mined_height` set without there existing a
/// corresponding record in the `blocks` table for a block at that height, due to the asymmetries
/// between scanning for shielded notes and retrieving transparent TXOs currently implemented
/// in [`zcash_client_backend`].
pub(super) const TABLE_TRANSPARENT_RECEIVED_OUTPUT_SPENDS: &str = r#"
CREATE TABLE "transparent_received_output_spends" (
    transparent_received_output_id INTEGER NOT NULL
        REFERENCES transparent_received_outputs(id) ON DELETE CASCADE,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    UNIQUE (transparent_received_output_id, transaction_id)
)"#;

pub(super) const INDEX_TRANSPARENT_ROS_OUTPUT: &str = r#"
CREATE INDEX idx_transparent_received_output_spends_output_id ON transparent_received_output_spends (
    transparent_received_output_id ASC
)"#;
pub(super) const INDEX_TRANSPARENT_ROS_TX: &str = r#"
CREATE INDEX idx_transparent_received_output_spends_transaction_id ON transparent_received_output_spends (
    transaction_id ASC
)"#;

/// A cache of the relationship between a transaction and the prevout data of its
/// transparent inputs.
///
/// This table is used in out-of-order wallet recovery to cache the information about
/// what transaction(s) spend each transparent outpoint, so that if an output belonging
/// to the wallet is detected after the transaction that spends it has been processed,
/// the spend can also be recorded as part of the process of adding the output to
/// [`TABLE_TRANSPARENT_RECEIVED_OUTPUTS`].
///
/// It is one of three tables that carry transparent involvement the wallet cannot yet act on.
/// This one and [`TABLE_TRANSPARENT_SPEND_LOCATOR_MAP`] are keyed by outpoint and answer "which
/// transaction spent this output", differing only in how the spending transaction is named;
/// [`TABLE_TRANSPARENT_TX_ADDRESS_OBSERVATIONS`] is keyed by address and answers "which stored
/// transactions name this address", which is the question a key arriving later asks and neither
/// of the other two can answer.
pub(super) const TABLE_TRANSPARENT_SPEND_MAP: &str = r#"
CREATE TABLE "transparent_spend_map" (
    spending_transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    prevout_txid BLOB NOT NULL,
    prevout_output_index INTEGER NOT NULL,
    -- NOTE: We can't create a unique constraint on just (prevout_txid, prevout_output_index)
    -- because the same output may be attempted to be spent in multiple transactions, even
    -- though only one will ever be mined.
    UNIQUE (spending_transaction_id, prevout_txid, prevout_output_index)
)"#;
pub(super) const INDEX_TRANSPARENT_SPEND_MAP_TX: &str = r#"
CREATE INDEX idx_transparent_spend_map_transaction_id ON transparent_spend_map (
    spending_transaction_id ASC
)"#;

/// Stores the outputs of transactions created by the wallet.
///
/// Unlike with outputs received by the wallet, we store sent outputs for all pools in
/// this table, distinguished by the `output_pool` column. The information we want to
/// record for sent outputs is the same across all pools, whereas for received outputs we
/// want to cache pool-specific data.
///
/// ### Columns
/// - `(transaction_id, output_pool, output_index)` collectively identify a transaction output.
/// - `from_account_id`: the ID of the account that created the transaction.
///   - On recover-from-seed or when scanning by UFVK, this will be either the account
///     that decrypted the output, or one of the accounts that funded the transaction.
/// - `to_address`: the address of the external recipient of this output, or `NULL` if the
///   output was received by the wallet.
/// - `to_account_id`: the ID of the account that received this output, or `NULL` if the
///   output was for an external recipient.
/// - `value`: the value of the output in zatoshis.
/// - `memo`: the memo bytes associated with this output, if known.
///   - This is always `NULL` for transparent outputs.
///   - This will be set for all shielded outputs of transactions created by the wallet.
///   - On recover-from-seed or when scanning by UFVK, this will only be set for shielded
///     outputs after post-scanning transaction enhancement. For shielded notes sent to
///     external recipients, the transaction needs to have been created with an
///     [`OvkPolicy`] using a known OVK.
///
/// [`OvkPolicy`]: zcash_client_backend::wallet::OvkPolicy
pub(super) const TABLE_SENT_NOTES: &str = r#"
CREATE TABLE "sent_notes" (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    output_pool INTEGER NOT NULL,
    output_index INTEGER NOT NULL,
    from_account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    to_address TEXT,
    to_account_id INTEGER
        REFERENCES accounts(id) ON DELETE SET NULL,
    value INTEGER NOT NULL,
    memo BLOB,
    UNIQUE (transaction_id, output_pool, output_index)
)"#;
pub(super) const INDEX_SENT_NOTES_FROM_ACCOUNT: &str = r#"
CREATE INDEX idx_sent_notes_from_account ON sent_notes (
    from_account_id
)"#;
pub(super) const INDEX_SENT_NOTES_TO_ACCOUNT: &str = r#"
CREATE INDEX idx_sent_notes_to_account ON sent_notes (
    to_account_id
)"#;
pub(super) const INDEX_SENT_NOTES_TX: &str = r#"
CREATE INDEX idx_sent_notes_transaction_id ON sent_notes (
    transaction_id
)"#;

/// Stores the set of transaction ids for which the backend required additional data.
///
/// ### Columns:
/// - `txid`: The transaction identifier for the transaction to retrieve state information for.
/// - `query_type`:
///     - `0` for raw transaction (enhancement) data,
///     - `1` for transaction mined-ness information.
/// - `dependent_transaction_id`: If the transaction data request is searching for information
///   about transparent inputs to a transaction, this is a reference to that transaction record.
///   NULL for transactions where the request for enhancement data is based on discovery due
///   to blockchain scanning.
pub(super) const TABLE_TX_RETRIEVAL_QUEUE: &str = r#"
CREATE TABLE "tx_retrieval_queue" (
    txid BLOB NOT NULL,
    query_type INTEGER NOT NULL,
    dependent_transaction_id INTEGER
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    CONSTRAINT tx_retrieval_intent UNIQUE (txid, query_type)
)"#;
pub(super) const INDEX_TX_RETIREVAL_QUEUE_DEPENDENT_TX: &str = r#"
CREATE INDEX idx_tx_retrieval_queue_dependent_tx ON tx_retrieval_queue (
    dependent_transaction_id
)"#;

/// Stores the set of transaction outputs received by the wallet for which spend information
/// (if any) should be retrieved.
///
/// This table is populated in the process of wallet recovery when a deshielding transaction
/// with transparent outputs belonging to the wallet (e.g., the deshielding half of a ZIP 320
/// transaction pair) is discovered. It is expected that such a transparent output will be
/// spent soon after it is received in a purely transparent transaction, which the wallet
/// currently has no means of detecting otherwise.
pub(super) const TABLE_TRANSPARENT_SPEND_SEARCH_QUEUE: &str = r#"
CREATE TABLE "transparent_spend_search_queue" (
    address TEXT NOT NULL,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    output_index INTEGER NOT NULL,
    UNIQUE (transaction_id, output_index)
)"#;
pub(super) const INDEX_TRANSPARENT_SPEND_SEARCH_TX: &str = r#"
CREATE INDEX idx_tssq_transaction_id ON transparent_spend_search_queue (
    transaction_id
)"#;

//
// State for shard trees
//

/// Stores the shards of a [`ShardTree`] for the Sapling commitment tree.
///
/// This table contains a row for each 2^16 subtree of the Sapling note commitment tree,
/// keyed by the index of the shard. The `shard_data` column contains the subtree's data
/// as serialized by [`zcash_client_backend::serialization::shardtree::write_shard`].
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_SAPLING_TREE_SHARDS: &str = "
CREATE TABLE sapling_tree_shards (
    shard_index INTEGER PRIMARY KEY,
    subtree_end_height INTEGER,
    root_hash BLOB,
    shard_data BLOB,
    contains_marked INTEGER,
    CONSTRAINT root_unique UNIQUE (root_hash)
)";

/// Stores the "cap" of the Sapling [`ShardTree`].
///
/// This table will only ever have a single row, in which is serialized the 2^16 "cap"
/// of the Sapling note commitment tree, The `cap_data` column contains the cap data
/// as serialized by [`zcash_client_backend::serialization::shardtree::write_shard`].
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_SAPLING_TREE_CAP: &str = "
CREATE TABLE sapling_tree_cap (
    -- cap_id exists only to be able to take advantage of `ON CONFLICT`
    -- upsert functionality; the table will only ever contain one row
    cap_id INTEGER PRIMARY KEY,
    cap_data BLOB NOT NULL
)";

/// Stores the checkpointed positions in the Sapling [`ShardTree`].
///
/// Each row in this table stores the note commitment tree position of the last Sapling
/// output in the block having height `checkpoint_id`.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_SAPLING_TREE_CHECKPOINTS: &str = "
CREATE TABLE sapling_tree_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY,
    position INTEGER
)";

/// Stores metadata about the positions of Sapling notes that have been spent but for
/// which witness information has not yet been removed from the note commitment tree.
///
/// In the process of updating the note commitment tree in response to the addition of
/// a block, it is necessary to temporarily continue to store witness information for
/// each note so that a spent note can be made spendable again after a rollback of the
/// spending block. This table caches the metadata needed for that restoration.
pub(super) const TABLE_SAPLING_TREE_CHECKPOINT_MARKS_REMOVED: &str = "
CREATE TABLE sapling_tree_checkpoint_marks_removed (
    checkpoint_id INTEGER NOT NULL,
    mark_removed_position INTEGER NOT NULL,
    FOREIGN KEY (checkpoint_id) REFERENCES sapling_tree_checkpoints(checkpoint_id)
    ON DELETE CASCADE,
    CONSTRAINT spend_position_unique UNIQUE (checkpoint_id, mark_removed_position)
)";

/// Stores the identifiers of Sapling [`ShardTree`] checkpoints that have been explicitly retained
/// as durable "anchors", exempting them from automatic pruning of excess checkpoints.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_SAPLING_TREE_RETAINED_CHECKPOINTS: &str = "
CREATE TABLE sapling_tree_retained_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY
)";

/// Stores the shards of a [`ShardTree`] for the Orchard commitment tree.
///
/// This is identical to [`TABLE_SAPLING_TREE_SHARDS`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_ORCHARD_TREE_SHARDS: &str = "
CREATE TABLE orchard_tree_shards (
    shard_index INTEGER PRIMARY KEY,
    subtree_end_height INTEGER,
    root_hash BLOB,
    shard_data BLOB,
    contains_marked INTEGER,
    CONSTRAINT root_unique UNIQUE (root_hash)
)";

/// Stores the "cap" of the Orchard [`ShardTree`].
///
/// This is identical to [`TABLE_SAPLING_TREE_CAP`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_ORCHARD_TREE_CAP: &str = "
CREATE TABLE orchard_tree_cap (
    -- cap_id exists only to be able to take advantage of `ON CONFLICT`
    -- upsert functionality; the table will only ever contain one row
    cap_id INTEGER PRIMARY KEY,
    cap_data BLOB NOT NULL
)";

/// Stores the checkpointed positions in the Orchard [`ShardTree`].
///
/// This is identical to [`TABLE_SAPLING_TREE_CHECKPOINTS`]; see its documentation for
/// details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_ORCHARD_TREE_CHECKPOINTS: &str = "
CREATE TABLE orchard_tree_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY,
    position INTEGER
)";

/// Stores metadata about the positions of Orchard notes that have been spent but for
/// which witness information has not yet been removed from the note commitment tree.
///
/// This is identical to [`TABLE_SAPLING_TREE_CHECKPOINT_MARKS_REMOVED`]; see its
/// documentation for details.
pub(super) const TABLE_ORCHARD_TREE_CHECKPOINT_MARKS_REMOVED: &str = "
CREATE TABLE orchard_tree_checkpoint_marks_removed (
    checkpoint_id INTEGER NOT NULL,
    mark_removed_position INTEGER NOT NULL,
    FOREIGN KEY (checkpoint_id) REFERENCES orchard_tree_checkpoints(checkpoint_id)
    ON DELETE CASCADE,
    CONSTRAINT spend_position_unique UNIQUE (checkpoint_id, mark_removed_position)
)";

/// Stores the identifiers of Orchard [`ShardTree`] checkpoints that have been explicitly retained
/// as durable "anchors", exempting them from automatic pruning of excess checkpoints.
///
/// This is identical to [`TABLE_SAPLING_TREE_RETAINED_CHECKPOINTS`]; see its documentation for
/// details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_ORCHARD_TREE_RETAINED_CHECKPOINTS: &str = "
CREATE TABLE orchard_tree_retained_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY
)";

/// Stores the shards of an Ironwood [`ShardTree`].
///
/// Ironwood note commitments are Orchard-shaped, so this is identical to
/// [`TABLE_ORCHARD_TREE_SHARDS`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_IRONWOOD_TREE_SHARDS: &str = "
CREATE TABLE ironwood_tree_shards (
    shard_index INTEGER PRIMARY KEY,
    subtree_end_height INTEGER,
    root_hash BLOB,
    shard_data BLOB,
    contains_marked INTEGER,
    CONSTRAINT root_unique UNIQUE (root_hash)
)";

/// Stores the "cap" of the Ironwood [`ShardTree`].
///
/// This is identical to [`TABLE_ORCHARD_TREE_CAP`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_IRONWOOD_TREE_CAP: &str = "
CREATE TABLE ironwood_tree_cap (
    -- cap_id exists only to be able to take advantage of `ON CONFLICT`
    -- upsert functionality; the table will only ever contain one row
    cap_id INTEGER PRIMARY KEY,
    cap_data BLOB NOT NULL
)";

/// Stores the checkpointed positions in the Ironwood [`ShardTree`].
///
/// This is identical to [`TABLE_ORCHARD_TREE_CHECKPOINTS`]; see its documentation for
/// details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_IRONWOOD_TREE_CHECKPOINTS: &str = "
CREATE TABLE ironwood_tree_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY,
    position INTEGER
)";

/// Stores metadata about the positions of Ironwood notes that have been spent but for
/// which witness information has not yet been removed from the note commitment tree.
///
/// This is identical to [`TABLE_ORCHARD_TREE_CHECKPOINT_MARKS_REMOVED`]; see its
/// documentation for details.
pub(super) const TABLE_IRONWOOD_TREE_CHECKPOINT_MARKS_REMOVED: &str = "
CREATE TABLE ironwood_tree_checkpoint_marks_removed (
    checkpoint_id INTEGER NOT NULL,
    mark_removed_position INTEGER NOT NULL,
    FOREIGN KEY (checkpoint_id) REFERENCES ironwood_tree_checkpoints(checkpoint_id)
    ON DELETE CASCADE,
    CONSTRAINT spend_position_unique UNIQUE (checkpoint_id, mark_removed_position)
)";

/// Stores the set of Ironwood [`ShardTree`] checkpoints that are explicitly retained as anchors.
///
/// Ironwood note commitments are Orchard-shaped, so this is identical to
/// [`TABLE_ORCHARD_TREE_RETAINED_CHECKPOINTS`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_IRONWOOD_TREE_RETAINED_CHECKPOINTS: &str = "
CREATE TABLE ironwood_tree_retained_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY
)";

//
// Scanning
//

/// Stores the [`ScanPriority`] for all block ranges in the wallet's view of the chain.
///
/// The ranges never overlap. Every write to the queue keeps these invariants for the blocks
/// from the wallet birthday to the chain tip:
///
/// - Exactly one range covers each block.
/// - No range that covers one of these blocks is `Ignored`.
///
/// Code that asks whether such a block is scanned can therefore check that no range above
/// `Scanned` priority covers it. Below the wallet birthday the queue can differ:
/// [`WalletWrite::prune_scan_queue_below`] can relabel ranges there as `Ignored` or remove
/// them, and blocks below the wallet birthday never need a scan.
///
/// [`ScanPriority`]: zcash_client_backend::data_api::scanning::ScanPriority
/// [`WalletWrite::prune_scan_queue_below`]: zcash_client_backend::data_api::WalletWrite::prune_scan_queue_below
pub(super) const TABLE_SCAN_QUEUE: &str = "
CREATE TABLE scan_queue (
    block_range_start INTEGER NOT NULL,
    block_range_end INTEGER NOT NULL,
    priority INTEGER NOT NULL,
    CONSTRAINT range_start_uniq UNIQUE (block_range_start),
    CONSTRAINT range_end_uniq UNIQUE (block_range_end),
    CONSTRAINT range_bounds_order CHECK (
        block_range_start < block_range_end
    )
)";

/// A map from "transaction locators" to transaction IDs for the current chain state.
///
/// `(block_height, tx_index)` is a "transaction locator"; `tx_index` is an index into the
/// list of transactions for the block at height `block_height` in the chain as currently
/// known to the wallet.
///
/// No foreign key constraint is enforced for `block_height` to [`TABLE_BLOCKS`], to allow
/// loading the nullifier map separately from block scanning.
pub(super) const TABLE_TX_LOCATOR_MAP: &str = "
CREATE TABLE tx_locator_map (
    block_height INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    txid BLOB NOT NULL UNIQUE,
    PRIMARY KEY (block_height, tx_index)
)";

/// A map from nullifiers to the transaction they were observed in.
///
/// The purpose of this map is to allow non-linear scanning. If the wallet scans a block
/// range `Y..Z` that leaves a gap between the wallet's birthday height and `Y`, then the
/// wallet must assume that any nullifier observed in `Y..Z` might be spending one of its
/// notes (that it has not yet observed), otherwise it will fail to detect those spends
/// and report a too-large balance. Once the wallet has scanned every block between its
/// birthday height and `Y`, the nullifier map contents up to `Z` is no longer necessary
/// and can be dropped.
///
/// The map stores transaction locators instead of transaction IDs for efficiency. SQLite
/// will represent the transaction locator in at most 6 bytes, so a transaction that only
/// spends one shielded note will incur a 12-byte overhead (across both this table and
/// [`TABLE_TX_LOCATOR_MAP`]), but each additional spent note in a transaction saves 26
/// bytes.
pub(super) const TABLE_NULLIFIER_MAP: &str = "
CREATE TABLE nullifier_map (
    spend_pool INTEGER NOT NULL,
    nf BLOB NOT NULL,
    block_height INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    CONSTRAINT tx_locator
        FOREIGN KEY (block_height, tx_index)
        REFERENCES tx_locator_map(block_height, tx_index)
        ON DELETE CASCADE
        ON UPDATE RESTRICT,
    CONSTRAINT nf_uniq UNIQUE (spend_pool, nf)
)";
pub(super) const INDEX_NF_MAP_LOCATOR_IDX: &str =
    r#"CREATE INDEX nf_map_locator_idx ON nullifier_map(block_height, tx_index)"#;

/// A map from spent transparent outpoints to the transaction that spent them.
///
/// This is the transparent counterpart of [`TABLE_NULLIFIER_MAP`], and exists for the same
/// reason: an outpoint observed being spent while scanning a range `Y..Z` may spend an output
/// the wallet has not yet discovered, and the spend must be recoverable once it is.
///
/// It is distinct from [`TABLE_TRANSPARENT_SPEND_MAP`], which records the same relation for a
/// spending transaction the wallet stores. Block scanning observes spending transactions with
/// no wallet involvement, for which no [`TABLE_TRANSACTIONS`] row exists or should be created,
/// so the spending transaction is identified by its locator in [`TABLE_TX_LOCATOR_MAP`].
///
/// Both it and [`TABLE_TRANSPARENT_SPEND_MAP`] are keyed by outpoint, and rows here do not
/// survive below the fully scanned height; [`TABLE_TRANSPARENT_TX_ADDRESS_OBSERVATIONS`] completes
/// the three by keying the wallet's stored transactions on the addresses they name, so that a key
/// added later can be checked against them.
///
/// The `prevout_uniq` constraint holds because an outpoint can be spent at most once on a given
/// chain; a competing spend belongs to a fork, and the entry for it is removed with the locator
/// when the reorg is processed.
pub(super) const TABLE_TRANSPARENT_SPEND_LOCATOR_MAP: &str = r#"
CREATE TABLE transparent_spend_locator_map (
    prevout_txid BLOB NOT NULL,
    prevout_output_index INTEGER NOT NULL,
    block_height INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    CONSTRAINT tx_locator
        FOREIGN KEY (block_height, tx_index)
        REFERENCES tx_locator_map(block_height, tx_index)
        ON DELETE CASCADE
        ON UPDATE RESTRICT,
    CONSTRAINT prevout_uniq UNIQUE (prevout_txid, prevout_output_index)
)"#;
pub(super) const INDEX_TRANSPARENT_SPEND_LOCATOR_IDX: &str = r#"CREATE INDEX transparent_spend_locator_idx ON transparent_spend_locator_map (
    block_height,
    tx_index
)"#;

/// A map from each transparent address named by a wallet-involved transaction to that
/// transaction, in both involvement directions.
///
/// Wallet recognition is the join of the wallet's stored transactions with its address book.
/// Checking a transaction against the book at the moment the transaction is stored maintains
/// only one side of that join; this table maintains the other, by recording involvement with
/// addresses the wallet does not control at the time of observation, so that an address added
/// later — by account import, by a standalone receiver import, or by gap-limit advancement —
/// can be checked against everything already seen.
///
/// It is the durable, address-keyed complement to the two outpoint-keyed spend maps.
/// [`TABLE_TRANSPARENT_SPEND_MAP`] and [`TABLE_TRANSPARENT_SPEND_LOCATOR_MAP`] resolve
/// out-of-order discovery of a spend whose output the wallet learns of later, and the latter is
/// pruned below the fully-scanned height; neither can answer "which stored transactions name
/// this address", which is the question a newly added key asks.
///
/// Rows are written for a transaction only once the wallet has determined that the transaction
/// involves it, so the table is bounded by the wallet's own transaction history. Every write is
/// an idempotent upsert on the primary key, because the same transaction is observed at
/// differing fidelity as it is discovered: compact block scanning supplies output rows only (a
/// `CompactTxIn` carries no `scriptSig`, hence no address), while full block data and stored raw
/// transactions supply both directions.
///
/// ### Columns
/// - `transaction_id`: the transaction whose transparent data names the address.
/// - `involvement`: the kind of transparent item the row describes. `0` means an output that
///   pays the address. `1` means an input whose `scriptSig` reveals the address. Each row
///   describes exactly one item, so the two values are exclusive. An address that a transaction
///   both pays and spends from has one row for each item.
/// - `item_index`: the index of the output within `vout`, or of the input within `vin`.
/// - `address`: the transparent address, encoded for the wallet's network.
/// - `value_zat`: the value paid to the address, for output rows; `NULL` for input rows.
/// - `prevout_txid`, `prevout_output_index`: the outpoint that the input spends, for input rows;
///   `NULL` for output rows.
pub(super) const TABLE_TRANSPARENT_TX_ADDRESS_OBSERVATIONS: &str = r#"
CREATE TABLE transparent_tx_address_observations (
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    involvement INTEGER NOT NULL,
    item_index INTEGER NOT NULL,
    address TEXT NOT NULL,
    value_zat INTEGER,
    prevout_txid BLOB,
    prevout_output_index INTEGER,
    PRIMARY KEY (transaction_id, involvement, item_index),
    CONSTRAINT involvement_data_consistency CHECK (
        (involvement = 0 AND value_zat IS NOT NULL
            AND prevout_txid IS NULL AND prevout_output_index IS NULL)
        OR (involvement = 1 AND value_zat IS NULL
            AND prevout_txid IS NOT NULL AND prevout_output_index IS NOT NULL)
    )
) WITHOUT ROWID"#;
pub(super) const INDEX_TRANSPARENT_TX_ADDRESS_OBSERVATIONS_ADDRESS: &str = r#"
CREATE INDEX transparent_tx_address_observations_address ON transparent_tx_address_observations (
    address
)"#;

//
// Internal tables
//

/// Internal table used by [`schemerz`] to manage migrations.
pub(super) const TABLE_SCHEMERZ_MIGRATIONS: &str = "
CREATE TABLE schemer_migrations (
    id blob PRIMARY KEY
)";

/// Internal table created by SQLite when we started using `AUTOINCREMENT`.
pub(super) const TABLE_SQLITE_SEQUENCE: &str = "CREATE TABLE sqlite_sequence(name,seq)";

//
// Views
//

pub(super) const VIEW_RECEIVED_OUTPUTS: &str = "
CREATE VIEW v_received_outputs AS
    SELECT
        sapling_received_notes.id AS id_within_pool_table,
        sapling_received_notes.transaction_id,
        2 AS pool,
        sapling_received_notes.output_index,
        account_id,
        sapling_received_notes.value,
        is_change,
        sapling_received_notes.memo,
        sent_notes.id AS sent_note_id,
        sapling_received_notes.address_id
    FROM sapling_received_notes
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (sapling_received_notes.transaction_id, 2, sapling_received_notes.output_index)
UNION
    SELECT
        orchard_received_notes.id AS id_within_pool_table,
        orchard_received_notes.transaction_id,
        3 AS pool,
        orchard_received_notes.action_index AS output_index,
        account_id,
        orchard_received_notes.value,
        is_change,
        orchard_received_notes.memo,
        sent_notes.id AS sent_note_id,
        orchard_received_notes.address_id
    FROM orchard_received_notes
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (orchard_received_notes.transaction_id, 3, orchard_received_notes.action_index)
UNION
    SELECT
        ironwood_received_notes.id AS id_within_pool_table,
        ironwood_received_notes.transaction_id,
        4 AS pool,
        ironwood_received_notes.action_index AS output_index,
        account_id,
        ironwood_received_notes.value,
        is_change,
        ironwood_received_notes.memo,
        sent_notes.id AS sent_note_id,
        ironwood_received_notes.address_id
    FROM ironwood_received_notes
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (ironwood_received_notes.transaction_id, 4, ironwood_received_notes.action_index)
UNION
    -- A coin of coin kind 1 is a post-quantum coin, of pool 5. Any other coin is a legacy
    -- coin, of pool 0.
    SELECT
        u.id AS id_within_pool_table,
        u.transaction_id,
        CASE u.coin_kind WHEN 1 THEN 5 ELSE 0 END AS pool,
        u.output_index,
        u.account_id,
        u.value_zat AS value,
        0 AS is_change,
        NULL AS memo,
        sent_notes.id AS sent_note_id,
        u.address_id
    FROM transparent_received_outputs u
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (u.transaction_id, CASE u.coin_kind WHEN 1 THEN 5 ELSE 0 END, u.output_index)";

pub(super) const VIEW_RECEIVED_OUTPUT_SPENDS: &str = "
CREATE VIEW v_received_output_spends AS
SELECT
    2 AS pool,
    s.sapling_received_note_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM sapling_received_note_spends s
JOIN sapling_received_notes rn ON rn.id = s.sapling_received_note_id
UNION
SELECT
    3 AS pool,
    s.orchard_received_note_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM orchard_received_note_spends s
JOIN orchard_received_notes rn ON rn.id = s.orchard_received_note_id
UNION
SELECT
    4 AS pool,
    s.ironwood_received_note_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM ironwood_received_note_spends s
JOIN ironwood_received_notes rn ON rn.id = s.ironwood_received_note_id
UNION
-- A coin of coin kind 1 is a post-quantum coin, of pool 5. Any other coin is a legacy coin, of
-- pool 0.
SELECT
    CASE rn.coin_kind WHEN 1 THEN 5 ELSE 0 END AS pool,
    s.transparent_received_output_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM transparent_received_output_spends s
JOIN transparent_received_outputs rn ON rn.id = s.transparent_received_output_id";

/// One row per SCHEDULED pool-migration transaction: a transaction of a non-terminal migration
/// that is built and has not yet been broadcast (and so has no row in `transactions`). A
/// transaction that is not built yet (state `planned`) has no row, so a transaction of a Sapling
/// migration appears only once the notes that it spends are mined, and leaves the view when a
/// truncation of the wallet (a reorg, or a rewind on an unchanged chain) voids it, until it is built
/// again. Columns carry the transaction's identity (`account_uuid`, `migration_uuid`, `txid`), the
/// `crossing` of its migration (`orchard_ironwood` or `sapling_ironwood`, the submodule of
/// `pool_migration` whose store reads that migration), kind and lifecycle
/// `state` wire names, `scheduled_height` and `expiry_height`, its values in zatoshis
/// (`value_spent`, `value_received`, `fee`, and `pool_crossing_value` for a transfer), note
/// counts, and its ZIP 318 classification code. Generated from the pool-migration store's
/// tables; see `pool_migration::store::create_migration_tx_view_sql`.
pub(super) fn view_migration_transactions() -> String {
    crate::pool_migration::migration_tx_view_sql()
}

/// `v_transactions` plus the scheduled pool-migration transactions of
/// `view_migration_transactions`, projected into the same column shape (no mined height, block
/// time, or raw bytes; `account_balance_delta` is minus the transaction's fee, every real output
/// being internal to the account). `v_transactions` itself is unchanged; a consumer opts into
/// the merged feed by reading this view instead.
///
/// Every column reference names its source table, CTE, or subquery alias. SQLite resolves a
/// bare name against the input columns before the output aliases, so a bare name can bind a
/// joined table's column of the same name instead of the projection it appears to repeat.
pub(super) const VIEW_TRANSACTIONS_WITH_PENDING_MIGRATIONS: &str = "
CREATE VIEW v_transactions_with_pending_migrations AS
SELECT v_transactions.account_uuid           AS account_uuid,
       v_transactions.mined_height           AS mined_height,
       v_transactions.txid                   AS txid,
       v_transactions.tx_index               AS tx_index,
       v_transactions.expiry_height          AS expiry_height,
       v_transactions.raw                    AS raw,
       v_transactions.account_balance_delta  AS account_balance_delta,
       v_transactions.total_spent            AS total_spent,
       v_transactions.total_received         AS total_received,
       v_transactions.fee_paid               AS fee_paid,
       v_transactions.has_change             AS has_change,
       v_transactions.sent_note_count        AS sent_note_count,
       v_transactions.received_note_count    AS received_note_count,
       v_transactions.memo_count             AS memo_count,
       v_transactions.block_time             AS block_time,
       v_transactions.expired_unmined        AS expired_unmined,
       v_transactions.spent_note_count       AS spent_note_count,
       v_transactions.is_shielding           AS is_shielding,
       v_transactions.pool_crossing_value    AS pool_crossing_value,
       v_transactions.trust_status           AS trust_status,
       v_transactions.zip318_kind            AS zip318_kind,
       v_transactions.pq_spent               AS pq_spent,
       v_transactions.pq_received            AS pq_received
FROM v_transactions
UNION ALL
SELECT vmt.account_uuid          AS account_uuid,
       NULL                      AS mined_height,
       vmt.txid                  AS txid,
       NULL                      AS tx_index,
       vmt.expiry_height         AS expiry_height,
       NULL                      AS raw,
       -vmt.fee                  AS account_balance_delta,
       vmt.value_spent           AS total_spent,
       vmt.value_received        AS total_received,
       vmt.fee                   AS fee_paid,
       vmt.has_change            AS has_change,
       0                         AS sent_note_count,
       vmt.received_note_count   AS received_note_count,
       0                         AS memo_count,
       NULL                      AS block_time,
       (vmt.expiry_height BETWEEN 1 AND (SELECT MAX(blocks.height) FROM blocks))
                                 AS expired_unmined,
       vmt.spent_note_count      AS spent_note_count,
       0                         AS is_shielding,
       vmt.pool_crossing_value   AS pool_crossing_value,
       NULL                      AS trust_status,
       vmt.zip318_kind           AS zip318_kind,
       0                         AS pq_spent,
       0                         AS pq_received
FROM v_migration_transactions vmt";

/// The history of transactions that affect the balance of each account in the wallet. The parent
/// module's documentation describes the columns.
///
/// Every column reference names its source table, CTE, or subquery alias. SQLite resolves a
/// bare name against the input columns before the output aliases, so a bare name can bind a
/// joined table's column of the same name instead of the projection it appears to repeat.
pub(super) const VIEW_TRANSACTIONS: &str = "
CREATE VIEW v_transactions AS
WITH
notes AS (
    -- Outputs received in this transaction
    SELECT ro.account_id              AS account_id,
           ro.transaction_id          AS transaction_id,
           ro.pool                    AS pool,
           ro.id_within_pool_table    AS id_within_pool_table,
           ro.value                   AS value,
           ro.value                   AS received_value,
           0                          AS spent_value,
           0                          AS spent_note_count,
           CASE
                WHEN ro.is_change THEN 1
                ELSE 0
           END AS change_note_count,
           CASE
                WHEN ro.is_change THEN 0
                ELSE 1
           END AS received_count,
           CASE
             WHEN (ro.memo IS NULL OR ro.memo = X'F6')
               THEN 0
             ELSE 1
           END AS memo_present,
           -- The wallet cannot receive transparent outputs in shielding transactions.
           CASE
             WHEN ro.pool IN (0, 5)
               THEN 1
             ELSE 0
           END AS does_not_match_shielding
    FROM v_received_outputs ro
    UNION
    -- Outputs spent in this transaction
    SELECT ro.account_id              AS account_id,
           ros.transaction_id         AS transaction_id,
           ro.pool                    AS pool,
           ro.id_within_pool_table    AS id_within_pool_table,
           -ro.value                  AS value,
           0                          AS received_value,
           ro.value                   AS spent_value,
           1                          AS spent_note_count,
           0                          AS change_note_count,
           0                          AS received_count,
           0                          AS memo_present,
           -- The wallet cannot spend shielded outputs in shielding transactions.
           CASE
             WHEN ro.pool NOT IN (0, 5)
               THEN 1
             ELSE 0
           END AS does_not_match_shielding
    FROM v_received_outputs ro
    JOIN v_received_output_spends ros
         ON ros.pool = ro.pool
         AND ros.received_output_id = ro.id_within_pool_table
),
-- What each account spent and received in each pool, per transaction. A pool the account
-- received value in but spent nothing from is a pool that value crossed into from
-- elsewhere, which is what `pool_crossings` below is built on.
notes_by_pool AS (
    SELECT notes.account_id                                     AS account_id,
           notes.transaction_id                                 AS transaction_id,
           notes.pool                                           AS pool,
           SUM(notes.spent_note_count)                          AS spent_note_count,
           SUM(notes.received_count + notes.change_note_count)  AS received_note_count,
           SUM(notes.received_value)                            AS received_value
    FROM notes
    GROUP BY notes.account_id, notes.transaction_id, notes.pool
),
-- Obtain a count of the notes that the wallet created in each transaction,
-- not counting change notes.
sent_note_counts AS (
    SELECT sent_notes.from_account_id     AS account_id,
           sent_notes.transaction_id      AS transaction_id,
           COUNT(DISTINCT sent_notes.id)  AS sent_notes,
           SUM(
             CASE
               WHEN (sent_notes.memo IS NULL OR sent_notes.memo = X'F6' OR ro.transaction_id IS NOT NULL)
                 THEN 0
               ELSE 1
             END
           ) AS memo_count
    FROM sent_notes
    LEFT JOIN v_received_outputs ro ON sent_notes.id = ro.sent_note_id
    WHERE COALESCE(ro.is_change, 0) = 0
    -- Group by the SENDING account. A bare `account_id` here binds `ro.account_id`, the
    -- receiving account, because SQLite resolves a GROUP BY name against the input columns
    -- before the output aliases.
    GROUP BY sent_notes.from_account_id, sent_notes.transaction_id
),
-- Identifies the transactions that are wallet-internal transfers moving an account's own
-- funds between shielded pools, and reports the value that crossed. `crossing_value` is
-- non-NULL exactly for such a transaction, so it carries both the classification and the
-- amount; see the `pool_crossing_value` column below.
pool_crossings AS (
    SELECT notes_by_pool.account_id     AS account_id,
           notes_by_pool.transaction_id AS transaction_id,
           CASE WHEN (
                -- Every note spent and every output received by the wallet is shielded.
                SUM(CASE WHEN notes_by_pool.pool IN (0, 5) THEN notes_by_pool.spent_note_count + notes_by_pool.received_note_count ELSE 0 END) = 0
                -- The transaction spends at least one of the account's notes.
                AND SUM(notes_by_pool.spent_note_count) > 0
                -- At least one output was received in a pool the account spent nothing
                -- from, so value crossed between pools.
                AND SUM(CASE WHEN notes_by_pool.spent_note_count = 0 THEN notes_by_pool.received_note_count ELSE 0 END) > 0
                -- We do not know about any external outputs of the transaction.
                AND MAX(COALESCE(sent_note_counts.sent_notes, 0)) = 0
           )
           -- The total value received in the pools the account did not spend from. The
           -- condition above guarantees at least one such output, so when this branch is
           -- taken the sum is never NULL.
           THEN SUM(CASE WHEN notes_by_pool.spent_note_count = 0 THEN notes_by_pool.received_value ELSE 0 END)
           END AS crossing_value
    FROM notes_by_pool
    LEFT JOIN sent_note_counts
         ON sent_note_counts.account_id = notes_by_pool.account_id
         AND sent_note_counts.transaction_id = notes_by_pool.transaction_id
    GROUP BY notes_by_pool.account_id, notes_by_pool.transaction_id
),
blocks_max_height AS (
    SELECT MAX(blocks.height) AS max_height FROM blocks
)
SELECT accounts.uuid                AS account_uuid,
       transactions.mined_height    AS mined_height,
       transactions.txid            AS txid,
       transactions.tx_index        AS tx_index,
       transactions.expiry_height   AS expiry_height,
       transactions.raw             AS raw,
       SUM(notes.value)             AS account_balance_delta,
       SUM(notes.spent_value)       AS total_spent,
       SUM(notes.received_value)    AS total_received,
       transactions.fee             AS fee_paid,
       SUM(notes.change_note_count) > 0  AS has_change,
       MAX(COALESCE(sent_note_counts.sent_notes, 0))  AS sent_note_count,
       SUM(notes.received_count)         AS received_note_count,
       SUM(notes.memo_present) + MAX(COALESCE(sent_note_counts.memo_count, 0)) AS memo_count,
       blocks.time                       AS block_time,
       (
            transactions.mined_height IS NULL
            AND transactions.expiry_height BETWEEN 1 AND blocks_max_height.max_height
       ) AS expired_unmined,
       SUM(notes.spent_note_count) AS spent_note_count,
       (
            -- All of the wallet-spent and wallet-received notes are consistent with a
            -- shielding transaction.
            SUM(notes.does_not_match_shielding) = 0
            -- The transaction contains at least one wallet-spent output.
            AND SUM(notes.spent_note_count) > 0
            -- The transaction contains at least one wallet-received note.
            AND (SUM(notes.received_count) + SUM(notes.change_note_count)) > 0
            -- We do not know about any external outputs of the transaction.
            AND MAX(COALESCE(sent_note_counts.sent_notes, 0)) = 0
       ) AS is_shielding,
       -- The value that crossed pools, when this transaction is a wallet-internal transfer
       -- between shielded pools; NULL when it is not such a transfer. A transaction is one
       -- exactly when this column is non-NULL.
       pool_crossings.crossing_value AS pool_crossing_value,
       transactions.trust_status,
       transactions.zip318_kind,
       -- The transparent_received_outputs schema assigns coin_kind 1 to PQ coins.
       (SELECT COALESCE(SUM(tro.value_zat), 0)
        FROM transparent_received_output_spends tros
        JOIN transparent_received_outputs tro ON tro.id = tros.transparent_received_output_id
        WHERE tros.transaction_id = notes.transaction_id
          AND tro.account_id = notes.account_id
          AND tro.coin_kind = 1) AS pq_spent,
       (SELECT COALESCE(SUM(tro.value_zat), 0)
        FROM transparent_received_outputs tro
        WHERE tro.transaction_id = notes.transaction_id
          AND tro.account_id = notes.account_id
          AND tro.coin_kind = 1) AS pq_received
FROM notes
JOIN accounts ON accounts.id = notes.account_id
JOIN transactions ON transactions.id_tx = notes.transaction_id
LEFT JOIN blocks_max_height
LEFT JOIN blocks ON blocks.height = transactions.mined_height
LEFT JOIN sent_note_counts
     ON sent_note_counts.account_id = notes.account_id
     AND sent_note_counts.transaction_id = notes.transaction_id
LEFT JOIN pool_crossings
     ON pool_crossings.account_id = notes.account_id
     AND pool_crossings.transaction_id = notes.transaction_id
GROUP BY notes.account_id, notes.transaction_id
";

/// Selects all outputs received by the wallet, plus any outputs sent from the wallet to
/// external recipients.
///
/// This will contain:
/// * Outputs received from external recipients
/// * Outputs sent to external recipients
/// * Outputs received as part of a wallet-internal operation, including
///   both outputs received as a consequence of wallet-internal transfers
///   and as change.
///
/// # Columns
/// - `transaction_id`: The database-internal identifier for the transaction that produced this
///   output. This is intended for use when it is necessary to perform efficient joins against
///   other tables and views. It should not ever be exposed to end-users.
/// - `txid`: The byte representation of the consensus transaction ID for the transaction that
///   produced thid outout. This byte vector must be reversed and hex-encoded for display to
///   users.
/// - `output_pool`: The value pool for the transaction; valid values for this are:
///   - 0: Legacy transparent
///   - 2: Sapling
///   - 3: Orchard
///   - 4: Ironwood
///   - 5: Post-quantum transparent
/// - `output_index`: The index of the output within the transaction. For a transparent
///   output, the index is the outpoint index, which counts the legacy transparent outputs
///   first and then the post-quantum outputs. For a Sapling output, the index is into the
///   vector of `OutputDescription` values. For an Orchard or Ironwood output, the index is
///   into the vector of actions.
/// - `tx_mined_height`: An optional value identifying the block height at which the transaction that
///   produced this output was mined, or NULL if the transaction is unmined.
/// - `tx_trust_status`: A flag indicating whether the transaction that produced this output
///   should be considered "trusted". When set to `1`, outputs of this transaction will be considered
///   spendable with `trusted` confirmations instead of `untrusted` confirmations.
/// - `from_account_uuid`: The UUID of the wallet account that created the output, if the wallet
///   spent notes in creating the transaction. Note that if multiple accounts in the wallet
///   contributed funds in creating the associated transaction, redundant rows will exist in the
///   output of this view, one for each such account.
/// - `to_account_uuid`: The UUID of the wallet account that received the output, if any; for
///   outgoing transaction outputs this will be `NULL`.
/// - `address`: The address to which the output was sent. For outputs created by the wallet,
///   this is the recipient address recorded when the transaction was created. For other
///   received outputs it is the address at which the output was received — for transparent
///   outputs, the transparent receiver itself rather than a unified address containing it —
///   or `NULL` for wallet-internal outputs.
/// - `diversifier_index_be`: The big-endian representation of the diversifier index (or, for
///   transparent addresses, the BIP 44 change-level index of the derivation path) of the receiving
///   address. This will be `NULL` for outputs that were not received at one of the wallet's
///   diversified addresses (in particular, for outputs sent to external recipients).
/// - `value`: The value of the output, in zatoshis.
/// - `is_change`: `0` for outgoing outputs and outputs received at external-facing addresses, `1`
///   for outputs received at wallet-internal addresses. This represents a best-effort judgement
///   for whether or not the output should be considered change, and may not be correct for
///   cross-account internal transactions, shielding transactions, or outputs explicitly sent from
///   the wallet to itself. The determination of what counts as change is somewhat subjective and
///   the value of this column should be used with caution.
/// - `memo`: The binary content of the memo associated with the output, if the output is a
///   shielded output and the memo was received by the wallet, sent by the wallet or was able to be
///   decrypted with the wallet's outgoing viewing key.
/// - `recipient_key_scope`: the ZIP 32 key scope of the key that received or decrypted this
///   output, encoded as `0` for external scope, `1` for internal scope, `2` for ephemeral
///   scope, `-1` for an imported standalone transparent address, and `-2` for the external
///   post-quantum scope.
pub(super) const VIEW_TX_OUTPUTS: &str = "
CREATE VIEW v_tx_outputs AS
WITH unioned AS (
    -- select all outputs received by the wallet
    SELECT t.id_tx                      AS transaction_id,
           t.txid                       AS txid,
           t.mined_height               AS mined_height,
           IFNULL(t.trust_status, 0)    AS trust_status,
           ro.pool                      AS output_pool,
           ro.output_index              AS output_index,
           from_account.uuid            AS from_account_uuid,
           to_account.uuid              AS to_account_uuid,
           -- for a transparent output, the address at which it was received is
           -- the transparent receiver itself, not a unified address containing it;
           -- a post-quantum receiver has no encoding other than a unified address
           CASE ro.pool
                WHEN 0 THEN COALESCE(a.cached_transparent_receiver_address, a.address)
                ELSE a.address
           END                          AS to_address,
           0                            AS is_sent_row,
           a.diversifier_index_be       AS diversifier_index_be,
           ro.value                     AS value,
           ro.is_change                 AS is_change,
           ro.memo                      AS memo,
           a.key_scope                  AS recipient_key_scope
    FROM v_received_outputs ro
    JOIN transactions t
        ON t.id_tx = ro.transaction_id
    LEFT JOIN addresses a ON a.id = ro.address_id
    -- join to the sent_notes table to obtain `from_account_id`
    LEFT JOIN sent_notes ON sent_notes.id = ro.sent_note_id
    -- join on the accounts table to obtain account UUIDs
    LEFT JOIN accounts from_account ON from_account.id = sent_notes.from_account_id
    LEFT JOIN accounts to_account ON to_account.id = ro.account_id
    UNION ALL
    -- select all outputs sent by the wallet
    SELECT t.id_tx                      AS transaction_id,
           t.txid                       AS txid,
           t.mined_height               AS mined_height,
           IFNULL(t.trust_status, 0)    AS trust_status,
           sent_notes.output_pool       AS output_pool,
           sent_notes.output_index      AS output_index,
           from_account.uuid            AS from_account_uuid,
           NULL                         AS to_account_uuid,
           sent_notes.to_address        AS to_address,
           1                            AS is_sent_row,
           NULL                         AS diversifier_index_be,
           sent_notes.value             AS value,
           0                            AS is_change,
           sent_notes.memo              AS memo,
           NULL                         AS recipient_key_scope
    FROM sent_notes
    JOIN transactions t
        ON t.id_tx = sent_notes.transaction_id
    LEFT JOIN v_received_outputs ro ON ro.sent_note_id = sent_notes.id
    -- join on the accounts table to obtain account UUIDs
    LEFT JOIN accounts from_account ON from_account.id = sent_notes.from_account_id
)
-- merge duplicate rows while retaining maximum information
SELECT
    transaction_id,
    MAX(txid)                   AS txid,
    MAX(mined_height)           AS tx_mined_height,
    MIN(trust_status)           AS tx_trust_status,
    output_pool,
    output_index,
    MAX(from_account_uuid)      AS from_account_uuid,
    MAX(to_account_uuid)        AS to_account_uuid,
    -- the recipient address recorded when the wallet created the output is
    -- authoritative; the receiving address is reported only for outputs the
    -- wallet did not create
    COALESCE(
        MAX(CASE WHEN is_sent_row THEN to_address END),
        MAX(CASE WHEN NOT is_sent_row THEN to_address END)
    )                           AS to_address,
    MAX(diversifier_index_be)   AS diversifier_index_be,
    MAX(value)                  AS value,
    MAX(is_change)              AS is_change,
    MAX(memo)                   AS memo,
    MAX(recipient_key_scope)    AS recipient_key_scope
FROM unioned
GROUP BY transaction_id, output_pool, output_index";

/// Combines the Sapling tree shards and scan ranges.
///
/// Note that in regtest mode when the Sapling NU has no activation height, the
/// `subtree_start_height` column defaults to `NULL` for the first shard. However, in this
/// scenario there should never be any Sapling shards, so the view should be empty and
/// this state should be unobservable.
pub(super) fn view_sapling_shard_scan_ranges<P: Parameters>(params: &P) -> String {
    format!(
        "CREATE VIEW v_sapling_shard_scan_ranges AS
        SELECT
            shard.shard_index,
            shard.shard_index << 16 AS start_position,
            (shard.shard_index + 1) << 16 AS end_position_exclusive,
            IFNULL(prev_shard.subtree_end_height, {}) AS subtree_start_height,
            shard.subtree_end_height,
            shard.contains_marked,
            scan_queue.block_range_start,
            scan_queue.block_range_end,
            scan_queue.priority
        FROM sapling_tree_shards shard
        LEFT OUTER JOIN sapling_tree_shards prev_shard
            ON shard.shard_index = prev_shard.shard_index + 1
        -- Join with scan ranges that overlap with the subtree's involved blocks.
        INNER JOIN scan_queue ON (
            subtree_start_height < scan_queue.block_range_end AND
            (
                scan_queue.block_range_start <= shard.subtree_end_height OR
                shard.subtree_end_height IS NULL
            )
        )",
        // Sapling might not be active in regtest mode.
        params
            .activation_height(NetworkUpgrade::Sapling)
            .map(|h| u32::from(h).to_string())
            .as_deref()
            .unwrap_or("NULL"),
    )
}

pub(super) fn view_sapling_shard_unscanned_ranges() -> String {
    format!(
        "CREATE VIEW v_sapling_shard_unscanned_ranges AS
        WITH wallet_birthday AS (SELECT MIN(birthday_height) AS height FROM accounts)
        SELECT
            shard_index,
            start_position,
            end_position_exclusive,
            subtree_start_height,
            subtree_end_height,
            contains_marked,
            block_range_start,
            block_range_end,
            priority
        FROM v_sapling_shard_scan_ranges
        INNER JOIN wallet_birthday
        WHERE priority > {}
        AND block_range_end > wallet_birthday.height",
        priority_code(&ScanPriority::Scanned)
    )
}

pub(super) const VIEW_SAPLING_SHARDS_SCAN_STATE: &str = "
CREATE VIEW v_sapling_shards_scan_state AS
SELECT
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked,
    MAX(priority) AS max_priority
FROM v_sapling_shard_scan_ranges
GROUP BY
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked";

/// Combines the Orchard tree shards and scan ranges.
///
/// Note that in regtest mode when NU5 has no activation height, the
/// `subtree_start_height` column defaults to `NULL` for the first shard. However, in this
/// scenario there should never be any Orchard shards, so the view should be empty and
/// this state should be unobservable.
pub(super) fn view_orchard_shard_scan_ranges<P: Parameters>(params: &P) -> String {
    format!(
        "CREATE VIEW v_orchard_shard_scan_ranges AS
        SELECT
            shard.shard_index,
            shard.shard_index << 16 AS start_position,
            (shard.shard_index + 1) << 16 AS end_position_exclusive,
            IFNULL(prev_shard.subtree_end_height, {}) AS subtree_start_height,
            shard.subtree_end_height,
            shard.contains_marked,
            scan_queue.block_range_start,
            scan_queue.block_range_end,
            scan_queue.priority
        FROM orchard_tree_shards shard
        LEFT OUTER JOIN orchard_tree_shards prev_shard
            ON shard.shard_index = prev_shard.shard_index + 1
        -- Join with scan ranges that overlap with the subtree's involved blocks.
        INNER JOIN scan_queue ON (
            subtree_start_height < scan_queue.block_range_end AND
            (
                scan_queue.block_range_start <= shard.subtree_end_height OR
                shard.subtree_end_height IS NULL
            )
        )",
        // NU5 might not be active in regtest mode.
        params
            .activation_height(NetworkUpgrade::Nu5)
            .map(|h| u32::from(h).to_string())
            .as_deref()
            .unwrap_or("NULL"),
    )
}

pub(super) fn view_orchard_shard_unscanned_ranges() -> String {
    format!(
        "CREATE VIEW v_orchard_shard_unscanned_ranges AS
        WITH wallet_birthday AS (SELECT MIN(birthday_height) AS height FROM accounts)
        SELECT
            shard_index,
            start_position,
            end_position_exclusive,
            subtree_start_height,
            subtree_end_height,
            contains_marked,
            block_range_start,
            block_range_end,
            priority
        FROM v_orchard_shard_scan_ranges
        INNER JOIN wallet_birthday
        WHERE priority > {}
        AND block_range_end > wallet_birthday.height",
        priority_code(&ScanPriority::Scanned),
    )
}

pub(super) const VIEW_ORCHARD_SHARDS_SCAN_STATE: &str = "
CREATE VIEW v_orchard_shards_scan_state AS
SELECT
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked,
    MAX(priority) AS max_priority
FROM v_orchard_shard_scan_ranges
GROUP BY
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked";

/// Combines the Ironwood tree shards and scan ranges.
///
/// Ironwood is Orchard-shaped, so this mirrors [`view_orchard_shard_scan_ranges`], but keyed
/// on NU6.3 (Ironwood) activation. In regtest mode when NU6.3 has no activation height, the
/// `subtree_start_height` column defaults to `NULL` for the first shard; in that scenario there
/// should never be any Ironwood shards, so the view should be empty and this state should be
/// unobservable.
pub(super) fn view_ironwood_shard_scan_ranges<P: Parameters>(params: &P) -> String {
    format!(
        "CREATE VIEW v_ironwood_shard_scan_ranges AS
        SELECT
            shard.shard_index,
            shard.shard_index << 16 AS start_position,
            (shard.shard_index + 1) << 16 AS end_position_exclusive,
            IFNULL(prev_shard.subtree_end_height, {}) AS subtree_start_height,
            shard.subtree_end_height,
            shard.contains_marked,
            scan_queue.block_range_start,
            scan_queue.block_range_end,
            scan_queue.priority
        FROM ironwood_tree_shards shard
        LEFT OUTER JOIN ironwood_tree_shards prev_shard
            ON shard.shard_index = prev_shard.shard_index + 1
        -- Join with scan ranges that overlap with the subtree's involved blocks.
        INNER JOIN scan_queue ON (
            subtree_start_height < scan_queue.block_range_end AND
            (
                scan_queue.block_range_start <= shard.subtree_end_height OR
                shard.subtree_end_height IS NULL
            )
        )",
        // NU6.3 might not be active in regtest mode.
        params
            .activation_height(NetworkUpgrade::Nu6_3)
            .map(|h| u32::from(h).to_string())
            .as_deref()
            .unwrap_or("NULL"),
    )
}

pub(super) fn view_ironwood_shard_unscanned_ranges() -> String {
    format!(
        "CREATE VIEW v_ironwood_shard_unscanned_ranges AS
        WITH wallet_birthday AS (SELECT MIN(birthday_height) AS height FROM accounts)
        SELECT
            shard_index,
            start_position,
            end_position_exclusive,
            subtree_start_height,
            subtree_end_height,
            contains_marked,
            block_range_start,
            block_range_end,
            priority
        FROM v_ironwood_shard_scan_ranges
        INNER JOIN wallet_birthday
        WHERE priority > {}
        AND block_range_end > wallet_birthday.height",
        priority_code(&ScanPriority::Scanned),
    )
}

pub(super) const VIEW_IRONWOOD_SHARDS_SCAN_STATE: &str = "
CREATE VIEW v_ironwood_shards_scan_state AS
SELECT
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked,
    MAX(priority) AS max_priority
FROM v_ironwood_shard_scan_ranges
GROUP BY
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked";

pub(super) const VIEW_ADDRESS_USES: &str = "
CREATE VIEW v_address_uses AS
    SELECT orn.address_id, orn.account_id, orn.transaction_id, t.mined_height,
           a.key_scope, a.diversifier_index_be, a.transparent_child_index,
           a.pq_key_index
    FROM orchard_received_notes orn
    JOIN addresses a ON a.id = orn.address_id
    JOIN transactions t ON t.id_tx = orn.transaction_id
UNION
    SELECT irn.address_id, irn.account_id, irn.transaction_id, t.mined_height,
           a.key_scope, a.diversifier_index_be, a.transparent_child_index,
           a.pq_key_index
    FROM ironwood_received_notes irn
    JOIN addresses a ON a.id = irn.address_id
    JOIN transactions t ON t.id_tx = irn.transaction_id
UNION
    SELECT srn.address_id, srn.account_id, srn.transaction_id, t.mined_height,
           a.key_scope, a.diversifier_index_be, a.transparent_child_index,
           a.pq_key_index
    FROM sapling_received_notes srn
    JOIN addresses a ON a.id = srn.address_id
    JOIN transactions t ON t.id_tx = srn.transaction_id
UNION
    SELECT tro.address_id, tro.account_id, tro.transaction_id, t.mined_height,
           a.key_scope, a.diversifier_index_be, a.transparent_child_index,
           a.pq_key_index
    FROM transparent_received_outputs tro
    JOIN addresses a ON a.id = tro.address_id
    JOIN transactions t ON t.id_tx = tro.transaction_id";

pub(super) const VIEW_ADDRESS_FIRST_USE: &str = "
    CREATE VIEW v_address_first_use AS
    SELECT
        address_id,
        account_id,
        key_scope,
        diversifier_index_be,
        transparent_child_index,
        pq_key_index,
        MIN(mined_height) AS first_use_height
    FROM v_address_uses
    GROUP BY
        address_id, account_id, key_scope,
        diversifier_index_be, transparent_child_index, pq_key_index";
