//! Types and operations specific to generation of transparent addresses using a "gap limit"
//! strategy, as described by [`BIP 44`]. [`GapLimits`] also holds the [ZIP 333] window size
//! of the external scope of post-quantum keys.
//!
//! [`BIP 44`]: https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki
//! [ZIP 333]: https://zips.z.cash/zip-0333

use alloc::vec::Vec;
use core::{hash::Hash, num::NonZeroU32, ops::RangeInclusive};

use crate::{
    address::Address,
    keys::{
        AddressGenerationError, UnifiedAddressRequest, UnifiedFullViewingKey,
        UnifiedIncomingViewingKey,
        transparent::{
            AccountPubKey, IncomingViewingKey, NonHardenedChildIndex, TransparentKeyScope,
            window::Window, zip48::P2shFullViewingKey,
        },
    },
};
use transparent::address::TransparentAddress;
use zcash_address::unified::Typecode;
use zip32::{DiversifierIndex, Scope};

/// The default external window size; ZIP 333 `W_external`.
const DEFAULT_EXTERNAL: NonZeroU32 = NonZeroU32::new(10).unwrap();
/// The default internal window size; ZIP 333 `W_internal`.
const DEFAULT_INTERNAL: NonZeroU32 = NonZeroU32::new(5).unwrap();
/// The default ephemeral window size.
const DEFAULT_EPHEMERAL: NonZeroU32 = NonZeroU32::new(10).unwrap();
/// The default window size of the external post-quantum scope. ZIP 333 "Initial
/// restrictions" sets `W = 1` for that scope.
const DEFAULT_PQ_EXTERNAL: NonZeroU32 = NonZeroU32::MIN;

/// Configuration for gap limits used in transparent address management.
///
/// A "gap limit" is the number of consecutive unused addresses that the wallet will generate
/// before stopping. This concept comes from BIP-44 HD wallet standards: when scanning for
/// funds, the wallet generates addresses sequentially and stops when it encounters a "gap"
/// of unused addresses equal to this limit. In recovery, a wallet will discover funds
/// belonging to generated addresses. Note that order of operations matters; if a wallet scans
/// blocks for transparent outputs instead of querying the UTXO set, out-of-order scanning may
/// result in funds not being found; as a result, wallets should still fall back to making
/// temporally unlinkable, private queries to the UTXO set for each address controlled by the
/// wallet at any time that a gap in scanned blocks is introduced by out-of-order scanning.
///
/// In Zcash, we define individual gap limits for the following address types:
/// - **External addresses**: Addresses shared with external parties.
/// - **Internal (change) addresses**: Used for transparent change outputs.
/// - **Ephemeral addresses**: Used for single-use purposes like ZIP-320 TEX address transfers.
/// - **Post-quantum external keys**: the [ZIP 333] window size of the external scope of
///   post-quantum keys.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct GapLimits {
    external: NonZeroU32,
    internal: NonZeroU32,
    ephemeral: NonZeroU32,
    pq_external: NonZeroU32,
}

impl GapLimits {
    /// Constructs a new `GapLimits` value from its constituent parts.
    ///
    /// The gap limits recommended for use with this crate are supplied by the [`Default`]
    /// implementation for this type.
    ///
    /// Inputs:
    /// - `external`: the gap limit for external-scoped addresses.
    /// - `internal`: the gap limit for internal-scoped addresses.
    /// - `ephemeral`: the gap limit for ephemeral-scoped addresses.
    /// - `pq_external`: the window size of the external scope of post-quantum keys. The default,
    ///   1, is the window size of the initial restrictions of [ZIP 333].
    ///
    /// This constructor is available under the `unstable` or `test-dependencies` feature, as it
    /// is not recommended for general use.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333
    #[cfg(any(test, feature = "test-dependencies", feature = "unstable"))]
    pub fn new(
        external: NonZeroU32,
        internal: NonZeroU32,
        ephemeral: NonZeroU32,
        pq_external: NonZeroU32,
    ) -> Self {
        Self {
            external,
            internal,
            ephemeral,
            pq_external,
        }
    }

    /// Returns the gap limit for external-scoped addresses.
    pub fn external(&self) -> NonZeroU32 {
        self.external
    }

    /// Returns the gap limit for internal-scoped addresses.
    pub fn internal(&self) -> NonZeroU32 {
        self.internal
    }

    /// Returns the gap limit for ephemeral-scoped addresses.
    pub fn ephemeral(&self) -> NonZeroU32 {
        self.ephemeral
    }

    /// Returns the window size for the external scope of post-quantum keys. The default, 1, is
    /// the window size of the initial restrictions of [ZIP 333]. A wallet application, not the
    /// window, keeps an account on key index 0 when it enforces those restrictions.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333
    pub fn pq_external(&self) -> NonZeroU32 {
        self.pq_external
    }

    /// Returns the gap limit for the given transparent key scope, or `None` if the key scope is
    /// one for which gap limits are not managed by this type. The post-quantum window size is
    /// available only through [`Self::pq_external`].
    pub fn limit_for(&self, scope: TransparentKeyScope) -> Option<NonZeroU32> {
        match scope {
            TransparentKeyScope::EXTERNAL => Some(self.external()),
            TransparentKeyScope::INTERNAL => Some(self.internal()),
            TransparentKeyScope::EPHEMERAL => Some(self.ephemeral()),
            _ => None,
        }
    }
}

/// The default gap limits supported by this implementation are:
///
/// - external addresses: 10
/// - transparent internal (change) addresses: 5
/// - ephemeral addresses: 10
/// - post-quantum external keys: 1 (ZIP 333 "Initial restrictions")
///
/// These limits are chosen with the following rationale:
/// - At present, many wallets query light wallet servers with a set of addresses, because querying
///   for each address independently and in a fashion that is not susceptible to clustering via
///   timing correlation leads to undesirable delays in discovery of received funds. As such, it is
///   desirable to minimize the number of addresses that can be "linked", i.e. understood by the
///   light wallet server to all belong to the same wallet.
/// - For transparent change addresses it is always expected that an address will receive funds
///   immediately following its generation except in the case of wallet failure.
/// - For externally-scoped transparent addresses and ephemeral addresses, it is desirable to use a
///   slightly larger gap limit to account for addresses that were shared with counterparties never
///   having been used. However, we don't want to use the full 20-address gap limit space because
///   it's possible that in the future, changes to the light wallet protocol will obviate the need to
///   query for UTXOs in a fashion that links those addresses to one another. In such a
///   circumstance, the gap limit will be adjusted upward and address rotation should then choose
///   an address that is outside the current gap limit; after that change, newly generated
///   addresses will not be exposed as linked in the view of the light wallet server.
impl Default for GapLimits {
    fn default() -> Self {
        Self {
            external: DEFAULT_EXTERNAL,
            internal: DEFAULT_INTERNAL,
            ephemeral: DEFAULT_EPHEMERAL,
            pq_external: DEFAULT_PQ_EXTERNAL,
        }
    }
}

/// A trait providing wallet storage operations required for transparent address gap limit
/// management.
///
/// Implementations of this trait allow the gap limit logic in [`generate_gap_addresses`] to query
/// and update the wallet's transparent address state without being coupled to a specific storage
/// backend.
pub trait AddressStore {
    /// The type of errors produced by the wallet storage backend.
    type Error;

    /// A wallet-internal account identifier.
    type AccountRef: Copy + Eq + Hash;

    /// Returns the watch window of the given account and key scope.
    ///
    /// The watch window is [`Window::compute`] applied to the set of used child indices in
    /// that scope. A child index is used if a mined transaction pays an output, transparent or
    /// shielded, to an address derived at that index. A mined transaction has one or more
    /// confirmations; an unmined transaction does not count. The used set contains the
    /// settled indices from which [ZIP 333] computes its window, so the watch window starts at
    /// or after the start of the ZIP 333 window.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `account_ref`: the account to read.
    /// - `key_scope`: the key scope to read.
    /// - `size`: the window size.
    ///
    /// Outputs: the watch window, or `Ok(None)` exactly when [`Window::compute`] returns
    /// `None`. Returns an error if the storage backend fails.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333
    fn watch_window(
        &self,
        account_ref: Self::AccountRef,
        key_scope: TransparentKeyScope,
        size: NonZeroU32,
    ) -> Result<Option<Window<NonHardenedChildIndex>>, Self::Error>;

    /// Persists a range of derived transparent addresses to the wallet storage.
    ///
    /// Each entry in the list contains the wallet-level address, the raw transparent address,
    /// and the child index from which the address was derived.
    fn store_address_range(
        &mut self,
        account_id: Self::AccountRef,
        key_scope: TransparentKeyScope,
        list: Vec<(Address, TransparentAddress, NonHardenedChildIndex)>,
    ) -> Result<(), Self::Error>;

    /// Checks addresses that have just been added to the wallet against transaction involvement
    /// the wallet has already observed, and records whatever that reveals.
    ///
    /// A wallet recognizes transparent involvement by joining the transactions it stores against
    /// the addresses it holds, and both sides of that join change over time: a transaction may
    /// arrive after the address it pays is held, and an address may be added after a transaction
    /// naming it is stored. Checking each newly stored transaction against the address book
    /// maintains only the first case; an implementation of this method maintains the second.
    /// Without one, a transaction stored before its address entered the wallet is never
    /// recognized.
    ///
    /// `added` is the list just passed to [`Self::store_address_range`], in the same form. An
    /// implementation must consider every entry, including entries that were already stored:
    /// storing a range is idempotent and carries no record of which entries were new.
    ///
    /// Returns [`ReconcileOutcome::AddressesUsed`] if, as a result of this check, any address in
    /// `added` is now known to have received an output in a mined transaction, carrying the
    /// highest child index among those addresses. Returns [`ReconcileOutcome::Unchanged`]
    /// otherwise. [`generate_gap_addresses`] uses the answer to decide whether the account's gap
    /// start has moved, and so whether a further window of addresses must be derived and checked
    /// in turn.
    ///
    /// This method must be idempotent: repeated calls with the same addresses must not record
    /// anything beyond what the first call recorded.
    fn reconcile_stored_addresses(
        &mut self,
        account_id: Self::AccountRef,
        key_scope: TransparentKeyScope,
        added: &[(Address, TransparentAddress, NonHardenedChildIndex)],
    ) -> Result<ReconcileOutcome, Self::Error>;
}

/// What checking newly stored addresses against previously observed transaction involvement
/// revealed, as reported by [`AddressStore::reconcile_stored_addresses`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// No address that was checked is newly known to have received an output in a mined
    /// transaction, so the account's transparent address gap is where it was.
    Unchanged,
    /// At least one address that was checked is newly known to have received an output in a
    /// mined transaction. The value is the highest child index among those addresses; the
    /// account's transparent address gap now starts beyond it.
    AddressesUsed(NonHardenedChildIndex),
}

fn generate_external_address(
    uivk: &UnifiedIncomingViewingKey,
    ua_request: UnifiedAddressRequest,
    index: NonHardenedChildIndex,
) -> Result<(Address, TransparentAddress), AddressGenerationError> {
    let transparent_address = match (uivk.p2pkh(), uivk.p2sh()) {
        (Some(p2pkh), _) => p2pkh.derive_address(index).map_err(|_| {
            AddressGenerationError::InvalidTransparentChildIndex(DiversifierIndex::from(index))
        })?,
        (None, Some(p2sh)) => p2sh.derive_address(index).0,
        (None, None) => return Err(AddressGenerationError::KeyNotAvailable(Typecode::P2PKH)),
    };

    // A key that has nothing but a transparent item now yields a transparent-only unified
    // address, so `NoSatisfiableReceiver` here means that the key has a data item that this
    // build cannot interpret, or that the request names a pool the key does not have. Emitting
    // a bare transparent address in either case would silently discard receiving capability
    // that the recipient has, so the error propagates.
    let ua = uivk.address(index.into(), ua_request)?;

    Ok((Address::from(ua), transparent_address))
}

/// The transparent item of an account's viewing key from which its addresses are derived.
#[derive(Clone, Copy)]
enum TransparentKey<'a> {
    P2pkh(&'a AccountPubKey),
    P2sh(&'a P2shFullViewingKey),
}

/// Generates a list of addresses for the given inclusive range of transparent child indices.
///
/// For external-scoped addresses, a unified address is generated using the provided
/// [`UnifiedAddressRequest`]; for internal and ephemeral scopes, the raw transparent address is
/// returned.
///
/// External addresses are derived from the transparent item of `account_uivk`; internal and
/// ephemeral addresses are derived from the transparent item of `account_ufvk`. A P2PKH item
/// derives [BIP 44] addresses and a P2SH viewing key item derives [ZIP 48] addresses. A P2SH
/// viewing key item has no ephemeral scope.
///
/// Returns an empty list if the account lacks the transparent key required for `key_scope` and
/// `require_key` is `false`. Returns an error if the key is required but unavailable, or if the
/// key scope is unsupported.
///
/// [BIP 44]: https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki
/// [ZIP 48]: https://zips.z.cash/zip-0048
pub fn generate_address_list(
    account_uivk: &UnifiedIncomingViewingKey,
    account_ufvk: Option<&UnifiedFullViewingKey>,
    key_scope: TransparentKeyScope,
    request: UnifiedAddressRequest,
    range_to_store: RangeInclusive<NonHardenedChildIndex>,
    require_key: bool,
) -> Result<Vec<(Address, TransparentAddress, NonHardenedChildIndex)>, AddressGenerationError> {
    let account_key = match (
        account_ufvk.and_then(|ufvk| ufvk.p2pkh()),
        account_ufvk.and_then(|ufvk| ufvk.p2sh()),
    ) {
        (Some(account_pubkey), _) => Some(TransparentKey::P2pkh(account_pubkey)),
        (None, Some(p2sh)) => Some(TransparentKey::P2sh(p2sh)),
        (None, None) => None,
    };
    let has_scope_key = match (key_scope, account_key) {
        (TransparentKeyScope::EXTERNAL, _) => {
            account_uivk.p2pkh().is_some() || account_uivk.p2sh().is_some()
        }
        // A P2SH viewing key item derives no ephemeral addresses.
        (TransparentKeyScope::EPHEMERAL, Some(TransparentKey::P2sh(_))) => {
            return if require_key {
                Err(AddressGenerationError::UnsupportedTransparentKeyScope(
                    key_scope,
                ))
            } else {
                Ok(vec![])
            };
        }
        (_, account_key) => account_key.is_some(),
    };
    if !has_scope_key {
        return if require_key {
            Err(AddressGenerationError::KeyNotAvailable(Typecode::P2PKH))
        } else {
            // No addresses to generate
            Ok(vec![])
        };
    }

    let gen_addrs = |key_scope: TransparentKeyScope, index: NonHardenedChildIndex| match (
        key_scope,
        account_key,
    ) {
        (TransparentKeyScope::EXTERNAL, _) => {
            generate_external_address(account_uivk, request, index)
        }
        (TransparentKeyScope::INTERNAL, Some(TransparentKey::P2pkh(account_pubkey))) => {
            let internal_address = account_pubkey
                .derive_internal_ivk()?
                .derive_address(index)?;
            Ok((Address::from(internal_address), internal_address))
        }
        (TransparentKeyScope::INTERNAL, Some(TransparentKey::P2sh(p2sh))) => {
            let (internal_address, _) = p2sh.derive_address(Scope::Internal, index);
            Ok((Address::from(internal_address), internal_address))
        }
        (TransparentKeyScope::EPHEMERAL, Some(TransparentKey::P2pkh(account_pubkey))) => {
            let ephemeral_address = account_pubkey
                .derive_ephemeral_ivk()?
                .derive_ephemeral_address(index)?;
            Ok((Address::from(ephemeral_address), ephemeral_address))
        }
        (TransparentKeyScope::INTERNAL | TransparentKeyScope::EPHEMERAL, None) => {
            Err(AddressGenerationError::KeyNotAvailable(Typecode::P2PKH))
        }
        // The ephemeral scope of a P2SH item returned early above, so this covers only scopes
        // that neither kind of item defines.
        _ => Err(AddressGenerationError::UnsupportedTransparentKeyScope(
            key_scope,
        )),
    };

    (range_to_store.start().index()..=range_to_store.end().index())
        .filter_map(NonHardenedChildIndex::from_index)
        .map(|transparent_child_index| {
            let (address, transparent_address) = gen_addrs(key_scope, transparent_child_index)?;
            Ok((address, transparent_address, transparent_child_index))
        })
        .collect::<Result<Vec<_>, _>>()
}

/// Errors that can occur when generating transparent gap addresses.
#[derive(Debug)]
pub enum GapAddressesError<SE> {
    /// An error occurred in the underlying wallet storage backend.
    Storage(SE),
    /// An error occurred while deriving a transparent address.
    AddressGeneration(AddressGenerationError),
    /// The specified account was not found in the wallet database.
    AccountUnknown,
}

/// Generates transparent addresses to fill the gap for a given account and key scope.
///
/// This function queries the wallet backend (via [`AddressStore`]) to find the start
/// of the first gap of unused addresses, then generates enough addresses to maintain the
/// configured gap limit. If storing those addresses moves the start of the gap (because the
/// backend already held some of them as used addresses), this repeats from the new gap start
/// until it is stable. If no gap exists (i.e., the address space is exhausted), this is a
/// no-op.
///
/// Each window of addresses is checked against previously observed transaction involvement via
/// [`AddressStore::reconcile_stored_addresses`], and a window in which that check finds an
/// address used moves the gap, so a further window is derived and checked in turn. This
/// continues until a window is checked without moving the gap. The gap start is read afresh
/// each round, and the next round runs only if it lies beyond the highest address the previous
/// round found used. That address lies within the previous window, so the gap start strictly
/// increases; the non-hardened child index space is finite, so the number of rounds is bounded.
#[allow(clippy::too_many_arguments)]
pub fn generate_gap_addresses<DbT, SE>(
    wallet_db: &mut DbT,
    gap_limits: &GapLimits,
    account_id: DbT::AccountRef,
    account_uivk: &UnifiedIncomingViewingKey,
    account_ufvk: Option<&UnifiedFullViewingKey>,
    key_scope: TransparentKeyScope,
    request: UnifiedAddressRequest,
    require_key: bool,
) -> Result<(), GapAddressesError<SE>>
where
    DbT: AddressStore<Error = SE>,
{
    let gap_limit = gap_limits
        .limit_for(key_scope)
        .ok_or(GapAddressesError::AddressGeneration(
            AddressGenerationError::UnsupportedTransparentKeyScope(key_scope),
        ))?;

    let mut highest_used: Option<NonHardenedChildIndex> = None;
    while let Some(window) = wallet_db
        .watch_window(account_id, key_scope, gap_limit)
        .map_err(GapAddressesError::Storage)?
    {
        // Reconciliation reported an address used at or beyond this window start, so the store
        // disagrees with it. Deriving a window that overlaps the previous one could repeat
        // forever, so stop here; that window has already been stored and checked.
        if highest_used.is_some_and(|used| window.start() <= used) {
            break;
        }

        let address_list = generate_address_list(
            account_uivk,
            account_ufvk,
            key_scope,
            request,
            window.indices(),
            require_key,
        )
        .map_err(GapAddressesError::AddressGeneration)?;

        wallet_db
            .store_address_range(account_id, key_scope, address_list.clone())
            .map_err(GapAddressesError::Storage)?;

        match wallet_db
            .reconcile_stored_addresses(account_id, key_scope, &address_list)
            .map_err(GapAddressesError::Storage)?
        {
            ReconcileOutcome::AddressesUsed(highest) => highest_used = Some(highest),
            // Storing the window may mark addresses used that the backend already held (for
            // example as standalone imports with outputs), moving the gap start without being
            // reported here.
            ReconcileOutcome::Unchanged => {
                let next_start = wallet_db
                    .find_gap_start(account_id, key_scope, gap_limit)
                    .map_err(GapAddressesError::Storage)?;
                if next_start == Some(gap_start) {
                    break;
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::num::NonZeroU8;

    use assert_matches::assert_matches;
    use transparent::address::TransparentAddress;
    use zcash_protocol::consensus::MAIN_NETWORK;
    use zip32::{AccountId, Scope};

    use super::{GapLimits, generate_address_list};
    use crate::{
        address::Address,
        keys::{
            AddressGenerationError, UnifiedAddressRequest, UnifiedFullViewingKey,
            transparent::{
                NonHardenedChildIndex, TransparentKeyScope,
                zip48::{AccountPrivKey, FullViewingKey},
            },
        },
    };

    /// The default window sizes are the ZIP 333 parameters: `W_external = 10`,
    /// `W_internal = 5`, and `W = 1` for the external post-quantum scope ("Initial
    /// restrictions"); the ephemeral size is 10.
    #[test]
    fn default_gap_limits_match_zip333() {
        let limits = GapLimits::default();
        assert_eq!(limits.external().get(), 10);
        assert_eq!(limits.internal().get(), 5);
        assert_eq!(limits.ephemeral().get(), 10);
        assert_eq!(limits.pq_external().get(), 1);
    }

    /// The seeds of the participants of the test multisig account.
    const PARTICIPANT_SEEDS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];

    /// The number of signatures the test multisig account requires.
    const THRESHOLD: u8 = 2;

    /// The last address index generated for each scope.
    const RANGE_LAST: NonHardenedChildIndex = NonHardenedChildIndex::const_from_index(2);

    fn multisig_fvk() -> FullViewingKey {
        let key_info = PARTICIPANT_SEEDS
            .iter()
            .map(|seed| {
                AccountPrivKey::from_seed(&MAIN_NETWORK, seed, AccountId::ZERO)
                    .unwrap()
                    .to_account_pubkey()
            })
            .collect();
        FullViewingKey::standard(NonZeroU8::new(THRESHOLD).unwrap(), key_info).unwrap()
    }

    fn generate(
        ufvk: &UnifiedFullViewingKey,
        key_scope: TransparentKeyScope,
        require_key: bool,
    ) -> Result<Vec<(Address, TransparentAddress, NonHardenedChildIndex)>, AddressGenerationError>
    {
        generate_address_list(
            &ufvk.to_unified_incoming_viewing_key().unwrap(),
            Some(ufvk),
            key_scope,
            UnifiedAddressRequest::ALLOW_ALL,
            NonHardenedChildIndex::ZERO..=RANGE_LAST,
            require_key,
        )
    }

    #[test]
    fn p2sh_item_generates_zip48_addresses() {
        let fvk = multisig_fvk();
        let ufvk = UnifiedFullViewingKey::from_p2sh(fvk.to_p2sh_full_viewing_key()).unwrap();

        for (key_scope, scope) in [
            (TransparentKeyScope::EXTERNAL, Scope::External),
            (TransparentKeyScope::INTERNAL, Scope::Internal),
        ] {
            let addresses = generate(&ufvk, key_scope, true).unwrap();
            assert_eq!(
                addresses.len(),
                usize::try_from(RANGE_LAST.index() + 1).unwrap()
            );
            for (address, taddr, index) in addresses {
                assert_eq!(taddr, fvk.derive_address(scope, index).0);
                assert_eq!(address.to_transparent_address(), Some(taddr));
            }
        }
    }

    #[test]
    fn p2sh_item_has_no_ephemeral_addresses() {
        let ufvk =
            UnifiedFullViewingKey::from_p2sh(multisig_fvk().to_p2sh_full_viewing_key()).unwrap();

        assert_matches!(
            generate(&ufvk, TransparentKeyScope::EPHEMERAL, true),
            Err(AddressGenerationError::UnsupportedTransparentKeyScope(
                TransparentKeyScope::EPHEMERAL
            ))
        );
        assert_matches!(
            generate(&ufvk, TransparentKeyScope::EPHEMERAL, false).as_deref(),
            Ok([])
        );
    }
}
