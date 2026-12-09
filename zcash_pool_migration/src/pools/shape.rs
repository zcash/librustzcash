//! The shielded bundle shape of a transaction, and the [ZIP 317] fee it costs.
//!
//! A [`BundleShape`] counts what ZIP 317 charges for in each shielded pool. Shapes combine by
//! componentwise addition ([`BundleShape::plus`]), with [`BundleShape::EMPTY`] as identity. The
//! fee does not distribute over that addition: the Sapling term counts
//! `max(spends, outputs)`, and every transaction pays for at least [`GRACE_ACTIONS`] logical
//! actions. The fee of a transaction carrying bundles of several pools is therefore
//! [`BundleShape::zip317_fee`] of the combined shape, not the sum of each bundle's fee.
//!
//! A [`BundleShape`] is an accounting quantity: it can sum several transactions, mix source pools
//! no single transaction mixes, or hold counts consensus does not admit. A [`TransactionShape`] is
//! the shape of one transaction, checked when it is constructed, and converts into a
//! [`BundleShape`] for pricing.
//!
//! [ZIP 317]: https://zips.z.cash/zip-0317
//! [`GRACE_ACTIONS`]: zcash_primitives::transaction::fees::zip317::GRACE_ACTIONS

use core::{
    iter::Sum,
    ops::{Add, AddAssign},
};

use zcash_primitives::transaction::fees::{FeeRule as _, transparent, zip317};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, Parameters},
    value::Zatoshis,
};

/// The per-pool counts of a transaction's shielded bundles that [ZIP 317] charges for.
///
/// Migration transactions carry no transparent components, so a shape has none.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BundleShape {
    pub(crate) sapling_spends: u32,
    pub(crate) sapling_outputs: u32,
    pub(crate) orchard_actions: u32,
    pub(crate) ironwood_actions: u32,
}

impl BundleShape {
    /// The shape of a transaction with no shielded bundle; the identity of [`Self::plus`].
    pub const EMPTY: Self = Self {
        sapling_spends: 0,
        sapling_outputs: 0,
        orchard_actions: 0,
        ironwood_actions: 0,
    };

    /// A Sapling bundle of `spends` spends and `outputs` outputs, padding included.
    pub const fn sapling(spends: u32, outputs: u32) -> Self {
        Self {
            sapling_spends: spends,
            sapling_outputs: outputs,
            ..Self::EMPTY
        }
    }

    /// An Orchard bundle of `actions` actions, padding included.
    pub const fn orchard(actions: u32) -> Self {
        Self {
            orchard_actions: actions,
            ..Self::EMPTY
        }
    }

    /// An Ironwood bundle of `actions` actions, padding included.
    pub const fn ironwood(actions: u32) -> Self {
        Self {
            ironwood_actions: actions,
            ..Self::EMPTY
        }
    }

    /// The shape of a transaction carrying the bundles of both `self` and `other`: each count is
    /// the sum of the two, saturating at `u32::MAX`.
    ///
    /// Associative and commutative, with [`Self::EMPTY`] as identity.
    pub const fn plus(self, other: Self) -> Self {
        Self {
            sapling_spends: self.sapling_spends.saturating_add(other.sapling_spends),
            sapling_outputs: self.sapling_outputs.saturating_add(other.sapling_outputs),
            orchard_actions: self.orchard_actions.saturating_add(other.orchard_actions),
            ironwood_actions: self.ironwood_actions.saturating_add(other.ironwood_actions),
        }
    }

    /// The number of Sapling spends.
    pub const fn sapling_spends(&self) -> u32 {
        self.sapling_spends
    }

    /// The number of Sapling outputs.
    pub const fn sapling_outputs(&self) -> u32 {
        self.sapling_outputs
    }

    /// The number of Orchard actions.
    pub const fn orchard_actions(&self) -> u32 {
        self.orchard_actions
    }

    /// The number of Ironwood actions.
    pub const fn ironwood_actions(&self) -> u32 {
        self.ironwood_actions
    }

    /// The [ZIP 317] logical actions of this shape:
    /// `max(sapling_spends, sapling_outputs) + orchard_actions + ironwood_actions`.
    ///
    /// Exact: the sum of three `u32` terms cannot overflow a `u64`. Subadditive under
    /// [`Self::plus`], and additive between shapes with no Sapling component.
    ///
    /// [ZIP 317]: https://zips.z.cash/zip-0317
    pub const fn logical_actions(&self) -> u64 {
        let sapling = if self.sapling_spends > self.sapling_outputs {
            self.sapling_spends
        } else {
            self.sapling_outputs
        };
        sapling as u64 + self.orchard_actions as u64 + self.ironwood_actions as u64
    }

    /// The Orchard-family actions of this shape: `orchard_actions + ironwood_actions`, exactly.
    pub const fn orchard_family_actions(&self) -> u64 {
        self.orchard_actions as u64 + self.ironwood_actions as u64
    }

    /// The standard [ZIP 317] fee of a transaction of this shape expected to be mined at
    /// `target_height`: the marginal fee in effect there times
    /// `max(GRACE_ACTIONS, logical_actions)`.
    ///
    /// # Errors
    ///
    /// Returns [`zip317::FeeError::Balance`] if the fee exceeds the valid range of [`Zatoshis`].
    ///
    /// [ZIP 317]: https://zips.z.cash/zip-0317
    pub fn zip317_fee<P>(
        &self,
        params: &P,
        target_height: BlockHeight,
    ) -> Result<Zatoshis, zip317::FeeError>
    where
        P: Parameters,
    {
        zip317::FeeRule::standard().fee_required(
            params,
            target_height,
            core::iter::empty::<transparent::InputSize>(),
            core::iter::empty::<usize>(),
            to_usize(self.sapling_spends),
            to_usize(self.sapling_outputs),
            to_usize(self.orchard_actions),
            to_usize(self.ironwood_actions),
        )
    }
}

impl Add for BundleShape {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        self.plus(other)
    }
}

impl AddAssign for BundleShape {
    fn add_assign(&mut self, other: Self) {
        *self = self.plus(other);
    }
}

impl Sum for BundleShape {
    fn sum<I>(iter: I) -> Self
    where
        I: Iterator<Item = Self>,
    {
        iter.fold(Self::EMPTY, Self::plus)
    }
}

/// The largest count a shielded bundle of a transaction can have: from NU5, "nSpendsSapling,
/// nOutputsSapling, and (if effectiveVersion >= 5) nActionsOrchard MUST all be less than 2^16",
/// and from NU6.3, "If effectiveVersion >= 6, then nActionsIronwood MUST be less than 2^16"
/// ([Transaction Consensus Rules]).
///
/// The block size limit makes the reachable counts smaller still; this is the bound consensus
/// states for the count fields themselves.
///
/// [Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
pub const MAX_BUNDLE_COUNT: u32 = (1 << 16) - 1;

/// The shielded bundles of one transaction that spends from a single source pool, padding
/// included.
///
/// Unlike a [`BundleShape`], a value of this type is a shape one transaction can have. It is
/// constructed only through [`Self::new`], whose checks hold for every value:
///
/// - it carries at least one shielded bundle;
/// - each count is at most [`MAX_BUNDLE_COUNT`];
/// - its source pool has at least one spend: a Sapling spend if the source is Sapling, an action
///   if it is Orchard or Ironwood;
/// - it has no Sapling spend unless Sapling is its source.
///
/// Consensus admits a bundle of any non-zero count up to that maximum: a present Orchard-family
/// bundle needs at least one action, and nothing requires two actions or two Sapling outputs.
/// Those paddings are builder and wallet defaults, so they are not checked here; the one-action
/// Ironwood bundle of a [ZIP 318] transfer is a valid shape. Nor does consensus forbid spending from
/// several pools in one transaction: the single source pool is the rule of a migration's
/// canonical shapes ([ZIP 318] requires "no spends from any pool other than *Orchard*").
///
/// Counts cannot tell an Orchard-family action that spends from one that only outputs, so for an
/// Orchard or Ironwood bundle outside the source pool, the absence of spends rests on the builder
/// adding outputs only.
///
/// A [`TransactionShape`] converts into a [`BundleShape`] ([`Self::bundles`]) for pricing; a
/// [`BundleShape`] does not convert back.
///
/// ```
/// use zcash_pool_migration::pools::shape::{BundleShape, TransactionShape};
/// use zcash_protocol::ShieldedPool;
///
/// const TRANSFER: TransactionShape = TransactionShape::new(
///     ShieldedPool::Orchard,
///     BundleShape::orchard(2).plus(BundleShape::ironwood(1)),
/// );
/// assert_eq!(TRANSFER.bundles().logical_actions(), 3);
/// ```
///
/// A shape no transaction can have fails to compile:
///
/// ```compile_fail
/// use zcash_pool_migration::pools::shape::{BundleShape, TransactionShape};
/// use zcash_protocol::ShieldedPool;
///
/// // Orchard is the source, but the shape carries no Orchard action to spend from.
/// const TRANSFER: TransactionShape =
///     TransactionShape::new(ShieldedPool::Orchard, BundleShape::ironwood(1));
/// ```
///
/// [ZIP 318]: https://zips.z.cash/zip-0318
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransactionShape {
    source: ShieldedPool,
    bundles: BundleShape,
}

/// Why a [`BundleShape`] is not the shape of one transaction spending from a given source pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransactionShapeError {
    /// The shape carries no shielded bundle.
    Empty,
    /// A count exceeds [`MAX_BUNDLE_COUNT`].
    CountTooLarge,
    /// The source pool has no spend.
    NoSourceSpend,
    /// A pool other than the source has a spend.
    SpendOutsideSource,
}

impl TransactionShape {
    /// The shape of one transaction spending from `source`, whose bundles are `bundles`.
    ///
    /// # Panics
    ///
    /// Panics if `bundles` is not the shape of such a transaction (see [`TransactionShape`]).
    /// Evaluated in const context, as a crossing's canonical shapes are, that fails compilation.
    pub const fn new(source: ShieldedPool, bundles: BundleShape) -> Self {
        match Self::try_new(source, bundles) {
            Ok(shape) => shape,
            Err(TransactionShapeError::Empty) => panic!("a transaction shape carries no bundle"),
            Err(TransactionShapeError::CountTooLarge) => {
                panic!("a transaction shape's count exceeds MAX_BUNDLE_COUNT")
            }
            Err(TransactionShapeError::NoSourceSpend) => {
                panic!("a transaction shape has no spend in its source pool")
            }
            Err(TransactionShapeError::SpendOutsideSource) => {
                panic!("a transaction shape spends outside its source pool")
            }
        }
    }

    /// The shape of one transaction spending from `source`, whose bundles are `bundles`, or the
    /// first check of [`TransactionShape`] they fail.
    pub(crate) const fn try_new(
        source: ShieldedPool,
        bundles: BundleShape,
    ) -> Result<Self, TransactionShapeError> {
        if bundles.logical_actions() == 0 {
            return Err(TransactionShapeError::Empty);
        }
        if bundles.sapling_spends > MAX_BUNDLE_COUNT
            || bundles.sapling_outputs > MAX_BUNDLE_COUNT
            || bundles.orchard_actions > MAX_BUNDLE_COUNT
            || bundles.ironwood_actions > MAX_BUNDLE_COUNT
        {
            return Err(TransactionShapeError::CountTooLarge);
        }
        let source_spends = match source {
            ShieldedPool::Sapling => bundles.sapling_spends,
            ShieldedPool::Orchard => bundles.orchard_actions,
            ShieldedPool::Ironwood => bundles.ironwood_actions,
        };
        if source_spends == 0 {
            return Err(TransactionShapeError::NoSourceSpend);
        }
        if !matches!(source, ShieldedPool::Sapling) && bundles.sapling_spends > 0 {
            return Err(TransactionShapeError::SpendOutsideSource);
        }
        Ok(Self { source, bundles })
    }

    /// The pool this transaction spends from.
    pub const fn source(&self) -> ShieldedPool {
        self.source
    }

    /// The bundles of this transaction, as a [`BundleShape`] to price or sum.
    pub const fn bundles(&self) -> BundleShape {
        self.bundles
    }
}

impl From<TransactionShape> for BundleShape {
    fn from(shape: TransactionShape) -> Self {
        shape.bundles()
    }
}

/// Narrows a protocol action-count constant to a shape count. Evaluated in const context only,
/// where an out-of-range value fails compilation rather than truncating.
pub(crate) const fn const_count(n: usize) -> u32 {
    assert!(n <= u32::MAX as usize, "action count exceeds u32::MAX");
    n as u32
}

/// Narrows an exact action total to a `u32`. Evaluated in const context only, where an
/// out-of-range value fails compilation rather than truncating.
pub(crate) const fn const_total(n: u64) -> u32 {
    assert!(n <= u32::MAX as u64, "action total exceeds u32::MAX");
    n as u32
}

/// Widens a shape count. Lossless: `usize` is at least 32 bits wide on every target this crate
/// supports.
pub(crate) fn to_usize(n: u32) -> usize {
    n as usize
}

#[cfg(test)]
mod tests {
    use core::cmp::max;

    use proptest::prelude::*;

    use zcash_primitives::transaction::fees::zip317::{GRACE_ACTIONS, marginal_fee};
    use zcash_protocol::consensus::{MAIN_NETWORK, testing::arb_block_height};

    use super::*;

    /// An arbitrary [`BundleShape`]. Counts are mostly small, as real bundles are, with occasional
    /// values up to `u32::MAX` so the saturating arithmetic is exercised.
    fn arb_bundle_shape() -> impl Strategy<Value = BundleShape> {
        let count = || prop_oneof![9 => 0u32..256, 1 => any::<u32>()];
        (count(), count(), count(), count()).prop_map(|(ss, so, o, i)| {
            BundleShape::sapling(ss, so)
                .plus(BundleShape::orchard(o))
                .plus(BundleShape::ironwood(i))
        })
    }

    /// The ZIP 317 fee spelled out from its definition, for comparison with the fee rule.
    fn spec_fee(shape: BundleShape, height: BlockHeight) -> Option<Zatoshis> {
        let logical = max(GRACE_ACTIONS as u64, shape.logical_actions());
        marginal_fee(&MAIN_NETWORK, height) * logical
    }

    proptest! {
        #[test]
        fn plus_has_empty_as_identity(a in arb_bundle_shape()) {
            prop_assert_eq!(a + BundleShape::EMPTY, a);
            prop_assert_eq!(BundleShape::EMPTY + a, a);
        }

        #[test]
        fn plus_is_commutative(a in arb_bundle_shape(), b in arb_bundle_shape()) {
            prop_assert_eq!(a + b, b + a);
        }

        #[test]
        fn plus_is_associative(
            a in arb_bundle_shape(),
            b in arb_bundle_shape(),
            c in arb_bundle_shape(),
        ) {
            prop_assert_eq!((a + b) + c, a + (b + c));
        }

        #[test]
        fn sum_folds_plus(shapes in proptest::collection::vec(arb_bundle_shape(), 0..8)) {
            let folded = shapes.iter().fold(BundleShape::EMPTY, |acc, s| acc + *s);
            prop_assert_eq!(shapes.into_iter().sum::<BundleShape>(), folded);
        }

        #[test]
        fn logical_actions_are_subadditive(a in arb_bundle_shape(), b in arb_bundle_shape()) {
            prop_assert!(
                (a + b).logical_actions() <= a.logical_actions() + b.logical_actions()
            );
        }

        #[test]
        fn logical_actions_are_additive_without_sapling(
            a in arb_bundle_shape(),
            b in arb_bundle_shape(),
        ) {
            let drop_sapling = |s: BundleShape| BundleShape { sapling_spends: 0, sapling_outputs: 0, ..s };
            let (a, b) = (drop_sapling(a), drop_sapling(b));
            // Saturation of the counts themselves is the one source of non-additivity left.
            prop_assume!(a.orchard_actions().checked_add(b.orchard_actions()).is_some());
            prop_assume!(a.ironwood_actions().checked_add(b.ironwood_actions()).is_some());
            prop_assert_eq!(
                (a + b).logical_actions(),
                a.logical_actions() + b.logical_actions()
            );
        }

        #[test]
        fn logical_actions_are_monotone(a in arb_bundle_shape(), b in arb_bundle_shape()) {
            prop_assert!(a.logical_actions() <= (a + b).logical_actions());
        }

        #[test]
        fn fee_matches_the_zip317_definition(
            shape in arb_bundle_shape(),
            height in arb_block_height(),
        ) {
            prop_assert_eq!(shape.zip317_fee(&MAIN_NETWORK, height).ok(), spec_fee(shape, height));
        }

        #[test]
        fn fee_is_subadditive_above_the_grace_floor(
            a in arb_bundle_shape(),
            b in arb_bundle_shape(),
            height in arb_block_height(),
        ) {
            if let (Ok(fa), Ok(fb), Ok(fab)) = (
                a.zip317_fee(&MAIN_NETWORK, height),
                b.zip317_fee(&MAIN_NETWORK, height),
                (a + b).zip317_fee(&MAIN_NETWORK, height),
            ) {
                prop_assert!(Some(fab) <= fa + fb);
            }
        }
    }

    #[test]
    fn constructors_fill_only_their_own_pool() {
        let counts = |s: BundleShape| {
            (
                s.sapling_spends(),
                s.sapling_outputs(),
                s.orchard_actions(),
                s.ironwood_actions(),
            )
        };
        assert_eq!(counts(BundleShape::EMPTY), (0, 0, 0, 0));
        assert_eq!(counts(BundleShape::sapling(3, 5)), (3, 5, 0, 0));
        assert_eq!(counts(BundleShape::orchard(7)), (0, 0, 7, 0));
        assert_eq!(counts(BundleShape::ironwood(11)), (0, 0, 0, 11));
    }

    #[test]
    fn logical_actions_do_not_saturate_at_the_count_width() {
        let shape = BundleShape::orchard(u32::MAX).plus(BundleShape::ironwood(1));
        let height = BlockHeight::from_u32(1);
        assert_eq!(shape.logical_actions(), u64::from(u32::MAX) + 1);
        assert_eq!(
            shape.zip317_fee(&MAIN_NETWORK, height).ok(),
            spec_fee(shape, height)
        );
    }

    proptest! {
        #[test]
        fn orchard_family_actions_ignore_sapling(
            shape in arb_bundle_shape(),
            spends in any::<u32>(),
            outputs in any::<u32>(),
        ) {
            prop_assert_eq!(
                (shape + BundleShape::sapling(spends, outputs)).orchard_family_actions(),
                shape.orchard_family_actions()
            );
        }
    }

    /// An arbitrary shielded pool, as a transaction's source.
    fn arb_pool() -> impl Strategy<Value = ShieldedPool> {
        prop_oneof![
            Just(ShieldedPool::Sapling),
            Just(ShieldedPool::Orchard),
            Just(ShieldedPool::Ironwood),
        ]
    }

    /// The checks of [`TransactionShape`], spelled out from its definition.
    fn is_transaction_shape(source: ShieldedPool, b: BundleShape) -> bool {
        let counts = [
            b.sapling_spends(),
            b.sapling_outputs(),
            b.orchard_actions(),
            b.ironwood_actions(),
        ];
        let source_spends = match source {
            ShieldedPool::Sapling => b.sapling_spends(),
            ShieldedPool::Orchard => b.orchard_actions(),
            ShieldedPool::Ironwood => b.ironwood_actions(),
        };
        counts.iter().any(|&c| c > 0)
            && counts.iter().all(|&c| c <= MAX_BUNDLE_COUNT)
            && source_spends > 0
            && (source == ShieldedPool::Sapling || b.sapling_spends() == 0)
    }

    proptest! {
        #[test]
        fn try_new_accepts_exactly_the_transaction_shapes(
            source in arb_pool(),
            bundles in arb_bundle_shape(),
        ) {
            let shape = TransactionShape::try_new(source, bundles);
            prop_assert_eq!(shape.is_ok(), is_transaction_shape(source, bundles));
            if let Ok(shape) = shape {
                prop_assert_eq!(shape.source(), source);
                prop_assert_eq!(shape.bundles(), bundles);
                prop_assert_eq!(BundleShape::from(shape), bundles);
            }
        }
    }

    #[test]
    fn transaction_shape_counts_stop_at_the_consensus_maximum() {
        let over = MAX_BUNDLE_COUNT + 1;
        for (source, at_max, over_max) in [
            (
                ShieldedPool::Sapling,
                BundleShape::sapling(MAX_BUNDLE_COUNT, MAX_BUNDLE_COUNT),
                BundleShape::sapling(1, over),
            ),
            (
                ShieldedPool::Sapling,
                BundleShape::sapling(MAX_BUNDLE_COUNT, 0),
                BundleShape::sapling(over, 0),
            ),
            (
                ShieldedPool::Orchard,
                BundleShape::orchard(MAX_BUNDLE_COUNT),
                BundleShape::orchard(over),
            ),
            (
                ShieldedPool::Ironwood,
                BundleShape::ironwood(MAX_BUNDLE_COUNT),
                BundleShape::ironwood(over),
            ),
        ] {
            assert!(TransactionShape::try_new(source, at_max).is_ok());
            assert_eq!(
                TransactionShape::try_new(source, over_max),
                Err(TransactionShapeError::CountTooLarge)
            );
        }
    }

    #[test]
    fn transaction_shape_rejections() {
        use TransactionShapeError::*;
        let reject = |source, bundles| TransactionShape::try_new(source, bundles).err();

        assert_eq!(
            reject(ShieldedPool::Orchard, BundleShape::EMPTY),
            Some(Empty)
        );
        // The source pool has no spend.
        assert_eq!(
            reject(ShieldedPool::Orchard, BundleShape::ironwood(1)),
            Some(NoSourceSpend)
        );
        assert_eq!(
            reject(ShieldedPool::Sapling, BundleShape::sapling(0, 2)),
            Some(NoSourceSpend)
        );
        // A Sapling spend outside a Sapling source.
        assert_eq!(
            reject(
                ShieldedPool::Orchard,
                BundleShape::orchard(2).plus(BundleShape::sapling(1, 0))
            ),
            Some(SpendOutsideSource)
        );
    }

    #[test]
    fn transaction_shape_admits_what_consensus_admits() {
        // No padding minimum: one action in each pool, or one Sapling spend and no output.
        for (source, bundles) in [
            (ShieldedPool::Orchard, BundleShape::orchard(1)),
            (ShieldedPool::Ironwood, BundleShape::ironwood(1)),
            (ShieldedPool::Sapling, BundleShape::sapling(1, 0)),
            // Sapling outputs alongside an Orchard-family source are outputs, not spends.
            (
                ShieldedPool::Orchard,
                BundleShape::orchard(2).plus(BundleShape::sapling(0, 1)),
            ),
        ] {
            assert!(TransactionShape::try_new(source, bundles).is_ok());
        }
    }

    #[test]
    fn fee_is_not_additive() {
        let height = BlockHeight::from_u32(1);
        let one = BundleShape::orchard(1);
        let fee = |s: BundleShape| s.zip317_fee(&MAIN_NETWORK, height).unwrap();
        // Each one-action bundle alone pays the grace floor; together they still pay it once.
        assert_eq!(fee(one + one), fee(one));
        assert_ne!(Some(fee(one + one)), fee(one) + fee(one));
        // The Sapling term is a max: spends and outputs of the same bundle overlap.
        assert_eq!(
            BundleShape::sapling(2, 0)
                .plus(BundleShape::sapling(0, 2))
                .logical_actions(),
            2
        );
    }
}
