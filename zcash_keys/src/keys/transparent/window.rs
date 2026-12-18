//! Windows of key indices, as specified by the "Window" section of [ZIP 333].
//!
//! For one account and key scope, a wallet issues and watches the key indices of a window.
//! The window starts after the indices that have received settled payments, so that a wallet
//! restored from the seed watches every index that the original wallet issued.
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use alloc::collections::BTreeSet;
use core::{num::NonZeroU32, ops::RangeInclusive};

use super::NonHardenedChildIndex;

/// The number of confirmations at which a payment is settled, as specified in [ZIP 333].
///
/// A block has one confirmation when it is the chain tip. A payment at height `h` is settled
/// at chain tip `tip` when `tip + 1 - h >= SETTLEMENT_DEPTH`. ZIP 333 marks this value as
/// provisional. It is a parameter separate from the coinbase maturity depth, although the
/// values are equal.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
pub const SETTLEMENT_DEPTH: u32 = 100;

/// A type whose values are exactly the positions `0..=MAX.index()`, in order.
///
/// Implementations must satisfy these laws; under them, the values are exactly those
/// positions:
/// - `Self::from_index(x.index()) == Some(x)` for every `x`.
/// - For every `n: u32`, `Self::from_index(n).map(Self::index)` equals
///   `(n <= Self::MAX.index()).then_some(n)`.
/// - `x <= y` if and only if `x.index() <= y.index()`.
pub trait BoundedIndex: Copy + Ord {
    /// The largest index.
    const MAX: Self;

    /// Returns the index with the given position, or `None` if the position is past
    /// [`Self::MAX`].
    fn from_index(i: u32) -> Option<Self>;

    /// Returns the position of this index.
    fn index(self) -> u32;
}

impl BoundedIndex for NonHardenedChildIndex {
    const MAX: Self = NonHardenedChildIndex::MAX;

    fn from_index(i: u32) -> Option<Self> {
        NonHardenedChildIndex::from_index(i)
    }

    fn index(self) -> u32 {
        NonHardenedChildIndex::index(&self)
    }
}

/// A contiguous range of key indices that starts at `start` and holds up to `size` indices,
/// clipped to the end of the index space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window<I> {
    start: I,
    size: NonZeroU32,
}

impl<I: BoundedIndex> Window<I> {
    /// Computes the window of [ZIP 333] for a set of indices with settled payments.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `settled`: the indices in one account and key scope whose receivers have received a
    ///   settled payment.
    /// - `size`: the window size `W`.
    ///
    /// Outputs: the window `[start, start + size)` clipped to [`BoundedIndex::MAX`], where
    /// `start` is the start that the procedure in ZIP 333 "Window" yields. ZIP 333 does not
    /// define the end of the index space. Returns `None` if `start` would lie past
    /// [`BoundedIndex::MAX`], that is, if the index space is exhausted.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333
    pub fn compute(settled: &BTreeSet<I>, size: NonZeroU32) -> Option<Self> {
        let mut start = 0u32;
        loop {
            let start_index = I::from_index(start)?;
            let window = Window {
                start: start_index,
                size,
            };
            match settled.range(start_index..=window.last()).next_back() {
                None => return Some(window),
                Some(used) => {
                    let next = used.index().checked_add(1)?;
                    // `used >= start_index`, so `next > start` under the trait laws and the
                    // loop terminates; the guard is unreachable under those laws.
                    if next <= start {
                        return None;
                    }
                    start = next;
                }
            }
        }
    }

    /// Returns the first index of the window.
    pub fn start(&self) -> I {
        self.start
    }

    /// Returns the window size `W`. The window holds fewer indices than this only where it
    /// reaches the end of the index space.
    pub fn size(&self) -> NonZeroU32 {
        self.size
    }

    /// Returns the last index of the window.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: `start + size - 1`, clipped to [`BoundedIndex::MAX`].
    ///
    /// Side effects: None.
    pub fn last(&self) -> I {
        let last = self
            .start
            .index()
            .saturating_add(self.size.get() - 1)
            .min(I::MAX.index());
        // `last <= I::MAX.index()`, so under the trait laws `from_index` returns `Some` here.
        I::from_index(last).unwrap_or(I::MAX)
    }

    /// Returns `true` if `index` lies in the window.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `index`: the index to test.
    ///
    /// Outputs: `true` if and only if `start <= index <= last`.
    ///
    /// Side effects: None.
    pub fn contains(&self, index: I) -> bool {
        self.start <= index && index <= self.last()
    }

    /// Returns the indices of the window as an inclusive range.
    pub fn indices(&self) -> RangeInclusive<I> {
        self.start..=self.last()
    }

    /// Splits the window at the end of a finite prefix `[0, provisioned_len)` of the index
    /// space.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `provisioned_len`: the number of indices, counted from 0, for which the caller holds
    ///   receivers. As a count, it cannot express a fully provisioned space when
    ///   `MAX.index()` is `u32::MAX`.
    ///
    /// Outputs: `(provisioned, missing)`. `provisioned` holds the indices of the window below
    /// `provisioned_len`, and `missing` holds the indices of the window at or above it. Each
    /// part is `None` when it is empty.
    ///
    /// Side effects: None.
    pub fn split_at_provisioned(
        &self,
        provisioned_len: u32,
    ) -> (Option<RangeInclusive<I>>, Option<RangeInclusive<I>>) {
        let start = self.start.index();
        let last = self.last().index();
        let provisioned = (provisioned_len > start)
            .then(|| (provisioned_len - 1).min(last))
            .and_then(I::from_index)
            .map(|end| self.start..=end);
        let missing = (provisioned_len <= last)
            .then(|| provisioned_len.max(start))
            .and_then(I::from_index)
            .map(|begin| begin..=self.last());
        (provisioned, missing)
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    //! Proptest strategies for windows, and property checks of the [`BoundedIndex`] laws,
    //! shared by every implementation.

    use alloc::collections::BTreeSet;
    use core::num::NonZeroU32;

    use proptest::{collection::btree_set, prelude::*};

    use super::BoundedIndex;
    use crate::keys::transparent::{NonHardenedChildIndex, testing::arb_non_hardened_child_index};

    /// The exclusive bound of the indices that [`arb_index_set`] generates; small, so that
    /// generated sets often fill a window.
    pub const INDEX_BOUND: u32 = 64;

    /// The largest window size that [`arb_window_size`] generates.
    pub const MAX_WINDOW_SIZE: u32 = 12;

    /// The largest number of indices in a set that [`arb_index_set`] generates; large enough
    /// that a set can move a window of [`MAX_WINDOW_SIZE`] past [`INDEX_BOUND`].
    pub const MAX_INDEX_SET_LEN: usize = 24;

    /// Returns a strategy for a window size in `1..=MAX_WINDOW_SIZE`.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the strategy.
    ///
    /// Side effects: None.
    pub fn arb_window_size() -> impl Strategy<Value = NonZeroU32> {
        (1..=MAX_WINDOW_SIZE).prop_map(|n| NonZeroU32::new(n).expect("the range excludes zero"))
    }

    /// Returns a strategy for a set of at most [`MAX_INDEX_SET_LEN`] child indices below
    /// [`INDEX_BOUND`].
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the strategy.
    ///
    /// Side effects: None.
    pub fn arb_index_set() -> impl Strategy<Value = BTreeSet<NonHardenedChildIndex>> {
        btree_set(
            arb_non_hardened_child_index(INDEX_BOUND),
            0..=MAX_INDEX_SET_LEN,
        )
    }

    /// Asserts the [`BoundedIndex`] laws for `x` and `n`.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `x`: an index.
    /// - `n`: a position to convert.
    ///
    /// Outputs: None.
    ///
    /// Side effects: panics if a law fails, for use in property tests.
    pub fn check_bounded_index_laws<I: BoundedIndex + core::fmt::Debug>(x: I, n: u32) {
        assert_eq!(I::from_index(x.index()), Some(x));
        assert_eq!(
            I::from_index(n).map(I::index),
            (n <= I::MAX.index()).then_some(n)
        );
        if let Some(y) = I::from_index(n) {
            assert_eq!(x <= y, x.index() <= y.index());
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeSet, vec::Vec};
    use core::num::NonZeroU32;

    use proptest::{
        collection::{btree_set, vec},
        prelude::*,
    };

    use super::{
        BoundedIndex, Window,
        testing::{
            INDEX_BOUND, MAX_WINDOW_SIZE, arb_index_set, arb_window_size, check_bounded_index_laws,
        },
    };
    use crate::keys::transparent::{NonHardenedChildIndex, testing::arb_non_hardened_child_index};

    /// The settlement depth of the restore model; small, so that reorgs matter.
    const MODEL_DEPTH: u32 = 3;

    /// The largest number of events in a run of the restore model.
    const MAX_EVENTS: usize = 80;

    /// The first gap of BIP 44: the least `s` with `s - 1` used (or `s = 0`) and no used
    /// index in `[s, s + size)`.
    fn first_gap_start(used: &BTreeSet<u32>, size: u32) -> u32 {
        core::iter::once(0)
            .chain(used.iter().map(|u| u + 1))
            .find(|s| used.range(*s..s + size).next().is_none())
            .expect("the candidate after the largest used index always qualifies")
    }

    /// The window that the first gap of BIP 44 determines in an index space whose greatest
    /// index is `max`: its start and its last index, the window end clipped to `max`, or `None`
    /// if the first gap starts past `max`.
    fn model_window(used: &BTreeSet<u32>, size: u32, max: u32) -> Option<(u32, u32)> {
        let start = first_gap_start(used, size);
        (start <= max).then(|| (start, (start + size - 1).min(max)))
    }

    /// An event of the wallet and chain model of the restore test.
    #[derive(Clone, Copy, Debug)]
    enum Event {
        /// The wallet issues the first unissued index of its window.
        Issue,
        /// A new block pays the given index.
        Pay(u32),
        /// A new block holds no payment.
        EmptyBlock,
        /// A reorg removes the payments of the given number of tip blocks.
        Reorg(u32),
    }

    fn arb_event() -> impl Strategy<Value = Event> {
        prop_oneof![
            Just(Event::Issue),
            (0..INDEX_BOUND).prop_map(Event::Pay),
            Just(Event::EmptyBlock),
            (0..MODEL_DEPTH).prop_map(Event::Reorg),
        ]
    }

    /// Models a restore: a wallet finds only the payments to indices that it watches, so it
    /// repeats the window computation over the payments at or below the last index of the
    /// current window until the set of found payments is stable.
    fn restored_window<I: BoundedIndex>(
        payments: &BTreeSet<I>,
        size: NonZeroU32,
    ) -> Option<Window<I>> {
        let mut visible = BTreeSet::new();
        loop {
            let window = Window::compute(&visible, size)?;
            let new_visible = payments
                .iter()
                .copied()
                .filter(|i| *i <= window.last())
                .collect::<BTreeSet<_>>();
            if new_visible == visible {
                return Some(window);
            }
            visible = new_visible;
        }
    }

    proptest! {
        #[test]
        fn iterated_restore_reaches_the_computed_window(used in arb_index_set(), size in arb_window_size()) {
            prop_assert_eq!(restored_window(&used, size), Window::compute(&used, size));
        }

        #[test]
        fn non_hardened_child_index_satisfies_bounded_index_laws(
            x in arb_non_hardened_child_index(u32::MAX),
            n in any::<u32>(),
        ) {
            check_bounded_index_laws(x, n);
        }

        #[test]
        fn window_start_equals_bip44_first_gap(used in arb_index_set(), size in arb_window_size()) {
            let window = Window::compute(&used, size).unwrap();
            let used_positions = used.iter().map(|i| i.index()).collect::<BTreeSet<_>>();
            prop_assert_eq!(window.start().index(), first_gap_start(&used_positions, size.get()));
        }

        #[test]
        fn window_holds_no_settled_index(used in arb_index_set(), size in arb_window_size()) {
            let window = Window::compute(&used, size).unwrap();
            prop_assert!(used.iter().all(|i| !window.contains(*i)));
        }

        #[test]
        fn window_start_is_monotone_in_the_settled_set(
            used in arb_index_set(),
            extra in arb_index_set(),
            size in arb_window_size(),
        ) {
            let more = used.union(&extra).copied().collect::<BTreeSet<_>>();
            let before = Window::compute(&used, size).unwrap();
            let after = Window::compute(&more, size).unwrap();
            prop_assert!(before.start() <= after.start());
        }

        #[test]
        fn split_at_provisioned_partitions_the_window(
            used in arb_index_set(),
            size in arb_window_size(),
            provisioned_len in 0..INDEX_BOUND + MAX_WINDOW_SIZE,
        ) {
            let window = Window::compute(&used, size).unwrap();
            let (provisioned, missing) = window.split_at_provisioned(provisioned_len);
            let mut covered = Vec::new();
            for range in [provisioned.clone(), missing.clone()].into_iter().flatten() {
                covered.extend(range.start().index()..=range.end().index());
            }
            let expected = (window.start().index()..=window.last().index()).collect::<Vec<_>>();
            prop_assert_eq!(covered, expected);
            prop_assert!(provisioned.iter().all(|r| r.end().index() < provisioned_len));
            prop_assert!(missing.iter().all(|r| r.start().index() >= provisioned_len));
        }

        /// A wallet that issues only below the issue-window end never issues an index that a
        /// later restore does not watch, when reorgs are shallower than the settlement depth.
        #[test]
        fn restored_window_covers_every_issued_index(
            size in arb_window_size(),
            events in vec(arb_event(), 1..MAX_EVENTS),
        ) {
            let mut tip = MODEL_DEPTH;
            let mut payments: Vec<(u32, u32)> = Vec::new();
            let mut issued: BTreeSet<u32> = BTreeSet::new();
            let settled_at = |payments: &[(u32, u32)], tip: u32| {
                payments
                    .iter()
                    .filter(|(_, h)| tip + 1 - h >= MODEL_DEPTH)
                    .map(|(i, _)| NonHardenedChildIndex::const_from_index(*i))
                    .collect::<BTreeSet<_>>()
            };
            for event in events {
                match event {
                    // Issue the first unissued index of the issue window.
                    Event::Issue => {
                        let window = Window::compute(&settled_at(&payments, tip), size).unwrap();
                        if let Some(i) = (window.start().index()..=window.last().index())
                            .find(|i| !issued.contains(i))
                        {
                            issued.insert(i);
                        }
                    }
                    // A block at the next height pays an arbitrary index.
                    Event::Pay(index) => {
                        tip += 1;
                        payments.push((index, tip));
                    }
                    Event::EmptyBlock => tip += 1,
                    // A reorg of `depth < MODEL_DEPTH` blocks removes the payments in them.
                    Event::Reorg(depth) => payments.retain(|(_, h)| *h + depth <= tip),
                }
                let restored = restored_window(&settled_at(&payments, tip), size).unwrap();
                prop_assert!(issued.iter().all(|i| *i <= restored.last().index()));
            }
        }
    }

    /// An index type with the 16 values `0..=15`, so that tests reach the end of the space.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Tiny(u32);

    impl BoundedIndex for Tiny {
        const MAX: Self = Tiny(15);

        fn from_index(i: u32) -> Option<Self> {
            (i <= Self::MAX.0).then_some(Tiny(i))
        }

        fn index(self) -> u32 {
            self.0
        }
    }

    /// Returns a strategy for a set of indices of [`Tiny`], up to the whole space.
    fn arb_tiny_set() -> impl Strategy<Value = BTreeSet<Tiny>> {
        let space_len = usize::try_from(Tiny::MAX.0 + 1).unwrap();
        btree_set((0..=Tiny::MAX.0).prop_map(Tiny), 0..=space_len)
    }

    /// Returns a strategy for a window size of [`Tiny`], up to one more than the whole space.
    fn arb_tiny_window_size() -> impl Strategy<Value = NonZeroU32> {
        (1..=Tiny::MAX.0 + 2).prop_map(|n| NonZeroU32::new(n).unwrap())
    }

    proptest! {
        #[test]
        fn tiny_satisfies_bounded_index_laws(
            x in 0u32..=Tiny::MAX.0,
            n in prop_oneof![0u32..=Tiny::MAX.0, any::<u32>()],
        ) {
            check_bounded_index_laws(Tiny(x), n);
        }

        /// At the end of the index space, the window starts at the first gap of BIP 44 and
        /// its end is clipped to the greatest index; there is no window if the first gap
        /// starts past the greatest index.
        #[test]
        fn window_at_the_end_of_the_index_space_is_the_clipped_first_gap(
            used in arb_tiny_set(),
            size in arb_tiny_window_size(),
        ) {
            let used_positions = used.iter().map(|i| i.0).collect::<BTreeSet<_>>();
            let exp_window = model_window(&used_positions, size.get(), Tiny::MAX.0);
            let window = Window::compute(&used, size);
            prop_assert_eq!(window.map(|w| (w.start().0, w.last().0)), exp_window);
            if let Some(window) = window {
                prop_assert!(used.iter().all(|i| !window.contains(*i)));
            }
        }

        /// A restore reaches the computed window, or its absence, at the end of the space too.
        #[test]
        fn iterated_restore_at_the_end_of_the_index_space_matches_compute(
            used in arb_tiny_set(),
            size in arb_tiny_window_size(),
        ) {
            prop_assert_eq!(restored_window(&used, size), Window::compute(&used, size));
        }
    }
}
