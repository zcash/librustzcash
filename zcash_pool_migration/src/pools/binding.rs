//! When a value a migration transaction commits to becomes fixed, over the life of the migration.

use core::cmp::max;

/// The earliest point in a migration at which a value is fixed. A value fixed at one point is
/// fixed at every later one, so the points are totally ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindingTime {
    /// Fixed when the migration is committed.
    Plan,
    /// Fixed once the transactions that mint the notes it depends on are mined.
    InputsMined,
}

impl BindingTime {
    /// The later of `self` and `other`: when a value that depends on both is fixed.
    ///
    /// Associative, commutative, and idempotent, with [`BindingTime::Plan`] as identity.
    pub fn join(self, other: Self) -> Self {
        max(self, other)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::BindingTime;

    fn arb_binding_time() -> impl Strategy<Value = BindingTime> {
        prop_oneof![Just(BindingTime::Plan), Just(BindingTime::InputsMined)]
    }

    proptest! {
        #[test]
        fn join_has_plan_as_identity(a in arb_binding_time()) {
            prop_assert_eq!(a.join(BindingTime::Plan), a);
            prop_assert_eq!(BindingTime::Plan.join(a), a);
        }

        #[test]
        fn join_is_idempotent(a in arb_binding_time()) {
            prop_assert_eq!(a.join(a), a);
        }

        #[test]
        fn join_is_commutative(a in arb_binding_time(), b in arb_binding_time()) {
            prop_assert_eq!(a.join(b), b.join(a));
        }

        #[test]
        fn join_is_associative(
            a in arb_binding_time(),
            b in arb_binding_time(),
            c in arb_binding_time(),
        ) {
            prop_assert_eq!(a.join(b).join(c), a.join(b.join(c)));
        }

        #[test]
        fn join_is_an_upper_bound(a in arb_binding_time(), b in arb_binding_time()) {
            prop_assert!(a <= a.join(b));
            prop_assert!(b <= a.join(b));
        }
    }
}
