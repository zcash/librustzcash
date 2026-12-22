/-!
# The padding of a shielded bundle

This module defines the default padding minimum of a builder (`defaultPaddingMinimum`), the
padding that a caller passes for a bundle (`BundlePadding`) with the default padding as a value
(`BundlePadding.default`), and the number of actions of an action bundle for a padding
(`BundlePadding.actions`).

## The padding of a caller

The builder of `zcash_primitives` takes one padding for the Orchard bundle and one for the
Ironwood bundle (the type `BundlePadding` of `zcash_primitives`, with the fields
`bundle_required` and `pad_to_minimum`). The builder takes no padding argument for the Sapling
bundle. A value of `BundlePadding` holds two values: whether a builder builds the bundle when the
bundle has no spend and no real output, and the least number of actions of a bundle that the
builder builds.

The field `pad_to_minimum` of the code has the type `Option<u8>`. The value `None` stands for
the minimum `defaultPaddingMinimum`, and `Some k` for the minimum `k`. The model holds the minimum
as a natural number, without the bound 255 of `u8`.
-/

namespace InputSelection

/-- The default padding minimum of a builder: 2. A builder with the default padding gives a
non-empty action bundle at least 2 actions. It gives a non-empty bundle with separate
spends and outputs at least 2 outputs, except in a value pool in the second stage of
closure, where the builder adds no dummy output. The first spend of an empty bundle therefore adds
at most 2 logical actions: exactly 2 for a bundle whose outputs a builder pads and for an
action bundle, and 1 for a bundle with separate spends and outputs in the second stage of
closure. The value is `MIN_SHIELDED_OUTPUTS` of `sapling-crypto` and `DEFAULT_MIN_ACTIONS`
of `orchard`. -/
def defaultPaddingMinimum : Nat := 2

/-- The padding that a caller passes for an action bundle. The field `bundleRequired` is `true`
when a builder builds the bundle also when the bundle has no spend and no real output. A padding
requires the bundle when `bundleRequired` is `true`. The field `minimum` is the least number of
actions of a bundle that the builder builds. A builder of `orchard` 0.17.0 gives a required
bundle at least one action, also for the minimum 0. -/
structure BundlePadding where
  /-- Whether a builder builds the bundle when the bundle has no spend and no real output. Such
  a bundle consists of dummy actions alone. -/
  bundleRequired : Bool
  /-- The least number of actions of a bundle that the builder builds. -/
  minimum : Nat
  deriving DecidableEq, Repr

namespace BundlePadding

/-- The default padding of a builder: the padding does not require the bundle, and the minimum
is `defaultPaddingMinimum`. The value is `BundlePadding::DEFAULT` of `zcash_primitives`. -/
def default : BundlePadding :=
  { bundleRequired := false, minimum := defaultPaddingMinimum }

/-- The number of actions of an action bundle with a padding. The argument `padding` is the
padding, and `requested` is the number of actions that the spends and the real outputs of the
bundle need. A builder of `orchard` 0.17.0 computes the result in two steps. The least number of
actions is `padding.minimum`, raised to 1 when the padding requires the bundle. The result is the
larger of `requested` and that least number when the padding requires the bundle or
`0 < requested`, and 0 otherwise. -/
def actions (padding : BundlePadding) (requested : Nat) : Nat :=
  if padding.bundleRequired = true ∨ 0 < requested then
    max requested (if padding.bundleRequired then max padding.minimum 1 else padding.minimum)
  else 0

/-- For a positive number of requested actions, the number of actions is the larger of the
requested actions and the minimum of the padding. -/
theorem actions_of_pos (padding : BundlePadding) {requested : Nat} (h : 0 < requested) :
    padding.actions requested = max requested padding.minimum := by
  unfold actions
  rw [ite_eq_left (Or.inr h)]
  cases padding.bundleRequired
  · rfl
  · rw [ite_eq_left rfl]
    omega

/-- With a padding that requires the bundle, a bundle without requested actions has
`max padding.minimum 1` actions. -/
theorem actions_zero_of_required {padding : BundlePadding} (h : padding.bundleRequired = true) :
    padding.actions 0 = max padding.minimum 1 := by
  unfold actions
  rw [ite_eq_left (Or.inl h), ite_eq_left h]
  omega

/-- With a padding that does not require the bundle, a bundle without requested actions has
no action. -/
theorem actions_zero_of_not_required {padding : BundlePadding}
    (h : padding.bundleRequired = false) : padding.actions 0 = 0 := by
  unfold actions
  rw [ite_eq_right (by rw [h]; decide)]

/-- The number of actions is at least the number of requested actions. -/
theorem le_actions (padding : BundlePadding) (requested : Nat) :
    requested ≤ padding.actions requested := by
  cases Nat.eq_zero_or_pos requested with
  | inl h =>
    subst h
    exact Nat.zero_le _
  | inr h =>
    rw [actions_of_pos padding h]
    omega

/-- The number of actions does not fall when the requested actions grow. If
`requested ≤ requested'`, then the number of actions for `requested` is at most the number of
actions for `requested'`. -/
theorem actions_le_actions (padding : BundlePadding) {requested requested' : Nat}
    (h : requested ≤ requested') : padding.actions requested ≤ padding.actions requested' := by
  cases Nat.eq_zero_or_pos requested' with
  | inl h' =>
    have h0 : requested = 0 := by omega
    subst h0
    subst h'
    exact Nat.le_refl _
  | inr h' =>
    rw [actions_of_pos padding h']
    cases Nat.eq_zero_or_pos requested with
    | inl h0 =>
      subst h0
      cases hreq : padding.bundleRequired
      · rw [actions_zero_of_not_required hreq]
        exact Nat.zero_le _
      · rw [actions_zero_of_required hreq]
        omega
    | inr h0 =>
      rw [actions_of_pos padding h0]
      omega

end BundlePadding

end InputSelection
