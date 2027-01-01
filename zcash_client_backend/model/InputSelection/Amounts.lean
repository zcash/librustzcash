/-!
# Amounts

This module defines `MAX_MONEY` and the amounts in zatoshis with the range of `Zatoshis`.

## Natural numbers and amounts

Each rule of the model is a predicate over natural numbers (`Nat`). A sum of natural
numbers has no overflow.

An amount that a wallet stores has the type `Zatoshis`, with the range from 0 to
`MAX_MONEY`. For a sum outside that range, the functions `Zatoshis.ofNat?`,
`Zatoshis.add?` and `Zatoshis.sum?` return `none`.
-/

namespace InputSelection

/-- `MAX_MONEY`: 21 million ZEC in zatoshis, which is 2,100,000,000,000,000. No amount of
type `Zatoshis` exceeds `MAX_MONEY`. -/
def MAX_MONEY : Nat := 2_100_000_000_000_000

/-- An amount in zatoshis from 0 to `MAX_MONEY` inclusive. This range is the range of
the type `Zatoshis` of the crate `zcash_protocol`. -/
@[ext]
structure Zatoshis where
  /-- The amount in zatoshis. -/
  val : Nat
  /-- Proof that the amount is at most `MAX_MONEY`. -/
  le_max : val ≤ MAX_MONEY
  deriving DecidableEq, Repr

namespace Zatoshis

/-- Checked construction of an amount. The argument `n` is a number of zatoshis. The
result is the amount `n` when `n` is at most `MAX_MONEY`, and `none` otherwise. -/
def ofNat? (n : Nat) : Option Zatoshis :=
  if h : n ≤ MAX_MONEY then some ⟨n, h⟩ else none

/-- Checked sum of two amounts. The arguments `a` and `b` are the two amounts. The result
is their sum when the sum is at most `MAX_MONEY`, and `none` otherwise. -/
def add? (a b : Zatoshis) : Option Zatoshis :=
  ofNat? (a.val + b.val)

/-- Checked sum of a list of amounts. The argument `xs` is the list. The result is the sum
of the amounts in `xs` when the sum is at most `MAX_MONEY`, and `none` otherwise. -/
def sum? (xs : List Zatoshis) : Option Zatoshis :=
  ofNat? (xs.map val).sum

/-- If `n` is at most `MAX_MONEY`, then `ofNat? n` returns the amount `n`. -/
theorem ofNat?_of_le {n : Nat} (h : n ≤ MAX_MONEY) : ofNat? n = some ⟨n, h⟩ := by
  simp [ofNat?, h]

/-- `ofNat? n` returns an amount exactly when `n` is at most `MAX_MONEY`. -/
theorem ofNat?_isSome_iff (n : Nat) : (ofNat? n).isSome ↔ n ≤ MAX_MONEY := by
  simp [ofNat?]

/-- `ofNat? n` returns `none` exactly when `n` exceeds `MAX_MONEY`. -/
theorem ofNat?_eq_none_iff (n : Nat) : ofNat? n = none ↔ MAX_MONEY < n := by
  simp [ofNat?]

/-- An amount that `ofNat? n` returns has the value `n`. -/
theorem val_of_ofNat?_eq_some {n : Nat} {z : Zatoshis} (h : ofNat? n = some z) :
    z.val = n := by
  unfold ofNat? at h
  split at h
  · cases h
    rfl
  · cases h

/-- `ofNat? n` returns the amount `z` exactly when the value of `z` is `n`. -/
theorem ofNat?_eq_some_iff {n : Nat} {z : Zatoshis} : ofNat? n = some z ↔ z.val = n := by
  constructor
  · exact val_of_ofNat?_eq_some
  · intro h
    subst h
    rw [ofNat?_of_le z.le_max]

/-- `ofNat? n` returns an amount with the value `n` exactly when `n` is at most
`MAX_MONEY`. -/
theorem exists_ofNat?_eq_some_iff (n : Nat) :
    (∃ z, ofNat? n = some z ∧ z.val = n) ↔ n ≤ MAX_MONEY := by
  constructor
  · intro ⟨z, _, hz⟩
    rw [← hz]
    exact z.le_max
  · intro h
    exact ⟨⟨n, h⟩, ofNat?_of_le h, rfl⟩

/-- `add? a b` returns an amount exactly when the sum of the values of `a` and `b` is at
most `MAX_MONEY`. -/
theorem add?_isSome_iff (a b : Zatoshis) :
    (add? a b).isSome ↔ a.val + b.val ≤ MAX_MONEY :=
  ofNat?_isSome_iff _

/-- If the sum of the values of `a` and `b` is at most `MAX_MONEY`, then `add? a b`
returns the amount with that sum as its value. -/
theorem add?_of_le {a b : Zatoshis} (h : a.val + b.val ≤ MAX_MONEY) :
    add? a b = some ⟨a.val + b.val, h⟩ :=
  ofNat?_of_le h

/-- An amount that `add? a b` returns has the value `a.val + b.val`. -/
theorem val_of_add?_eq_some {a b z : Zatoshis} (h : add? a b = some z) :
    z.val = a.val + b.val :=
  val_of_ofNat?_eq_some h

/-- `sum? xs` returns an amount exactly when the sum of the values in `xs` is at most
`MAX_MONEY`. -/
theorem sum?_isSome_iff (xs : List Zatoshis) :
    (sum? xs).isSome ↔ (xs.map val).sum ≤ MAX_MONEY :=
  ofNat?_isSome_iff _

/-- If the sum of the values in `xs` is at most `MAX_MONEY`, then `sum? xs` returns the
amount with that sum as its value. -/
theorem sum?_of_le {xs : List Zatoshis} (h : (xs.map val).sum ≤ MAX_MONEY) :
    sum? xs = some ⟨(xs.map val).sum, h⟩ :=
  ofNat?_of_le h

/-- An amount that `sum? xs` returns has the sum of the values in `xs` as its value. -/
theorem val_of_sum?_eq_some {xs : List Zatoshis} {z : Zatoshis} (h : sum? xs = some z) :
    z.val = (xs.map val).sum :=
  val_of_ofNat?_eq_some h

end Zatoshis

end InputSelection
