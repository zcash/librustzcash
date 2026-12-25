import InputSelection.ListNat
import InputSelection.Payouts

/-!
# The change outputs of a change mode

This module defines the shielded change outputs of a change mode (`ChangeOutputs`). A change mode
with shielded change has one change output, or a split into two or more change outputs (`Split`). A
split has a positive least value for each of its outputs, largest first. The module also defines how
the wallet divides an amount among the outputs of a split (`SplitDivision`).

The order of the least values of a split is the order of the outputs. The first output
of a split is the output with the largest least value.
-/

namespace InputSelection

open ListNat (addToFirst PointwiseLe)

/-! ## Splits -/

/-- A split of the change into two or more change outputs: the least value of each
output, in the order of the outputs, largest first. Each least value is positive. -/
structure Split where
  /-- The least value of each output in zatoshis, in the order of the outputs. -/
  leastValues : List Nat
  /-- `two_le_length` is a proof that the list `leastValues` has at least two elements. -/
  two_le_length : 2 ≤ leastValues.length
  /-- `largestFirst` is a proof that each least value is at least every later least
  value. -/
  largestFirst : leastValues.Pairwise (fun a b => b ≤ a)
  /-- `leastValues_pos` is a proof that each least value is positive. -/
  leastValues_pos : ∀ m ∈ leastValues, 0 < m
  deriving DecidableEq, Repr

namespace Split

/-- Checked construction of a split. The argument `l` is a list of least values in
zatoshis. The result is the split with the least values `l` when `l` has at least two elements, each
element of `l` is at least every later element, and each element of `l` is positive. Otherwise the
result is `none`. -/
def ofList? (l : List Nat) : Option Split :=
  if h : 2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) ∧ ∀ m ∈ l, 0 < m then
    some
      { leastValues := l, two_le_length := h.1, largestFirst := h.2.1, leastValues_pos := h.2.2 }
  else
    none

/-- `Split.ofList? l` returns a split exactly when `l` has at least two elements, each element of
`l` is at least every later element, and each element of `l` is positive. -/
theorem ofList?_isSome_iff (l : List Nat) :
    (ofList? l).isSome ↔ (2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) ∧ ∀ m ∈ l, 0 < m) := by
  by_cases h : 2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) ∧ ∀ m ∈ l, 0 < m <;> simp [ofList?, h]

/-- `Split.ofList? l` returns the split `s` exactly when the least values of `s` are
`l`. -/
theorem ofList?_eq_some_iff {l : List Nat} {s : Split} :
    ofList? l = some s ↔ s.leastValues = l := by
  constructor
  · intro hsome
    unfold ofList? at hsome
    by_cases h : 2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) ∧ ∀ m ∈ l, 0 < m
    · rw [dite_eq_left h] at hsome
      cases hsome
      rfl
    · rw [dite_eq_right h] at hsome
      cases hsome
  · intro hl
    subst hl
    unfold ofList?
    rw [dite_eq_left ⟨s.two_le_length, s.largestFirst, s.leastValues_pos⟩]

/-- The list of the least values of a split is not empty. -/
theorem leastValues_ne_nil (s : Split) : s.leastValues ≠ [] := by
  intro hnil
  have h := s.two_le_length
  rw [hnil] at h
  exact absurd h (by decide)

end Split

/-! ## Change outputs -/

/-- The shielded change outputs of a change mode: one change output, or a split into two
or more change outputs. One change output can have the value zero, and an output of a split cannot.
-/
inductive ChangeOutputs where
  /-- One change output. The output has no least value. -/
  | one
  /-- A split into two or more change outputs, with the least values of `s`. -/
  | split (s : Split)
  deriving DecidableEq, Repr

namespace ChangeOutputs

/-- The number of change outputs. The argument `outputs` is the change outputs of a change
mode. The result is 1 for one change output, and the number of least values for a
split. -/
def count (outputs : ChangeOutputs) : Nat :=
  match outputs with
  | one => 1
  | split s => s.leastValues.length

/-- One change output has the count 1. -/
@[simp]
theorem count_one : one.count = 1 :=
  rfl

/-- A split has as many change outputs as least values. -/
@[simp]
theorem count_split (s : Split) : (split s).count = s.leastValues.length :=
  rfl

/-- The number of change outputs is positive. -/
theorem count_pos (outputs : ChangeOutputs) : 0 < outputs.count := by
  cases outputs with
  | one => exact Nat.one_pos
  | split s =>
    have h := s.two_le_length
    rw [count_split]
    omega

/-- The shielded change of a transaction with the change outputs `outputs` in the value
pool `x`. The result has the value pool `x` and `outputs.count` change outputs. -/
def toShieldedChange (outputs : ChangeOutputs) (x : Pool) : ShieldedChange :=
  { pool := x, outputCount := outputs.count, outputCount_pos := outputs.count_pos }

/-- One change output in the value pool `x` is the shielded change
`ShieldedChange.one x`. -/
@[simp]
theorem toShieldedChange_one (x : Pool) : one.toShieldedChange x = ShieldedChange.one x :=
  rfl

/-- The value pool of `outputs.toShieldedChange x` is `x`. -/
@[simp]
theorem toShieldedChange_pool (outputs : ChangeOutputs) (x : Pool) :
    (outputs.toShieldedChange x).pool = x :=
  rfl

/-- The change of the change destination `some (outputs.toShieldedChange x)` goes to the
value pool `x`. -/
theorem changePool_toShieldedChange (outputs : ChangeOutputs) (x : Pool) :
    changePool (some (outputs.toShieldedChange x)) = some x :=
  rfl

/-- The change destination `some (outputs.toShieldedChange x)` has `outputs.count`
shielded change outputs. -/
theorem changeCount_toShieldedChange (outputs : ChangeOutputs) (x : Pool) :
    changeCount (some (outputs.toShieldedChange x)) = outputs.count :=
  rfl

/-- With the change outputs `outputs` in the value pool `y`, the number of outputs in the
value pool `x` is `po.paymentCount x`, plus `outputs.count` when `y = x`. -/
theorem outputCountIn_toShieldedChange (po : Payouts) (outputs : ChangeOutputs)
    (y x : Pool) :
    po.outputCountIn (some (outputs.toShieldedChange y)) x =
      po.paymentCount x + if y = x then outputs.count else 0 := by
  by_cases h : y = x
  · subst h
    rw [Payouts.outputCountIn_self (changePool_toShieldedChange outputs y), ite_eq_left rfl,
      changeCount_toShieldedChange]
  · have hne : changePool (some (outputs.toShieldedChange y)) ≠ some x := by
      rw [changePool_toShieldedChange]
      intro hyx
      exact h (Option.some.inj hyx)
    rw [Payouts.outputCountIn_of_ne hne, ite_eq_right h]
    rfl

/-- In each value pool, the number of outputs does not fall when the number of change
outputs grows. If `a.count ≤ b.count`, then the number of outputs in `x` with the change
outputs `a` in `y` is at most the number with the change outputs `b` in `y`. -/
theorem outputCountIn_toShieldedChange_le (po : Payouts) {a b : ChangeOutputs}
    (hab : a.count ≤ b.count) (y x : Pool) :
    po.outputCountIn (some (a.toShieldedChange y)) x ≤
      po.outputCountIn (some (b.toShieldedChange y)) x := by
  rw [outputCountIn_toShieldedChange, outputCountIn_toShieldedChange]
  by_cases h : y = x
  · rw [ite_eq_left h, ite_eq_left h]
    omega
  · rw [ite_eq_right h, ite_eq_right h]
    omega

end ChangeOutputs

/-! ## The division of an amount among the outputs of a split -/

/-- How the wallet divides an amount among the outputs of a split. Each output of the
split receives its least value. The wallet then divides the amount beyond the sum of the
least values in one of two ways. -/
inductive SplitDivision where
  /-- The wallet divides the amount beyond the least values in equal parts. Let `c` be
  the number of outputs and `e` the amount. Each output receives `e / c`. The first
  output also receives the remainder `e % c`. -/
  | equalParts
  /-- The wallet adds the whole amount beyond the least values to the first output. -/
  | allToFirst
  deriving DecidableEq, Repr

namespace SplitDivision

/-- The values of the outputs of a split. The argument `division` is the way in which the
wallet divides the amount, `leastValues` is the list of the least values of the outputs,
and `extra` is the amount beyond the sum of the least values. The result lists the value
of each output, in the order of the outputs:

* under `equalParts`, each output is worth its least value plus
  `extra / leastValues.length`, and the first output is worth
  `extra % leastValues.length` more;
* under `allToFirst`, the first output is worth its least value plus `extra`, and every
  other output is worth its least value. -/
def divide (division : SplitDivision) (leastValues : List Nat) (extra : Nat) : List Nat :=
  match division with
  | equalParts =>
    addToFirst (extra % leastValues.length)
      (leastValues.map (· + extra / leastValues.length))
  | allToFirst => addToFirst extra leastValues

/-- `division.divide leastValues extra` has one value for each least value. -/
@[simp]
theorem length_divide (division : SplitDivision) (leastValues : List Nat) (extra : Nat) :
    (division.divide leastValues extra).length = leastValues.length := by
  cases division <;> simp [divide]

/-- If the list `leastValues` is not empty, then the values of
`division.divide leastValues extra` sum to `leastValues.sum + extra`. -/
theorem sum_divide (division : SplitDivision) {leastValues : List Nat}
    (hne : leastValues ≠ []) (extra : Nat) :
    (division.divide leastValues extra).sum = leastValues.sum + extra := by
  cases division with
  | equalParts =>
    have hmap : leastValues.map (· + extra / leastValues.length) ≠ [] := by
      intro h
      exact hne (List.map_eq_nil_iff.mp h)
    have hdiv := Nat.div_add_mod extra leastValues.length
    simp only [divide]
    rw [ListNat.sum_addToFirst _ hmap, ListNat.sum_map_add]
    omega
  | allToFirst =>
    simp only [divide]
    rw [ListNat.sum_addToFirst _ hne]

/-- Each value of `division.divide leastValues extra` is at least the least value at the
same position: `PointwiseLe leastValues (division.divide leastValues extra)` holds. -/
theorem pointwiseLe_divide (division : SplitDivision) (leastValues : List Nat)
    (extra : Nat) : PointwiseLe leastValues (division.divide leastValues extra) := by
  cases division with
  | equalParts => exact (ListNat.PointwiseLe.map_add leastValues _).addToFirst_right _
  | allToFirst => exact (ListNat.PointwiseLe.refl leastValues).addToFirst_right _

/-- The outputs of a split are worth more than 0. For the split `s`, each value of
`division.divide s.leastValues extra` is positive. -/
theorem pos_of_mem_divide (division : SplitDivision) (s : Split) (extra : Nat) :
    ∀ v ∈ division.divide s.leastValues extra, 0 < v :=
  (division.pointwiseLe_divide s.leastValues extra).le_of_mem s.leastValues_pos

end SplitDivision

end InputSelection
