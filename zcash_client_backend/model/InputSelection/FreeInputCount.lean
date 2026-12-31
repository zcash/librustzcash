import InputSelection.Rounds
import InputSelection.DownwardSearch

/-!
# The number of free inputs of one input class

The wallet adds free inputs to the unswept proposal in steps, one step for each input class (module
`FreeInputStep`). In each step the wallet first finds how many further inputs of the class it can
spend so that the mode fee still passes the fee test. This module defines:

* the fee test (`AdmitsFee`), a condition on the mode fee without free inputs and the mode fee with
  them; whether the mode fee with a number of further spends in an input class passes it
  (`SearchContext.sameModeFee`), and the greatest such number, up to the number of the inputs of the
  step (`SearchContext.freeCount`).

The module holds these theorems:

* the mode fee without free inputs passes the fee test (`AdmitsFee.refl`). The test is for equality,
  so a mode fee that passes it is equal to the mode fee without free inputs (`AdmitsFee.eq`), and at
  most that mode fee (`AdmitsFee.le`);
* the number `SearchContext.freeCount` is at most the number of the inputs of the step
  (`SearchContext.freeCount_le`);
* let the value of `SearchContext.sameModeFee` be `true` for 0 further spends. Then, of the counts
  up to the number of the inputs of the step, the value is `true` for exactly the counts from 0 to
  `SearchContext.freeCount` (`SearchContext.sameModeFee_iff_le_freeCount`), and that number is 0
  when the value for one further spend is `false`
  (`SearchContext.freeCount_eq_zero_of_sameModeFee_one`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-! ## The fee test -/

/-- The fee test for free inputs. The argument `F` is the mode fee of the unswept proposal, which
has no free input, and `F'` is the mode fee of a new candidate with free inputs. The wallet admits
the new candidate only when the proposition holds: `F' = F`. The wallet makes this test at every
count of free inputs that it tries. No other definition of the model states the test. -/
def AdmitsFee (F F' : Nat) : Prop :=
  F' = F

/-- `AdmitsFee` is decidable. -/
instance (F F' : Nat) : Decidable (AdmitsFee F F') :=
  inferInstanceAs (Decidable (F' = F))

/-- The mode fee without free inputs passes the fee test. -/
theorem AdmitsFee.refl (F : Nat) : AdmitsFee F F :=
  rfl

/-- A mode fee that passes the fee test is at most the mode fee without free inputs. -/
theorem AdmitsFee.le {F F' : Nat} (h : AdmitsFee F F') : F' ≤ F :=
  Nat.le_of_eq h

/-- A mode fee that passes the fee test is the mode fee without free inputs. -/
theorem AdmitsFee.eq {F F' : Nat} (h : AdmitsFee F F') : F' = F :=
  h

/-! ## The number of further spends with the mode fee of the unswept proposal -/

namespace SearchContext

variable {sc : SearchContext}

/-- Whether the mode fee with `j` further spends in an input class passes the fee test. The argument
`sc` is the fixed context, `a` is the attempt of the result, `m` is the change mode of the unswept
proposal, `F` is the mode fee of `m` for the spend counts of the candidate of the result, `counts`
is the spend counts of the proposal that the wallet has kept, `k` is the input class, and `j` is the
number of further spends. The result is `true` when the checked mode fee of `m` for the spend counts
`counts.addMany k j` holds an amount that passes the fee test for `F` (`AdmitsFee`): the mode fee of
the unswept proposal. For a number of spends for which the fee rule returns an error, the result is
`false`. The spend counts hold all inputs of the candidate together. So under a ZIP 317 rule the
logical actions of the transparent inputs are the sum of the weighted bytes of all of them, rounded
once. -/
def sameModeFee (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat) (counts : SpendCounts)
    (k : InputClass) (j : Nat) : Bool :=
  (sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m (counts.addMany k j)).any
    fun fee => decide (AdmitsFee F fee.val)

/-- The value of `sc.sameModeFee` for `j` further spends is `true` exactly when the mode fee with
them satisfies the fee test (`AdmitsFee`) and is at most `MAX_MONEY`. -/
theorem sameModeFee_eq_true_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : SpendCounts) (k : InputClass) (j : Nat) :
    sc.sameModeFee a m F counts k j = true ↔
      AdmitsFee F
          (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (counts.addMany k j)) ∧
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (counts.addMany k j) ≤
          MAX_MONEY := by
  rw [sameModeFee, LayoutContext.modeFeeUnder?]
  by_cases hle : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (counts.addMany k j) ≤ MAX_MONEY
  · rw [Zatoshis.ofNat?_of_le hle, Option.any_some, decide_eq_true_iff]
    exact (and_iff_left hle).symm
  · rw [(Zatoshis.ofNat?_eq_none_iff _).mpr (Nat.lt_of_not_le hle), Option.any_none]
    exact iff_of_false Bool.false_ne_true fun h => hle h.2

/-- Fewer further spends. Let the value of `sc.sameModeFee` be `true` for 0 further spends and for
`j` further spends. Then it is `true` for every number `i ≤ j` of further spends. The fee test is
for equality (`AdmitsFee.eq`), and in the layout of the model the mode fee does not fall with
further spends in one input class, also from the first input of the class
(`LayoutContext.modeFeeUnder_addMany_le_addMany`). So the mode fee with `i` further spends is
between two equal amounts. -/
theorem sameModeFee_of_le {a : Attempt} {m : ChangeMode} {F : Nat} {counts : SpendCounts}
    {k : InputClass} (h0 : sc.sameModeFee a m F counts k 0 = true) {i j : Nat} (hij : i ≤ j)
    (hj : sc.sameModeFee a m F counts k j = true) : sc.sameModeFee a m F counts k i = true := by
  obtain ⟨hf0, _⟩ := (sc.sameModeFee_eq_true_iff a m F counts k 0).mp h0
  obtain ⟨hfj, hmax⟩ := (sc.sameModeFee_eq_true_iff a m F counts k j).mp hj
  have hf0 := hf0.eq
  have hfj := hfj.eq
  have hlo := LayoutContext.modeFeeUnder_addMany_le_addMany counts k (Nat.zero_le i) sc.layout
    sc.feeRule (sc.attemptContext a) m
  have hhi := LayoutContext.modeFeeUnder_addMany_le_addMany counts k hij sc.layout sc.feeRule
    (sc.attemptContext a) m
  have hfi : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (counts.addMany k i) =
      F := by
    omega
  exact (sc.sameModeFee_eq_true_iff a m F counts k i).mpr
    ⟨hfi.symm ▸ AdmitsFee.refl F, Nat.le_trans hhi hmax⟩

/-- The value of `sc.sameModeFee` for no further spend is `true` exactly when the mode fee of `m`
for `counts` satisfies the fee test (`AdmitsFee`) and is at most `MAX_MONEY`. -/
theorem sameModeFee_zero_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : SpendCounts) (k : InputClass) :
    sc.sameModeFee a m F counts k 0 = true ↔
      AdmitsFee F (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m counts) ∧
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m counts ≤ MAX_MONEY := by
  rw [sameModeFee_eq_true_iff, SpendCounts.addMany_zero]

/-- The greatest number of further spends in an input class with the mode fee of the unswept
proposal. The argument `sc` is the fixed context, `a` is the attempt of the result, `m` is the
change mode of the unswept proposal, `F` is the mode fee of `m` for the spend counts of the
candidate of the result, `counts` is the spend counts of the proposal that the wallet has kept, `k`
is the input class, and `n` is the number of the inputs of the step. The result is the greatest
count `j` from 1 to `n` for which the value of `sc.sameModeFee` with `j` further spends in `k` is
`true`, and 0 when no such count exists. -/
def freeCount (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat) (counts : SpendCounts)
    (k : InputClass) (n : Nat) : Nat :=
  DownwardSearch.greatest (sc.sameModeFee a m F counts k) n

/-- The number of further spends is at most the number `n` of the inputs of the step. -/
theorem freeCount_le (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : SpendCounts) (k : InputClass) (n : Nat) : sc.freeCount a m F counts k n ≤ n :=
  DownwardSearch.greatest_le _ n

/-- The counts of further spends that pass are the counts from 0 to the greatest one. Let the value
of `sc.sameModeFee` be `true` for 0 further spends: the mode fee for `counts` is an amount, and it
is `F`. Then, for every count `j` up to the number `n` of the inputs of the step, the value for `j`
further spends is `true` exactly when `j` is at most `sc.freeCount a m F counts k n`. -/
theorem sameModeFee_iff_le_freeCount {a : Attempt} {m : ChangeMode} {F : Nat} {counts : SpendCounts}
    {k : InputClass} {n : Nat} (h0 : sc.sameModeFee a m F counts k 0 = true) {j : Nat}
    (hj : j ≤ n) :
    sc.sameModeFee a m F counts k j = true ↔ j ≤ sc.freeCount a m F counts k n :=
  DownwardSearch.eq_true_iff_le_greatest (fun _ _ _ hij h => sameModeFee_of_le h0 hij h)
    (fun _ => h0) hj

/-- The value of `sc.sameModeFee` is `true` for the greatest number of further spends, when that
number is positive. -/
theorem sameModeFee_freeCount_of_pos {a : Attempt} {m : ChangeMode} {F : Nat}
    {counts : SpendCounts} {k : InputClass} {n : Nat} (hpos : 0 < sc.freeCount a m F counts k n) :
    sc.sameModeFee a m F counts k (sc.freeCount a m F counts k n) = true :=
  DownwardSearch.greatest_spec_of_pos hpos

/-- The value of `sc.sameModeFee` is `true` for the greatest number of further spends, when it is
`true` for 0 further spends. -/
theorem sameModeFee_freeCount {a : Attempt} {m : ChangeMode} {F : Nat} {counts : SpendCounts}
    {k : InputClass} (h0 : sc.sameModeFee a m F counts k 0 = true) (n : Nat) :
    sc.sameModeFee a m F counts k (sc.freeCount a m F counts k n) = true :=
  DownwardSearch.greatest_spec h0 n

/-- The number of further spends is 0 when one further spend does not pass. Let the value of
`sc.sameModeFee` be `true` for 0 further spends in the input class `k`, and `false` for one further
spend: the mode fee rises, or the fee rule returns an error. Then `sc.freeCount a m F counts k n` is
0, for every `n`. -/
theorem freeCount_eq_zero_of_sameModeFee_one {a : Attempt} {m : ChangeMode} {F : Nat}
    {counts : SpendCounts} {k : InputClass} (h0 : sc.sameModeFee a m F counts k 0 = true)
    (h1 : sc.sameModeFee a m F counts k 1 = false) (n : Nat) :
    sc.freeCount a m F counts k n = 0 := by
  cases Nat.eq_zero_or_pos (sc.freeCount a m F counts k n) with
  | inl hz => exact hz
  | inr hpos =>
    have hk := sameModeFee_freeCount_of_pos hpos
    rw [sameModeFee_of_le h0 (Nat.succ_le_of_lt hpos) hk] at h1
    nomatch h1

end SearchContext

end InputSelection
