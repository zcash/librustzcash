import InputSelection.Rounds
import InputSelection.DownwardSearch

/-!
# The number of free inputs of one input class

The wallet adds free inputs to the unswept proposal in steps, one step for each input class (module
`FreeInputStep`). In each step the wallet first finds how many further inputs of the class it can
spend without a change of the mode fee. This module defines:

* whether the mode fee with a number of further spends in an input class is the mode fee of the
  unswept proposal (`SearchContext.sameModeFee`), and the greatest such number, up to the number of
  the inputs of the step (`SearchContext.freeCount`).

The module holds these theorems:

* the counts of further spends with the mode fee of the unswept proposal are the counts from 0 to
  `SearchContext.freeCount` (`SearchContext.sameModeFee_iff_le_freeCount`). That number is at most
  the number of the inputs (`SearchContext.freeCount_le`), and it is 0 when the mode fee with one
  further spend is not the mode fee of the unswept proposal
  (`SearchContext.freeCount_eq_zero_of_sameModeFee_one`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output. -/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext}

/-! ## The number of further spends with the mode fee of the unswept proposal -/

/-- Whether the mode fee with `j` further spends in an input class is the mode fee of the unswept
proposal. The argument `sc` is the fixed context, `a` is the attempt of the result, `m` is the
change mode of the unswept proposal, `F` is the mode fee of `m` for the spend counts of the
candidate of the result, `counts` is the spend counts of the proposal that the wallet has kept, `k`
is the input class, and `j` is the number of further spends. The result is `true` when the checked
mode fee of `m` for the spend counts `counts.addMany k j` holds an amount with the value `F`. For a
number of spends for which the fee rule returns an error, the result is `false`. The spend counts
hold all inputs of the candidate together. So under a ZIP 317 rule the logical actions of the
transparent inputs are the sum of the weighted bytes of all of them, rounded once. -/
def sameModeFee (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat) (counts : SpendCounts)
    (k : InputClass) (j : Nat) : Bool :=
  decide ((sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m
    (counts.addMany k j)).map Zatoshis.val = some F)

/-- The mode fee with `j` further spends is the mode fee of the unswept proposal exactly when it is
`F` and `F` is at most `MAX_MONEY`. -/
theorem sameModeFee_eq_true_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : SpendCounts) (k : InputClass) (j : Nat) :
    sc.sameModeFee a m F counts k j = true ↔
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (counts.addMany k j) = F ∧
        F ≤ MAX_MONEY := by
  rw [sameModeFee, decide_eq_true_iff, LayoutContext.modeFeeUnder?]
  by_cases hle : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (counts.addMany k j) ≤ MAX_MONEY
  · rw [Zatoshis.ofNat?_of_le hle, Option.map_some, Option.some.injEq]
    constructor
    · intro h
      exact ⟨h, by rw [← h]; exact hle⟩
    · intro ⟨h, _⟩
      exact h
  · rw [(Zatoshis.ofNat?_eq_none_iff _).mpr (Nat.lt_of_not_le hle), Option.map_none]
    constructor
    · intro h
      nomatch h
    · intro ⟨h, hF⟩
      rw [h] at hle
      exact absurd hF hle

/-- Fewer further spends. Let the mode fee with 0 further spends and with `j` further spends be the
mode fee of the unswept proposal. Then the mode fee with every number `i ≤ j` of further spends is
the mode fee of the unswept proposal. The proof uses that the mode fee of the model, a natural
number, does not fall with further spends in one input class, also from the first input of the class
(`LayoutContext.modeFeeUnder_addMany_le_addMany`), and that the fee rule returns an error exactly
when the mode fee exceeds `MAX_MONEY`; both hold for the two fee rules of the model. -/
theorem sameModeFee_of_le {a : Attempt} {m : ChangeMode} {F : Nat} {counts : SpendCounts}
    {k : InputClass} (h0 : sc.sameModeFee a m F counts k 0 = true) {i j : Nat} (hij : i ≤ j)
    (hj : sc.sameModeFee a m F counts k j = true) : sc.sameModeFee a m F counts k i = true := by
  obtain ⟨hf0, hF⟩ := (sc.sameModeFee_eq_true_iff a m F counts k 0).mp h0
  obtain ⟨hfj, _⟩ := (sc.sameModeFee_eq_true_iff a m F counts k j).mp hj
  have hlo := LayoutContext.modeFeeUnder_addMany_le_addMany counts k (Nat.zero_le i) sc.layout
    sc.feeRule (sc.attemptContext a) m
  have hhi := LayoutContext.modeFeeUnder_addMany_le_addMany counts k hij sc.layout sc.feeRule
    (sc.attemptContext a) m
  exact (sc.sameModeFee_eq_true_iff a m F counts k i).mpr ⟨by omega, hF⟩

/-- The mode fee with no further spend is the mode fee of the unswept proposal exactly when the mode
fee of `m` for `counts` is `F` and `F` is at most `MAX_MONEY`. -/
theorem sameModeFee_zero_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : SpendCounts) (k : InputClass) :
    sc.sameModeFee a m F counts k 0 = true ↔
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m counts = F ∧ F ≤ MAX_MONEY := by
  rw [sameModeFee_eq_true_iff, SpendCounts.addMany_zero]

/-- The greatest number of further spends in an input class with the mode fee of the unswept
proposal. The argument `sc` is the fixed context, `a` is the attempt of the result, `m` is the
change mode of the unswept proposal, `F` is the mode fee of `m` for the spend counts of the
candidate of the result, `counts` is the spend counts of the proposal that the wallet has kept, `k`
is the input class, and `n` is the number of the inputs of the step. The result is the greatest
count `j` from 1 to `n` for which the mode fee with `j` further spends in `k` is the mode fee of the
unswept proposal (`SearchContext.sameModeFee`), and 0 when no such count exists. -/
def freeCount (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat) (counts : SpendCounts)
    (k : InputClass) (n : Nat) : Nat :=
  DownwardSearch.greatest (sc.sameModeFee a m F counts k) n

/-- The number of further spends is at most the number `n` of the inputs of the step. -/
theorem freeCount_le (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : SpendCounts) (k : InputClass) (n : Nat) : sc.freeCount a m F counts k n ≤ n :=
  DownwardSearch.greatest_le _ n

/-- The counts of further spends with the mode fee of the unswept proposal are the counts from 0 to
the greatest one. Let the mode fee with 0 further spends be the mode fee of the unswept proposal.
Then, for every count `j` up to `n`, the mode fee with `j` further spends is the mode fee of the
unswept proposal exactly when `j` is at most `sc.freeCount a m F counts k n`. -/
theorem sameModeFee_iff_le_freeCount {a : Attempt} {m : ChangeMode} {F : Nat} {counts : SpendCounts}
    {k : InputClass} {n : Nat} (h0 : sc.sameModeFee a m F counts k 0 = true) {j : Nat}
    (hj : j ≤ n) :
    sc.sameModeFee a m F counts k j = true ↔ j ≤ sc.freeCount a m F counts k n :=
  DownwardSearch.eq_true_iff_le_greatest (fun _ _ _ hij h => sameModeFee_of_le h0 hij h)
    (fun _ => h0) hj

/-- With the greatest number of further spends, when it is positive, the mode fee is the mode fee of
the unswept proposal. -/
theorem sameModeFee_freeCount_of_pos {a : Attempt} {m : ChangeMode} {F : Nat}
    {counts : SpendCounts} {k : InputClass} {n : Nat} (hpos : 0 < sc.freeCount a m F counts k n) :
    sc.sameModeFee a m F counts k (sc.freeCount a m F counts k n) = true :=
  DownwardSearch.greatest_spec_of_pos hpos

/-- With the greatest number of further spends, the mode fee is the mode fee of the unswept
proposal, when it is with 0 further spends. -/
theorem sameModeFee_freeCount {a : Attempt} {m : ChangeMode} {F : Nat} {counts : SpendCounts}
    {k : InputClass} (h0 : sc.sameModeFee a m F counts k 0 = true) (n : Nat) :
    sc.sameModeFee a m F counts k (sc.freeCount a m F counts k n) = true :=
  DownwardSearch.greatest_spec h0 n

/-- The number of further spends is 0 when the mode fee with one further spend is not the mode fee
of the unswept proposal. Let the mode fee with 0 further spends in the input class `k` be the mode
fee of the unswept proposal, and let the mode fee with one further spend not be: the mode fee rises,
or the fee rule returns an error. Then `sc.freeCount a m F counts k n` is 0, for every `n`. -/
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
