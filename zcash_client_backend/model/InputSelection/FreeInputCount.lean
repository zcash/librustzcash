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
* let the value of `SearchContext.sameModeFee` be `true` for `i` further spends, with an input of
  the class in the transaction. Then, of the counts from `i` to the number of the inputs of the
  step, the value is `true` for exactly the counts from `i` to `SearchContext.freeCount`
  (`SearchContext.sameModeFee_iff_le_freeCount`), because a count between two such counts that pass
  also passes (`SearchContext.sameModeFee_of_between`).

The mode fee can fall with the first input of a class, and rise again with later inputs. With that
first input, a builder can stop adding dummy outputs to the bundle of another value pool. So the
counts that pass are not always the counts from 0 to the greatest one: 0 and 3 can pass when 1 and 2
do not. The wallet makes the fee test at every count that it tries (`SearchContext.keptSearch`).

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

/-- A number of further spends between two numbers that pass also passes. Let the value of
`sc.sameModeFee` be `true` for `i` and for `n` further spends in `k`, and let the transaction have
an input of `k` with `i` further spends: `0 < counts k + i`. Then the value is `true` for every
number `j` from `i` to `n`. The fee test is for equality (`AdmitsFee.eq`), and the mode fee does not
fall with further spends in a source class (`LayoutContext.modeFeeUnder_le_of_counts_le`). So the
mode fee with `j` further spends is between two equal amounts. The claim is not for `i = 0` and a
class without an input: the mode fee can fall with the first input of a class and rise again with
later ones. -/
theorem sameModeFee_of_between {a : Attempt} {m : ChangeMode} {F : Nat} {counts : SpendCounts}
    {k : InputClass} {i j n : Nat} (hpos : 0 < counts k + i)
    (hi : sc.sameModeFee a m F counts k i = true) (hij : i ≤ j) (hjn : j ≤ n)
    (hn : sc.sameModeFee a m F counts k n = true) : sc.sameModeFee a m F counts k j = true := by
  obtain ⟨hfi, _⟩ := (sc.sameModeFee_eq_true_iff a m F counts k i).mp hi
  obtain ⟨hfn, hmax⟩ := (sc.sameModeFee_eq_true_iff a m F counts k n).mp hn
  have hfi := hfi.eq
  have hfn := hfn.eq
  have hlo := LayoutContext.modeFeeUnder_le_of_counts_le
    (SpendCounts.leSameSources_addMany hpos hij) sc.layout sc.feeRule (sc.attemptContext a) m
  have hposj : 0 < counts k + j := Nat.lt_of_lt_of_le hpos (Nat.add_le_add_left hij _)
  have hhi := LayoutContext.modeFeeUnder_le_of_counts_le
    (SpendCounts.leSameSources_addMany hposj hjn) sc.layout sc.feeRule (sc.attemptContext a) m
  have hfj : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (counts.addMany k j) = F :=
    Nat.le_antisymm (Nat.le_trans hhi (Nat.le_of_eq hfn)) (Nat.le_trans (Nat.le_of_eq hfi.symm) hlo)
  exact (sc.sameModeFee_eq_true_iff a m F counts k j).mpr
    ⟨hfj.symm ▸ AdmitsFee.refl F, Nat.le_trans hhi hmax⟩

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

/-- The value of `sc.sameModeFee` is `true` for the greatest number of further spends, when that
number is positive. -/
theorem sameModeFee_freeCount_of_pos {a : Attempt} {m : ChangeMode} {F : Nat}
    {counts : SpendCounts} {k : InputClass} {n : Nat} (hpos : 0 < sc.freeCount a m F counts k n) :
    sc.sameModeFee a m F counts k (sc.freeCount a m F counts k n) = true :=
  DownwardSearch.greatest_spec_of_pos hpos

/-- The counts of further spends that pass, from a count that passes. Let the value of
`sc.sameModeFee` be `true` for `i` further spends in `k`, and let the transaction have an input of
`k` with `i` further spends: `0 < counts k + i`. Then, for every count `j` from `i` to the number
`n` of the inputs of the step, the value for `j` further spends is `true` exactly when `j` is at
most `sc.freeCount a m F counts k n`. For a class that is not a source class, the counts that pass
from the count 1 on are these when the count 1 passes. -/
theorem sameModeFee_iff_le_freeCount {a : Attempt} {m : ChangeMode} {F : Nat} {counts : SpendCounts}
    {k : InputClass} {i j n : Nat} (hpos : 0 < counts k + i)
    (hi : sc.sameModeFee a m F counts k i = true) (hij : i ≤ j) (hj : j ≤ n) :
    sc.sameModeFee a m F counts k j = true ↔ j ≤ sc.freeCount a m F counts k n := by
  refine ⟨fun h => Nat.le_of_not_lt fun hlt => ?_, fun hle => ?_⟩
  · rw [DownwardSearch.eq_false_of_greatest_lt hlt hj] at h
    nomatch h
  · cases Nat.eq_zero_or_pos (sc.freeCount a m F counts k n) with
    | inl hz =>
      rw [show j = i by omega]
      exact hi
    | inr hcount =>
      exact sameModeFee_of_between hpos hi hij hle (sameModeFee_freeCount_of_pos hcount)

end SearchContext

end InputSelection
