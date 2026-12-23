import InputSelection.InputClass
import InputSelection.ListSum
import InputSelection.Amounts

/-!
# Sums, spend counts, input totals and note counts

This module defines the sums over the value pools and over the input classes, spend counts, input
totals and note counts, and holds the bound on each value of a function whose sum over the input
classes is at most `MAX_MONEY`. The spend counts and the input totals have one value for each input
class; the note counts have one value for each value pool.
-/

namespace InputSelection

/-! ## Sums over the value pools -/

/-- The sum over all value pools. The argument `f` is a function from the value pools to the
natural numbers. The result is the sum of `f p` over every value pool `p`. -/
def sumPools (f : Pool → Nat) : Nat :=
  (Pool.all.map f).sum

/-- The sum over all value pools except one. The argument `f` is a function from the value pools
to the natural numbers, and `x` is the value pool to leave out. The result is the sum of `f p`
over every value pool `p` other than `x`. -/
def sumExcept (f : Pool → Nat) (x : Pool) : Nat :=
  sumPools (fun p => if p = x then 0 else f p)

/-- The sum of `f` over all value pools equals `f x` plus the sum of `f` over the value
pools other than `x`. -/
theorem sumPools_eq_add_sumExcept (f : Pool → Nat) (x : Pool) :
    sumPools f = f x + sumExcept f x :=
  ListSum.sum_map_eq_add_sum_map_ite f Pool.all_nodup (Pool.mem_all x)

/-- The sum of `f x + g x` over all value pools is the sum of `f` plus the sum of `g`. -/
theorem sumPools_add (f g : Pool → Nat) :
    sumPools (fun x => f x + g x) = sumPools f + sumPools g :=
  ListSum.sum_map_add f g Pool.all

/-- The value of `f` at one value pool is at most the sum of `f` over all value pools. -/
theorem le_sumPools (f : Pool → Nat) (x : Pool) : f x ≤ sumPools f := by
  rw [sumPools_eq_add_sumExcept f x]
  omega

/-- If `f x ≤ g x` for every value pool `x`, then the sum of `f` over all value pools is at
most the sum of `g` over all value pools. -/
theorem sumPools_le_sumPools {f g : Pool → Nat} (h : ∀ x, f x ≤ g x) :
    sumPools f ≤ sumPools g :=
  ListSum.sum_map_le_sum_map h Pool.all

/-- If `f y = g y` for every value pool `y` other than `x`, then the sum of `f` over the
value pools other than `x` equals the sum of `g` over those value pools. -/
theorem sumExcept_congr {f g : Pool → Nat} {x : Pool} (h : ∀ y, y ≠ x → f y = g y) :
    sumExcept f x = sumExcept g x :=
  ListSum.sum_map_ite_congr h Pool.all

/-- If `f y = 0` for every value pool `y` other than `x`, then the sum of `f` over the value
pools other than `x` is 0. -/
theorem sumExcept_eq_zero {f : Pool → Nat} {x : Pool} (h : ∀ y, y ≠ x → f y = 0) :
    sumExcept f x = 0 :=
  ListSum.sum_map_ite_eq_zero h Pool.all

/-! ## Sums over the input classes -/

/-- The sum over all input classes. The argument `f` is a function from the input classes to the
natural numbers. The result is the sum of `f k` over every input class `k`. -/
def sumClasses (f : InputClass → Nat) : Nat :=
  (InputClass.all.map f).sum

/-- The sum over all input classes except one. The argument `f` is a function from the input
classes to the natural numbers, and `k` is the input class to leave out. The result is the sum of
`f j` over every input class `j` other than `k`. -/
def sumClassesExcept (f : InputClass → Nat) (k : InputClass) : Nat :=
  sumClasses (fun j => if j = k then 0 else f j)

/-- The sum of `f` over all input classes equals `f k` plus the sum of `f` over the input classes
other than `k`. -/
theorem sumClasses_eq_add_sumClassesExcept (f : InputClass → Nat) (k : InputClass) :
    sumClasses f = f k + sumClassesExcept f k :=
  ListSum.sum_map_eq_add_sum_map_ite f InputClass.all_nodup (InputClass.mem_all k)

/-- The value of `f` at one input class is at most the sum of `f` over all input classes. -/
theorem le_sumClasses (f : InputClass → Nat) (k : InputClass) : f k ≤ sumClasses f := by
  rw [sumClasses_eq_add_sumClassesExcept f k]
  omega

/-- If `f k ≤ g k` for every input class `k`, then the sum of `f` over all input classes is at
most the sum of `g` over all input classes. -/
theorem sumClasses_le_sumClasses {f g : InputClass → Nat} (h : ∀ k, f k ≤ g k) :
    sumClasses f ≤ sumClasses g :=
  ListSum.sum_map_le_sum_map h InputClass.all

/-- If `f j = g j` for every input class `j` other than `k`, then the sum of `f` over the input
classes other than `k` equals the sum of `g` over those input classes. -/
theorem sumClassesExcept_congr {f g : InputClass → Nat} {k : InputClass}
    (h : ∀ j, j ≠ k → f j = g j) : sumClassesExcept f k = sumClassesExcept g k :=
  ListSum.sum_map_ite_congr h InputClass.all

/-- If `f j = 0` for every input class `j` other than `k`, then the sum of `f` over the input
classes other than `k` is 0. -/
theorem sumClassesExcept_eq_zero {f : InputClass → Nat} {k : InputClass}
    (h : ∀ j, j ≠ k → f j = 0) : sumClassesExcept f k = 0 :=
  ListSum.sum_map_ite_eq_zero h InputClass.all

/-- If `g` equals `f` at every input class other than `k`, and `g k = f k + v`, then the sum of
`g` over all input classes is the sum of `f` over all input classes plus `v`. -/
theorem sumClasses_eq_add_of_eq_add {f g : InputClass → Nat} {k : InputClass} {v : Nat}
    (hk : g k = f k + v) (hother : ∀ j, j ≠ k → g j = f j) :
    sumClasses g = sumClasses f + v :=
  ListSum.sum_map_eq_add_of_eq_add InputClass.all_nodup (InputClass.mem_all k) hk hother

/-- The sum of `InputClass.ofPools f 0` over all input classes is the sum of `f` over all value
pools. -/
theorem sumClasses_ofPools (f : Pool → Nat) : sumClasses (InputClass.ofPools f 0) = sumPools f :=
  InputClass.sum_map_all_ofPools f

/-- The sum of `InputClass.ofPools f 0` over the input classes other than the notes of `x` is the
sum of `f` over the value pools other than `x`. -/
theorem sumClassesExcept_ofPools (f : Pool → Nat) (x : Pool) :
    sumClassesExcept (InputClass.ofPools f 0) (.notes x) = sumExcept f x := by
  have hc := sumClasses_eq_add_sumClassesExcept (InputClass.ofPools f 0) (.notes x)
  have hp := sumPools_eq_add_sumExcept f x
  rw [sumClasses_ofPools, InputClass.ofPools_notes] at hc
  omega

/-! ## Spend counts and input totals -/

/-- The spend counts of a set of inputs: for each input class, the number of inputs of the set in
that input class. For the notes of a value pool, the value is the number of notes of the set in
that value pool. -/
abbrev SpendCounts := InputClass → Nat

namespace SpendCounts

/-- The spend counts with one more spend in one input class. The argument `counts` is the spend
counts, and `k` is the input class. The result is `counts k + 1` at `k`, and `counts j` at every
other input class `j`. -/
def addOne (counts : SpendCounts) (k : InputClass) : SpendCounts :=
  fun j => if j = k then counts j + 1 else counts j

/-- `counts.addOne k` has `counts k + 1` spends in the input class `k`. -/
@[simp]
theorem addOne_self (counts : SpendCounts) (k : InputClass) :
    counts.addOne k k = counts k + 1 := by
  simp [addOne]

/-- `counts.addOne k` has `counts j` spends in every input class `j` other than `k`. -/
theorem addOne_of_ne {j k : InputClass} (h : j ≠ k) (counts : SpendCounts) :
    counts.addOne k j = counts j := by
  simp [addOne, h]

/-- Each spend count of `counts` is at most the spend count of `counts.addOne k` in the same
input class. -/
theorem le_addOne (counts : SpendCounts) (k j : InputClass) : counts j ≤ counts.addOne k j := by
  unfold addOne
  split <;> omega

/-- The spend counts with `n` spends in the input class `k` and no other spend. The result is `n`
at `k`, and 0 at every other input class. -/
def single (k : InputClass) (n : Nat) : SpendCounts :=
  fun j => if j = k then n else 0

/-- `single k n` has `n` spends in the input class `k`. -/
theorem single_self (k : InputClass) (n : Nat) : single k n k = n :=
  ite_eq_left rfl

/-- `single k n` has no spend in any input class `j` other than `k`. -/
theorem single_of_ne {j k : InputClass} (h : j ≠ k) (n : Nat) : single k n j = 0 :=
  ite_eq_right h

end SpendCounts

/-- The input totals of a set of inputs: for each input class, the total value in zatoshis of the
inputs of the set in that input class. For the notes of a value pool, the value is the total value
of the notes of the set in that value pool. -/
abbrev InputTotals := InputClass → Nat

/-! ## Note counts -/

/-- Note counts: for each value pool, a number of notes. In its search, the wallet uses note counts
for the number of notes that it takes from the list of each value pool. -/
abbrev NoteCounts := Pool → Nat

namespace NoteCounts

/-- More notes in one value pool. Let `i ≤ j`. Then each count of `n` with `n x + i` notes in `x`
is at most the count of `n` with `n x + j` notes in `x`, in the same value pool. -/
theorem update_add_le_update_add (n : NoteCounts) (x : Pool) {i j : Nat} (h : i ≤ j) (y : Pool) :
    Pool.update n x (n x + i) y ≤ Pool.update n x (n x + j) y := by
  by_cases hy : y = x
  · rw [hy, Pool.update_self, Pool.update_self]
    omega
  · rw [Pool.update_of_ne hy, Pool.update_of_ne hy]
    exact Nat.le_refl _

/-- The note counts `n` with the value at `y` replaced by 0 and then by `n y` are `n`. -/
theorem update_update_zero_self (n : NoteCounts) (y : Pool) :
    Pool.update (Pool.update n y 0) y (n y) = n := by
  funext z
  by_cases hz : z = y
  · rw [hz, Pool.update_self]
  · rw [Pool.update_of_ne hz, Pool.update_of_ne hz]

end NoteCounts

/-- If the sum of `f` over all input classes is at most `MAX_MONEY`, then the value of `f` at each
input class `k` is at most `MAX_MONEY`. For `f` equal to the input totals, the conclusion is a bound
on each input total. -/
theorem le_maxMoney_of_sumClasses_le {f : InputClass → Nat} (hmax : sumClasses f ≤ MAX_MONEY)
    (k : InputClass) : f k ≤ MAX_MONEY :=
  Nat.le_trans (le_sumClasses f k) hmax

end InputSelection
