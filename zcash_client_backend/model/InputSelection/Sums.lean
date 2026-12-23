import InputSelection.Basic
import InputSelection.ListSum
import InputSelection.Amounts

/-!
# Sums over the value pools, spend counts, input totals and note counts

This module defines the sums over the value pools, spend counts, input totals and note counts, and
holds the bound on each value of a function whose sum over the value pools is at most `MAX_MONEY`.
-/

namespace InputSelection

/-! ## Sums over the value pools -/

/-- The sum over all value pools. The argument `f` gives a natural number for each value
pool. The result is the sum of `f p` over every value pool `p`. -/
def sumPools (f : Pool → Nat) : Nat :=
  (Pool.all.map f).sum

/-- The sum over all value pools except one. The argument `f` gives a natural number for
each value pool, and `x` is the value pool to leave out. The result is the sum of `f p`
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

/-- If `g` equals `f` at every value pool other than `x`, and `g x = f x + v`, then the sum
of `g` over all value pools is the sum of `f` over all value pools plus `v`. -/
theorem sumPools_eq_add_of_eq_add {f g : Pool → Nat} {x : Pool} {v : Nat}
    (hx : g x = f x + v) (hother : ∀ y, y ≠ x → g y = f y) :
    sumPools g = sumPools f + v := by
  rw [sumPools_eq_add_sumExcept g x, sumPools_eq_add_sumExcept f x, sumExcept_congr hother, hx]
  omega

/-! ## Spend counts and input totals -/

/-- The spend counts of a set of notes: for each value pool, the number of notes of the
set in that value pool. -/
abbrev SpendCounts := Pool → Nat

namespace SpendCounts

/-- The spend counts with one more spend in one value pool. The argument `counts` is the
spend counts, and `x` is the value pool. The result is `counts x + 1` at `x`, and
`counts y` at every other value pool `y`. -/
def addOne (counts : SpendCounts) (x : Pool) : SpendCounts :=
  fun y => if y = x then counts y + 1 else counts y

/-- `counts.addOne x` has `counts x + 1` spends in the value pool `x`. -/
@[simp]
theorem addOne_self (counts : SpendCounts) (x : Pool) : counts.addOne x x = counts x + 1 := by
  simp [addOne]

/-- `counts.addOne x` has `counts y` spends in every value pool `y` other than `x`. -/
theorem addOne_of_ne {y x : Pool} (h : y ≠ x) (counts : SpendCounts) :
    counts.addOne x y = counts y := by
  simp [addOne, h]

/-- Each spend count of `counts` is at most the spend count of `counts.addOne x` in the
same value pool. -/
theorem le_addOne (counts : SpendCounts) (x y : Pool) : counts y ≤ counts.addOne x y := by
  unfold addOne
  split <;> omega

end SpendCounts

/-- The input totals of a set of notes: for each value pool, the total value in zatoshis
of the notes of the set in that value pool. -/
abbrev InputTotals := Pool → Nat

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

/-- If the sum of `f` over all value pools is at most `MAX_MONEY`, then the value of `f`
at each value pool `x` is at most `MAX_MONEY`. For `f` equal to the input totals, the
conclusion is a bound on each input total. -/
theorem le_maxMoney_of_sumPools_le {f : Pool → Nat} (hmax : sumPools f ≤ MAX_MONEY)
    (x : Pool) : f x ≤ MAX_MONEY :=
  Nat.le_trans (le_sumPools f x) hmax

end InputSelection
