import InputSelection.SameSources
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

/-- If `f y ≤ g y` for every value pool `y` other than `x`, then the sum of `f` over the value pools
other than `x` is at most the sum of `g` over them. -/
theorem sumExcept_le_sumExcept {f g : Pool → Nat} {x : Pool} (h : ∀ y, y ≠ x → f y ≤ g y) :
    sumExcept f x ≤ sumExcept g x :=
  sumPools_le_sumPools fun y => by
    by_cases hy : y = x
    · rw [ite_eq_left hy, ite_eq_left hy]
      exact Nat.le_refl 0
    · rw [ite_eq_right hy, ite_eq_right hy]
      exact h y hy

/-- If `f y = g y` for every value pool `y` other than `x`, then the sum of `f` over the
value pools other than `x` equals the sum of `g` over those value pools. -/
theorem sumExcept_congr {f g : Pool → Nat} {x : Pool} (h : ∀ y, y ≠ x → f y = g y) :
    sumExcept f x = sumExcept g x :=
  ListSum.sum_map_ite_congr h Pool.all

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

/-- If `f j = 0` for every input class `j` other than `k`, then the sum of `f` over the input
classes other than `k` is 0. -/
theorem sumClassesExcept_eq_zero {f : InputClass → Nat} {k : InputClass}
    (h : ∀ j, j ≠ k → f j = 0) : sumClassesExcept f k = 0 :=
  ListSum.sum_map_ite_eq_zero h InputClass.all

/-- The sum of `f` over the input classes other than `k` is 0 exactly when `f j = 0` for every input
class `j` other than `k`. -/
theorem sumClassesExcept_eq_zero_iff (f : InputClass → Nat) (k : InputClass) :
    sumClassesExcept f k = 0 ↔ ∀ j, j ≠ k → f j = 0 := by
  refine ⟨fun h j hj => ?_, sumClassesExcept_eq_zero⟩
  have hle := le_sumClasses (fun j => if j = k then 0 else f j) j
  rw [ite_eq_right hj] at hle
  exact Nat.eq_zero_of_le_zero (Nat.le_trans hle (Nat.le_of_eq h))

/-- If `g j = 0` for every input class `j` with `f j = 0`, and the sum of `f` over the input classes
other than `k` is 0, then so is the sum of `g` over them. -/
theorem sumClassesExcept_eq_zero_of_imp {f g : InputClass → Nat} {k : InputClass}
    (h : ∀ j, f j = 0 → g j = 0) (hf : sumClassesExcept f k = 0) : sumClassesExcept g k = 0 :=
  sumClassesExcept_eq_zero fun j hj => h j ((sumClassesExcept_eq_zero_iff f k).mp hf j hj)

/-- If `f j = g j` for every input class `j` other than `k`, then the sums of `f` and of `g` over
the input classes other than `k` are equal. -/
theorem sumClassesExcept_congr {f g : InputClass → Nat} {k : InputClass}
    (h : ∀ j, j ≠ k → f j = g j) : sumClassesExcept f k = sumClassesExcept g k :=
  ListSum.sum_map_ite_congr h InputClass.all

/-- If `f j ≤ g j` for every input class `j`, then the sum of `f` over the input classes other than
`k` is at most the sum of `g` over them. -/
theorem sumClassesExcept_le_sumClassesExcept {f g : InputClass → Nat} (h : ∀ j, f j ≤ g j)
    (k : InputClass) : sumClassesExcept f k ≤ sumClassesExcept g k :=
  sumClasses_le_sumClasses fun j => by
    by_cases hj : j = k
    · rw [ite_eq_left hj, ite_eq_left hj]
      exact Nat.le_refl 0
    · rw [ite_eq_right hj, ite_eq_right hj]
      exact h j

/-- For two functions with the same sources, the sum over the input classes other than `k` is
positive for both functions or for neither. For spend counts, the two sets of inputs both have an
input from outside the input class `k`, or both have none. -/
theorem SameSources.sumClassesExcept_pos_iff {f g : InputClass → Nat} (h : SameSources f g)
    (k : InputClass) : 0 < sumClassesExcept f k ↔ 0 < sumClassesExcept g k := by
  have hzero : ∀ j, f j = 0 ↔ g j = 0 := fun j => by
    have := h j
    omega
  rw [Nat.pos_iff_ne_zero, Nat.pos_iff_ne_zero, ne_eq, ne_eq, sumClassesExcept_eq_zero_iff,
    sumClassesExcept_eq_zero_iff]
  exact not_congr (forall_congr' fun j => imp_congr_right fun _ => hzero j)

/-- If `g` equals `f` at every input class other than `k`, and `g k = f k + v`, then the sum of
`g` over all input classes is the sum of `f` over all input classes plus `v`. -/
theorem sumClasses_eq_add_of_eq_add {f g : InputClass → Nat} {k : InputClass} {v : Nat}
    (hk : g k = f k + v) (hother : ∀ j, j ≠ k → g j = f j) :
    sumClasses g = sumClasses f + v :=
  ListSum.sum_map_eq_add_of_eq_add InputClass.all_nodup (InputClass.mem_all k) hk hother

/-! ## Spend counts and input totals -/

/-- The spend counts of a set of inputs: for each input class, the number of inputs of the set in
that input class. For the notes of a value pool, the value is the number of notes of the set in
that value pool. -/
abbrev SpendCounts := InputClass → Nat

namespace SpendCounts

/-- The spend counts with more spends in one input class. The argument `counts` is the spend counts,
`k` is the input class, and `n` is the number of further spends. The result is `counts k + n` at
`k`, and `counts j` at every other input class `j`. -/
def addMany (counts : SpendCounts) (k : InputClass) (n : Nat) : SpendCounts :=
  Fun.update counts k (counts k + n)

/-- `counts.addMany k n` has `counts k + n` spends in the input class `k`. -/
theorem addMany_self (counts : SpendCounts) (k : InputClass) (n : Nat) :
    counts.addMany k n k = counts k + n :=
  Fun.update_self ..

/-- `counts.addMany k n` has `counts j` spends in every input class `j` other than `k`. -/
theorem addMany_of_ne {j k : InputClass} (h : j ≠ k) (counts : SpendCounts) (n : Nat) :
    counts.addMany k n j = counts j :=
  Fun.update_of_ne h ..

/-- With no further spend, the spend counts stay the same: `counts.addMany k 0 = counts`. -/
theorem addMany_zero (counts : SpendCounts) (k : InputClass) : counts.addMany k 0 = counts :=
  Fun.update_eq_self counts k

/-- With more further spends in an input class, no spend count is smaller: if `i ≤ n`, then each
spend count of `counts.addMany k i` is at most the spend count of `counts.addMany k n` in the same
input class. -/
theorem addMany_le_addMany (counts : SpendCounts) (k : InputClass) {i n : Nat} (h : i ≤ n)
    (j : InputClass) : counts.addMany k i j ≤ counts.addMany k n j := by
  unfold addMany Fun.update
  split <;> omega

/-- The spend counts with one more spend in one input class. The argument `counts` is the spend
counts, and `k` is the input class. The result is `counts.addMany k 1`: `counts k + 1` at `k`, and
`counts j` at every other input class `j`. -/
def addOne (counts : SpendCounts) (k : InputClass) : SpendCounts :=
  counts.addMany k 1

/-- `counts.addOne k` has `counts k + 1` spends in the input class `k`. -/
@[simp]
theorem addOne_self (counts : SpendCounts) (k : InputClass) :
    counts.addOne k k = counts k + 1 :=
  counts.addMany_self k 1

/-- `counts.addOne k` has `counts j` spends in every input class `j` other than `k`. -/
theorem addOne_of_ne {j k : InputClass} (h : j ≠ k) (counts : SpendCounts) :
    counts.addOne k j = counts j :=
  addMany_of_ne h counts 1

/-- Each spend count of `counts` is at most the spend count of `counts.addOne k` in the same
input class. -/
theorem le_addOne (counts : SpendCounts) (k j : InputClass) : counts j ≤ counts.addOne k j := by
  have h := counts.addMany_le_addMany k (Nat.zero_le 1) j
  rw [addMany_zero] at h
  exact h

/-- With one more spend in the input class `k`, the sum of the spend counts over the input classes
other than `k` stays the same. -/
theorem sumClassesExcept_addOne_self (counts : SpendCounts) (k : InputClass) :
    sumClassesExcept (counts.addOne k) k = sumClassesExcept counts k :=
  sumClassesExcept_congr fun _ hj => addOne_of_ne hj counts

/-- With more further spends in the input class `k`, the source classes stay the same, when `k` is a
source class with the lower number of further spends. Let `0 < counts k + i`, and let `i ≤ n`. Then
`counts.addMany k i` is at most `counts.addMany k n`, with the same source classes. -/
theorem leSameSources_addMany {counts : SpendCounts} {k : InputClass} {i n : Nat}
    (hpos : 0 < counts k + i) (h : i ≤ n) :
    LeSameSources (counts.addMany k i) (counts.addMany k n) :=
  .update hpos (Nat.add_le_add_left h _) counts k

/-- With one more spend in a source class, the source classes stay the same: if `0 < counts k`, then
`counts` is at most `counts.addOne k`, with the same source classes. -/
theorem leSameSources_addOne {counts : SpendCounts} {k : InputClass} (hpos : 0 < counts k) :
    LeSameSources counts (counts.addOne k) := by
  have h := leSameSources_addMany hpos (Nat.zero_le 1)
  rw [addMany_zero] at h
  exact h

/-- `SameSources` is decidable for spend counts. -/
instance (counts counts' : SpendCounts) : Decidable (SameSources counts counts') :=
  inferInstanceAs (Decidable (∀ k, 0 < counts k ↔ 0 < counts' k))

/-- `LeSameSources` is decidable for spend counts. -/
instance (counts counts' : SpendCounts) : Decidable (LeSameSources counts counts') :=
  decidable_of_iff ((∀ k, counts k ≤ counts' k) ∧ SameSources counts counts')
    ⟨fun h => ⟨h.1, h.2⟩, fun h => ⟨h.le, h.sameSources⟩⟩

/-- More notes of the same source value pools, with the same transparent inputs. Let
`LeSameSources f f'` hold for the counts `f` and `f'` on the value pools. Then it holds for the
spend counts of `f` and of `f'` with the counts `g` on the transparent input classes. -/
theorem leSameSources_ofParts {f f' : Pool → Nat} (h : LeSameSources f f')
    (g : TransparentClass → Nat) :
    LeSameSources (InputClass.ofParts f g) (InputClass.ofParts f' g) :=
  .of_le (InputClass.ofParts_le_ofParts h.le g)
    (InputClass.of_notes_of_transparent (fun x => (h.sameSources x).mpr) fun _ => id)

/-- One more spend, against greater spend counts. Let `counts` be at most `counts'` in every input
class, and less in the input class `k`. Then `counts.addOne k` is at most `counts'` in every input
class. -/
theorem addOne_le_of_lt {counts counts' : SpendCounts} {k : InputClass}
    (hle : ∀ j, counts j ≤ counts' j) (hk : counts k < counts' k) (j : InputClass) :
    counts.addOne k j ≤ counts' j := by
  by_cases hj : j = k
  · rw [hj, addOne_self]
    exact hk
  · rw [addOne_of_ne hj]
    exact hle j

/-- Spend counts that are at most others in every input class are the same, or less in some input
class. -/
theorem eq_or_exists_lt_of_le {counts counts' : SpendCounts} (hle : ∀ k, counts k ≤ counts' k) :
    counts = counts' ∨ ∃ k, counts k < counts' k := by
  by_cases hex : ∃ k, counts k < counts' k
  · exact Or.inr hex
  · exact Or.inl (funext fun k => Nat.le_antisymm (hle k) (Nat.le_of_not_lt fun h => hex ⟨k, h⟩))

/-- The spend counts with `n` spends in the input class `k` and no other spend. The result is `n`
at `k`, and 0 at every other input class. -/
def single (k : InputClass) (n : Nat) : SpendCounts :=
  Fun.update (fun _ => 0) k n

/-- `single k n` has `n` spends in the input class `k`. -/
theorem single_self (k : InputClass) (n : Nat) : single k n k = n :=
  Fun.update_self ..

/-- `single k n` has no spend in any input class `j` other than `k`. -/
theorem single_of_ne {j k : InputClass} (h : j ≠ k) (n : Nat) : single k n j = 0 :=
  Fun.update_of_ne h ..

end SpendCounts

/-- The input totals of a set of inputs: for each input class, the total value in zatoshis of the
inputs of the set in that input class. For the notes of a value pool, the value is the total value
of the notes of the set in that value pool. -/
abbrev InputTotals := InputClass → Nat

/-! ## Note counts -/

/-- Note counts: for each value pool, a number of notes. In its search, the wallet uses note counts
for the number of notes that it takes from the list of each value pool. -/
abbrev NoteCounts := Pool → Nat

/-- If the sum of `f` over all input classes is at most `MAX_MONEY`, then the value of `f` at each
input class `k` is at most `MAX_MONEY`. For `f` equal to the input totals, the conclusion is a bound
on each input total. -/
theorem le_maxMoney_of_sumClasses_le {f : InputClass → Nat} (hmax : sumClasses f ≤ MAX_MONEY)
    (k : InputClass) : f k ≤ MAX_MONEY :=
  Nat.le_trans (le_sumClasses f k) hmax

end InputSelection
