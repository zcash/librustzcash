import InputSelection.Payouts

/-!
# Candidates

This module defines candidates (`Candidate`), candidates of notes (`Candidate.NotesOnly`), the
comparison of two candidates with the same spend counts (`Candidate.TotalsLe`) and a candidate with
one more note (`Candidate.AddsNote`).

A candidate is a set of inputs of a transaction: notes and transparent outputs. The model
represents a candidate by its spend counts and its input totals, with one value for each input
class. A candidate of notes has no input in an input class without a value pool
(`Candidate.NotesOnly`). A value pool is a source value pool of a candidate when the
spend count of the candidate in the notes of that value pool is positive.
-/

namespace InputSelection

/-! ## Candidates -/

/-- A candidate: a set of inputs of a transaction, notes and transparent outputs. The model
represents the set of inputs by its spend counts and its input totals. -/
structure Candidate where
  /-- For each input class, the number of inputs of the candidate in that input class: for the
  notes of a value pool, the number of notes of the candidate in that value pool. -/
  counts : SpendCounts
  /-- For each input class, the total value in zatoshis of the inputs of the candidate in that
  input class: for the notes of a value pool, the total value of the notes of the candidate in
  that value pool. -/
  totals : InputTotals

namespace Candidate

/-- The source value pools of a candidate. The argument `c` is the candidate. A value pool
`x` is in the result when `0 < c.counts (.notes x)`: the candidate holds at least one note of
the value pool `x`. -/
def sources (c : Candidate) : PoolSet :=
  fun x => decide (0 < c.counts (.notes x))

/-- The value pool `x` is a source value pool of `c` exactly when `0 < c.counts (.notes x)`. -/
@[simp]
theorem sources_eq_true_iff (c : Candidate) (x : Pool) :
    c.sources x = true ↔ 0 < c.counts (.notes x) := by
  simp [sources]

/-- The spend counts and the input totals of a candidate agree. The argument `c` is the
candidate. The proposition is that, for every input class `k`, `c.counts k = 0` holds
exactly when `c.totals k = 0` holds. The spend counts and the input totals of a set of
notes agree when every note of the set is worth more than 0. -/
def CountsAgree (c : Candidate) : Prop :=
  ∀ k, c.counts k = 0 ↔ c.totals k = 0

/-- The agreement of the spend counts and the input totals is decidable. -/
instance (c : Candidate) : Decidable c.CountsAgree :=
  inferInstanceAs (Decidable (∀ k, c.counts k = 0 ↔ c.totals k = 0))

/-- If the spend counts and the input totals of `c` agree, then `0 < c.totals k` holds
exactly when `0 < c.counts k` holds. -/
theorem CountsAgree.totals_pos_iff {c : Candidate} (h : c.CountsAgree) (k : InputClass) :
    0 < c.totals k ↔ 0 < c.counts k := by
  have hk := h k
  omega

/-- A candidate of notes: a candidate with no input in an input class without a value pool. The
argument `c` is the candidate. The proposition is that `c.counts k = 0` for every input class `k`
with `k.pool? = none`. -/
def NotesOnly (c : Candidate) : Prop :=
  ∀ k, k.pool? = none → c.counts k = 0

/-- `NotesOnly` is decidable. -/
instance (c : Candidate) : Decidable c.NotesOnly :=
  inferInstanceAs (Decidable (∀ k, k.pool? = none → c.counts k = 0))

/-- A candidate of notes whose spend counts and input totals agree has the input total 0 in every
input class without a value pool: if `c.NotesOnly` and `c.CountsAgree` hold and `k.pool? = none`,
then `c.totals k = 0`. -/
theorem NotesOnly.totals_eq_zero {c : Candidate} (h : c.NotesOnly) (hagree : c.CountsAgree)
    {k : InputClass} (hk : k.pool? = none) : c.totals k = 0 :=
  (hagree k).mp (h k hk)

/-- Two candidates of notes have the same spend count, 0, in every input class without a value pool:
if `c` and `c'` are candidates of notes and `k.pool? = none`, then `c'.counts k = c.counts k`. -/
theorem NotesOnly.counts_eq {c c' : Candidate} (h : c.NotesOnly) (h' : c'.NotesOnly)
    {k : InputClass} (hk : k.pool? = none) : c'.counts k = c.counts k := by
  rw [h' k hk, h k hk]

/-- Two candidates of notes whose spend counts and input totals agree have the same input total in
every input class without a value pool: if `c` and `c'` are candidates of notes, their spend counts
and input totals agree, and `k.pool? = none`, then `c'.totals k = c.totals k`. -/
theorem NotesOnly.totals_eq {c c' : Candidate} (h : c.NotesOnly) (hagree : c.CountsAgree)
    (h' : c'.NotesOnly) (hagree' : c'.CountsAgree) {k : InputClass} (hk : k.pool? = none) :
    c'.totals k = c.totals k := by
  rw [h'.totals_eq_zero hagree' hk, h.totals_eq_zero hagree hk]

/-- Two candidates with the same spend counts have the same source value pools: if
`c.counts = c'.counts`, then `c.sources = c'.sources`. -/
theorem sources_eq_of_counts_eq {c c' : Candidate} (h : c.counts = c'.counts) :
    c.sources = c'.sources := by
  unfold sources
  rw [h]

/-- With one more spend in an input class with a positive spend count, the source value pools
stay the same. Let `0 < c.counts k`, and let `c'.counts = c.counts.addOne k`. Then
`c'.sources = c.sources`. -/
theorem sources_eq_of_counts_eq_addOne {c c' : Candidate} {k : InputClass}
    (hpos : 0 < c.counts k) (hcounts : c'.counts = c.counts.addOne k) :
    c'.sources = c.sources := by
  funext y
  rw [Bool.eq_iff_iff, sources_eq_true_iff, sources_eq_true_iff, hcounts]
  by_cases hy : InputClass.notes y = k
  · rw [hy, SpendCounts.addOne_self]
    exact ⟨fun _ => hpos, fun _ => Nat.succ_pos _⟩
  · rw [SpendCounts.addOne_of_ne hy]

/-- The comparison of two candidates with the same spend counts. The arguments `c` and `c'`
are the candidates. The proposition holds when two conditions hold: `c` and `c'` have the
same spend counts, and each input total of `c'` is at least the input total of `c` in the
same input class. -/
structure TotalsLe (c c' : Candidate) : Prop where
  /-- The two candidates have the same spend counts. -/
  counts_eq : c.counts = c'.counts
  /-- Each input total of `c'` is at least the input total of `c` in the same input class. -/
  totals_le : ∀ k, c.totals k ≤ c'.totals k

/-- Every candidate `c` satisfies `c.TotalsLe c`. -/
theorem TotalsLe.refl (c : Candidate) : c.TotalsLe c :=
  ⟨rfl, fun _ => Nat.le_refl _⟩

/-- If `c.TotalsLe c'` and `c'.TotalsLe c''`, then `c.TotalsLe c''`. -/
theorem TotalsLe.trans {c c' c'' : Candidate} (h : c.TotalsLe c') (h' : c'.TotalsLe c'') :
    c.TotalsLe c'' :=
  ⟨h.counts_eq.trans h'.counts_eq, fun k => Nat.le_trans (h.totals_le k) (h'.totals_le k)⟩

/-- If `c.TotalsLe c'`, then `c` and `c'` have the same source value pools. -/
theorem TotalsLe.sources_eq {c c' : Candidate} (h : c.TotalsLe c') : c.sources = c'.sources :=
  sources_eq_of_counts_eq h.counts_eq

/-- One more input. The arguments `c` and `c'` are the candidates, `k` is an input class, and
`v` is a value in zatoshis. The proposition holds when `c'` is `c` with one more input worth
`v` in `k`, which means three conditions. The spend counts of `c'` are those of `c` with
one more spend in `k`: `c.counts.addOne k`. The input total of `c'` in `k` is the input
total of `c` in `k` plus `v`. In every other input class, the input total of `c'` is the
input total of `c`. For the notes of a value pool, the input is a note of that value pool. -/
structure AddsNote (c c' : Candidate) (k : InputClass) (v : Nat) : Prop where
  /-- The spend counts of `c'` are those of `c` with one more spend in `k`. -/
  counts_eq : c'.counts = c.counts.addOne k
  /-- The input total of `c'` in `k` is the input total of `c` in `k` plus `v`. -/
  total_self : c'.totals k = c.totals k + v
  /-- In every input class other than `k`, the input total of `c'` is that of `c`. -/
  total_of_ne : ∀ j, j ≠ k → c'.totals j = c.totals j

/-- If `c.AddsNote c' k v`, then each input total of `c'` is at least the input total of
`c` in the same input class. -/
theorem AddsNote.totals_le {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) : ∀ j, c.totals j ≤ c'.totals j := by
  intro j
  by_cases hj : j = k
  · rw [hj, h.total_self]
    exact Nat.le_add_right _ _
  · rw [h.total_of_ne j hj]
    exact Nat.le_refl _

/-- If `c.AddsNote c' k v`, then the sum of the input totals of `c'` is the sum of the
input totals of `c` plus `v`. -/
theorem AddsNote.sumClasses_totals {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) : sumClasses c'.totals = sumClasses c.totals + v :=
  sumClasses_eq_add_of_eq_add h.total_self h.total_of_ne

/-- The change with one more input and the same fee. Let `c'` be `c` with one more input worth
`d` in the input class `k`. Let the input totals of `c` sum to `po.total + fee + change`, and
those of `c'` to `po.total + fee + change'`. Then `change' = change + d`. -/
theorem change_eq_of_addsNote {po : Payouts} {c c' : Candidate} {k : InputClass}
    {d fee change change' : Nat} (hadd : c.AddsNote c' k d)
    (hbal : sumClasses c.totals = po.total + fee + change)
    (hbal' : sumClasses c'.totals = po.total + fee + change') : change' = change + d := by
  have hsum := hadd.sumClasses_totals
  omega

/-- If `c.AddsNote c' k v` and `0 < c.counts k`, then `c'` and `c` have the same source value
pools. -/
theorem AddsNote.sources_eq {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) (hpos : 0 < c.counts k) : c'.sources = c.sources :=
  sources_eq_of_counts_eq_addOne hpos h.counts_eq

/-- Let `c.AddsNote c' k v` hold, let the spend counts and the input totals of `c` agree,
and let the input total of `c'` in `k` be positive. Then the spend counts and the input
totals of `c'` agree. -/
theorem AddsNote.countsAgree_of_totals_pos {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) (hagree : c.CountsAgree) (hpos : 0 < c'.totals k) :
    c'.CountsAgree := by
  intro j
  rw [h.counts_eq]
  by_cases hj : j = k
  · rw [hj, SpendCounts.addOne_self]
    constructor
    · intro hzero
      omega
    · intro hzero
      omega
  · rw [SpendCounts.addOne_of_ne hj, h.total_of_ne j hj]
    exact hagree j

/-- Let `c.AddsNote c' k v` hold, let the spend counts and the input totals of `c` agree,
and let `0 < c.counts k`. Then the spend counts and the input totals of `c'` agree, for every
value `v`. -/
theorem AddsNote.countsAgree_of_counts_pos {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) (hagree : c.CountsAgree) (hpos : 0 < c.counts k) :
    c'.CountsAgree := by
  have htpos := (hagree.totals_pos_iff k).mpr hpos
  apply h.countsAgree_of_totals_pos hagree
  rw [h.total_self]
  omega

/-- Let `c.AddsNote c' k v` hold, let the spend counts and the input totals of `c` agree,
and let the input be worth more than 0 (`0 < v`). Then the spend counts and the input
totals of `c'` agree. -/
theorem AddsNote.countsAgree_of_value_pos {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) (hagree : c.CountsAgree) (hv : 0 < v) : c'.CountsAgree := by
  apply h.countsAgree_of_totals_pos hagree
  rw [h.total_self]
  omega

end Candidate

end InputSelection
