import InputSelection.Selection
import InputSelection.LowerBoundFacts

/-!
# The most valuable notes, and their dominance

A list of notes is ordered most valuable first when each note of the list is worth at least
every note after it (`MostValuableFirst`). An arrangement of the eligible notes ordered most
valuable first holds, for each value pool, a permutation of the eligible notes of that
value pool that is ordered most valuable first (`MostValuableArrangement`). Notes of equal
value can be in either order in such a list, so several such arrangements can exist. The
most valuable notes for note counts `n` are, in each value pool `x`, the first `n x` notes
of such an arrangement (`MostValuableArrangement.mostValuable`). Storage lists the notes of one
lock class of equal value in the order of their positions (`EligibleNotes.byValue`).

The module holds these theorems:

* the spend count of the most valuable notes for `n` in a value pool `x` is the lesser of
  `n x` and the number of eligible notes of `x` (`MostValuableArrangement.counts_mostValuable`);
  the most valuable notes for `n` are a selection with the note counts `n` when `n` does
  not exceed the number of eligible notes in any value pool
  (`MostValuableArrangement.counts_mostValuable_candidate`), and a selection with the note
  counts `n` exists exactly then (`EligibleNotes.exists_selection_counts_iff`);
* in a list ordered most valuable first, the first `k` notes have the greatest total value
  among all sets of `k` distinct notes of the list
  (`MostValuableFirst.valueSum_le_valueSum_take`);
* the candidate of the most valuable notes has the spend counts of the candidate of a
  selection, and input totals at least as great
  (`MostValuableArrangement.totalsLe_mostValuable`);
* all arrangements ordered most valuable first have the same candidate of the most
  valuable notes (`MostValuableArrangement.candidate_mostValuable_eq`);
* the dominance of the most valuable notes (`MostValuableArrangement.dominance`), and its
  consequences for a search (`MostValuableArrangement.sufficient_and_withinLimits_of_exists`,
  `MostValuableArrangement.exists_sufficient_iff`);
* the all-notes candidate is the candidate of the most valuable notes for its own note
  counts (`MostValuableArrangement.candidate_mostValuable_allNotes`).

The dominance of the most valuable notes: let the total value of the eligible notes and of the
transparent outputs that every candidate of the attempt spends be at most `MAX_MONEY`. Let the
candidate of a selection be sufficient in a change mode that is a lower-bound mode for that
candidate. Then the candidate of the most valuable notes with the same spend counts is sufficient in
that change mode, and its layout is within the limits exactly when the layout of the candidate of
the selection is within the limits.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Most valuable first -/

/-- A list of notes ordered most valuable first. The argument `notes` is the list. The
proposition is that each note of the list is worth at least every note after it:
`notes.Pairwise (fun a b => b.value ≤ a.value)`. -/
def MostValuableFirst (notes : List Note) : Prop :=
  notes.Pairwise fun a b => b.value ≤ a.value

/-- `MostValuableFirst` is decidable. -/
instance (notes : List Note) : Decidable (MostValuableFirst notes) :=
  inferInstanceAs (Decidable (notes.Pairwise fun a b => b.value ≤ a.value))

namespace MostValuableFirst

/-- Maximality of the first notes. Let the list `arr` be ordered most valuable first. Let
`s` be a list of `k` distinct notes, each of them a note of `arr`. Then the values of the
notes of `s` sum to at most the values of the first `k` notes of `arr`. -/
theorem valueSum_le_valueSum_take {arr s : List Note} {k : Nat} (hord : MostValuableFirst arr)
    (hnodup : s.Nodup) (hmem : ∀ note ∈ s, note ∈ arr) (hlen : s.length = k) :
    Note.valueSum s ≤ Note.valueSum (arr.take k) := by
  rw [← hlen]
  exact ListSum.sum_map_le_sum_map_take (f := Note.value) hord hnodup hmem

/-- The value of distinct notes, at most as many as a cap. Let the list `arr` be ordered most
valuable first, and let `s` be distinct notes of `arr`, at most `cap` of them. Then `s` is worth at
most the first notes of `arr.take cap`, as many as `s` has. -/
theorem valueSum_le_valueSum_take_take {arr s : List Note} {cap : Nat}
    (hord : MostValuableFirst arr) (hnodup : s.Nodup) (hmem : ∀ note ∈ s, note ∈ arr)
    (hcap : s.length ≤ cap) :
    Note.valueSum s ≤ Note.valueSum ((arr.take cap).take s.length) := by
  rw [List.take_take, Nat.min_eq_left hcap]
  exact hord.valueSum_le_valueSum_take hnodup hmem rfl

/-- Two lists of notes that are permutations of each other and that are both ordered most
valuable first have the same values in the same order: `arr.map Note.value` equals
`arr'.map Note.value`. -/
theorem map_value_eq_of_perm {arr arr' : List Note} (hperm : arr.Perm arr')
    (hord : MostValuableFirst arr) (hord' : MostValuableFirst arr') :
    arr.map Note.value = arr'.map Note.value :=
  ListSum.map_eq_of_perm_of_pairwise (f := Note.value) hperm hord hord'

/-- Two lists of notes that are permutations of each other and that are both ordered most
valuable first have first notes of the same total value: for every count `k`, the first
`k` notes of `arr` and the first `k` notes of `arr'` have the same total value. -/
theorem valueSum_take_eq_of_perm {arr arr' : List Note} (hperm : arr.Perm arr')
    (hord : MostValuableFirst arr) (hord' : MostValuableFirst arr') (k : Nat) :
    Note.valueSum (arr.take k) = Note.valueSum (arr'.take k) := by
  unfold Note.valueSum
  rw [List.map_take, List.map_take, map_value_eq_of_perm hperm hord hord']

end MostValuableFirst

/-! ## Arrangements ordered most valuable first -/

/-- An arrangement of the eligible notes ordered most valuable first. The argument `e` is
the eligible notes. The structure holds, for each value pool, a list of the eligible notes
of that value pool: a permutation of the list of `e`. Each of these lists is ordered most
valuable first. A list can hold notes of equal value in either order. -/
structure MostValuableArrangement {floor : Nat} (e : EligibleNotes floor) where
  /-- For each value pool, the eligible notes of that value pool in the arrangement. -/
  notes : Pool → List Note
  /-- The list of each value pool is a permutation of the eligible notes of that value
  pool. -/
  perm : ∀ x, (notes x).Perm (e.notes x)
  /-- The list of each value pool is ordered most valuable first. -/
  mostValuableFirst : ∀ x, MostValuableFirst (notes x)

namespace MostValuableArrangement

variable {floor : Nat} {e : EligibleNotes floor}

/-- The number of notes of each value pool in an arrangement is the number of eligible
notes of that value pool. -/
theorem length_notes (a : MostValuableArrangement e) (x : Pool) :
    (a.notes x).length = (e.notes x).length :=
  (a.perm x).length_eq

/-- The most valuable notes for note counts. The argument `a` is an arrangement of the
eligible notes ordered most valuable first, and `n` is the note counts. The selection holds,
in each value pool `x`, the first `n x` notes of `a.notes x`, or all of them when the value
pool has fewer than `n x` eligible notes. -/
def mostValuable (a : MostValuableArrangement e) (n : NoteCounts) : Selection e :=
  { notes := fun x => (a.notes x).take (n x)
    distinctPositions := fun x =>
      Note.DistinctPositions.sublist (List.take_sublist (n x) (a.notes x))
        (Note.DistinctPositions.perm (a.perm x).symm (e.distinctPositions x))
    mem_eligible := fun x _ h => (a.perm x).mem_iff.mp (List.mem_of_mem_take h) }

/-- The most valuable notes for `n` in the value pool `x` are the first `n x` notes of
`a.notes x`. -/
theorem mostValuable_notes (a : MostValuableArrangement e) (n : NoteCounts) (x : Pool) :
    (a.mostValuable n).notes x = (a.notes x).take (n x) :=
  rfl

/-- The spend count of the candidate of the most valuable notes for `n` in the value pool
`x` is the lesser of `n x` and the number of eligible notes of `x`. -/
theorem counts_mostValuable (a : MostValuableArrangement e) (n : NoteCounts) (x : Pool) :
    (a.mostValuable n).candidate.counts (.notes x) = min (n x) (e.notes x).length := by
  show ((a.notes x).take (n x)).length = min (n x) (e.notes x).length
  rw [List.length_take, a.length_notes x]

/-- Existence of the most valuable notes. Let `n x` be at most the number of eligible notes of each
value pool `x`. Then the candidate of the most valuable notes for `n` has the spend counts
`InputClass.ofParts n (SpendableOutput.countIn e.outputs)`: the spend count `n x` in the notes of
each value pool `x`, and the number of the transparent outputs that every candidate of the attempt
spends in each transparent input class. -/
theorem counts_mostValuable_candidate (a : MostValuableArrangement e) {n : NoteCounts}
    (hn : ∀ x, n x ≤ (e.notes x).length) :
    (a.mostValuable n).candidate.counts =
      InputClass.ofParts n (SpendableOutput.countIn e.outputs) :=
  congrArg (fun f => InputClass.ofParts f _) (funext fun x =>
    (a.counts_mostValuable n x).trans (Nat.min_eq_left (hn x)))

/-- The most valuable notes exist for the note counts of every selection: the candidate of the
most valuable notes for those note counts has the spend counts of the candidate of the
selection. -/
theorem counts_mostValuable_candidate_counts (a : MostValuableArrangement e) (s : Selection e) :
    (a.mostValuable (NoteCounts.ofNotes s.notes)).candidate.counts = s.candidate.counts :=
  a.counts_mostValuable_candidate s.counts_le

/-- Maximality for a candidate. For every selection `s`, the candidate of the most valuable
notes with the note counts of `s` has the spend counts of the candidate of `s`, and
each of its input totals is at least the input total of the candidate of `s` in the same
value pool. -/
theorem totalsLe_mostValuable (a : MostValuableArrangement e) (s : Selection e) :
    s.candidate.TotalsLe (a.mostValuable (NoteCounts.ofNotes s.notes)).candidate :=
  { counts_eq := (a.counts_mostValuable_candidate_counts s).symm
    totals_le := InputClass.ofParts_le_ofParts (fun x =>
      MostValuableFirst.valueSum_le_valueSum_take (a.mostValuableFirst x)
        (s.distinctPositions x).nodup
        (fun note h => (a.perm x).mem_iff.mpr (s.mem_eligible x note h)) rfl) _ }

/-- Notes of equal value. Two arrangements of the eligible notes ordered most valuable first
have, for all note counts `n`, the same candidate of the most valuable notes for `n`:
the same spend counts and the same input totals. -/
theorem candidate_mostValuable_eq (a b : MostValuableArrangement e) (n : NoteCounts) :
    (a.mostValuable n).candidate = (b.mostValuable n).candidate := by
  have hperm : ∀ x, (a.notes x).Perm (b.notes x) := fun x => (a.perm x).trans (b.perm x).symm
  have hcounts : (a.mostValuable n).candidate.counts = (b.mostValuable n).candidate.counts := by
    show InputClass.ofParts (NoteCounts.ofNotes (a.mostValuable n).notes) _ =
      InputClass.ofParts (NoteCounts.ofNotes (b.mostValuable n).notes) _
    exact congrArg (fun f : NoteCounts => InputClass.ofParts f _) (funext fun x => by
      show ((a.notes x).take (n x)).length = ((b.notes x).take (n x)).length
      rw [List.length_take, List.length_take, (hperm x).length_eq])
  have htotals : (a.mostValuable n).candidate.totals = (b.mostValuable n).candidate.totals :=
    congrArg (fun f => InputClass.ofParts f _) (funext fun x =>
      MostValuableFirst.valueSum_take_eq_of_perm (hperm x) (a.mostValuableFirst x)
        (b.mostValuableFirst x) (n x))
  show Candidate.mk _ _ = Candidate.mk _ _
  rw [Candidate.mk.injEq]
  exact ⟨hcounts, htotals⟩

/-! ## The dominance of the most valuable notes -/

/-- The candidate of the most valuable notes is sufficient. Let the total value of the eligible
notes and of the transparent outputs that every candidate of the attempt spends be at most
`MAX_MONEY`. Let `s` be a selection whose candidate is sufficient in the change mode `m`, and let
`m` be a lower-bound mode for that candidate. Then the candidate of the most valuable notes with the
note counts of `s` is sufficient in `m`. -/
theorem sufficient_mostValuable {ctx : RuleContext} {m : ChangeMode} {s : Selection e}
    (hrange : e.totalValue ≤ MAX_MONEY) (hlb : LowerBoundMode ctx s.candidate m)
    (h : Sufficient ctx s.candidate m) (a : MostValuableArrangement e) :
    Sufficient ctx (a.mostValuable (NoteCounts.ofNotes s.notes)).candidate m :=
  sufficient_of_totals_le s.countsAgree_candidate hlb (a.totalsLe_mostValuable s)
    (Selection.countsAgree_candidate _)
    (fun _ hk => Selection.totals_eq_of_pool?_eq_none _ _ hk)
    (Selection.sumClasses_totals_le_maxMoney hrange _) h

/-- The candidate of the most valuable notes and the candidate of a selection with the same
spend counts are within the limits together. For every selection `s`, the layout of the
candidate of the most valuable notes with the note counts of `s` is within the limits
exactly when the layout of the candidate of `s` is within the limits. -/
theorem withinLimits_mostValuable_iff (a : MostValuableArrangement e) (s : Selection e)
    (limits : Limits) (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode) :
    limits.WithinLimits lctx
        (lctx.layout ctx m (a.mostValuable (NoteCounts.ofNotes s.notes)).candidate.counts) ↔
      limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts) :=
  Limits.withinLimits_layout_iff_of_counts_eq (a.totalsLe_mostValuable s).counts_eq limits lctx
    ctx m

/-- The dominance of the most valuable notes. Let the total value of the eligible notes and of the
transparent outputs that every candidate of the attempt spends be at most `MAX_MONEY`. Let `s` be a
selection whose candidate is sufficient in the change mode `m`, and let `m` be a lower-bound mode
for that candidate. Then two facts hold for the candidate of the most valuable notes with the note
counts of `s`. First, the candidate is sufficient in `m`. Second, for all limits and every layout
context, its layout is within the limits exactly when the layout of the candidate of `s` is within
the limits. -/
theorem dominance {ctx : RuleContext} {m : ChangeMode} {s : Selection e}
    (hrange : e.totalValue ≤ MAX_MONEY) (hlb : LowerBoundMode ctx s.candidate m)
    (h : Sufficient ctx s.candidate m) (a : MostValuableArrangement e) (limits : Limits)
    (lctx : LayoutContext) :
    Sufficient ctx (a.mostValuable (NoteCounts.ofNotes s.notes)).candidate m ∧
      (limits.WithinLimits lctx
          (lctx.layout ctx m (a.mostValuable (NoteCounts.ofNotes s.notes)).candidate.counts) ↔
        limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts)) :=
  ⟨sufficient_mostValuable hrange hlb h a, a.withinLimits_mostValuable_iff s limits lctx ctx m⟩

/-- The most valuable notes suffice for a search. Let the total value of the eligible notes and of
the transparent outputs that every candidate of the attempt spends be at most `MAX_MONEY`. Let `m`
be a lower-bound mode for the candidate of the most valuable notes for `n`. Let some selection with
the note counts `n` have a candidate that is sufficient in `m`, and let the layout for `n` be within
the limits. Then the candidate of the most valuable notes for `n` is sufficient in `m`, and the
layout for its spend counts is within the limits. In each transparent input class, the spend count
in this statement is the number of the transparent outputs that every candidate of the attempt
spends in the class. -/
theorem sufficient_and_withinLimits_of_exists {a : MostValuableArrangement e} {ctx : RuleContext}
    {m : ChangeMode} {n : NoteCounts} {limits : Limits} {lctx : LayoutContext}
    (hrange : e.totalValue ≤ MAX_MONEY) (hlb : LowerBoundMode ctx (a.mostValuable n).candidate m)
    (hex : ∃ s : Selection e, NoteCounts.ofNotes s.notes = n ∧ Sufficient ctx s.candidate m ∧
      limits.WithinLimits lctx (lctx.layout ctx m
        (InputClass.ofParts n (SpendableOutput.countIn e.outputs)))) :
    Sufficient ctx (a.mostValuable n).candidate m ∧
      limits.WithinLimits lctx (lctx.layout ctx m (a.mostValuable n).candidate.counts) := by
  obtain ⟨s, hcounts, hsuff, hwithin⟩ := hex
  have hmv : (a.mostValuable n).candidate.counts = s.candidate.counts := by
    rw [← hcounts]
    exact a.counts_mostValuable_candidate_counts s
  have hlb' : LowerBoundMode ctx s.candidate m :=
    (lowerBoundMode_iff_of_counts_eq hmv ctx m).mp hlb
  obtain ⟨hsuff', hiff⟩ := dominance hrange hlb' hsuff a limits lctx
  have hsc : s.candidate.counts = InputClass.ofParts n (SpendableOutput.countIn e.outputs) := by
    rw [← hcounts]
    rfl
  rw [hcounts] at hsuff' hiff
  rw [hsc] at hiff
  exact ⟨hsuff', hiff.mpr hwithin⟩

/-- The test of a search. Let the total value of the eligible notes and of the transparent outputs
that every candidate of the attempt spends be at most `MAX_MONEY`, and let `n x` be at most the
number of eligible notes of each value pool `x`. Let `m` be a lower-bound mode for the candidate of
the most valuable notes for `n`. Then some selection with the note counts `n` has a candidate that
is sufficient in `m` exactly when the candidate of the most valuable notes for `n` is sufficient in
`m`.

Without the bound on `n`, the converse direction is false: the most valuable notes for `n`
then hold fewer notes than `n` in some value pool, and their candidate can be sufficient
while no selection with the note counts `n` exists. -/
theorem exists_sufficient_iff {a : MostValuableArrangement e} {ctx : RuleContext}
    {m : ChangeMode} {n : NoteCounts} (hrange : e.totalValue ≤ MAX_MONEY)
    (hn : ∀ x, n x ≤ (e.notes x).length)
    (hlb : LowerBoundMode ctx (a.mostValuable n).candidate m) :
    (∃ s : Selection e, NoteCounts.ofNotes s.notes = n ∧ Sufficient ctx s.candidate m) ↔
      Sufficient ctx (a.mostValuable n).candidate m := by
  constructor
  · intro ⟨s, hcounts, hsuff⟩
    have hmv : (a.mostValuable n).candidate.counts = s.candidate.counts := by
      rw [← hcounts]
      exact a.counts_mostValuable_candidate_counts s
    have hlb' : LowerBoundMode ctx s.candidate m :=
      (lowerBoundMode_iff_of_counts_eq hmv ctx m).mp hlb
    have h := sufficient_mostValuable hrange hlb' hsuff a
    rw [hcounts] at h
    exact h
  · intro hsuff
    exact ⟨a.mostValuable n, funext fun x => (a.counts_mostValuable n x).trans
      (Nat.min_eq_left (hn x)), hsuff⟩

/-! ## The all-notes candidate -/

/-- The all-notes candidate is the candidate of the most valuable notes for its own note
counts. -/
theorem candidate_mostValuable_allNotes (a : MostValuableArrangement e) :
    (a.mostValuable (NoteCounts.ofNotes e.allNotes.notes)).candidate = e.allNotes.candidate :=
  Candidate.ofNotes_eq_of_perm (fun x => by
    show ((a.notes x).take ((e.notes x).length)).Perm (e.notes x)
    rw [← a.length_notes x, List.take_length]
    exact a.perm x) _

end MostValuableArrangement

/-! ## The arrangement in which storage lists the notes -/

namespace Note

/-- The order in which storage lists notes most valuable first. The arguments `a` and `b`
are notes of one value pool. The result is `true` when storage can list `a` before `b`: `a`
is worth more than `b`, or the two notes have the same value and the position of `a` is at
most the position of `b`. -/
def mostValuableBefore (a b : Note) : Bool :=
  decide (b.value < a.value) || (decide (b.value = a.value) && decide (a.position ≤ b.position))

/-- `mostValuableBefore` is transitive. -/
theorem mostValuableBefore_trans {a b c : Note} (hab : mostValuableBefore a b = true)
    (hbc : mostValuableBefore b c = true) : mostValuableBefore a c = true := by
  simp only [mostValuableBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hab hbc ⊢
  omega

/-- `mostValuableBefore` is total: for every two notes `a` and `b`, `mostValuableBefore a b` or
`mostValuableBefore b a` holds. -/
theorem mostValuableBefore_total (a b : Note) :
    (mostValuableBefore a b || mostValuableBefore b a) = true := by
  simp only [mostValuableBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
  omega

/-- If `mostValuableBefore a b` holds, then `b` is worth at most `a`. -/
theorem value_le_of_mostValuableBefore {a b : Note} (h : mostValuableBefore a b = true) :
    b.value ≤ a.value := by
  simp only [mostValuableBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
  omega

end Note

namespace EligibleNotes

variable {floor : Nat}

/-- The arrangement in which storage lists the eligible notes. The argument `e` is the
eligible notes. The list of each value pool holds the eligible notes of that value pool
sorted by `Note.mostValuableBefore`: by value from the most valuable, and notes of equal value
by position. -/
def byValue (e : EligibleNotes floor) : MostValuableArrangement e :=
  { notes := fun x => (e.notes x).mergeSort Note.mostValuableBefore
    perm := fun x => List.mergeSort_perm (e.notes x) Note.mostValuableBefore
    mostValuableFirst := fun x =>
      (List.pairwise_mergeSort (le := Note.mostValuableBefore)
        (fun _ _ _ => Note.mostValuableBefore_trans) Note.mostValuableBefore_total
        (e.notes x)).imp Note.value_le_of_mostValuableBefore }

/-- The list of `e.byValue` for the value pool `x` is the list of the eligible notes of `x`
sorted by `Note.mostValuableBefore`. -/
theorem byValue_notes (e : EligibleNotes floor) (x : Pool) :
    e.byValue.notes x = (e.notes x).mergeSort Note.mostValuableBefore :=
  rfl

/-- A selection with the note counts `n` exists exactly when `n x` is at most the number
of eligible notes of each value pool `x`. -/
theorem exists_selection_counts_iff (e : EligibleNotes floor) (n : NoteCounts) :
    (∃ s : Selection e, NoteCounts.ofNotes s.notes = n) ↔ ∀ x, n x ≤ (e.notes x).length := by
  constructor
  · intro ⟨s, hs⟩ x
    rw [← hs]
    exact s.counts_le x
  · intro hn
    exact ⟨e.byValue.mostValuable n, funext fun x => (e.byValue.counts_mostValuable n x).trans
      (Nat.min_eq_left (hn x))⟩

end EligibleNotes

end InputSelection
