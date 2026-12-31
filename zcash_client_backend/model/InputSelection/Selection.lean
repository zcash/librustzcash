import InputSelection.Notes

/-!
# Selections of eligible notes

This module defines a selection of eligible notes (`Selection`), the candidate of a selection
(`Selection.candidate`), and the selection of all eligible notes (`EligibleNotes.allNotes`).

A selection holds, for each value pool, a set of distinct eligible notes of that value pool. The
model represents the set by a list of eligible notes with distinct positions. Every set of distinct
eligible notes has such a list, in each order of its notes. The candidate of a selection has the
number of selected notes of each value pool as its spend count there, and their total value as its
input total there. In the transparent input classes, it has the numbers and the total values of the
transparent outputs that every candidate of the attempt spends (`EligibleNotes.outputs`). Two
selections with the same notes in each value pool have the same candidate
(`Selection.candidate_eq_of_mem_iff`). Two selections with the same list of notes in each value pool
are equal (`Selection.ext`). The candidates of two selections have the same input total in every
input class without a value pool (`Selection.totals_eq_of_pool?_eq_none`). A selection with a note
in each source value pool of the attempt has a candidate whose source value pools are those of the
attempt (`Selection.sources_candidate_eq_of_ne_nil`).

The module holds these theorems about the candidate of a selection: its spend counts and its input
totals agree (`Selection.countsAgree_candidate`); each spend count is at most the number of eligible
notes of the value pool (`Selection.counts_le`); a value pool that is not a source value pool of the
attempt has the spend count 0 (`Selection.counts_eq_zero_of_not_source`); and the sum of its input
totals is at most the total value of all eligible notes and of the transparent outputs that every
candidate of the attempt spends (`Selection.sumClasses_totals_le`), so at most `MAX_MONEY` when that
total value is at most `MAX_MONEY` (`Selection.sumClasses_totals_le_maxMoney`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Selections -/

/-- A selection of eligible notes. The argument `e` is the eligible notes. A selection holds,
for each value pool, a set of distinct eligible notes of that value pool. The structure
holds the set as a list. No two notes of the list have the same position, and each note of
the list is an eligible note of the value pool. Every set of distinct eligible notes of a
value pool has such a list, in each order of its notes. The structure also permits a
selection without a note in a source value pool of the attempt. The wallet generates no
candidate from such a selection. -/
structure Selection {floor : Nat} (e : EligibleNotes floor) where
  /-- For each value pool, the selected notes of that value pool. -/
  notes : Pool → List Note
  /-- No two selected notes of one value pool have the same position. -/
  distinctPositions : ∀ x, Note.DistinctPositions (notes x)
  /-- Each selected note of a value pool is an eligible note of that value pool. -/
  mem_eligible : ∀ x, ∀ note ∈ notes x, note ∈ e.notes x

namespace Selection

variable {floor : Nat} {e : EligibleNotes floor}

/-- The candidate of a selection. The argument `s` is the selection. The candidate has, in the notes
of each value pool, the number of selected notes of that value pool as its spend count, and the
total value of those notes as its input total. In each transparent input class, it has the number
and the total value of the transparent outputs that every candidate of the attempt spends in the
class: `Candidate.ofNotes s.notes e.outputs`. -/
def candidate (s : Selection e) : Candidate :=
  Candidate.ofNotes s.notes e.outputs

/-- Two selections with the same list of notes in each value pool are equal: if
`s.notes = s'.notes`, then `s = s'`. -/
@[ext]
theorem ext {s s' : Selection e} (h : s.notes = s'.notes) : s = s' := by
  cases s
  cases s'
  cases h
  rfl

/-- The candidate of a selection is a function of the sets of selected notes. Let the
selections `s` and `s'` hold the same notes in each value pool, in any order. Then `s` and
`s'` have the same candidate. -/
theorem candidate_eq_of_mem_iff {s s' : Selection e}
    (h : ∀ x note, note ∈ s.notes x ↔ note ∈ s'.notes x) : s.candidate = s'.candidate :=
  Candidate.ofNotes_eq_of_perm (fun x =>
    (List.perm_ext_iff_of_nodup (s.distinctPositions x).nodup
      (s'.distinctPositions x).nodup).mpr (h x)) _

/-- The spend counts and the input totals of the candidate of a selection agree. -/
theorem countsAgree_candidate (s : Selection e) : s.candidate.CountsAgree :=
  Candidate.countsAgree_ofNotes (fun x _ h => EligibleNotes.value_pos (s.mem_eligible x _ h)) _

/-- Each spend count of the candidate of a selection is at most the number of eligible notes of the
value pool. -/
theorem counts_le (s : Selection e) (x : Pool) : s.candidate.counts (.notes x) ≤
    (e.notes x).length :=
  (s.distinctPositions x).nodup.length_le_of_subset (s.mem_eligible x)

/-- A value pool that is not a source value pool of the attempt has the spend count 0 in the
candidate of every selection. -/
theorem counts_eq_zero_of_not_source (s : Selection e) {x : Pool}
    (hx : e.attemptSources x = false) : s.candidate.counts (.notes x) = 0 := by
  have h := s.counts_le x
  rw [e.notes_of_not_source x hx, List.length_nil] at h
  omega

/-- Let the selection `s` hold a note in each source value pool of the attempt. Then the
spend count of its candidate in a value pool `x` is positive exactly when `x` is a source
value pool of the attempt. -/
theorem counts_pos_iff_of_ne_nil {s : Selection e}
    (hsome : ∀ x, e.attemptSources x = true → s.notes x ≠ []) (x : Pool) :
    0 < s.candidate.counts (.notes x) ↔ e.attemptSources x = true := by
  constructor
  · intro hpos
    cases hx : e.attemptSources x with
    | true => rfl
    | false => exact absurd (s.counts_eq_zero_of_not_source hx) (Nat.pos_iff_ne_zero.mp hpos)
  · intro hx
    exact List.length_pos_iff.mpr (hsome x hx)

/-- The candidates of two selections have the same input total in every input class without a value
pool: if `k.pool? = none`, then `s'.candidate.totals k = s.candidate.totals k`. -/
theorem totals_eq_of_pool?_eq_none (s s' : Selection e) {k : InputClass} (hk : k.pool? = none) :
    s'.candidate.totals k = s.candidate.totals k :=
  InputClass.ofParts_eq_of_pool?_eq_none _ _ _ hk

/-- Let the selection `s` hold a note in each source value pool of the attempt. Then the
source value pools of its candidate are the source value pools of the attempt. -/
theorem sources_candidate_eq_of_ne_nil {s : Selection e}
    (hsome : ∀ x, e.attemptSources x = true → s.notes x ≠ []) :
    s.candidate.sources = e.attemptSources := by
  funext x
  rw [Bool.eq_iff_iff, Candidate.sources_eq_true_iff]
  exact counts_pos_iff_of_ne_nil hsome x

/-- Each input total of the candidate of a selection is at most the total value of the
eligible notes of the value pool. -/
theorem totals_le (s : Selection e) (x : Pool) :
    s.candidate.totals (.notes x) ≤ Note.valueSum (e.notes x) :=
  ListSum.sum_map_le_of_nodup_of_subset Note.value (s.distinctPositions x).nodup
    (s.mem_eligible x)

/-- The input totals of the candidate of a selection sum to at most the total value of the eligible
notes and of the transparent outputs that every candidate of the attempt spends. -/
theorem sumClasses_totals_le (s : Selection e) : sumClasses s.candidate.totals ≤ e.totalValue := by
  rw [Selection.candidate, Candidate.sumClasses_ofNotes_totals]
  exact Nat.add_le_add_right (sumPools_le_sumPools s.totals_le) _

/-- Let the total value of the eligible notes and of the transparent outputs that every candidate of
the attempt spends be at most `MAX_MONEY`. Then the input totals of the candidate of every selection
sum to at most `MAX_MONEY`. -/
theorem sumClasses_totals_le_maxMoney (hrange : e.totalValue ≤ MAX_MONEY) (s : Selection e) :
    sumClasses s.candidate.totals ≤ MAX_MONEY :=
  Nat.le_trans s.sumClasses_totals_le hrange

end Selection

/-! ## The selection of all eligible notes -/

namespace EligibleNotes

variable {floor : Nat}

/-- The selection of all eligible notes. The argument `e` is the eligible notes. The
selection holds, for each value pool, every eligible note of that value pool. Its candidate
is the all-notes candidate of the attempt. -/
def allNotes (e : EligibleNotes floor) : Selection e :=
  { notes := e.notes
    distinctPositions := e.distinctPositions
    mem_eligible := fun _ _ h => h }

/-- The all-notes candidate has, in the notes of each value pool, the number of eligible notes of
that value pool as its spend count, and their total value as its input total. In each transparent
input class, it has the number and the total value of the transparent outputs that every candidate
of the attempt spends in the class. -/
theorem allNotes_candidate (e : EligibleNotes floor) :
    e.allNotes.candidate =
      { counts := InputClass.ofParts (fun x => (e.notes x).length)
          (SpendableOutput.countIn e.outputs)
        totals := InputClass.ofParts (fun x => Note.valueSum (e.notes x))
          (SpendableOutput.valueIn e.outputs) } :=
  rfl

/-- The input totals of the all-notes candidate sum to the total value of the eligible notes and of
the transparent outputs that every candidate of the attempt spends. -/
theorem sumClasses_allNotes_totals (e : EligibleNotes floor) :
    sumClasses e.allNotes.candidate.totals = e.totalValue :=
  Candidate.sumClasses_ofNotes_totals e.notes e.outputs

end EligibleNotes

/-- The spend counts of a selection with a note in each source value pool of the attempt are at most
those of the all-notes candidate, with the same source classes. -/
theorem Selection.leSameSources_allNotes {floor : Nat} {e : EligibleNotes floor} (s : Selection e)
    (hsome : ∀ x, e.attemptSources x = true → s.notes x ≠ []) :
    LeSameSources s.candidate.counts e.allNotes.candidate.counts :=
  SpendCounts.leSameSources_ofParts (f := NoteCounts.ofNotes s.notes)
    (f' := NoteCounts.ofNotes e.notes) (.of_le s.counts_le fun x hx => by
      apply (counts_pos_iff_of_ne_nil hsome x).mpr
      apply Decidable.byContradiction
      intro hnot
      have hzero := e.allNotes.counts_eq_zero_of_not_source (Bool.eq_false_iff.mpr hnot)
      exact absurd hx (Nat.not_lt.mpr (Nat.le_of_eq hzero))) _

end InputSelection
