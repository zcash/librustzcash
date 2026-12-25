import InputSelection.FewestNotes
import InputSelection.Examples.Fixtures

/-!
# Examples for the fewest first notes that are worth an amount

The same notes by age and by value, with two different numbers; a set of notes that is worth the
amount exactly and is no first part of a list; a list that is worth less than the amount; the amount
0; a cap that leaves too few notes, and the cap 0; and the theorems on sets of notes, instantiated.
The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FewestNotesCases

open InputSelection
open InputSelection.Examples.Fixtures (note)

/-- Four notes, oldest first: 3,000, 2,000, 10,000 and 4,000. -/
def byAge : List Note := [note 3_000 0, note 2_000 1, note 10_000 2, note 4_000 3]

/-- The notes of `byAge`, most valuable first. -/
def byValue : List Note := [note 10_000 2, note 4_000 3, note 3_000 0, note 2_000 1]

/-- The two lists have the same notes, and `byValue` is ordered most valuable first. -/
example : byAge.Perm byValue ∧ MostValuableFirst byValue := by
  decide

/-! ## The first notes of a list -/

/-- The number depends on the order of the list. For 7,000, the oldest notes are three, worth 15,000
together, and the most valuable is one, worth 10,000. The two notes of 3,000 and 4,000 are worth
7,000 exactly. They are no first part of either list, and the function does not return them. -/
example :
    fewestCountWorth? 7_000 byAge = some 3 ∧
      fewestNotesWorth? 7_000 byAge = some [note 3_000 0, note 2_000 1, note 10_000 2] ∧
      fewestCountWorth? 7_000 byValue = some 1 ∧
      fewestNotesWorth? 7_000 byValue = some [note 10_000 2] ∧
      Note.valueSum [note 3_000 0, note 4_000 3] = 7_000 := by
  decide

/-- The boundaries of the numbers. The two oldest notes are worth 5,000: enough for 5,000, and not
for 5,001. All four notes are worth 19,000. For 19,001 there is no number. -/
example :
    fewestCountWorth? 5_000 byAge = some 2 ∧ fewestCountWorth? 5_001 byAge = some 3 ∧
      fewestCountWorth? 19_000 byAge = some 4 ∧ fewestNotesWorth? 19_001 byAge = none := by
  decide

/-- For the amount 0, the result is no note, also for the empty list, by `fewestNotesWorth?_zero`.
For a positive amount and the empty list, there is no result. -/
example :
    fewestNotesWorth? 0 byAge = some [] ∧ fewestNotesWorth? 0 [] = some [] ∧
      fewestNotesWorth? 1 [] = none :=
  ⟨fewestNotesWorth?_zero _, fewestNotesWorth?_zero _, by decide⟩

/-! ## The first notes up to a cap -/

/-- The first two notes of `byValue` are worth 14,000. They are the fewest notes for 14,000, and
14,001 needs a third note, which the cap 2 leaves out. With the cap 0 there is no note for any
positive amount. -/
example :
    fewestCountWorth? 14_000 (byValue.take 2) = some 2 ∧
      fewestNotesWorth? 14_001 (byValue.take 2) = none ∧
      fewestCountWorth? 14_001 byValue = some 3 ∧ fewestNotesWorth? 1 (byValue.take 0) = none := by
  decide

/-- No set of notes that is worth 14,000 has fewer than two notes, by `length_fewestNotesWorth?_le`.
-/
example (s : List Note) (hs : s.Nodup) (hsub : ∀ note ∈ s, note ∈ byValue)
    (ha : 14_000 ≤ Note.valueSum s) : 2 ≤ s.length :=
  length_fewestNotesWorth?_le (cap := 2) (chosen := [note 10_000 2, note 4_000 3])
    (by decide : MostValuableFirst byValue) (by decide) hs hsub ha

/-- Every set of notes that is worth 14,001 has more notes than the cap 2, by
`cap_lt_length_of_fewestNotesWorth?_eq_none`. -/
example (s : List Note) (hs : s.Nodup) (hsub : ∀ note ∈ s, note ∈ byValue)
    (ha : 14_001 ≤ Note.valueSum s) : 2 < s.length :=
  cap_lt_length_of_fewestNotesWorth?_eq_none (by decide : MostValuableFirst byValue) (by decide) hs
    hsub ha

/-- With the cap 0, by the same theorem: every set of notes that is worth a positive amount has a
note. -/
example (a : Nat) (ha : 0 < a) (s : List Note) (hs : s.Nodup) (hsub : ∀ note ∈ s, note ∈ byValue)
    (hworth : a ≤ Note.valueSum s) : 0 < s.length :=
  cap_lt_length_of_fewestNotesWorth?_eq_none (by decide : MostValuableFirst byValue)
    (fewestNotesWorth?_eq_none_iff.mpr ha) hs hsub hworth

end InputSelection.Examples.FewestNotesCases
