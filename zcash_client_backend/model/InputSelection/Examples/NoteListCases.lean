import InputSelection.SearchLists
import InputSelection.NoteListRelations
import InputSelection.Examples.Fixtures

/-!
# Examples for the note lists of one value pool

The spendable notes of one value pool in both lock classes (`view`), with notes of equal value,
a note worth exactly the floor 1,000, a note worth 0 and notes worth less than the floor. The
module holds the sorted qualifying set of each order, proved by the uniqueness of a list in an
order and evaluated once by `#guard`; a query with `maxValue`; a result shorter than `maxNotes`
and a result with a remainder; the two queries of a search with a cap below, equal to and above
the number of eligible notes; a remainder without a total value, because its notes are worth
more than `MAX_MONEY`; a remainder with a total value, whose sum with the value of the result
exceeds `MAX_MONEY`; the checked totals of these two note lists; a query with the bound
`maxNotes` equal to 0; an oldest-first query without the bound of the floor whose result holds
dust notes in place of eligible notes; two queries that differ only in the order; two queries of
a search whose remainders have no common note; a lock class without dust notes, for which the
two queries of a search have the same qualifying set; the spendable notes without given
positions, and without the positions of a result; a call with a repeated query; the same notes
in another order; and eligible notes of an attempt built from the eligible notes of a lock
class.

`List.mergeSort` does not reduce under `decide`. The examples prove each sorted list and each
result with `SpendableNotes.sorted_eq_of_perm_of_ordered` and
`SpendableNotes.answer_eq_of_ordered`. Lean checks their hypotheses by `decide`.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.NoteListCases

open InputSelection
open InputSelection.NoteListQuery (forSearch oldestFirstQuery mostValuableQuery)
open InputSelection.Examples.Fixtures (note zat)

/-! ## The spendable notes of one value pool -/

/-- The floor 1,000 of the examples is the floor of the standard ZIP 317 rule with the marginal
fee 1,000. -/
example : (FeeRule.standard 1_000).floor = 1_000 := rfl

/-- The spendable notes of one value pool. The unlocked notes are 5,000 at the position 0, 0 at
1, 1,000 at 2, 300 at 3, 5,000 at 4, 8,000 at 5 and 2,000 at 6. The admitted-locked notes are
7,000 at the position 7, 400 at 8 and 3,000 at 9. Over the floor 1,000, the unlocked class has
four eligible notes and two dust notes, and the admitted-locked class has two eligible notes and
one dust note. -/
def view : SpendableNotes :=
  { notes := fun
      | .unlocked =>
        [note 5_000 0, note 0 1, note 1_000 2, note 300 3, note 5_000 4, note 8_000 5,
          note 2_000 6]
      | .admittedLocked => [note 7_000 7, note 400 8, note 3_000 9]
    distinctPositions := by decide }

/-- The eligible notes and the dust notes of each lock class over the floor 1,000. The note
worth 0 is in neither list. The note worth exactly the floor is a dust note. -/
example :
    view.eligible .unlocked 1_000 = [note 5_000 0, note 5_000 4, note 8_000 5, note 2_000 6] ∧
      view.dust .unlocked 1_000 = [note 1_000 2, note 300 3] ∧
      view.eligible .admittedLocked 1_000 = [note 7_000 7, note 3_000 9] ∧
      view.dust .admittedLocked 1_000 = [note 400 8] := by
  decide

/-! ## The three orders -/

/-- The query for the unlocked notes worth more than 0 in the order `o`, with `maxNotes` equal
to 6, and no `maxValue`. -/
def byOrder (o : NoteOrder) : NoteListQuery :=
  { lockClass := .unlocked, order := o, minValue := 0, maxValue := none, maxNotes := 6 }

/-- The unlocked notes worth more than 0, oldest first. -/
def oldestUnlocked : List Note :=
  [note 5_000 0, note 1_000 2, note 300 3, note 5_000 4, note 8_000 5, note 2_000 6]

/-- The unlocked notes worth more than 0, most valuable first. The two notes worth 5,000 are in
the order of their positions. -/
def valuableUnlocked : List Note :=
  [note 8_000 5, note 5_000 0, note 5_000 4, note 2_000 6, note 1_000 2, note 300 3]

/-- The unlocked notes worth more than 0, least valuable first. The two notes worth 5,000 are in
the order of their positions. -/
def leastUnlocked : List Note :=
  [note 300 3, note 1_000 2, note 2_000 6, note 5_000 0, note 5_000 4, note 8_000 5]

/-- The sorted qualifying set oldest first is `oldestUnlocked`. -/
theorem sorted_oldest : view.sorted (byOrder .oldestFirst) = oldestUnlocked :=
  (SpendableNotes.sorted_eq_of_perm_of_ordered (by decide) (by decide)).symm

/-- The sorted qualifying set most valuable first is `valuableUnlocked`. -/
theorem sorted_valuable : view.sorted (byOrder .mostValuableFirst) = valuableUnlocked :=
  (SpendableNotes.sorted_eq_of_perm_of_ordered (by decide) (by decide)).symm

/-- The sorted qualifying set least valuable first is `leastUnlocked`. -/
theorem sorted_least : view.sorted (byOrder .leastValuableFirst) = leastUnlocked :=
  (SpendableNotes.sorted_eq_of_perm_of_ordered (by decide) (by decide)).symm

/- `List.mergeSort` does not reduce under `decide`. `#guard` evaluates `SpendableNotes.sorted`
for each order when the module is built, and the build fails when a result differs from the
expected list. -/
#guard view.sorted (byOrder .oldestFirst) == oldestUnlocked
#guard view.sorted (byOrder .mostValuableFirst) == valuableUnlocked
#guard view.sorted (byOrder .leastValuableFirst) == leastUnlocked

/-- The list `valuableUnlocked` with the two notes worth 5,000 in the order opposite to their
positions is ordered most valuable first, and is not in the order `mostValuableFirst`. -/
example :
    MostValuableFirst
        [note 8_000 5, note 5_000 4, note 5_000 0, note 2_000 6, note 1_000 2, note 300 3] ∧
      ¬ NoteOrder.mostValuableFirst.Ordered
        [note 8_000 5, note 5_000 4, note 5_000 0, note 2_000 6, note 1_000 2, note 300 3] := by
  decide

/-! ## A query with `maxValue`, a short result and a remainder -/

/-- The unlocked notes worth more than 1,000 and at most 5,000, most valuable first, with
`maxNotes` equal to 2. -/
def boundedQuery : NoteListQuery :=
  { lockClass := .unlocked, order := .mostValuableFirst, minValue := 1_000,
    maxValue := some 5_000, maxNotes := 2 }

/-- The qualifying set of `boundedQuery` holds the two notes worth 5,000 and the note worth
2,000. The notes worth exactly 5,000 are within the bound `maxValue`. The note worth exactly
1,000 is not above the bound `minValue`. The result holds the two notes worth 5,000, and the
remainder holds the count and the value of the note worth 2,000. -/
example :
    view.qualifying boundedQuery = [note 5_000 0, note 5_000 4, note 2_000 6] ∧
      view.answer boundedQuery =
        { notes := [note 5_000 0, note 5_000 4]
          remainder := { count := 1, totalValue := some (zat 2_000) } } := by
  refine ⟨by decide, ?_⟩
  rw [SpendableNotes.answer_eq_of_ordered (l := [note 5_000 0, note 5_000 4, note 2_000 6])
    (by decide) (by decide)]
  rfl

/-- The admitted-locked notes worth more than 1,000 oldest first, with `maxNotes` equal to 5:
the result is shorter than `maxNotes`, and the remainder is empty. -/
example :
    view.answer (oldestFirstQuery .admittedLocked 1_000 5) =
      { notes := [note 7_000 7, note 3_000 9]
        remainder := { count := 0, totalValue := some (zat 0) } } := by
  rw [SpendableNotes.answer_eq_of_ordered (l := [note 7_000 7, note 3_000 9]) (by decide)
    (by decide)]
  rfl

/-! ## The two queries of a search for the unlocked class -/

/-- The oldest-first query of a search with the cap 3, below the number 4 of eligible notes. -/
theorem answer_oldest3 :
    view.answer (oldestFirstQuery .unlocked 1_000 3) =
      { notes := [note 5_000 0, note 5_000 4, note 8_000 5]
        remainder := { count := 1, totalValue := some (zat 2_000) } } := by
  rw [SpendableNotes.answer_eq_of_ordered
    (l := [note 5_000 0, note 5_000 4, note 8_000 5, note 2_000 6]) (by decide) (by decide)]
  rfl

/-- The oldest-first query of a search with the cap 4, equal to the number of eligible notes,
and with the cap 6, above it. Both results hold every eligible note, and both remainders are
empty. -/
example :
    view.answer (oldestFirstQuery .unlocked 1_000 4) =
        { notes := [note 5_000 0, note 5_000 4, note 8_000 5, note 2_000 6]
          remainder := { count := 0, totalValue := some (zat 0) } } ∧
      view.answer (oldestFirstQuery .unlocked 1_000 6) =
        { notes := [note 5_000 0, note 5_000 4, note 8_000 5, note 2_000 6]
          remainder := { count := 0, totalValue := some (zat 0) } } := by
  constructor
  · rw [SpendableNotes.answer_eq_of_ordered
      (l := [note 5_000 0, note 5_000 4, note 8_000 5, note 2_000 6]) (by decide) (by decide)]
    rfl
  · rw [SpendableNotes.answer_eq_of_ordered
      (l := [note 5_000 0, note 5_000 4, note 8_000 5, note 2_000 6]) (by decide) (by decide)]
    rfl

/-- The most-valuable query of a search with the cap 3: three eligible notes, and a remainder of
one eligible note and both dust notes. -/
theorem answer_valuable3 :
    view.answer (mostValuableQuery .unlocked 3) =
      { notes := [note 8_000 5, note 5_000 0, note 5_000 4]
        remainder := { count := 3, totalValue := some (zat 3_300) } } := by
  rw [SpendableNotes.answer_eq_of_ordered (l := valuableUnlocked) (by decide) (by decide)]
  rfl

/-- The most-valuable query of a search with the cap 4, equal to the number of eligible notes:
every eligible note and no dust note. -/
theorem answer_valuable4 :
    view.answer (mostValuableQuery .unlocked 4) =
      { notes := [note 8_000 5, note 5_000 0, note 5_000 4, note 2_000 6]
        remainder := { count := 2, totalValue := some (zat 1_300) } } := by
  rw [SpendableNotes.answer_eq_of_ordered (l := valuableUnlocked) (by decide) (by decide)]
  rfl

/-- The most-valuable query of a search with the cap 6, above the number of eligible notes:
every eligible note, then both dust notes. The note worth 0 is not in the result. -/
theorem answer_valuable6 :
    view.answer (mostValuableQuery .unlocked 6) =
      { notes := valuableUnlocked
        remainder := { count := 0, totalValue := some (zat 0) } } := by
  rw [SpendableNotes.answer_eq_of_ordered (l := valuableUnlocked) (by decide) (by decide)]
  rfl

/-- With the cap 4, equal to the number of eligible notes, the result of the most-valuable query
holds no dust note, by `SpendableNotes.exists_dust_mem_answer_mostValuableQuery_iff`. With the
cap 6, it holds one. -/
example :
    (¬ ∃ n ∈ (view.answer (mostValuableQuery .unlocked 4)).notes,
        n.value ≤ 1_000) ∧
      (∃ n ∈ (view.answer (mostValuableQuery .unlocked 6)).notes,
        n.value ≤ 1_000) := by
  rw [view.exists_dust_mem_answer_mostValuableQuery_iff .unlocked 1_000 4,
    view.exists_dust_mem_answer_mostValuableQuery_iff .unlocked 1_000 6]
  decide

/-- The number of eligible notes is the length of the result of the oldest-first query plus the
count of its remainder: 4 with the cap 3. The length of the result of the most-valuable query
plus the count of its remainder is 6, the number of eligible notes and dust notes together. -/
example :
    (view.answer (oldestFirstQuery .unlocked 1_000 3)).notes.length +
          (view.answer (oldestFirstQuery .unlocked 1_000 3)).remainder.count = 4 ∧
      (view.answer (mostValuableQuery .unlocked 3)).notes.length +
          (view.answer (mostValuableQuery .unlocked 3)).remainder.count = 6 := by
  rw [answer_oldest3, answer_valuable3]
  decide

/-- The note worth 0 is in the result of no query. Every note of a qualifying set is worth more
than the bound `minValue` of the query, and that bound is at least 0. -/
example (q : NoteListQuery) : note 0 1 ∉ (view.answer q).notes := fun h =>
  absurd
    (SpendableNotes.value_pos_of_mem_qualifying (SpendableNotes.mem_qualifying_of_mem_answer h))
    (by decide)

/-- Three unlocked notes, each worth `MAX_MONEY`. -/
def overflowView : SpendableNotes :=
  { notes := fun
      | .unlocked => [note MAX_MONEY 0, note MAX_MONEY 1, note MAX_MONEY 2]
      | .admittedLocked => []
    distinctPositions := by decide }

/-- With the cap 1, the remainder of the oldest-first query has the count 2, and no total value:
its two notes are worth `2 * MAX_MONEY` in all, more than `MAX_MONEY`. -/
example :
    (overflowView.answer (oldestFirstQuery .unlocked 1_000 1)).remainder =
        { count := 2, totalValue := none } ∧
      MAX_MONEY <
        Note.valueSum (overflowView.remainderNotes (oldestFirstQuery .unlocked 1_000 1)) := by
  have hsorted : overflowView.sorted (oldestFirstQuery .unlocked 1_000 1) =
      [note MAX_MONEY 0, note MAX_MONEY 1, note MAX_MONEY 2] :=
    (SpendableNotes.sorted_eq_of_perm_of_ordered (by decide) (by decide)).symm
  rw [SpendableNotes.answer_remainder, SpendableNotes.remainderNotes, hsorted]
  decide

/-- With the cap 1, the checked total of the result of the oldest-first query of `overflowView`
is absent. -/
example : (overflowView.answer (oldestFirstQuery .unlocked 1_000 1)).qualifyingTotal? = none := by
  rw [SpendableNotes.qualifyingTotal?_answer_eq_none_iff, SpendableNotes.remainderNotes,
    ← SpendableNotes.sorted_eq_of_perm_of_ordered
      (l := [note MAX_MONEY 0, note MAX_MONEY 1, note MAX_MONEY 2]) (by decide) (by decide)]
  decide

/-- Two unlocked notes, each worth `MAX_MONEY`. -/
def twoMaxView : SpendableNotes :=
  { notes := fun
      | .unlocked => [note MAX_MONEY 0, note MAX_MONEY 1]
      | .admittedLocked => []
    distinctPositions := by decide }

/-- With the cap 1, the result of the oldest-first query holds one note worth `MAX_MONEY`, and its
remainder has the count 1 and the present total value `MAX_MONEY`. The value of the result plus
that total value is `2 * MAX_MONEY`, more than `MAX_MONEY`. -/
example :
    twoMaxView.answer (oldestFirstQuery .unlocked 1_000 1) =
        { notes := [note MAX_MONEY 0]
          remainder := { count := 1, totalValue := some ⟨MAX_MONEY, Nat.le_refl _⟩ } } ∧
      MAX_MONEY < Note.valueSum [note MAX_MONEY 0] + MAX_MONEY := by
  refine ⟨?_, by decide⟩
  rw [SpendableNotes.answer_eq_of_ordered (l := [note MAX_MONEY 0, note MAX_MONEY 1]) (by decide)
    (by decide)]
  decide

/-- With the cap 1, the checked total of the result of the oldest-first query of `twoMaxView` is
present, and is `2 * MAX_MONEY`: a present checked total can exceed `MAX_MONEY`. -/
example :
    (twoMaxView.answer (oldestFirstQuery .unlocked 1_000 1)).qualifyingTotal? =
      some (2 * MAX_MONEY) := by
  rw [SpendableNotes.answer_eq_of_ordered (l := [note MAX_MONEY 0, note MAX_MONEY 1]) (by decide)
    (by decide)]
  decide

/-- With the bound `maxNotes` equal to 0, the result is empty, and the remainder has the count 6
of the qualifying notes, by `SpendableNotes.answer_of_maxNotes_eq_zero`. -/
example :
    (view.answer { byOrder .oldestFirst with maxNotes := 0 }).notes = [] ∧
      (view.answer { byOrder .oldestFirst with maxNotes := 0 }).remainder.count = 6 := by
  obtain ⟨hnotes, hcount, _⟩ :=
    SpendableNotes.answer_of_maxNotes_eq_zero (s := view) (q := { byOrder .oldestFirst with
      maxNotes := 0 }) rfl
  rw [hcount]
  exact ⟨hnotes, by decide⟩

/-! ## An oldest-first list without the bound of the floor -/

/-- With the bound `minValue` equal to 0, the result of the oldest-first query with the cap 3
holds the two dust notes at the positions 2 and 3. With the bound equal to the floor, the result
holds the eligible notes at the positions 4 and 5 in their place. -/
example :
    view.answer (forSearch .unlocked .oldestFirst 0 3) =
        { notes := [note 5_000 0, note 1_000 2, note 300 3]
          remainder := { count := 3, totalValue := some (zat 15_000) } } ∧
      (view.answer (oldestFirstQuery .unlocked 1_000 3)).notes =
        [note 5_000 0, note 5_000 4, note 8_000 5] := by
  refine ⟨?_, by rw [answer_oldest3]⟩
  rw [SpendableNotes.answer_eq_of_ordered (l := oldestUnlocked) (by decide) (by decide)]
  rfl

/-! ## Two queries that differ only in the order -/

/-- The oldest-first query and the most-valuable query with the bound `minValue` equal to 0 and
the cap 3 have the same qualifying set of six notes. Their remainders count three notes each,
worth 15,000 and 3,300. The result of one query and the two remainders count nine notes. -/
example :
    view.qualifying (forSearch .unlocked .oldestFirst 0 3) =
        view.qualifying (mostValuableQuery .unlocked 3) ∧
      (view.qualifying (mostValuableQuery .unlocked 3)).length = 6 ∧
      (view.answer (mostValuableQuery .unlocked 3)).notes.length +
          (view.answer (mostValuableQuery .unlocked 3)).remainder.count +
          (view.answer (forSearch .unlocked .oldestFirst 0 3)).remainder.count =
        9 := by
  rw [answer_valuable3, view.count_answer]
  decide

/-- Two unlocked notes, worth 2 at the position 0 and 3 at the position 1. -/
def twoNoteView : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 2 0, note 3 1]
      | .admittedLocked => []
    distinctPositions := by decide }

/-- With the floor 1 and the cap 1, the two queries of a search have the same qualifying set.
The remainder of the oldest-first query holds the note worth 3, and the remainder of the
most-valuable query holds the note worth 2: the two remainders have no common note. -/
example :
    twoNoteView.qualifying (oldestFirstQuery .unlocked 1 1) =
        twoNoteView.qualifying (mostValuableQuery .unlocked 1) ∧
      twoNoteView.remainderNotes (oldestFirstQuery .unlocked 1 1) = [note 3 1] ∧
      twoNoteView.remainderNotes (mostValuableQuery .unlocked 1) = [note 2 0] := by
  have holdest : twoNoteView.sorted (oldestFirstQuery .unlocked 1 1) = [note 2 0, note 3 1] :=
    (SpendableNotes.sorted_eq_of_perm_of_ordered (by decide) (by decide)).symm
  have hvaluable : twoNoteView.sorted (mostValuableQuery .unlocked 1) = [note 3 1, note 2 0] :=
    (SpendableNotes.sorted_eq_of_perm_of_ordered (by decide) (by decide)).symm
  unfold SpendableNotes.remainderNotes
  rw [holdest, hvaluable]
  decide

/-! ## The qualifying sets of the two queries of a search -/

/-- With the floor 300, the admitted-locked class has no dust note, and the two queries of a
search have the same qualifying set. With the floor 0 of a fixed fee rule, the same holds for the
unlocked class. -/
example :
    view.dust .admittedLocked 300 = [] ∧
      view.qualifying (oldestFirstQuery .admittedLocked 300 3) =
        view.qualifying (mostValuableQuery .admittedLocked 3) ∧
      view.qualifying (oldestFirstQuery .unlocked 0 3) =
        view.qualifying (mostValuableQuery .unlocked 3) := by
  decide

/-- Queries for different lock classes have qualifying sets with no common position. -/
example :
    ∀ a ∈ view.qualifying (mostValuableQuery .unlocked 3),
      ∀ b ∈ view.qualifying (mostValuableQuery .admittedLocked 3),
        a.position ≠ b.position := by
  decide

/-! ## Exclusion -/

/-- The most-valuable query of the unlocked class in `view` without the positions 0 and 7. Its
qualifying set does not hold the note worth 5,000 at the position 0. The position 7 is the
position of an admitted-locked note, and no unlocked note is at that position. -/
example :
    (view.excluding [0, 7]).qualifying (mostValuableQuery .unlocked 3) =
      [note 1_000 2, note 300 3, note 5_000 4, note 8_000 5, note 2_000 6] := by
  decide

/-- Without the positions 0, 4 and 5 of the result of the oldest-first query with the cap 3, the
qualifying set of that query holds the note worth 2,000 of its remainder. -/
example :
    (view.excluding ((view.answer (oldestFirstQuery .unlocked 1_000 3)).notes.map
        Note.position)).qualifying (oldestFirstQuery .unlocked 1_000 3) =
      [note 2_000 6] := by
  rw [answer_oldest3]
  decide

/-- A call without the position 5, with the oldest-first query of a search twice and the
most-valuable query of the admitted-locked class once. It has three note lists in the order of
the queries, and the two lists of the repeated query are equal. -/
example :
    view.noteLists [5]
        [oldestFirstQuery .unlocked 1_000 3, oldestFirstQuery .unlocked 1_000 3,
          mostValuableQuery .admittedLocked 3] =
      [{ notes := [note 5_000 0, note 5_000 4, note 2_000 6]
         remainder := { count := 0, totalValue := some (zat 0) } },
        { notes := [note 5_000 0, note 5_000 4, note 2_000 6]
          remainder := { count := 0, totalValue := some (zat 0) } },
        { notes := [note 7_000 7, note 3_000 9, note 400 8]
          remainder := { count := 0, totalValue := some (zat 0) } }] := by
  rw [SpendableNotes.noteLists, List.map_cons, List.map_cons, List.map_cons, List.map_nil,
    SpendableNotes.answer_eq_of_ordered (s := view.excluding [5])
      (q := oldestFirstQuery .unlocked 1_000 3)
      (l := [note 5_000 0, note 5_000 4, note 2_000 6]) (by decide) (by decide),
    SpendableNotes.answer_eq_of_ordered (s := view.excluding [5])
      (q := mostValuableQuery .admittedLocked 3)
      (l := [note 7_000 7, note 3_000 9, note 400 8]) (by decide) (by decide)]
  decide

/-! ## The same notes in another order -/

/-- The notes of `view` with the list of each lock class in the opposite order. -/
def viewReversed : SpendableNotes :=
  { notes := fun
      | .unlocked =>
        [note 2_000 6, note 8_000 5, note 5_000 4, note 300 3, note 1_000 2, note 0 1,
          note 5_000 0]
      | .admittedLocked => [note 3_000 9, note 400 8, note 7_000 7]
    distinctPositions := by decide }

/-- `viewReversed` and `view` have the same result for every query, by
`SpendableNotes.answer_eq_of_perm`. -/
example (q : NoteListQuery) : viewReversed.answer q = view.answer q :=
  SpendableNotes.answer_eq_of_perm (fun c => by cases c <;> decide) q

/-! ## Eligible notes of an attempt from a lock class -/

/-- The eligible notes of an attempt with Ironwood as its only source value pool and the unlocked
class alone: the eligible notes of the unlocked class over the floor 1,000. -/
def unlockedEligible : EligibleNotes 1_000 :=
  { attemptSources := PoolSet.ofBools false false true
    notes := fun
      | .ironwood => view.eligible .unlocked 1_000
      | _ => []
    distinctPositions := fun
      | .sapling => by decide
      | .orchard => by decide
      | .ironwood => view.distinctPositions_eligible .unlocked 1_000
    floor_lt_value := fun
      | .sapling => by decide
      | .orchard => by decide
      | .ironwood => fun _ h => SpendableNotes.floor_lt_value_of_mem_eligible h
    notes_of_not_source := by decide }

/-- The list of `EligibleNotes.byValue` for Ironwood is the sorted qualifying set of the query
of a search most valuable first with the bound `minValue` equal to the floor. -/
example :
    unlockedEligible.byValue.notes .ironwood =
      view.sorted (forSearch .unlocked .mostValuableFirst 1_000 4) :=
  SpendableNotes.byValue_notes_eq_sorted rfl 4

end InputSelection.Examples.NoteListCases
