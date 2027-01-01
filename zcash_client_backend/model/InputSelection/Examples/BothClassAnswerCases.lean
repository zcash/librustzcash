import InputSelection.NoteListRelations
import InputSelection.Examples.Fixtures
import InputSelection.Examples.NoteListFixtures

/-!
# Examples for the answer of storage for both lock classes

The examples use the spendable notes `view` of the module `NoteListFixtures`. The module holds the
answer by value for both lock classes with a bound that cuts notes of both lock classes, with its
remainder, against the function `NoteList.mergeLockClasses` of the answers for each lock class; the
bound 1; the list for the preferred lock class alone, which the list for both lock classes does not
determine; the order by age with the admitted-locked lock class first; the order least valuable
first; a remainder whose total value is absent for both lock classes although it is present for
each; a remainder for both lock classes whose total value is absent although the total values of
the remainders for each lock class add to exactly `MAX_MONEY`, because the note that the bound cuts
off enters it; and the qualifying set of a query for one lock class as part of that for both.

`List.mergeSort` and `List.merge` do not reduce under `decide`. The examples prove each result with
`SpendableNotes.answer_eq_of_ordered`, and Lean checks its hypotheses by `decide`. `#guard`
evaluates the function `NoteList.mergeLockClasses` and the lists of one lock class.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.BothClassAnswerCases

open InputSelection
open InputSelection.NoteListQuery (oldestFirstQuery mostValuableQuery)
open InputSelection.Examples.Fixtures (note zat unlockedAlone lockedAlone unlockedFirst lockedFirst)
open InputSelection.Examples.NoteListFixtures (view)

/-! ## A query for both lock classes -/

/-- The most-valuable query of a search for both lock classes, the unlocked lock class first, with
the cap 4. The answer for the unlocked lock class alone is the notes worth 8,000, 5,000 and 5,000
and 2,000, with a remainder of two notes worth 1,300. The answer for the admitted-locked lock class
alone holds its three notes worth 7,000, 3,000 and 400. The merge by value cuts the notes worth
3,000, 2,000 and 400 off, from both lists: the remainder for both counts the two notes of the
unlocked remainder, no note of the admitted-locked remainder, and the three notes cut off, worth
6,700 in all. -/
example :
    view.answer (mostValuableQuery unlockedFirst 4) =
      { notes := [note 8_000 5, note 7_000 7, note 5_000 0, note 5_000 4]
        remainder := { count := 5, totalValue := some (zat 6_700) } } := by
  rw [SpendableNotes.answer_eq_of_ordered
    (l := [note 8_000 5, note 7_000 7, note 5_000 0, note 5_000 4, note 3_000 9, note 2_000 6,
      note 1_000 2, note 400 8, note 300 3]) (by decide) (by decide)]
  rfl

/- The function `NoteList.mergeLockClasses` of the answers for one lock class each, by `#guard`,
because `decide` cannot reduce `List.merge`: the answer for both lock classes with the cap 4 is
the function of the two answers for one lock class each, with the order and the bound of the
query. -/
#guard view.answer (mostValuableQuery unlockedFirst 4) ==
  NoteList.mergeLockClasses .mostValuableFirst 4 (view.answer (mostValuableQuery unlockedAlone 4))
    (view.answer (mostValuableQuery lockedAlone 4))

/-- With the bound 1, the answer for both lock classes holds the note worth 8,000. Its remainder
counts the five other unlocked notes, the two other admitted-locked notes and the admitted-locked
note worth 7,000 that the bound cuts off, worth 23,700 in all. -/
example :
    view.answer (mostValuableQuery unlockedFirst 1) =
      { notes := [note 8_000 5]
        remainder := { count := 8, totalValue := some (zat 23_700) } } := by
  rw [SpendableNotes.answer_eq_of_ordered
    (l := [note 8_000 5, note 7_000 7, note 5_000 0, note 5_000 4, note 3_000 9, note 2_000 6,
      note 1_000 2, note 400 8, note 300 3]) (by decide) (by decide)]
  rfl

/-- The oldest-first query of a search for both lock classes, the admitted-locked lock class first,
with the floor 1,000 and the cap 3: the two admitted-locked eligible notes by position, then the
oldest unlocked eligible note, although the unlocked notes have the lower positions. -/
example :
    view.answer (oldestFirstQuery lockedFirst 1_000 3) =
      { notes := [note 7_000 7, note 3_000 9, note 5_000 0]
        remainder := { count := 3, totalValue := some (zat 15_000) } } := by
  rw [SpendableNotes.answer_eq_of_ordered
    (l := [note 7_000 7, note 3_000 9, note 5_000 0, note 5_000 4, note 8_000 5, note 2_000 6])
    (by decide) (by decide)]
  rfl

/-- The query least valuable first for both lock classes, the unlocked lock class first, with the
bound `minValue` equal to 0, no `maxValue`, and the bound `maxNotes` equal to 3. -/
def leastBoth : NoteListQuery :=
  { lockClasses := unlockedFirst, order := .leastValuableFirst, minValue := 0, maxValue := none,
    maxNotes := 3 }

/-- The order least valuable first for both lock classes: the answer holds the notes worth 300, 400
and 1,000, by value across the two lock classes. -/
example :
    view.answer leastBoth =
      { notes := [note 300 3, note 400 8, note 1_000 2]
        remainder := { count := 6, totalValue := some (zat 30_000) } } := by
  rw [SpendableNotes.answer_eq_of_ordered
    (l := [note 300 3, note 400 8, note 1_000 2, note 2_000 6, note 3_000 9, note 5_000 0,
      note 5_000 4, note 7_000 7, note 8_000 5]) (by decide) (by decide)]
  rfl

/-- Two notes worth `MAX_MONEY` in each lock class. -/
def maxBothView : SpendableNotes :=
  { notes := fun
      | .unlocked => [note MAX_MONEY 0, note MAX_MONEY 1]
      | .admittedLocked => [note MAX_MONEY 2, note MAX_MONEY 3]
    distinctPositions := by decide }

/- The lists for both lock classes do not determine the lists for the preferred lock class alone, by
`#guard`: with the bound 1, the most-valuable list for both lock classes, the admitted-locked lock
class first, holds the unlocked note worth 8,000, and the list for the admitted-locked lock class
alone holds the note worth 7,000. -/
#guard (view.answer (mostValuableQuery lockedFirst 1)).notes == [note 8_000 5]
#guard (view.answer (mostValuableQuery lockedAlone 1)).notes == [note 7_000 7]

/-- A remainder whose total value is absent for both lock classes although it is present for each.
With the cap 1, the remainder of the oldest-first query for each lock class alone holds one note
worth `MAX_MONEY`, and has that total value. The remainder of the query for both lock classes holds
these two notes and the admitted-locked note that the bound cuts off, worth `3 * MAX_MONEY`, and
has no total value. -/
example :
    (maxBothView.answer (oldestFirstQuery unlockedAlone 1_000 1)).remainder.totalValue =
        some ⟨MAX_MONEY, Nat.le_refl _⟩ ∧
      (maxBothView.answer (oldestFirstQuery lockedAlone 1_000 1)).remainder.totalValue =
        some ⟨MAX_MONEY, Nat.le_refl _⟩ ∧
      (maxBothView.answer (oldestFirstQuery unlockedFirst 1_000 1)).remainder =
        { count := 3, totalValue := none } := by
  refine ⟨?_, ?_, ?_⟩
  · rw [SpendableNotes.answer_eq_of_ordered (l := [note MAX_MONEY 0, note MAX_MONEY 1])
      (by decide) (by decide)]
    decide
  · rw [SpendableNotes.answer_eq_of_ordered (l := [note MAX_MONEY 2, note MAX_MONEY 3])
      (by decide) (by decide)]
    decide
  · rw [SpendableNotes.answer_eq_of_ordered
      (l := [note MAX_MONEY 0, note MAX_MONEY 1, note MAX_MONEY 2, note MAX_MONEY 3])
      (by decide) (by decide)]
    decide

/-- Notes for which the remainders of the oldest-first queries for each lock class alone add to
exactly `MAX_MONEY`: the unlocked notes worth 1 and `MAX_MONEY` at the positions 0 and 1, and the
admitted-locked note worth 1 at the position 2. -/
def cutOffNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 1 0, note MAX_MONEY 1]
      | .admittedLocked => [note 1 2]
    distinctPositions := by decide }

/-- The notes that the bound cuts off enter the remainder for both lock classes. With the order by
age, the bound 1 and the least value 0, the remainder for the unlocked lock class alone holds the
note worth `MAX_MONEY`, and the remainder for the admitted-locked lock class alone is empty: their
total values add to exactly `MAX_MONEY`. The remainder of the query for both lock classes, the
unlocked lock class first, holds the note worth `MAX_MONEY` and the admitted-locked note worth 1
that the bound cuts off. It has the count 2 and no total value. The sum of the two remainders for
each lock class alone does not give this remainder. -/
example :
    (cutOffNotes.answer (oldestFirstQuery unlockedAlone 0 1)).remainder =
        { count := 1, totalValue := some ⟨MAX_MONEY, Nat.le_refl _⟩ } ∧
      (cutOffNotes.answer (oldestFirstQuery lockedAlone 0 1)).remainder =
        { count := 0, totalValue := some ⟨0, Nat.zero_le _⟩ } ∧
      (cutOffNotes.answer (oldestFirstQuery unlockedFirst 0 1)).remainder =
        { count := 2, totalValue := none } := by
  refine ⟨?_, ?_, ?_⟩
  · rw [SpendableNotes.answer_eq_of_ordered (l := [note 1 0, note MAX_MONEY 1]) (by decide)
      (by decide)]
    decide
  · rw [SpendableNotes.answer_eq_of_ordered (l := [note 1 2]) (by decide) (by decide)]
    decide
  · rw [SpendableNotes.answer_eq_of_ordered (l := [note 1 0, note MAX_MONEY 1, note 1 2])
      (by decide) (by decide)]
    decide

/-- The qualifying set of the most-valuable query for the admitted-locked lock class alone is part
of the qualifying set of the query for both lock classes, by
`SpendableNotes.qualifying_forClass_sublist`. -/
example :
    (view.qualifying ((mostValuableQuery unlockedFirst 4).forClass .admittedLocked)).Sublist
      (view.qualifying (mostValuableQuery unlockedFirst 4)) :=
  view.qualifying_forClass_sublist _ (by decide)

end InputSelection.Examples.BothClassAnswerCases
