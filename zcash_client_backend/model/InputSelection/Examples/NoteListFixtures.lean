import InputSelection.LockClasses
import InputSelection.Examples.Fixtures

/-!
# Values for the examples of the note lists of one value pool

The spendable notes of one value pool in both lock classes (`view`), with notes of equal value, a
note worth exactly the floor 1,000, a note worth 0 and notes worth less than the floor. The modules
`NoteListCases` and `BothClassAnswerCases` use this value.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.NoteListFixtures

open InputSelection
open InputSelection.Examples.Fixtures (note)

/-! ## The spendable notes of one value pool -/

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

end InputSelection.Examples.NoteListFixtures
