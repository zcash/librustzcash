import InputSelection.AttemptLists
import InputSelection.Examples.Fixtures

/-!
# Values for the examples of the note lists of an attempt

A view with two value pools and both lock classes (`view`), with its spendable notes
(`ironwoodNotes`, `saplingNotes`, `noNotes`); the source value pools Sapling and Ironwood
(`saplingAndIronwood`); the parameters of a search with a cap in Ironwood (`params`); and the
eligible notes of the attempt with Sapling and Ironwood as sources and both lock classes, the
unlocked class first (`attempt4`). Ironwood has two notes worth 5,000, one in each lock class, and
two dust notes: one worth exactly the floor 1,000, and one worth 500. Sapling has notes at the
positions 0, 1 and 2, as Ironwood has. The modules `AttemptListCases`, `RangeTestCases`,
`OutputListCases` and `OutputViewCases` use these values.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.AttemptListFixtures

open InputSelection
open InputSelection.Examples.Fixtures (note unlockedFirst)

/-! ## A view with two value pools -/

/-- The spendable notes of Ironwood. The unlocked notes are 5,000 at the position 0, 3,000 at 1,
1,000 at 2, 500 at 3 and 7,000 at 4. The admitted-locked notes are 5,000 at the position 5, 2,000
at 6 and 6,000 at 7. Over the floor 1,000, each lock class has three eligible notes. The note
worth exactly the floor and the note worth 500 are dust notes. -/
def ironwoodNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 5_000 0, note 3_000 1, note 1_000 2, note 500 3, note 7_000 4]
      | .admittedLocked => [note 5_000 5, note 2_000 6, note 6_000 7]
    distinctPositions := by decide }

/-- The spendable notes of Sapling: the unlocked notes 4,000 at the position 0 and 2,000 at 1, and
the admitted-locked note 9,000 at the position 2. -/
def saplingNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 4_000 0, note 2_000 1]
      | .admittedLocked => [note 9_000 2]
    distinctPositions := by decide }

/-- No spendable note. -/
def noNotes : SpendableNotes :=
  { notes := fun _ => [], distinctPositions := by decide }

/-- The view: `saplingNotes` in Sapling, no note in Orchard, and `ironwoodNotes` in Ironwood. -/
def view : WalletView where
  notes
    | .sapling => saplingNotes
    | .orchard => noNotes
    | .ironwood => ironwoodNotes

/-- The source value pools Sapling and Ironwood. -/
def saplingAndIronwood : PoolSet := PoolSet.ofBools true false true

/-- The parameters of a search with the floor 1,000, the cap 2 in Sapling, the cap 0 in Orchard,
the cap `ironwoodCap` in Ironwood, queries for Sapling and Ironwood, and the policy
`preferUnlocked`. -/
def params (ironwoodCap : Nat) : SearchParams :=
  { floor := 1_000
    cap := fun
      | .sapling => 2
      | .orchard => 0
      | .ironwood => ironwoodCap
    queried := saplingAndIronwood
    policy := .preferUnlocked }

/-- The eligible notes of the attempt with Sapling and Ironwood as sources, both lock classes and
the unlocked class first, over the floor of `params 4`. -/
abbrev attempt4 : EligibleNotes (params 4).floor :=
  view.attemptEligible (params 4).floor saplingAndIronwood unlockedFirst

end InputSelection.Examples.AttemptListFixtures
