import InputSelection.RequestComplete
import InputSelection.Examples.Fixtures

/-!
# Values for the examples of the function for a request

Written-out note lists with notes of both lock classes (`classNotes`, `twoClassLists`), the lists of
one unlocked Ironwood note (`oneIronwood`), and attempts: of the kind `general` in Ironwood
(`generalIronwood`), in Ironwood with both lock classes (`payIronwoodBoth`), and in Sapling and
Ironwood (`generalSaplingIronwood`). The example modules of searches, reports, sweeps and requests
with transparent change or without a change output use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.RequestFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (listWith payIronwood generalSapling unlockedLists notesOf note)

/-! ## Note lists with notes of both lock classes, and attempts -/

/-- The notes of one lock class. The argument `unlocked` holds the unlocked notes of each value
pool, `locked` holds its admitted-locked notes, `y` is the value pool, and `c` is the lock class.
The result is `unlocked y` for the unlocked lock class and `locked y` for the admitted-locked lock
class. -/
def classNotes (unlocked locked : Pool → List Note) (y : Pool) : LockClass → List Note
  | .unlocked => unlocked y
  | .admittedLocked => locked y

/-- Note lists with notes of both lock classes. The argument `unlocked` holds the unlocked notes of
each value pool, and `locked` holds its admitted-locked notes. For one lock class, each list is
both the oldest-first list and the most-valuable list of its value pool and lock class, so each
list of the examples has its notes in both orders. For both lock classes, the oldest-first list is
the notes of the preferred lock class followed by those of the other, and the most-valuable list is
their merge `NoteOrder.mostValuableFirst.mergeLists`. -/
def twoClassLists (unlocked locked : Pool → List Note) : SearchLists :=
  { oldestFirst := fun y L => listWith <|
      if L.both then
        classNotes unlocked locked y L.preferred ++ classNotes unlocked locked y L.preferred.other
      else classNotes unlocked locked y L.preferred
    mostValuable := fun y L => listWith <|
      if L.both then
        NoteOrder.mostValuableFirst.mergeLists (classNotes unlocked locked y L.preferred)
          (classNotes unlocked locked y L.preferred.other)
      else classNotes unlocked locked y L.preferred }

/-- One unlocked Ironwood note of the value `value`. -/
def oneIronwood (value : Nat) : SearchLists :=
  unlockedLists (notesOf [] [] [note value 0]) (notesOf [] [] [note value 0])

/-- The attempt of the kind `general` in Ironwood with the unlocked lock class alone. -/
def generalIronwood : Attempt := { payIronwood with kind := .general }

/-- The attempt of the kind `paymentPool` in Ironwood with both lock classes, the unlocked lock
class first. -/
def payIronwoodBoth : Attempt :=
  { payIronwood with locks := { preferred := .unlocked, both := true } }

/-- The attempt of the kind `general` with the source value pools Sapling and Ironwood and the
unlocked lock class alone. -/
def generalSaplingIronwood : Attempt :=
  { generalSapling with sources := PoolSet.ofBools true false true }

end InputSelection.Examples.RequestFixtures
