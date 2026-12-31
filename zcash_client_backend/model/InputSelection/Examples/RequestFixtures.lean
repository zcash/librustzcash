import InputSelection.RequestComplete
import InputSelection.Examples.Fixtures

/-!
# Values for the examples of the function for a request

Written-out note lists with notes of both lock classes (`classNotes`, `twoClassLists`), the lists of
one unlocked Ironwood note (`oneIronwood`), the lists of one Sapling note and one Ironwood note
(`oneSaplingOneIronwood`), and attempts: of the kind `general` in Ironwood (`generalIronwood`), in
Ironwood with both lock classes (`payIronwoodBoth`), and in Sapling and Ironwood
(`generalSaplingIronwood`). A fixed context whose change goes to a value pool in the first stage of
closure (`closedChangeSearch`), with its guarantees. The example modules of searches, reports,
sweeps and requests with transparent change or without a change output use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.RequestFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (listWith payIronwood generalSapling unlockedLists notesOf note onlyPool ironwoodOne
    requestSearch)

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

/-- One unlocked Sapling note of the value `s` and one unlocked Ironwood note of the value `i`. -/
def oneSaplingOneIronwood (s i : Nat) : SearchLists :=
  unlockedLists (notesOf [note s 0] [] [note i 1]) (notesOf [note s 0] [] [note i 1])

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

/-! ## A fixed context with its change in a value pool in the first stage of closure -/

/-- The fixed context `requestSearch` with Ironwood in the first stage of closure, one payment of
the value `payment` in Sapling, the account able to receive change in Ironwood alone, the policy
`exclude`, the fixed fee 0, and a change strategy that lists one change output in Ironwood when the
notes of Ironwood are the only source class, and no change mode otherwise. -/
def closedChangeSearch (payment : Nat) : SearchContext :=
  { requestSearch with
    closures := fun
      | .ironwood => .firstStage
      | _ => .notClosed
    payouts :=
      { payments := fun
          | .sapling => [payment]
          | _ => []
        transparentPayments := []
        ephemeralOutput := none
        zip233Amount := 0 }
    canReceiveChange := onlyPool .ironwood
    policy := .exclude
    feeRule := .fixed 0
    listedModes := fun _ src => if src.OnlySource .ironwood then [ironwoodOne] else [] }

/-- The fixed context `closedChangeSearch payment` has the guarantees, for every value `payment` of
the payment. -/
theorem closedChangeSearch_guarantees (payment : Nat) :
    (closedChangeSearch payment).Guarantees where
  rules := fun k => by cases k <;> exact of_decide_eq_true rfl
  baseLists := fun k => by cases k <;> exact of_decide_eq_true rfl
  paymentPoolChange := of_decide_eq_true rfl
  paymentPoolFallback := of_decide_eq_true rfl

end InputSelection.Examples.RequestFixtures
