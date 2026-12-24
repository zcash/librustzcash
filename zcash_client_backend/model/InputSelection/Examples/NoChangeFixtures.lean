import InputSelection.RequestProposal
import InputSelection.Examples.Fixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Values for the examples of change modes without a change output

Change modes without a change output, one for each kind of successor and one without a successor;
fixed contexts with two transparent payments of 25,000 (`noChangeSearchWith`, and `noChangeSearch`
with its guarantees); a candidate with one P2PKH input; and lists of two Ironwood notes. The values
come from the modules `Fixtures` and `TransparentFixtures`. The root module `InputSelection` and the
model modules import no example module.
-/

namespace InputSelection.Examples.NoChangeFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (requestSearch unlockedLists notesOf note)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhChange p2pkhMode v7Layout fromNU8Rule countsAt)

/-- The change mode without a change output whose successor is one P2PKH change output. -/
def noChangeThenP2pkh : ChangeMode := .noChangeOutput (some (.transparent p2pkhChange))

/-- The change mode without a change output whose successor is one change output in Ironwood. -/
def noChangeThenIronwood : ChangeMode := .noChangeOutput (some (.shielded .ironwood))

/-- The change mode without a change output and without a successor. -/
def noChangeLast : ChangeMode := .noChangeOutput none

/-- The fixed context `requestSearch` with two transparent payments of 25,000 with outputs of 34
bytes, the policy `exclude`, the input sizes of transaction version 7, the standard ZIP 317 rule
from NU8 with the marginal fee 1,000, the cap 20,000, the dust action `action`, the policy dust
threshold `threshold` for every change output, and the change modes `modes` for every attempt. The
account can receive shielded change in every value pool. -/
def noChangeSearchWith (modes : List ChangeMode) (action : DustAction) (threshold : Nat) :
    SearchContext :=
  { requestSearch with
    payouts :=
      { payments := fun _ => []
        transparentPayments := [⟨25_000, p2pkhOutputSize⟩, ⟨25_000, p2pkhOutputSize⟩]
        ephemeralOutput := none
        zip233Amount := 0 }
    settings :=
      { dustPolicy := { action := action, dustThreshold := threshold }
        maxSurplusToFee := 20_000
        splitDivision := .equalParts }
    policy := .exclude
    layout := v7Layout
    feeRule := fromNU8Rule
    changeModes := fun _ _ => modes }

/-- The fixed context `noChangeSearchWith` with the change modes `noChangeThenP2pkh` and
`p2pkhMode`, for an account that can receive shielded change in no value pool. -/
def noChangeSearch (action : DustAction) (threshold : Nat) : SearchContext :=
  { noChangeSearchWith [noChangeThenP2pkh, p2pkhMode] action threshold with
    canReceiveChange := fun _ => false }

/-- The fixed context `noChangeSearch` has the guarantees with the policy dust threshold 1,000, for
every dust action, by `decide`. -/
theorem noChangeSearch_guarantees (action : DustAction) :
    (noChangeSearch action 1_000).Guarantees where
  rules := fun k => by cases action <;> cases k <;> decide
  baseLists := fun k => by cases action <;> cases k <;> decide
  paymentPoolChange := by cases action <;> decide
  paymentPoolFallback := by cases action <;> decide

/-- The candidate with one P2PKH input of the value `value` and no note. -/
def p2pkhInput (value : Nat) : Candidate :=
  { counts := countsAt p2pkh 1, totals := fun k => if k = .transparent p2pkh then value else 0 }

/-- Two unlocked Ironwood notes of the values `first` and `second`, in this order in both lists:
`first` is the value of the older note, and is at least `second`. -/
def twoIronwood (first second : Nat) : SearchLists :=
  unlockedLists (notesOf [] [] [note first 0, note second 1])
    (notesOf [] [] [note first 0, note second 1])

end InputSelection.Examples.NoChangeFixtures
