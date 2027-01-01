import InputSelection.Rounds
import InputSelection.Examples.OneSourceFixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Values for the examples of the rounds of a search

The fixed context `oneSearch` with the input sizes of version 7 (`sizedSearch`), a P2PKH output
(`p2pkhOutput`), a round with the unlocked class alone (`unlockedRound`), and Ironwood as the only
value pool of every group (`ironwoodPools`). The modules `AttemptOutputCases`, `RoundCases`,
`RequestSearchCases` and `ReportAttemptCases` use these values.

The outputs, the rounds and the value pools of these values are for tests of the general functions.
The fixed context `sizedSearch` permits no transparent source, so every round of its requests has
the empty set of outputs. Its fee rule has the marginal fee of the rules before NU8, so an input of
version 7 costs two logical actions of 5,000. The floor of the class of `p2pkhOutput` is thus
10,000, and some examples have an output worth less.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.RoundFixtures

open InputSelection
open InputSelection.Examples.Fixtures (unlockedAlone)
open InputSelection.Examples.OneSourceFixtures (oneSearch)
open InputSelection.Examples.TransparentFixtures (p2pkh v7Layout output)

/-- The fixed context `oneSearch` with the input sizes of version 7. -/
def sizedSearch : SearchContext := { oneSearch with layout := v7Layout }

/-- The P2PKH output worth `value` with the place `outpoint` in the order of the outpoints. The
argument `h` is a proof that `value` is positive, which `decide` supplies for a literal `value`. -/
def p2pkhOutput (value outpoint : Nat) (h : 0 < value := by decide) : SpendableOutput :=
  output p2pkh value outpoint h

/-- The round with the unlocked class alone, the outputs `outputs` and the flag `withNotes`. -/
def unlockedRound (outputs : List SpendableOutput) (withNotes : Bool) : Round :=
  { locks := unlockedAlone, outputs := outputs, withNotes := withNotes }

/-- Ironwood as the only value pool with an eligible note, for the lock classes of every group. -/
def ironwoodPools : AttemptLocks → PoolSet := fun _ => PoolSet.single .ironwood

end InputSelection.Examples.RoundFixtures
