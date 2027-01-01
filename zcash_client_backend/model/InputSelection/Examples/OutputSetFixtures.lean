import InputSelection.OutputSets
import InputSelection.Examples.Fixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Values for the examples of the sets of transparent outputs

Input sizes of 150 and 200 bytes for the two legacy size slots (`sizes150And200`), three outputs of
these classes (`threeOutputs`), fixed contexts with transparent sources (`outputSearch`), and lists
of a search that hold outputs written out (`outputLists`). The modules `OutputSetCases`,
`OutputRangeCases`, `TransparentPotentialCases`, `MemoErrorCases`, `OutputRoundCases`,
`FreeOutputCases` and `FreeOutputChoiceCases` use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OutputSetFixtures

open InputSelection
open InputSelection.Examples.Fixtures (requestSearch nu8Layout defaultLimits listWith)
open InputSelection.Examples.TransparentFixtures (slot0 p2pkh otherLegacy classSources output)

/-- The layout context `nu8Layout` with inputs of 150 bytes in the legacy size slot 0 and of 200
bytes in the legacy size slot 1, and post-quantum inputs of 100 bytes. The sizes are for the
examples, and are not those of a transaction version. -/
def sizes150And200 : LayoutContext :=
  { nu8Layout with
    inputSize := fun
      | .legacy, s => if s = slot0 then 150 else 200
      | .postQuantum, _ => 100 }

/-- An output worth 30,000 with an input of 150 bytes, one worth 20,000 with an input of 200 bytes,
and one worth 10,000 with an input of 150 bytes. -/
def threeOutputs : List SpendableOutput :=
  [output p2pkh 30_000 1, output otherLegacy 20_000 2, output p2pkh 10_000 3]

/-- The fixed context `requestSearch` with the source classes `classes`, the byte budget `budget`
and the input sizes of `sizes150And200`. The fee rule is the fixed rule, so the floor of every
transparent input class is 0. -/
def outputSearch (classes : List TransparentClass) (budget : Nat) : SearchContext :=
  { requestSearch with
    transparentSources := classSources classes
    layout := sizes150And200
    limits := { defaultLimits with transparentInputBudget := budget } }

/-- The lists of a search with no note that hold, for the lock classes of every attempt and each
class, the outputs of `outputs` in that class. The total value and the number of a class are
those of its outputs. -/
def outputLists (outputs : List SpendableOutput) : SearchLists :=
  { oldestFirst := fun _ _ => listWith []
    mostValuable := fun _ _ => listWith []
    outputs := fun _ t => outputs.filter fun o => decide (o.cls = t)
    outputTotal? := fun t => some (SpendableOutput.valueIn outputs t)
    outputCount := SpendableOutput.countIn outputs }

/-- The outpoints of the outputs of each set of a list. -/
def outpointsOf (sets : List (List SpendableOutput)) : List (List Nat) :=
  sets.map fun X => X.map SpendableOutput.outpoint

end InputSelection.Examples.OutputSetFixtures
