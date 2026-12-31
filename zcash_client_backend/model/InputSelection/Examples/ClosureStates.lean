import InputSelection.Closure
import InputSelection.Examples.Fixtures

/-!
# Examples for closure states

The order between the assignments of closure states under the consensus rules at three
ranges of heights, which `InputSelection.Examples.Fixtures` defines, and examples of the
rules of the first stage of closure, of the second stage of closure and of the state
"not active". The root module
`InputSelection` and the model modules import no example module. `lake build`
checks every example module.
-/

namespace InputSelection.Examples.ClosureStates

open InputSelection
open InputSelection.Examples.Fixtures (fromNU5UntilNU6_3 fromNU6_3 fromNU8)

/-- The states from NU8 are at least as strict as the states from NU6.3, and the
converse does not hold. -/
example : fromNU6_3 ≤ fromNU8 ∧ ¬ fromNU8 ≤ fromNU6_3 := by decide

/-- The states from NU5 until NU6.3 and the states from NU6.3 are not comparable: from
NU6.3, Ironwood is less strict and Orchard is stricter. -/
example : ¬ fromNU5UntilNU6_3 ≤ fromNU6_3 ∧ ¬ fromNU6_3 ≤ fromNU5UntilNU6_3 := by decide

/-- The pointwise stricter of the states from NU6.3 and the states from NU8 is the states
from NU8. -/
example : PoolClosures.stricter fromNU6_3 fromNU8 = fromNU8 := by decide

/-! ## The rules of the closure states other than open -/

/-- The rule of the first stage of closure holds for one output worth 4 against one
spend worth 5. -/
example :
    Closure.firstStage.Rule
      { spendCount := 1, spendValue := 5, outsideCount := 0
        outputCount := 1, outputValue := 4 } := by
  decide

/-- With an input from outside the value pool, the rule of the first stage of closure does not hold
for an output, whatever its value is: not for one worth 4 against one spend worth 5, and not for one
of the value zero. The rule holds for a spend without an output. -/
example :
    (¬ Closure.firstStage.Rule
        { spendCount := 1, spendValue := 5, outsideCount := 1
          outputCount := 1, outputValue := 4 }) ∧
      (¬ Closure.firstStage.Rule
        { spendCount := 1, spendValue := 5, outsideCount := 1
          outputCount := 1, outputValue := 0 }) ∧
      Closure.firstStage.Rule
        { spendCount := 1, spendValue := 5, outsideCount := 1
          outputCount := 0, outputValue := 0 } := by
  decide

/-- For one output and one spend of equal positive value and no input from outside, the outputs are
worth at most the spends, which is the condition of ZIP 219, but the rule of the first stage of
closure does not hold. -/
example :
    let u : PoolUsage :=
      { spendCount := 1, spendValue := 5, outsideCount := 0, outputCount := 1, outputValue := 5 }
    u.outputValue ≤ u.spendValue ∧ ¬ Closure.firstStage.Rule u := by
  decide

/-- The rule of the first stage of closure holds for no spend and no output, and for no
spend and one output of the value zero. -/
example :
    Closure.firstStage.Rule
        { spendCount := 0, spendValue := 0, outsideCount := 0
          outputCount := 0, outputValue := 0 } ∧
      Closure.firstStage.Rule
        { spendCount := 0, spendValue := 0, outsideCount := 0
          outputCount := 1, outputValue := 0 } := by
  decide

/-- The rule of the second stage of closure does not hold for one output of the value
zero, and holds for a spend with no output. -/
example :
    ¬ Closure.secondStage.Rule
        { spendCount := 0, spendValue := 0, outsideCount := 0
          outputCount := 1, outputValue := 0 } ∧
      Closure.secondStage.Rule
        { spendCount := 1, spendValue := 5_000, outsideCount := 0
          outputCount := 0, outputValue := 0 } := by
  decide

/-- The rule of the state "not active" holds for no spend and no output, and does not
hold for one spend with no output. -/
example :
    Closure.notActive.Rule
        { spendCount := 0, spendValue := 0, outsideCount := 0
          outputCount := 0, outputValue := 0 } ∧
      ¬ Closure.notActive.Rule
        { spendCount := 1, spendValue := 5_000, outsideCount := 0
          outputCount := 0, outputValue := 0 } := by
  decide

end InputSelection.Examples.ClosureStates
