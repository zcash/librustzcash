import InputSelection.Closure

/-!
# Examples for closure states

The assignments of closure states under the consensus rules at three ranges of heights,
the order between them, and examples of the rule of each closure state. The root module
`InputSelection` and the four model modules import no example module. `lake build`
checks every example module.
-/

namespace InputSelection.Examples.ClosureStates

open InputSelection

/-- The closure states under the consensus rules from NU5 until NU6.3: Sapling and
Orchard are open, and Ironwood is not active. -/
def fromNU5UntilNU6_3 : PoolClosures
  | .sapling => .notClosed
  | .orchard => .notClosed
  | .ironwood => .notActive

/-- The closure states under the consensus rules from NU6.3: Sapling is open, Orchard is
in the first stage of closure, and Ironwood is open. -/
def fromNU6_3 : PoolClosures
  | .sapling => .notClosed
  | .orchard => .firstStage
  | .ironwood => .notClosed

/-- The closure states under the consensus rules from NU8: Sapling and Orchard are in the
first stage of closure, and Ironwood is open. -/
def fromNU8 : PoolClosures
  | .sapling => .firstStage
  | .orchard => .firstStage
  | .ironwood => .notClosed

/-- The states from NU8 are at least as strict as the states from NU6.3, and the
converse does not hold. -/
example : fromNU6_3 ≤ fromNU8 ∧ ¬ fromNU8 ≤ fromNU6_3 := by decide

/-- The states from NU5 until NU6.3 and the states from NU6.3 are not comparable: from
NU6.3, Ironwood is less strict and Orchard is stricter. -/
example : ¬ fromNU5UntilNU6_3 ≤ fromNU6_3 ∧ ¬ fromNU6_3 ≤ fromNU5UntilNU6_3 := by decide

/-- The pointwise stricter of the states from NU6.3 and the states from NU8 is the states
from NU8. -/
example : PoolClosures.stricter fromNU6_3 fromNU8 = fromNU8 := by decide

/-! ## The rule of each closure state -/

/-- The rule of the first stage of closure holds for one output worth 4 against one
spend worth 5. -/
example :
    Closure.firstStage.Rule
      { spendCount := 1, spendValue := 5, outputCount := 1, outputValue := 4 } := by
  decide

/-- For one output and one spend of equal positive value, the outputs are worth at most
the spends, which is the condition of ZIP 219, but the rule of the first stage of
closure does not hold. -/
example :
    let u : PoolUsage :=
      { spendCount := 1, spendValue := 5, outputCount := 1, outputValue := 5 }
    u.outputValue ≤ u.spendValue ∧ ¬ Closure.firstStage.Rule u := by
  decide

/-- The rule of the first stage of closure holds for no spend and no output, and for no
spend and one output of the value zero. -/
example :
    Closure.firstStage.Rule
        { spendCount := 0, spendValue := 0, outputCount := 0, outputValue := 0 } ∧
      Closure.firstStage.Rule
        { spendCount := 0, spendValue := 0, outputCount := 1, outputValue := 0 } := by
  decide

/-- The rule of the second stage of closure does not hold for one output of the value
zero, and holds for a spend with no output. -/
example :
    ¬ Closure.secondStage.Rule
        { spendCount := 0, spendValue := 0, outputCount := 1, outputValue := 0 } ∧
      Closure.secondStage.Rule
        { spendCount := 1, spendValue := 5_000, outputCount := 0, outputValue := 0 } := by
  decide

/-- The rule of the state "not active" holds for no spend and no output, and does not
hold for one spend with no output. -/
example :
    Closure.notActive.Rule
        { spendCount := 0, spendValue := 0, outputCount := 0, outputValue := 0 } ∧
      ¬ Closure.notActive.Rule
        { spendCount := 1, spendValue := 5_000, outputCount := 0, outputValue := 0 } := by
  decide

end InputSelection.Examples.ClosureStates
