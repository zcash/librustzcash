import InputSelection.PaddingFacts
import InputSelection.Examples.Fixtures

/-!
# Values for the examples of the padding of an action bundle

Paddings with a given minimum that do not require the bundle or require it (`minimumOf`,
`requiredOf`), the five numbers of a bundle layout (`numbers`), and the layout context `nu8Layout`
of the module `Fixtures` with the minimum 4 for Ironwood (`ironwoodFourLayout`). The modules
`PaddingCases` and `PaddingSearchCases` use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.PaddingFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (nu8Layout)

/-! ## Paddings -/

/-- The padding that does not require the bundle, with the minimum `k`. -/
def minimumOf (k : Nat) : BundlePadding := { bundleRequired := false, minimum := k }

/-- The padding that requires the bundle, with the minimum `k`. -/
def requiredOf (k : Nat) : BundlePadding := { bundleRequired := true, minimum := k }

/-- The five numbers of a bundle layout `b`, in the order of the fields of `BundleLayout`:
spends, real outputs, dummy outputs, logical actions, and the ZIP 218 number. -/
def numbers (b : BundleLayout) : List Nat :=
  [b.spends, b.realOutputs, b.dummyOutputs, b.logicalActions, b.zip218Count]

/-- The layout context `nu8Layout` with the minimum 4 for Ironwood. -/
def ironwoodFourLayout : LayoutContext :=
  { nu8Layout with padding := fun
      | .ironwood => minimumOf 4
      | _ => .default }

end InputSelection.Examples.PaddingFixtures
