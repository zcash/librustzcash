import InputSelection.Basic

/-!
# Sets of value pools for the examples

The sets of all value pools but one that several example modules use (`notIronwood`, `notOrchard`).
The modules `AdmissibleCases`, `GuaranteeCases`, `LayoutCases`, `PaddingCases`,
`PaddingSearchCases`, `EverythingCases` and `EphemeralReceiverCases` use these values. The root
module `InputSelection` and the model modules import no example module. `lake build` checks every
example module.
-/

namespace InputSelection.Examples.PoolSetFixtures

open InputSelection

/-- Every value pool but Ironwood. -/
def notIronwood : PoolSet := fun x => decide (x ≠ .ironwood)

/-- Every value pool but Orchard. -/
def notOrchard : PoolSet := fun x => decide (x ≠ .orchard)

end InputSelection.Examples.PoolSetFixtures
