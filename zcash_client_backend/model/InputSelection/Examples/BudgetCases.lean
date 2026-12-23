import InputSelection.Limits
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for the byte budget of the transparent inputs

The byte budget 300 with legacy classes of 100 and 150 bytes; the size bound alone, the byte budget
alone and both broken, with the size bound first; one more input of a transparent input class; and
the transparent input bytes as the spend counts grow, in two change modes. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.BudgetCases

open InputSelection
open InputSelection.Examples.Fixtures (nu8Context nu8Layout ironwoodOne saplingOne ironwoodCounts
  defaultLimits)
open InputSelection.Examples.TransparentFixtures (slot0 slot1 p2pkh v6Layout countsAt)

/-! ## Two legacy classes and the byte budget 300 -/

/-- Input sizes with 100 bytes for the legacy size slot 0 and 150 bytes for the legacy size slot 1,
and 7,903 bytes for each post-quantum size slot. -/
def smallInputSize : TransparentKind → SizeSlot → Nat
  | .legacy, s => if s = slot0 then 100 else 150
  | .postQuantum, _ => 7_903

/-- The layout context `nu8Layout` with the input sizes `smallInputSize`. -/
def smallLayout : LayoutContext := { nu8Layout with inputSize := smallInputSize }

/-- The legacy class of the size slot 1 whose outputs are not coinbase outputs: 150 bytes for each
input under `smallLayout`. -/
def wideLegacy : TransparentClass := { kind := .legacy, slot := slot1, coinbase := false }

/-- The default limits with the byte budget 300. -/
def budget300 : Limits := { defaultLimits with transparentInputBudget := 300 }

/-- With the byte budget 300, one Ironwood note and three inputs of `p2pkh` of 100 bytes each are
within the limits: 300 transparent input bytes. One Ironwood note with two inputs of `p2pkh` and
one input of `wideLegacy` has 350 transparent input bytes, and the byte budget is the first limit
that the layout breaks. -/
example :
    let three := (((ironwoodCounts 1).addOne (.transparent p2pkh)).addOne
      (.transparent p2pkh)).addOne (.transparent p2pkh)
    let mixed := (((ironwoodCounts 1).addOne (.transparent p2pkh)).addOne
      (.transparent p2pkh)).addOne (.transparent wideLegacy)
    (smallLayout.layout nu8Context ironwoodOne three).transparent.totalInputBytes = 300 ∧
      budget300.WithinLimits smallLayout (smallLayout.layout nu8Context ironwoodOne three) ∧
      (smallLayout.layout nu8Context ironwoodOne mixed).transparent.totalInputBytes = 350 ∧
      budget300.firstBreak? smallLayout (smallLayout.layout nu8Context ironwoodOne mixed) =
        some .transparentInputBytes := by
  decide

/-! ## The size bound and the byte budget -/

/-- A layout context whose size estimate is `other` bytes plus the transparent input bytes. The
argument `other` stands for the estimated bytes of the other parts of a transaction. The context
has the input sizes of version 6: 150 bytes for an input of `p2pkh`. The estimate is an arithmetic
case for the order of the limits, and not the estimate of a wallet. -/
def otherBytes (other : Nat) : LayoutContext :=
  { v6Layout with sizeEstimate := fun L => other + L.transparent.totalInputBytes }

/-- Under the default limits, with the size bound 320,000 and the byte budget 200,000 bytes:
1,200 inputs of `p2pkh`, 180,000 bytes, beside 150,000 other estimated bytes break the size bound
alone; 1,400 inputs, 210,000 bytes, beside 10,000 other bytes break the byte budget alone; and
1,400 inputs beside 150,000 other bytes break both, and the first limit that the layout breaks is
the size bound. -/
example :
    let layoutOf (other n : Nat) :=
      (otherBytes other).layout nu8Context ironwoodOne (countsAt p2pkh n)
    (layoutOf 150_000 1_200).transparent.totalInputBytes = 180_000 ∧
      defaultLimits.firstBreak? (otherBytes 150_000) (layoutOf 150_000 1_200) = some .size ∧
      defaultLimits.Respects (otherBytes 150_000) (layoutOf 150_000 1_200) .transparentInputBytes ∧
      (layoutOf 10_000 1_400).transparent.totalInputBytes = 210_000 ∧
      defaultLimits.Respects (otherBytes 10_000) (layoutOf 10_000 1_400) .size ∧
      defaultLimits.firstBreak? (otherBytes 10_000) (layoutOf 10_000 1_400) =
        some .transparentInputBytes ∧
      ¬ defaultLimits.Respects (otherBytes 150_000) (layoutOf 150_000 1_400)
        .transparentInputBytes ∧
      defaultLimits.firstBreak? (otherBytes 150_000) (layoutOf 150_000 1_400) = some .size := by
  decide

/-! ## One more input, and more inputs -/

/-- One more input of `wideLegacy` adds 150 transparent input bytes under `smallLayout`, for all
spend counts, by `LayoutContext.layout_totalInputBytes_addOne`. -/
example (counts : SpendCounts) :
    (smallLayout.layout nu8Context ironwoodOne
        (counts.addOne (.transparent wideLegacy))).transparent.totalInputBytes =
      (smallLayout.layout nu8Context ironwoodOne counts).transparent.totalInputBytes + 150 :=
  LayoutContext.layout_totalInputBytes_addOne smallLayout nu8Context ironwoodOne counts wideLegacy

/-- The transparent input bytes do not fall when the spend counts grow, in two change modes: two
inputs of `p2pkh` with the change in Ironwood have at most the bytes of three inputs with the
change in Sapling, by `LayoutContext.totalInputBytes_layout_le`. The values are 200 and 300. -/
example :
    (smallLayout.layout nu8Context ironwoodOne (countsAt p2pkh 2)).transparent.totalInputBytes ≤
        (smallLayout.layout nu8Context saplingOne (countsAt p2pkh 3)).transparent.totalInputBytes ∧
      (smallLayout.layout nu8Context saplingOne (countsAt p2pkh 3)).transparent.totalInputBytes =
        300 :=
  ⟨LayoutContext.totalInputBytes_layout_le (fun k => by
      unfold countsAt SpendCounts.single
      split <;> omega) smallLayout nu8Context ironwoodOne saplingOne, by decide⟩

end InputSelection.Examples.BudgetCases
