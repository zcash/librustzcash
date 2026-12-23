import InputSelection.ReportLimit
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for the byte budget of the transparent inputs

The byte budget 300 with legacy classes of 100 and 150 bytes, with their caps; the cap of a P2PKH
input of version 7 under the default limits; the size bound alone, the byte budget alone and both
broken, with the size bound first; a cap that is not reached; the cap as an upper bound, and a cap
of 0; one more input of a transparent input class; the transparent input bytes as the spend
counts grow, in two change modes; a candidate of notes with a transparent payment within the byte
budget; and the limit of a report "limit exceeded", which is never the byte budget. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.BudgetCases

open InputSelection
open InputSelection.Examples.Fixtures (nu8Context nu8Layout ironwoodOne saplingOne ironwoodCounts
  defaultLimits partialEstimate ironwoodPayment requestSearch)
open InputSelection.Examples.TransparentFixtures (slot0 slot1 p2pkh v6Layout v7Layout countsAt)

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

/-- With the byte budget 300, the cap of `p2pkh` (100 bytes) is 3 and the cap of `wideLegacy` (150
bytes) is 2. One Ironwood note and three inputs of `p2pkh` are within the limits: 300 transparent
input bytes. One Ironwood note with two inputs of `p2pkh` and one input of `wideLegacy` has 350
transparent input bytes, and the byte budget is the first limit that the layout breaks. -/
example :
    let three := (((ironwoodCounts 1).addOne (.transparent p2pkh)).addOne
      (.transparent p2pkh)).addOne (.transparent p2pkh)
    let mixed := (((ironwoodCounts 1).addOne (.transparent p2pkh)).addOne
      (.transparent p2pkh)).addOne (.transparent wideLegacy)
    budget300.transparentCap smallLayout p2pkh = 3 ∧
      budget300.transparentCap smallLayout wideLegacy = 2 ∧
      (smallLayout.layout nu8Context ironwoodOne three).transparent.totalInputBytes = 300 ∧
      budget300.WithinLimits smallLayout (smallLayout.layout nu8Context ironwoodOne three) ∧
      (smallLayout.layout nu8Context ironwoodOne mixed).transparent.totalInputBytes = 350 ∧
      budget300.firstBreak? smallLayout (smallLayout.layout nu8Context ironwoodOne mixed) =
        some .transparentInputBytes := by
  decide

/-- The cap of `p2pkh` under the default limits, at version 7 (151 bytes): the byte budget 200,000
divided by 151 is 1,324, and the size bound 320,000 divided by 151 is 2,119, each rounded down. The
cap is 1,324. -/
example :
    defaultLimits.transparentInputBudget / v7Layout.classSize p2pkh = 1_324 ∧
      defaultLimits.sizeBound / v7Layout.classSize p2pkh = 2_119 ∧
      defaultLimits.transparentCap v7Layout p2pkh = 1_324 := by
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

/-- A cap that is not reached. With 150,000 other estimated bytes under the default limits, the cap
of `p2pkh` (150 bytes) is `min (200,000 / 150) (320,000 / 150) = 1,333`. The layout with 1,133
inputs is within the limits: 319,950 estimated bytes. The layout with 1,134 inputs breaks the size
bound. -/
example :
    let layoutOf (n : Nat) := (otherBytes 150_000).layout nu8Context ironwoodOne (countsAt p2pkh n)
    defaultLimits.transparentCap (otherBytes 150_000) p2pkh = 1_333 ∧
      defaultLimits.WithinLimits (otherBytes 150_000) (layoutOf 1_133) ∧
      defaultLimits.firstBreak? (otherBytes 150_000) (layoutOf 1_134) = some .size := by
  decide

/-! ## The cap as an upper bound -/

/-- The size estimate `partialEstimate` of `v7Layout` has at least the input bytes of each
transparent input class: it holds the transparent input bytes as a summand. -/
theorem v7Layout_coversTransparentInputs : v7Layout.EstimateCoversTransparentInputs := by
  intro closures spends outputs transparent t
  have h := TransparentLayout.inputBytes_le_totalInputBytes transparent t
  show _ ≤ partialEstimate
    (TransactionLayout.ofCounts v7Layout.style closures v7Layout.padding spends outputs transparent)
  unfold partialEstimate
  rw [show (TransactionLayout.ofCounts v7Layout.style closures v7Layout.padding spends outputs
    transparent).transparent = transparent from rfl]
  omega

/-- Every layout within the default limits under `v7Layout` has at most 1,324 inputs of `p2pkh`, by
`Limits.counts_le_transparentCap`. -/
example (counts : SpendCounts)
    (h : defaultLimits.WithinLimits v7Layout (v7Layout.layout nu8Context ironwoodOne counts)) :
    counts (.transparent p2pkh) ≤ 1_324 :=
  Limits.counts_le_transparentCap v7Layout_coversTransparentInputs (by decide) h

/-- A class whose cap is 0 is not a source class. With the byte budget 100, the cap of `p2pkh` (151
bytes) is 0, and every layout within the limits under `v7Layout` has no input of `p2pkh`, by
`Limits.counts_eq_zero_of_transparentCap_eq_zero`. -/
example (counts : SpendCounts)
    (h : ({ defaultLimits with transparentInputBudget := 100 } : Limits).WithinLimits v7Layout
      (v7Layout.layout nu8Context ironwoodOne counts)) :
    counts (.transparent p2pkh) = 0 :=
  Limits.counts_eq_zero_of_transparentCap_eq_zero v7Layout_coversTransparentInputs (by decide)
    (by decide) h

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

/-! ## Candidates of notes -/

/-- The context `nu8Context` with one more payout: a transparent payment of 10,000 to a P2PKH
output. -/
def transparentPayContext : RuleContext :=
  { nu8Context with
    payouts := { ironwoodPayment with
      transparentPayments := [{ value := 10_000, size := p2pkhOutputSize }] } }

/-- A candidate of notes with a transparent payment is within the byte budget. With two Ironwood
notes and the transparent payment of `transparentPayContext`, the transparent input bytes under
`v7Layout` are 0, and the layout respects the byte budget of the default limits, by
`Limits.respects_transparentInputBytes_of_notes`. The byte budget is not the first limit that the
layout breaks, by `Limits.firstBreak?_ne_transparentInputBytes_of_notes`. -/
example :
    (v7Layout.layout transparentPayContext ironwoodOne
        (ironwoodCounts 2)).transparent.totalInputBytes = 0 ∧
      defaultLimits.Respects v7Layout
        (v7Layout.layout transparentPayContext ironwoodOne (ironwoodCounts 2))
        .transparentInputBytes ∧
      defaultLimits.firstBreak? v7Layout
        (v7Layout.layout transparentPayContext ironwoodOne (ironwoodCounts 2)) ≠
        some .transparentInputBytes :=
  ⟨by decide,
    Limits.respects_transparentInputBytes_of_notes
      (fun _ hk => InputClass.ofPools_of_pool?_eq_none _ 0 hk) v7Layout transparentPayContext
      ironwoodOne,
    Limits.firstBreak?_ne_transparentInputBytes_of_notes
      (fun _ hk => InputClass.ofPools_of_pool?_eq_none _ 0 hk) v7Layout transparentPayContext
      ironwoodOne⟩

/-- The limit of a report "limit exceeded" is never the byte budget. For the fixed context
`requestSearch` and all note lists `lists`, a report "limit exceeded" with the limit `k` has
`k ≠ .transparentInputBytes`, by
`SearchContext.runRequestReport_limitExceeded_ne_transparentInputBytes`. -/
example (lists : SearchLists) (k : Limit)
    (h : requestSearch.runRequestReport lists = .ok (.failure (some (.limitExceeded k)))) :
    k ≠ .transparentInputBytes :=
  SearchContext.runRequestReport_limitExceeded_ne_transparentInputBytes h

end InputSelection.Examples.BudgetCases
