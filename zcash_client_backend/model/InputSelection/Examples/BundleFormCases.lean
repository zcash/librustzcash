import InputSelection.Cap
import InputSelection.LayoutOutputs
import InputSelection.Examples.PaddingFixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for the form of a bundle

The form of a bundle for each style, each closure state and an input from outside its value pool;
the numbers of a Sapling bundle in each form, with and without a real output; the Sapling bundle,
the mode fee and the sum of the ZIP 218 numbers of a transaction with one Sapling note, for each
closure state of Sapling, and of one without a Sapling note while Sapling is not active; the numbers
of Orchard and Ironwood bundles, which do not depend on the closure state; the first Sapling spend
beside Ironwood notes; a mode fee that falls with the first input from outside Sapling; the cap of
Sapling in each closure state, and a layout with fewer spends than the cap that breaks the limit;
the form of a bundle under rule V2; and the numbers of a transaction that rule V2 refuses. The root
module `InputSelection` and the model modules import no example module. `lake build` checks every
example module. -/

namespace InputSelection.Examples.BundleFormCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU8 zeroPaymentInSapling ironwoodOne saplingOne countsOf nu8Context nu8Layout defaultLimits)
open InputSelection.Examples.PaddingFixtures (numbers)
open InputSelection.Examples.TransparentFixtures (p2pkh v7Layout)

/-! ## The form for each closure state -/

/-- The closure states, from the least strict one to the strictest one. -/
def states : List Closure := [.notClosed, .firstStage, .secondStage, .notActive]

/-- The form of a bundle with separate spends and outputs, as the Sapling bundle has them. The first
list is for a transaction without an input from outside the value pool, and the second is for one
with one such input. Only the first stage of closure makes a difference between the two. -/
example :
    states.map (BundleStyle.spendsAndOutputs.form · 0) =
        [.padded, .padded, .realOutputsOnly, .realOutputsOnly] ∧
      states.map (BundleStyle.spendsAndOutputs.form · 1) =
        [.padded, .realOutputsOnly, .realOutputsOnly, .realOutputsOnly] := by
  decide

/-- The form of an action bundle, as Orchard and Ironwood have them, is `BundleForm.padded` in every
closure state, by `BundleStyle.form_of_action`. -/
example (closure : Closure) (outsideCount : Nat) :
    BundleStyle.sharedActions.form closure outsideCount = .padded ∧
      BundleStyle.separateActions.form closure outsideCount = .padded :=
  ⟨BundleStyle.form_of_action (by decide) _ _, BundleStyle.form_of_action (by decide) _ _⟩

/-- The numbers of a bundle with separate spends and outputs in the two forms, for one spend, for
three spends, and for three spends with one real output: spends, real outputs, dummy outputs,
logical actions and the ZIP 218 number. In the form `BundleForm.realOutputsOnly`, a builder adds no
dummy output to the real output. -/
example :
    let numbersOf := fun (form : BundleForm) => [(1, 0), (3, 0), (3, 1)].map fun (s, o) =>
      numbers (BundleLayout.ofCounts .spendsAndOutputs form .default s o)
    numbersOf .padded = [[1, 0, 2, 2, 3], [3, 0, 2, 3, 5], [3, 1, 1, 3, 5]] ∧
      numbersOf .realOutputsOnly = [[1, 0, 0, 1, 1], [3, 0, 0, 3, 3], [3, 1, 0, 3, 4]] := by
  decide

/-! ## A transaction for each closure state -/

/-- The context `nu8Context` with the closure state `closure` for Sapling. The payment of 40,000 is
in Ironwood, and Ironwood is open. -/
def withSapling (closure : Closure) : RuleContext :=
  { nu8Context with closures := fun
      | .sapling => closure
      | x => fromNU8 x }

/-- The values of the transaction with the spend counts `counts` and one change output in Ironwood,
for the layout context `v7Layout`, which has the sizes of the transparent inputs, and for the
closure state `closure` of Sapling: the numbers of its Sapling bundle, its mode fee under the
standard ZIP 317 rule with the marginal fee 1,000, and the sum of its ZIP 218 numbers. -/
def valuesOf (closure : Closure) (counts : SpendCounts) : List Nat × Nat × Nat :=
  let ctx := withSapling closure
  let L := v7Layout.layout ctx ironwoodOne counts
  (numbers (L.shielded .sapling),
    v7Layout.modeFeeUnder (.standard 1_000 .standardFromNU8) ctx ironwoodOne counts,
    L.zip218Total)

/-- One Sapling note alone. The Sapling bundle has two dummy outputs while Sapling is open and in
the first stage of closure, and none in the second stage. The Ironwood bundle has the payment and
the change output, in two actions. The layout is a function of all spend counts, so it also has a
value for a Sapling note while Sapling is not active: the bundle has no dummy output. Rule V2
refuses that candidate. -/
example :
    valuesOf .notClosed (countsOf 1 0 0) = ([1, 0, 2, 2, 3], 4_000, 5) ∧
      valuesOf .firstStage (countsOf 1 0 0) = ([1, 0, 2, 2, 3], 4_000, 5) ∧
      valuesOf .secondStage (countsOf 1 0 0) = ([1, 0, 0, 1, 1], 3_000, 3) ∧
      valuesOf .notActive (countsOf 1 0 0) = ([1, 0, 0, 1, 1], 3_000, 3) ∧
      ¬ (withSapling .notActive).RuleV2Holds
        { counts := countsOf 1 0 0, totals := countsOf 50_000 0 0 } ironwoodOne := by
  decide

/-- One Ironwood note, while Sapling is not active. Rule V2 holds. The transaction has no Sapling
bundle: each number of the bundle is 0. The Ironwood bundle has two actions, and they are all
logical actions of the transaction. -/
example :
    valuesOf .notActive (countsOf 0 0 1) = ([0, 0, 0, 0, 0], 2_000, 2) ∧
      (withSapling .notActive).RuleV2Holds
        { counts := countsOf 0 0 1, totals := countsOf 0 0 50_000 } ironwoodOne := by
  decide

/-- One Sapling note and one Ironwood note, for the three states in which a transaction can spend a
Sapling note. The Ironwood note is an input from outside Sapling, so the Sapling bundle has no
output in the first stage of closure. The Ironwood spend and an output share an action. -/
example :
    valuesOf .notClosed (countsOf 1 0 1) = ([1, 0, 2, 2, 3], 4_000, 5) ∧
      valuesOf .firstStage (countsOf 1 0 1) = ([1, 0, 0, 1, 1], 3_000, 3) ∧
      valuesOf .secondStage (countsOf 1 0 1) = ([1, 0, 0, 1, 1], 3_000, 3) := by
  decide

/-- One Sapling note and one P2PKH output, for the same three states. A transparent input is an
input from outside Sapling too. The transparent part has one logical action. -/
example :
    let counts := (countsOf 1 0 0).addOne (.transparent p2pkh)
    valuesOf .notClosed counts = ([1, 0, 2, 2, 3], 5_000, 5) ∧
      valuesOf .firstStage counts = ([1, 0, 0, 1, 1], 4_000, 3) ∧
      valuesOf .secondStage counts = ([1, 0, 0, 1, 1], 4_000, 3) := by
  decide

/-- With at least two Sapling notes and no real Sapling output, the dummy outputs add no logical
action. The mode fee with three Sapling notes and one Ironwood note is the same for the same three
states, and the sum of the ZIP 218 numbers is lower by 2 without dummy outputs. -/
example :
    valuesOf .notClosed (countsOf 3 0 1) = ([3, 0, 2, 3, 5], 5_000, 7) ∧
      valuesOf .firstStage (countsOf 3 0 1) = ([3, 0, 0, 3, 3], 5_000, 5) ∧
      valuesOf .secondStage (countsOf 3 0 1) = ([3, 0, 0, 3, 3], 5_000, 5) := by
  decide

/-- The Orchard bundle of a transaction with one Orchard note, and its Ironwood bundle with the
payment and one change output, for each closure state of Orchard, with a Sapling note as an input
from outside. The two bundles are the same in all four states: the Orchard bundle has two actions,
with two dummy outputs. While Orchard is not active, rule V2 refuses the candidate, and without the
Orchard note the transaction has no Orchard bundle. -/
example :
    let ctxOf := fun closure => { nu8Context with closures := fun
      | .orchard => closure
      | x => fromNU8 x }
    states.map (fun closure =>
        let L := nu8Layout.layout (ctxOf closure) ironwoodOne (countsOf 1 1 0)
        (numbers (L.shielded .orchard), numbers (L.shielded .ironwood))) =
        List.replicate 4 ([1, 0, 2, 2, 2], [0, 2, 0, 2, 2]) ∧
      ¬ (ctxOf .notActive).RuleV2Holds
        { counts := countsOf 1 1 0, totals := countsOf 50_000 50_000 0 } ironwoodOne ∧
      numbers ((nu8Layout.layout (ctxOf .notActive) ironwoodOne (countsOf 1 0 0)).shielded
        .orchard) = [0, 0, 0, 0, 0] := by
  decide

/-! ## The first spend without dummy outputs -/

/-- A first Sapling spend beside three Ironwood notes, in the first stage of closure. The Sapling
bundle has no dummy output, so the spend adds one logical action, by
`BundleLayout.firstSpendActions_spendsAndOutputs_realOutputsOnly`. The mode fee rises by at most the
floor, by `LayoutContext.modeFeeUnder_addOne_le_firstSpend`. -/
example :
    let feeOf := nu8Layout.modeFeeUnder (.standard 1_000 .standardFromNU8) nu8Context ironwoodOne
    nu8Layout.firstSpendActions nu8Context (countsOf 0 0 3) .sapling = 1 ∧
      feeOf ((countsOf 0 0 3).addOne (.notes .sapling)) ≤ feeOf (countsOf 0 0 3) + 1_000 := by
  have hform : nu8Layout.form nu8Context (countsOf 0 0 3) .sapling = .realOutputsOnly := by decide
  have hfirst : nu8Layout.firstSpendActions nu8Context (countsOf 0 0 3) .sapling = 1 := by
    rw [LayoutContext.firstSpendActions, hform]
    exact BundleLayout.firstSpendActions_spendsAndOutputs_realOutputsOnly _
  have hle := LayoutContext.modeFeeUnder_addOne_le_firstSpend nu8Layout
    (.standard 1_000 .standardFromNU8) nu8Context ironwoodOne (countsOf 0 0 3) .sapling
  rw [hfirst] at hle
  exact ⟨hfirst, hle⟩

/-! ## The form under rule V2 -/

/-- The Sapling bundle of a candidate with one Sapling note and one Ironwood note, by
`LayoutContext.layout_of_realOutputsOnly`: rule V2 holds with one change output in Ironwood, and the
bundle has one spend, no output, one logical action and the ZIP 218 number 1. -/
example :
    let c : Candidate := { counts := countsOf 1 0 1, totals := countsOf 30_000 0 50_000 }
    (nu8Layout.layout nu8Context ironwoodOne c.counts).shielded .sapling =
      { spends := 1, realOutputs := 0, dummyOutputs := 0, logicalActions := 1, zip218Count := 1 } :=
  LayoutContext.layout_of_realOutputsOnly
    (c := { counts := countsOf 1 0 1, totals := countsOf 30_000 0 50_000 }) (m := ironwoodOne)
    (by decide) (by decide)

/-- Change in Sapling, in the first stage of closure. Rule V2 holds only without an input from
outside Sapling, so the bundle of the change has the form `BundleForm.padded`
(`LayoutContext.form_eq_padded_of_changePool`). The transaction then has at least the 2 grace
actions of the standard rule, and its mode fee is 1,000 times its total logical actions, for every
candidate `c`. -/
example (c : Candidate) (hv2 : nu8Context.RuleV2Holds c saplingOne) :
    nu8Layout.modeFeeUnder (.standard 1_000 .standardFromNU8) nu8Context saplingOne c.counts =
      1_000 * (nu8Layout.layout nu8Context saplingOne c.counts).totalLogicalActions
        (.standard 1_000 .standardFromNU8) :=
  LayoutContext.modeFeeUnder_zip317_of_graceActions_le .standardFromNU8 (lctx := nu8Layout)
    (y := .sapling) (counts := c.counts) (fun h => absurd h (by decide)) (fun _ => Nat.le_refl _)
    (LayoutContext.form_eq_padded_of_changePool hv2 rfl nu8Layout) .one

/-- The Sapling bundle of every candidate `c` that satisfies rule V2 in a change mode `m`, with
Sapling in the first stage of closure, by `LayoutContext.layout_outputs_of_ruleV2`. With an input
from outside Sapling, the bundle has as many spends as `c` has Sapling notes, and no output. -/
example (c : Candidate) (m : ChangeMode) (hv2 : nu8Context.RuleV2Holds c m)
    (houtside : sumClassesExcept c.counts (.notes .sapling) ≠ 0) :
    let b := (nu8Layout.layout nu8Context m c.counts).shielded .sapling
    (b.spends, b.realOutputs + b.dummyOutputs) = (c.counts (.notes .sapling), 0) :=
  (LayoutContext.layout_outputs_of_ruleV2 (lctx := nu8Layout) (x := .sapling) hv2 rfl).trans
    (congrArg (Prod.mk _) (ite_eq_right houtside))

/-- The Orchard bundle of every transaction in `nu8Context`, by `LayoutContext.layout_outputs`. The
bundle has separate actions, and its outputs are the actions for the spends plus the real outputs,
also in the first stage of closure beside an input from outside Orchard. -/
example (counts : SpendCounts) (m : ChangeMode) :
    let b := (nu8Layout.layout nu8Context m counts).shielded .orchard
    b.realOutputs + b.dummyOutputs = BundlePadding.default.actions
      (counts (.notes .orchard) + nu8Context.payouts.outputCountIn m.destination .orchard) :=
  (LayoutContext.layout_outputs nu8Layout nu8Context m counts .orchard).2.2

/-! ## A mode fee that falls -/

/-- The mode fee falls with the first input from outside Sapling. In the first stage of closure, the
transaction with one Sapling note has the mode fee 4,000. With one Ironwood note more it is 3,000: a
builder adds no dummy output to the Sapling bundle, and the Ironwood spend and an output share an
action. So the hypothesis of `LayoutContext.modeFeeUnder_le_of_counts_le` that the source classes
are the same is needed: each spend count grows or stays the same. -/
example :
    let feeOf := nu8Layout.modeFeeUnder (.standard 1_000 .standardFromNU8) nu8Context ironwoodOne
    (∀ k, countsOf 1 0 0 k ≤ countsOf 1 0 1 k) ∧
      ¬ LeSameSources (countsOf 1 0 0) (countsOf 1 0 1) ∧
      feeOf (countsOf 1 0 0) = 4_000 ∧ feeOf (countsOf 1 0 1) = 3_000 := by
  decide

/-! ## The cap -/

/-- The caps under the default limits, for each closure state of Sapling. The limit on the Sapling
bundle is 300. While Sapling is open, the cap is that limit less the two dummy outputs. In every
other state, a Sapling bundle can be without dummy outputs, and the cap is the limit itself. -/
example :
    states.map (fun closure =>
        defaultLimits.cap nu8Layout (withSapling closure).closures .sapling) =
        [298, 300, 300, 300] ∧
      states.map (fun closure => defaultLimits.cap nu8Layout (fun _ => closure) .orchard) =
        [101, 101, 101, 101] := by
  decide

/-- Spend counts at most the cap that break the limit. In the first stage of closure, 299 Sapling
notes alone have two dummy outputs, and break the limit 300 on the Sapling bundle with the ZIP 218
number 301. The same notes with one Ironwood note have the ZIP 218 number 299 and are within the
limits. So more inputs can be within the limits when fewer are not. -/
example :
    let layoutOf := nu8Layout.layout nu8Context ironwoodOne
    299 ≤ defaultLimits.cap nu8Layout nu8Context.closures .sapling ∧
      ((layoutOf (countsOf 299 0 0)).shielded .sapling).zip218Count = 301 ∧
      defaultLimits.firstBreak? nu8Layout (layoutOf (countsOf 299 0 0)) =
        some (.bundle .sapling) ∧
      ((layoutOf (countsOf 299 0 1)).shielded .sapling).zip218Count = 299 ∧
      defaultLimits.WithinLimits nu8Layout (layoutOf (countsOf 299 0 1)) := by
  decide

/-! ## A real output beside an input from outside -/

/-- A Sapling output beside an input from outside Sapling, in the first stage of closure. Rule V2
refuses the transaction. The layout has the numbers of a builder that adds no dummy output: one
spend and one real output, one logical action, and the ZIP 218 number 2. The first part is a payment
of the value zero in Sapling. The second is one change output in Sapling, with one logical action,
less than the two of a padded bundle. So the hypothesis on the form in
`LayoutContext.padding_le_logicalActions_layout` is needed. -/
example :
    let ctx := { nu8Context with payouts := zeroPaymentInSapling }
    let c : Candidate := { counts := countsOf 1 0 1, totals := countsOf 30_000 0 50_000 }
    numbers ((nu8Layout.layout ctx ironwoodOne c.counts).shielded .sapling) = [1, 1, 0, 1, 2] ∧
      ¬ ctx.RuleV2Holds c ironwoodOne ∧
      ((nu8Layout.layout nu8Context saplingOne c.counts).shielded .sapling).logicalActions = 1 ∧
      ¬ nu8Context.RuleV2Holds c saplingOne := by
  decide

end InputSelection.Examples.BundleFormCases
