import InputSelection.LayoutClosure

/-!
# The spends and the outputs of a bundle in each closure state

This module states the form of a bundle of a transaction in one place, in terms of its spends and
its outputs. The outputs of a bundle are its real outputs and its dummy outputs. The number of
outputs of the bundle of a value pool follows from these values: the style of the bundle, the
closure state of the value pool, the padding that the caller passes for an action bundle, the spend
counts, and the number of real outputs. The theorems are:

* for every candidate and every change mode, also those that the rules refuse
  (`LayoutContext.layout_outputs`);
* for a candidate for which rule V2 holds (`LayoutContext.layout_outputs_of_ruleV2`). Such a bundle
  with separate spends and outputs has no output at all in the first stage of closure beside an
  input from outside the value pool, and in the second stage of closure. For a value pool that is
  not active, it is empty.

The two numbers of the bundle that count toward the transaction follow from the spends and the
outputs. The logical actions are the larger of the two (`BundleLayout.logicalActions_ofCounts`). The
ZIP 218 number is their sum for a bundle with separate spends and outputs, and the number of actions
for an action bundle (`BundleLayout.ofCounts`).

No definition or theorem of this module names a particular value pool. -/

namespace InputSelection

namespace LayoutContext

/-- The spends and the outputs of the bundle of a value pool `x`. Let the transaction have
`s = counts (.notes x)` spends and `o = ctx.payouts.outputCountIn m.destination x` real outputs in
`x`. Then the bundle has `s` spends and `o` real outputs. Write `padded` for the outputs of a bundle
with separate spends and outputs in the form `BundleForm.padded`: 0 when `s` and `o` are 0, and the
larger of `o` and `defaultPaddingMinimum` otherwise. The number of outputs, real and dummy, is:

* for separate spends and outputs, by the closure state of `x`:
  * open: `padded`;
  * first stage of closure: `padded` when every input is a note of `x`, and `o` when the transaction
    has an input from outside `x`;
  * second stage of closure, and not active: `o`;
* for an action bundle, in every closure state: the number of its actions, which is
  `BundlePadding.actions` of the padding of `x` for `max s o` requested actions, or for `s + o` with
  separate actions. When `s` and `o` are 0, that number is 0, or positive for a padding that
  requires the bundle. -/
theorem layout_outputs (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (x : Pool) :
    let b := (lctx.layout ctx m counts).shielded x
    let s := counts (.notes x)
    let o := ctx.payouts.outputCountIn m.destination x
    let padded := if s = 0 ∧ o = 0 then 0 else max o defaultPaddingMinimum
    b.spends = s ∧ b.realOutputs = o ∧
      b.realOutputs + b.dummyOutputs =
        match lctx.style x with
        | .spendsAndOutputs =>
          match ctx.closures x with
          | .notClosed => padded
          | .firstStage => if sumClassesExcept counts (.notes x) = 0 then padded else o
          | .secondStage => o
          | .notActive => o
        | .sharedActions => (lctx.padding x).actions (max s o)
        | .separateActions => (lctx.padding x).actions (s + o) := by
  intro b s o padded
  refine ⟨layout_spends .., BundleLayout.realOutputs_ofCounts .., ?_⟩
  have hb : b =
      BundleLayout.ofCounts (lctx.style x) (lctx.form ctx counts x) (lctx.padding x) s o :=
    layout_apply ..
  have hpadded : ∀ padding,
      (BundleLayout.ofCounts .spendsAndOutputs .padded padding s o).realOutputs +
        (BundleLayout.ofCounts .spendsAndOutputs .padded padding s o).dummyOutputs = padded := by
    intro padding
    by_cases hz : s = 0 ∧ o = 0
    · rw [show padded = 0 from ite_eq_left hz, hz.1, hz.2]
      rfl
    · rw [show padded = _ from ite_eq_right hz]
      exact BundleLayout.outputs_ofCounts_spendsAndOutputs_padded (by omega) padding
  have hreal : ∀ padding,
      (BundleLayout.ofCounts .spendsAndOutputs .realOutputsOnly padding s o).realOutputs +
        (BundleLayout.ofCounts .spendsAndOutputs .realOutputsOnly padding s o).dummyOutputs =
      o := by
    intro padding
    rw [BundleLayout.dummyOutputs_ofCounts_realOutputsOnly, BundleLayout.realOutputs_ofCounts,
      Nat.add_zero]
  rw [hb]
  unfold form
  cases lctx.style x with
  | spendsAndOutputs =>
    cases ctx.closures x with
    | notClosed => exact hpadded _
    | firstStage =>
      dsimp only [BundleStyle.form]
      split
      · exact hpadded _
      · exact hreal _
    | secondStage => exact hreal _
    | notActive => exact hreal _
  | sharedActions => exact BundleLayout.outputs_ofCounts_action (by decide) ..
  | separateActions => exact BundleLayout.outputs_ofCounts_action (by decide) ..

/-- The spends and the outputs of a bundle with separate spends and outputs, when rule V2 holds. Let
rule V2 hold for the candidate `c` in the change mode `m`, and let the bundle of the value pool `x`
have that style. With `s`, `o` and `padded` as in `LayoutContext.layout_outputs`, the number of
spends and the number of outputs, real and dummy, are:

* open: `s` spends and `padded` outputs;
* first stage of closure: `s` spends, and `padded` outputs when every input is a note of `x`, or no
  output when the transaction has an input from outside `x`;
* second stage of closure: `s` spends and no output;
* not active: no spend and no output. -/
theorem layout_outputs_of_ruleV2 {lctx : LayoutContext} {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} {x : Pool} (hv2 : ctx.RuleV2Holds c m)
    (hstyle : lctx.style x = .spendsAndOutputs) :
    let b := (lctx.layout ctx m c.counts).shielded x
    let s := c.counts (.notes x)
    let o := ctx.payouts.outputCountIn m.destination x
    let padded := if s = 0 ∧ o = 0 then 0 else max o defaultPaddingMinimum
    (b.spends, b.realOutputs + b.dummyOutputs) =
      match ctx.closures x with
      | .notClosed => (s, padded)
      | .firstStage => (s, if sumClassesExcept c.counts (.notes x) = 0 then padded else 0)
      | .secondStage => (s, 0)
      | .notActive => (0, 0) := by
  intro b s o padded
  obtain ⟨hs, _, ho⟩ := layout_outputs lctx ctx m c.counts x
  rw [hstyle] at ho
  have hv : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) x := hv2 x
  unfold RuleV2At at hv
  refine Prod.ext_iff.mpr ?_
  cases hc : ctx.closures x with
  | notClosed =>
    rw [hc] at ho
    exact ⟨hs, ho⟩
  | firstStage =>
    rw [hc] at ho hv
    refine ⟨hs, ?_⟩
    show b.realOutputs + b.dummyOutputs =
      if sumClassesExcept c.counts (.notes x) = 0 then padded else 0
    dsimp only at ho
    by_cases hzero : sumClassesExcept c.counts (.notes x) = 0
    · rw [ite_eq_left hzero] at ho ⊢
      exact ho
    · have hreal : o = 0 := hv.2.resolve_right hzero
      rw [ite_eq_right hzero] at ho ⊢
      exact ho.trans hreal
  | secondStage =>
    rw [hc] at ho hv
    exact ⟨hs, ho.trans hv⟩
  | notActive =>
    rw [hc] at ho hv
    exact ⟨hs.trans hv.1, ho.trans hv.2⟩

end LayoutContext

end InputSelection
