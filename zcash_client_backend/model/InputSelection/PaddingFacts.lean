import InputSelection.ModeFee

/-!
# The layout for a padding of the caller

This module holds the facts about the layout that depend on the padding that the caller passes
for an action bundle. The facts are the layout with the default padding, the logical actions that
the first spend adds to a bundle without spends and real outputs
(`BundleLayout.firstSpendActions`) for each padding, and the bundle that a padding requires in a
value pool where the transaction has no spend and no real output.

## The first spend

The first spend of a bundle without spends and real outputs adds `BundleLayout.firstSpendActions`
logical actions. When the padding of the bundle does not require it, the number is the logical
actions of a bundle with one spend and no real output: `defaultPaddingMinimum` for a bundle whose
outputs a builder pads, 1 for a bundle with separate spends and outputs in the form
`BundleForm.realOutputsOnly`, and `max 1 padding.minimum` for an action bundle. When the padding
requires an action bundle, the bundle has `max padding.minimum 1` actions without a spend, and the
first spend adds no logical action.

## A required bundle

An action bundle that its padding requires has `max padding.minimum 1` actions also when the
transaction has no spend and no real output in its value pool. Each action holds a dummy spend
and a dummy output. These actions count toward the logical actions of the transaction and
toward the sum of its ZIP 218 numbers.
-/

namespace InputSelection

namespace BundleLayout

/-! ## The default padding -/

/-- The layout of one bundle with the default padding. Let `s` be the spends, `o` the real
outputs, and `p = defaultPaddingMinimum`. For `s = 0` and `o = 0`, the layout is `empty` for
every style. Otherwise the layout is:

* `spendsAndOutputs` in the form `realOutputsOnly`: no dummy output, `max s o` logical actions, and
  the ZIP 218 number `s + o`;
* `spendsAndOutputs` in the form `padded`: `max o p - o` dummy outputs, `max s (max o p)` logical
  actions, and the ZIP 218 number `s + max o p`;
* `sharedActions`: the layout `ofActions s o (max (max s o) p)`;
* `separateActions`: the layout `ofActions s o (max (s + o) p)`. -/
theorem ofCounts_default (style : BundleStyle) (form : BundleForm) (s o : Nat) :
    ofCounts style form .default s o =
      if s = 0 ∧ o = 0 then empty
      else
        match style with
        | .spendsAndOutputs =>
          match form with
          | .realOutputsOnly =>
            { spends := s, realOutputs := o, dummyOutputs := 0, logicalActions := max s o,
              zip218Count := s + o }
          | .padded =>
            { spends := s, realOutputs := o, dummyOutputs := max o defaultPaddingMinimum - o,
              logicalActions := max s (max o defaultPaddingMinimum),
              zip218Count := s + max o defaultPaddingMinimum }
        | .sharedActions => ofActions s o (max (max s o) defaultPaddingMinimum)
        | .separateActions => ofActions s o (max (s + o) defaultPaddingMinimum) := by
  by_cases hz : s = 0 ∧ o = 0
  · obtain ⟨hs, ho⟩ := hz
    subst hs
    subst ho
    rw [ofCounts_empty rfl]
    rfl
  · rw [ite_eq_right hz]
    cases style with
    | spendsAndOutputs => cases form <;> simp only [ofCounts, ite_eq_right hz]
    | sharedActions => exact ofCounts_sharedActions form .default (by omega)
    | separateActions => exact ofCounts_separateActions form .default (by omega)

/-! ## The first spend for each padding -/

/-- The first spend adds the logical actions of a bundle with one spend and no real output, when the
padding does not require the bundle. Let `style.requiresBundle padding = false`. Then
`firstSpendActions style form padding` equals the logical actions of the bundle with 1 spend and no
real output. -/
theorem firstSpendActions_of_not_required {style : BundleStyle} {padding : BundlePadding}
    (hreq : style.requiresBundle padding = false) (form : BundleForm) :
    firstSpendActions style form padding =
      (ofCounts style form padding 1 0).logicalActions := by
  have h := logicalActions_ofCounts_one_zero_eq style form padding
  rw [ofCounts_empty hreq] at h
  dsimp only [empty] at h
  omega

/-- The first spend of an action bundle whose padding does not require the bundle adds
`max 1 padding.minimum` logical actions. -/
theorem firstSpendActions_of_action_of_not_required {style : BundleStyle}
    {padding : BundlePadding} (hstyle : style ≠ .spendsAndOutputs)
    (hreq : padding.bundleRequired = false) (form : BundleForm) :
    firstSpendActions style form padding = max 1 padding.minimum := by
  rw [← BundleStyle.requiresBundle_of_ne hstyle padding] at hreq
  rw [firstSpendActions_of_not_required hreq,
    logicalActions_ofCounts_one_zero_of_action hstyle]

/-- The first spend of a bundle that the padding requires adds no logical action. Let
`style.requiresBundle padding = true`. The bundle has `max padding.minimum 1` actions before and
after the first spend. -/
theorem firstSpendActions_of_required {style : BundleStyle} {padding : BundlePadding}
    (hbundle : style.requiresBundle padding = true) (form : BundleForm) :
    firstSpendActions style form padding = 0 := by
  obtain ⟨_, hstyle⟩ := (BundleStyle.requiresBundle_eq_true_iff style padding).mp hbundle
  have h1 := logicalActions_ofCounts_one_zero_of_action hstyle form padding
  have h0 := ofCounts_zero_zero_of_required hbundle form
  unfold firstSpendActions
  rw [h1, h0]
  simp only [ofActions]
  omega

/-- The first spend of a bundle whose outputs a builder pads adds `defaultPaddingMinimum`
logical actions, for every padding. -/
theorem firstSpendActions_of_padsOutputs {style : BundleStyle} {form : BundleForm}
    (hpads : style.padsOutputs form = true) (padding : BundlePadding) :
    firstSpendActions style form padding = defaultPaddingMinimum := by
  have hstyle := ((BundleStyle.padsOutputs_eq_true_iff style form).mp hpads).1
  subst hstyle
  rw [firstSpendActions_of_not_required (BundleStyle.requiresBundle_spendsAndOutputs padding),
    logicalActions_ofCounts_one_zero_of_padsOutputs hpads]

/-- The first spend of a bundle with separate spends and outputs, in the form `realOutputsOnly`,
adds one logical action, for every padding. -/
theorem firstSpendActions_spendsAndOutputs_realOutputsOnly (padding : BundlePadding) :
    firstSpendActions .spendsAndOutputs .realOutputsOnly padding = 1 := by
  rw [firstSpendActions_of_not_required (BundleStyle.requiresBundle_spendsAndOutputs padding),
    ofCounts_spendsAndOutputs_realOutputsOnly_noOutputs]

/-- With the default padding, the first spend of a bundle adds at most `defaultPaddingMinimum`
logical actions, for every style and form. -/
theorem firstSpendActions_default_le (style : BundleStyle) (form : BundleForm) :
    firstSpendActions style form .default ≤ defaultPaddingMinimum := by
  rw [firstSpendActions_of_not_required rfl]
  exact logicalActions_ofCounts_one_zero_le (fun _ => Nat.le_refl _) form

end BundleLayout

namespace LayoutContext

/-- With the default padding of the value pool `x`, the first spend of the bundle of `x` adds at
most `defaultPaddingMinimum` logical actions. -/
theorem firstSpendActions_le_of_default {lctx : LayoutContext} {x : Pool}
    (hpad : lctx.padding x = .default) (ctx : RuleContext) (counts : SpendCounts) :
    lctx.firstSpendActions ctx counts x ≤ defaultPaddingMinimum := by
  unfold firstSpendActions
  rw [hpad]
  exact BundleLayout.firstSpendActions_default_le _ _

/-! ## A bundle that the padding requires -/

/-- The bundle that a padding requires, in a value pool where the transaction has no spend and
no real output. Let the padding of the value pool `x` require its bundle
(`BundleStyle.requiresBundle`), and let the transaction have no spend and no real output in `x`.
Then the bundle of `x` has `max (lctx.padding x).minimum 1` actions, each with a dummy spend
and a dummy output. -/
theorem layout_of_required {lctx : LayoutContext} {ctx : RuleContext} {m : ChangeMode}
    {counts : SpendCounts} {x : Pool}
    (hbundle : (lctx.style x).requiresBundle (lctx.padding x) = true) (hs : counts (.notes x) = 0)
    (ho : ctx.payouts.outputCountIn m.destination x = 0) :
    (lctx.layout ctx m counts).shielded x =
      BundleLayout.ofActions 0 0 (max (lctx.padding x).minimum 1) := by
  rw [layout_apply, hs, ho, BundleLayout.ofCounts_zero_zero_of_required hbundle]

/-- A bundle that the padding requires adds its actions to the shielded logical actions of the
transaction, also when the transaction has no spend and no real output in its value pool. Under
the hypotheses of `layout_of_required`, the shielded logical actions of the transaction are
`max (lctx.padding x).minimum 1` plus the logical actions of the bundles of the other value
pools. -/
theorem logicalActions_layout_of_required {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hbundle : (lctx.style x).requiresBundle (lctx.padding x) = true) (hs : counts (.notes x) = 0)
    (ho : ctx.payouts.outputCountIn m.destination x = 0) :
    (lctx.layout ctx m counts).logicalActions =
      max (lctx.padding x).minimum 1 +
        sumExcept (fun y => ((lctx.layout ctx m counts).shielded y).logicalActions) x := by
  unfold TransactionLayout.logicalActions
  rw [sumPools_eq_add_sumExcept _ x, layout_of_required hbundle hs ho]
  rfl

/-- A bundle that the padding requires adds its actions to the sum of the ZIP 218 numbers of
the transaction, also when the transaction has no spend and no real output in its value pool.
Under the hypotheses of `layout_of_required`, the sum of the ZIP 218 numbers of the transaction
is `max (lctx.padding x).minimum 1` plus the ZIP 218 numbers of the bundles of the other value
pools. -/
theorem zip218Total_layout_of_required {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hbundle : (lctx.style x).requiresBundle (lctx.padding x) = true) (hs : counts (.notes x) = 0)
    (ho : ctx.payouts.outputCountIn m.destination x = 0) :
    (lctx.layout ctx m counts).zip218Total =
      max (lctx.padding x).minimum 1 +
        sumExcept (fun y => ((lctx.layout ctx m counts).shielded y).zip218Count) x := by
  unfold TransactionLayout.zip218Total
  rw [sumPools_eq_add_sumExcept _ x, layout_of_required hbundle hs ho]
  rfl

/-- The first spend of a bundle that the padding requires, in a value pool `x` where the transaction
has no spend and no real output, leaves the logical actions of the bundle of `x` the same. The
hypotheses are those of `layout_of_required`. -/
theorem logicalActions_shielded_addOne_of_required {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hbundle : (lctx.style x).requiresBundle (lctx.padding x) = true) (hs : counts (.notes x) = 0)
    (ho : ctx.payouts.outputCountIn m.destination x = 0) :
    ((lctx.layout ctx m (counts.addOne (.notes x))).shielded x).logicalActions =
      ((lctx.layout ctx m counts).shielded x).logicalActions := by
  rw [layout_addOne_self, layout_apply, hs, ho, Nat.zero_add,
    BundleLayout.logicalActions_ofCounts_one_zero_eq,
    BundleLayout.firstSpendActions_of_required hbundle, Nat.add_zero]

/-- The first spend of a bundle that the padding requires, in a value pool where the transaction has
no spend and no real output, changes no logical action of the transaction, when the forms of the
bundles stay the same. Under the hypotheses of `layout_of_required`, the shielded logical actions
with `counts.addOne (.notes x)` then equal the shielded logical actions with `counts`. -/
theorem logicalActions_layout_addOne_of_required {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hbundle : (lctx.style x).requiresBundle (lctx.padding x) = true) (hs : counts (.notes x) = 0)
    (ho : ctx.payouts.outputCountIn m.destination x = 0)
    (hform : lctx.form ctx (counts.addOne (.notes x)) = lctx.form ctx counts) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions =
      (lctx.layout ctx m counts).logicalActions := by
  have heq := logicalActions_layout_addOne hform m
  have hx := logicalActions_shielded_addOne_of_required hbundle hs ho
  omega

/-- The first spend of a bundle that the padding requires, in a value pool where the transaction has
no spend and no real output, adds no logical action to the transaction, whether the forms of the
bundles stay the same or not. Under the hypotheses of `layout_of_required`, the shielded logical
actions with `counts.addOne (.notes x)` are at most the shielded logical actions with `counts`. -/
theorem logicalActions_layout_addOne_le_of_required {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hbundle : (lctx.style x).requiresBundle (lctx.padding x) = true) (hs : counts (.notes x) = 0)
    (ho : ctx.payouts.outputCountIn m.destination x = 0) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions := by
  have hle := logicalActions_layout_addOne_add_le lctx ctx m counts x
  have hx := logicalActions_shielded_addOne_of_required hbundle hs ho
  omega

/-- Under every fee rule, the mode fee is the same before and after the first spend of a bundle that
the padding requires, in a value pool where the transaction has no spend and no real output, when
the forms of the bundles stay the same. Under the hypotheses of `layout_of_required`, the mode fee
with `counts.addOne (.notes x)` then equals the mode fee with `counts`, for every fee rule `rule`.
-/
theorem modeFeeUnder_addOne_of_required {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hbundle : (lctx.style x).requiresBundle (lctx.padding x) = true) (hs : counts (.notes x) = 0)
    (ho : ctx.payouts.outputCountIn m.destination x = 0)
    (hform : lctx.form ctx (counts.addOne (.notes x)) = lctx.form ctx counts) (rule : FeeRule) :
    lctx.modeFeeUnder rule ctx m (counts.addOne (.notes x)) =
      lctx.modeFeeUnder rule ctx m counts := by
  rw [modeFeeUnder_eq, modeFeeUnder_eq]
  unfold TransactionLayout.totalLogicalActions
  rw [logicalActions_layout_addOne_of_required hbundle hs ho hform, layout_transparent_addOne_notes]

/-- Under every fee rule, the mode fee does not rise with the first spend of a bundle that the
padding requires, in a value pool where the transaction has no spend and no real output. The
hypotheses are those of `layout_of_required`. The mode fee can fall, because a builder can then add
no dummy output to the bundle of another value pool. -/
theorem modeFeeUnder_addOne_le_of_required {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hbundle : (lctx.style x).requiresBundle (lctx.padding x) = true) (hs : counts (.notes x) = 0)
    (ho : ctx.payouts.outputCountIn m.destination x = 0) (rule : FeeRule) :
    lctx.modeFeeUnder rule ctx m (counts.addOne (.notes x)) ≤
      lctx.modeFeeUnder rule ctx m counts := by
  refine rule.fee_le_fee ?_
  unfold TransactionLayout.totalLogicalActions
  rw [layout_transparent_addOne_notes]
  exact Nat.add_le_add_right (logicalActions_layout_addOne_le_of_required hbundle hs ho) _

end LayoutContext

end InputSelection
