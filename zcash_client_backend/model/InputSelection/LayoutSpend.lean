import InputSelection.LayoutGrowth

/-!
# One more spend in the layout of a transaction

This module holds the change of the layout of a transaction with one more spend in one value pool.
The shielded bundle of every other value pool and the transparent part do not change. The shielded
logical actions, the total logical actions and the sum of the ZIP 218 numbers change by the change
of the numbers of the bundle of that value pool. One more spend in a value pool that is already a
source adds at most one logical action, for every padding. One more spend in any value pool adds at
most the larger of 1 and the logical actions that the first spend adds to the bundle of that value
pool (`LayoutContext.firstSpendActions`).
-/

namespace InputSelection

namespace LayoutContext

/-! ### One more spend in one value pool -/

/-- One more spend in the value pool `x` leaves the shielded bundle of every other value
pool `y` unchanged. -/
theorem layout_addOne_of_ne {x y : Pool} (hy : y ≠ x) (lctx : LayoutContext)
    (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) :
    (lctx.layout ctx m (counts.addOne (.notes x))).shielded y = (lctx.layout ctx m
        counts).shielded y := by
  rw [layout_apply, layout_apply, SpendCounts.addOne_of_ne (InputClass.notes_ne_notes hy)]

/-- One more spend in the value pool `x` leaves the transparent part of the layout unchanged. -/
theorem layout_transparent_addOne_notes (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).transparent =
      (lctx.layout ctx m counts).transparent :=
  layout_transparent_eq
    (fun _ hk => SpendCounts.addOne_of_ne (InputClass.ne_notes_of_pool?_eq_none hk x) counts)
    rfl lctx ctx

/-- With one more spend in the value pool `x`, the shielded bundle of `x` is the bundle
with `counts (.notes x) + 1` spends. -/
theorem layout_addOne_self (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).shielded x =
      BundleLayout.ofCounts (lctx.style x) (ctx.closures x) (lctx.padding x) (counts (.notes x) + 1)
        (ctx.payouts.outputCountIn m.destination x) := by
  rw [layout_apply, SpendCounts.addOne_self]

/-- With one more spend in the value pool `x`, the shielded logical actions of the
transaction change by the change of the logical actions of the bundle of `x`. Let `L` be
the layout with `counts` and `L'` the layout with `counts.addOne (.notes x)`. Then
`L'.logicalActions + (L.shielded x).logicalActions` equals
`L.logicalActions + (L'.shielded x).logicalActions`. -/
theorem logicalActions_layout_addOne (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions +
        ((lctx.layout ctx m counts).shielded x).logicalActions =
      (lctx.layout ctx m counts).logicalActions +
        ((lctx.layout ctx m (counts.addOne (.notes x))).shielded x).logicalActions := by
  unfold TransactionLayout.logicalActions
  rw [sumPools_eq_add_sumExcept _ x, sumPools_eq_add_sumExcept _ x,
    sumExcept_congr (fun y hy => congrArg BundleLayout.logicalActions
      (layout_addOne_of_ne hy lctx ctx m counts))]
  omega

/-- With one more spend in the value pool `x`, the sum of the ZIP 218 numbers of the
transaction changes by the change of the ZIP 218 number of the bundle of `x`. Let `L` be
the layout with `counts` and `L'` the layout with `counts.addOne (.notes x)`. Then
`L'.zip218Total + (L.shielded x).zip218Count` equals
`L.zip218Total + (L'.shielded x).zip218Count`. -/
theorem zip218Total_layout_addOne (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).zip218Total +
        ((lctx.layout ctx m counts).shielded x).zip218Count =
      (lctx.layout ctx m counts).zip218Total +
        ((lctx.layout ctx m (counts.addOne (.notes x))).shielded x).zip218Count := by
  unfold TransactionLayout.zip218Total
  rw [sumPools_eq_add_sumExcept _ x, sumPools_eq_add_sumExcept _ x,
    sumExcept_congr (fun y hy => congrArg BundleLayout.zip218Count
      (layout_addOne_of_ne hy lctx ctx m counts))]
  omega

/-- One more spend in the value pool `x`, whose bundle is not empty, adds at most one
shielded logical action to the transaction. The bundle of `x` is not empty when
`0 < counts (.notes x) + ctx.payouts.outputCountIn m.destination x`. -/
theorem logicalActions_layout_addOne_le {ctx : RuleContext} {m : ChangeMode}
    {counts : SpendCounts} {x : Pool}
    (hne : 0 < counts (.notes x) + ctx.payouts.outputCountIn m.destination x)
    (lctx : LayoutContext) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + 1 := by
  have heq := logicalActions_layout_addOne lctx ctx m counts x
  have hbundle := BundleLayout.logicalActions_ofCounts_succ_le (lctx.style x)
    (ctx.closures x) (lctx.padding x) hne
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

/-- One more spend in a source value pool `x` adds at most one shielded logical action to
the transaction. A source value pool has `0 < counts (.notes x)`. -/
theorem logicalActions_layout_addOne_le_of_pos {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts (.notes x)) (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + 1 :=
  logicalActions_layout_addOne_le (by omega) lctx

/-- The logical actions that the first spend adds to the bundle of a value pool without spends
and real outputs. The argument `lctx` is the layout context, `ctx` is the context of the rules,
and `x` is the value pool. The bundle has the style `lctx.style x`, the closure state
`ctx.closures x` and the padding `lctx.padding x`. The result is the logical actions of that
bundle with 1 spend and no real output, minus its logical actions with no spend and no real
output. -/
def firstSpendActions (lctx : LayoutContext) (ctx : RuleContext) (x : Pool) : Nat :=
  BundleLayout.firstSpendActions (lctx.style x) (ctx.closures x) (lctx.padding x)

/-- One more spend in the value pool `x` adds at most `max 1 (lctx.firstSpendActions ctx x)`
shielded logical actions to the transaction, whether the bundle of `x` is empty or not. The
bound holds for every padding. -/
theorem logicalActions_layout_addOne_le_firstSpend (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + max 1 (lctx.firstSpendActions ctx x) := by
  unfold firstSpendActions
  have heq := logicalActions_layout_addOne lctx ctx m counts x
  have hbundle := BundleLayout.logicalActions_ofCounts_succ_le_firstSpend (lctx.style x)
    (ctx.closures x) (lctx.padding x) (counts (.notes x))
    (ctx.payouts.outputCountIn m.destination x)
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

/-- One more spend in the value pool `x` adds at most `defaultPaddingMinimum` shielded
logical actions to the transaction, whether the bundle of `x` is empty or not, when the first
spend of the bundle of `x` adds at most `defaultPaddingMinimum` logical actions. -/
theorem logicalActions_layout_addOne_le_padding {lctx : LayoutContext} {ctx : RuleContext}
    {x : Pool} (hfirst : lctx.firstSpendActions ctx x ≤ defaultPaddingMinimum)
    (m : ChangeMode) (counts : SpendCounts) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + defaultPaddingMinimum := by
  have h := logicalActions_layout_addOne_le_firstSpend lctx ctx m counts x
  have hd : defaultPaddingMinimum = 2 := rfl
  omega

/-- A transaction with shielded change outside the second stage of closure has at least the
larger of 1 and the padding minimum of the bundle of the change as its shielded logical actions.
Let the value pool `y` not be in the second stage of closure. With the change outputs `outputs`
in `y`, the bundle of `y` holds at least one change output, and the transaction has at least
`max 1 ((lctx.style y).paddingMinimum (lctx.padding y))` shielded logical actions, for all spend
counts. -/
theorem padding_le_logicalActions_layout {ctx : RuleContext} {y : Pool}
    (hclosure : ctx.closures y ≠ .secondStage) (lctx : LayoutContext) (outputs : ChangeOutputs)
    (counts : SpendCounts) :
    max 1 ((lctx.style y).paddingMinimum (lctx.padding y)) ≤
      (lctx.layout ctx (.shielded y outputs) counts).logicalActions := by
  have hcount := outputs.count_pos
  have ho := ChangeOutputs.outputCountIn_toShieldedChange ctx.payouts outputs y y
  rw [ite_eq_left rfl] at ho
  have hne : 0 < counts (.notes y) + ctx.payouts.outputCountIn
      (some (outputs.toShieldedChange y)) y := by
    omega
  have hbundle := BundleLayout.padding_le_logicalActions_ofCounts hne hclosure (lctx.style y)
    (lctx.padding y)
  rw [← ChangeMode.destination_shielded, ← layout_apply] at hbundle
  unfold TransactionLayout.logicalActions
  exact Nat.le_trans hbundle
    (le_sumPools (fun x => ((lctx.layout ctx _ counts).shielded x).logicalActions) y)

/-- One more spend in the value pool `x`, whose bundle is not empty, adds at most one to the
total logical actions of the transaction. The bundle of `x` is not empty when
`0 < counts (.notes x) + ctx.payouts.outputCountIn m.destination x`. The bound holds under every
fee rule `rule`. -/
theorem totalLogicalActions_layout_addOne_le {ctx : RuleContext} {m : ChangeMode}
    {counts : SpendCounts} {x : Pool}
    (hne : 0 < counts (.notes x) + ctx.payouts.outputCountIn m.destination x)
    (lctx : LayoutContext) (rule : FeeRule) :
    (lctx.layout ctx m (counts.addOne (.notes x))).totalLogicalActions rule ≤
      (lctx.layout ctx m counts).totalLogicalActions rule + 1 := by
  have h := logicalActions_layout_addOne_le hne lctx
  unfold TransactionLayout.totalLogicalActions
  rw [layout_transparent_addOne_notes]
  omega

/-- One more spend in the value pool `x` adds at most `max 1 (lctx.firstSpendActions ctx x)` to
the total logical actions of the transaction, whether the bundle of `x` is empty or not. The
bound holds for every padding and under every fee rule `rule`. -/
theorem totalLogicalActions_layout_addOne_le_firstSpend (lctx : LayoutContext)
    (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) (x : Pool) (rule : FeeRule) :
    (lctx.layout ctx m (counts.addOne (.notes x))).totalLogicalActions rule ≤
      (lctx.layout ctx m counts).totalLogicalActions rule +
        max 1 (lctx.firstSpendActions ctx x) := by
  have h := logicalActions_layout_addOne_le_firstSpend lctx ctx m counts x
  unfold TransactionLayout.totalLogicalActions
  rw [layout_transparent_addOne_notes]
  omega

/-- One more spend in the value pool `x` adds at most `defaultPaddingMinimum` to the total
logical actions of the transaction, whether the bundle of `x` is empty or not, when the first
spend of the bundle of `x` adds at most `defaultPaddingMinimum` logical actions. The bound holds
under every fee rule `rule`. -/
theorem totalLogicalActions_layout_addOne_le_padding {lctx : LayoutContext}
    {ctx : RuleContext} {x : Pool} (hfirst : lctx.firstSpendActions ctx x ≤ defaultPaddingMinimum)
    (m : ChangeMode) (counts : SpendCounts) (rule : FeeRule) :
    (lctx.layout ctx m (counts.addOne (.notes x))).totalLogicalActions rule ≤
      (lctx.layout ctx m counts).totalLogicalActions rule + defaultPaddingMinimum := by
  have h := logicalActions_layout_addOne_le_padding hfirst m counts
  unfold TransactionLayout.totalLogicalActions
  rw [layout_transparent_addOne_notes]
  omega

/-- One more spend in the value pool `x`, whose bundle is not empty, adds at most one to
the sum of the ZIP 218 numbers of the transaction. The bundle of `x` is not empty when
`0 < counts (.notes x) + ctx.payouts.outputCountIn m.destination x`. -/
theorem zip218Total_layout_addOne_le {ctx : RuleContext} {m : ChangeMode}
    {counts : SpendCounts} {x : Pool}
    (hne : 0 < counts (.notes x) + ctx.payouts.outputCountIn m.destination x)
    (lctx : LayoutContext) :
    (lctx.layout ctx m (counts.addOne (.notes x))).zip218Total ≤
      (lctx.layout ctx m counts).zip218Total + 1 := by
  have heq := zip218Total_layout_addOne lctx ctx m counts x
  have hbundle := BundleLayout.zip218Count_ofCounts_succ_le (lctx.style x)
    (ctx.closures x) (lctx.padding x) hne
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

/-- One more spend in a source value pool `x` adds at most one to the sum of the ZIP 218
numbers of the transaction. A source value pool has `0 < counts (.notes x)`. -/
theorem zip218Total_layout_addOne_le_of_pos {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts (.notes x)) (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne (.notes x))).zip218Total ≤
      (lctx.layout ctx m counts).zip218Total + 1 :=
  zip218Total_layout_addOne_le (by omega) lctx

/-- One more spend in the value pool `x` adds at most `1 + defaultPaddingMinimum` to the
sum of the ZIP 218 numbers of the transaction, whether the bundle of `x` is empty or not, when
the first spend of the bundle of `x` adds at most `1 + defaultPaddingMinimum` logical
actions. -/
theorem zip218Total_layout_addOne_le_padding {lctx : LayoutContext} {ctx : RuleContext}
    {x : Pool} (hfirst : lctx.firstSpendActions ctx x ≤ 1 + defaultPaddingMinimum)
    (m : ChangeMode) (counts : SpendCounts) :
    (lctx.layout ctx m (counts.addOne (.notes x))).zip218Total ≤
      (lctx.layout ctx m counts).zip218Total + (1 + defaultPaddingMinimum) := by
  have heq := zip218Total_layout_addOne lctx ctx m counts x
  have hbundle := BundleLayout.zip218Count_ofCounts_succ_le_padding hfirst
    (counts (.notes x)) (ctx.payouts.outputCountIn m.destination x)
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

end LayoutContext

end InputSelection
