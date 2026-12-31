import InputSelection.LayoutGrowth

/-!
# One more spend in the layout of a transaction

This module holds the change of the layout of a transaction with one more spend in one value pool.
The transparent part does not change. The numbers of the bundle of every other value pool do not
rise (`LayoutContext.layout_addOne_numbersLe`). They can fall when the spend is the first input from
outside that value pool, because a builder can then add no dummy output to its bundle. When the
forms of the bundles stay the same, the other bundles stay the same
(`LayoutContext.layout_addOne_of_ne`), and the shielded logical actions change by the change of the
bundle of the value pool of the spend (`LayoutContext.logicalActions_layout_addOne`). One more spend
in a value pool that is already a source adds at most one logical action, for every padding. One
more spend in any value pool adds at most the larger of 1 and the logical actions that the first
spend adds to the bundle of that value pool (`LayoutContext.firstSpendActions`). -/

namespace InputSelection

namespace LayoutContext

/-! ### One more input and the other bundles -/

/-- One more input of a source class leaves the form of every bundle unchanged. Let `0 < counts k`.
-/
theorem form_addOne_of_pos {counts : SpendCounts} {k : InputClass} (hpos : 0 < counts k)
    (lctx : LayoutContext) (ctx : RuleContext) :
    lctx.form ctx (counts.addOne k) = lctx.form ctx counts :=
  (form_eq_of_sameSources (SpendCounts.leSameSources_addOne hpos).sameSources lctx ctx).symm

/-- One more input of the input class `k` leaves the shielded bundle of a value pool `y` unchanged,
when `k` is not the notes of `y` and the forms of the bundles stay the same. The forms stay the same
when `k` is a source class (`LayoutContext.form_addOne_of_pos`). -/
theorem layout_addOne_of_ne {k : InputClass} {y : Pool} (hy : .notes y ≠ k) {lctx : LayoutContext}
    {ctx : RuleContext} {counts : SpendCounts}
    (hform : lctx.form ctx (counts.addOne k) = lctx.form ctx counts) (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne k)).shielded y = (lctx.layout ctx m counts).shielded y := by
  rw [layout_apply, layout_apply, SpendCounts.addOne_of_ne hy, hform]

/-- With one more input of the input class `k`, the numbers of the bundle of a value pool `y` do not
rise, when `k` is not the notes of `y`. The numbers can fall when the input is the first one from
outside `y`, because a builder can then add no dummy output to the bundle of `y`. -/
theorem layout_addOne_numbersLe {k : InputClass} {y : Pool} (hy : .notes y ≠ k)
    (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) :
    BundleLayout.NumbersLe ((lctx.layout ctx m (counts.addOne k)).shielded y)
      ((lctx.layout ctx m counts).shielded y) := by
  rw [layout_apply, layout_apply, SpendCounts.addOne_of_ne hy]
  cases hafter : lctx.form ctx (counts.addOne k) y with
  | padded =>
    rw [form_eq_padded_of_counts_le (counts.le_addOne k) hafter]
    exact .refl _
  | realOutputsOnly =>
    cases lctx.form ctx counts y with
    | padded => exact BundleLayout.numbersLe_realOutputsOnly_padded _ _ _ _
    | realOutputsOnly => exact .refl _

/-! ### One more spend in one value pool -/

/-- One more spend in the value pool `x` leaves the transparent part of the layout unchanged. -/
theorem layout_transparent_addOne_notes (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).transparent =
      (lctx.layout ctx m counts).transparent :=
  layout_transparent_eq
    (fun _ hk => SpendCounts.addOne_of_ne (InputClass.ne_notes_of_pool?_eq_none hk x) counts)
    rfl lctx ctx

/-- With one more spend in the value pool `x`, the shielded bundle of `x` is the bundle with
`counts (.notes x) + 1` spends, in the form that it has without that spend. -/
theorem layout_addOne_self (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).shielded x =
      BundleLayout.ofCounts (lctx.style x) (lctx.form ctx counts x) (lctx.padding x)
        (counts (.notes x) + 1) (ctx.payouts.outputCountIn m.destination x) := by
  rw [layout_apply, SpendCounts.addOne_self, form, SpendCounts.sumClassesExcept_addOne_self]
  rfl

/-- With one more spend in the value pool `x`, the shielded logical actions of the transaction
change by the change of the logical actions of the bundle of `x`, when the forms of the bundles stay
the same. Let `L` be the layout with `counts` and `L'` the layout with `counts.addOne (.notes x)`.
Then `L'.logicalActions + (L.shielded x).logicalActions` equals
`L.logicalActions + (L'.shielded x).logicalActions`. -/
theorem logicalActions_layout_addOne {lctx : LayoutContext} {ctx : RuleContext}
    {counts : SpendCounts} {x : Pool}
    (hform : lctx.form ctx (counts.addOne (.notes x)) = lctx.form ctx counts) (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions +
        ((lctx.layout ctx m counts).shielded x).logicalActions =
      (lctx.layout ctx m counts).logicalActions +
        ((lctx.layout ctx m (counts.addOne (.notes x))).shielded x).logicalActions := by
  unfold TransactionLayout.logicalActions
  rw [sumPools_eq_add_sumExcept _ x, sumPools_eq_add_sumExcept _ x,
    sumExcept_congr (fun y hy => congrArg BundleLayout.logicalActions
      (layout_addOne_of_ne (InputClass.notes_ne_notes hy) hform m))]
  omega

/-- With one more spend in the value pool `x`, the shielded logical actions of the transaction rise
by at most the change of the logical actions of the bundle of `x`, whether the forms of the other
bundles stay the same or not. Let `L` be the layout with `counts` and `L'` the layout with
`counts.addOne (.notes x)`. Then `L'.logicalActions + (L.shielded x).logicalActions` is at most
`L.logicalActions + (L'.shielded x).logicalActions`. -/
theorem logicalActions_layout_addOne_add_le (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions +
        ((lctx.layout ctx m counts).shielded x).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions +
        ((lctx.layout ctx m (counts.addOne (.notes x))).shielded x).logicalActions := by
  have h := sumExcept_le_sumExcept (x := x) fun y hy =>
    (layout_addOne_numbersLe (InputClass.notes_ne_notes hy) lctx ctx m counts).logicalActions_le
  unfold TransactionLayout.logicalActions
  rw [sumPools_eq_add_sumExcept _ x, sumPools_eq_add_sumExcept _ x]
  omega

/-- With one more spend in the value pool `x`, the sum of the ZIP 218 numbers of the transaction
rises by at most the change of the ZIP 218 number of the bundle of `x`. Let `L` be the layout with
`counts` and `L'` the layout with `counts.addOne (.notes x)`. Then
`L'.zip218Total + (L.shielded x).zip218Count` is at most
`L.zip218Total + (L'.shielded x).zip218Count`. -/
theorem zip218Total_layout_addOne_add_le (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).zip218Total +
        ((lctx.layout ctx m counts).shielded x).zip218Count ≤
      (lctx.layout ctx m counts).zip218Total +
        ((lctx.layout ctx m (counts.addOne (.notes x))).shielded x).zip218Count := by
  have h := sumExcept_le_sumExcept (x := x) fun y hy =>
    (layout_addOne_numbersLe (InputClass.notes_ne_notes hy) lctx ctx m counts).zip218Count_le
  unfold TransactionLayout.zip218Total
  rw [sumPools_eq_add_sumExcept _ x, sumPools_eq_add_sumExcept _ x]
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
  have heq := logicalActions_layout_addOne_add_le lctx ctx m counts x
  have hbundle := BundleLayout.logicalActions_ofCounts_succ_le (lctx.style x)
    (lctx.form ctx counts x) (lctx.padding x) hne
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

/-- One more spend in a source value pool `x` adds at most one shielded logical action to
the transaction. A source value pool has `0 < counts (.notes x)`. -/
theorem logicalActions_layout_addOne_le_of_pos {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts (.notes x)) (lctx : LayoutContext) (ctx : RuleContext) (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + 1 :=
  logicalActions_layout_addOne_le (by omega) lctx

/-- The logical actions that the first spend adds to the bundle of a value pool without spends and
real outputs. The argument `lctx` is the layout context, `ctx` is the context of the rules, `counts`
is the spend counts, and `x` is the value pool. The bundle has the style `lctx.style x`, the form
`lctx.form ctx counts x` and the padding `lctx.padding x`. The result is the logical actions of that
bundle with 1 spend and no real output, minus its logical actions with no spend and no real output.
-/
def firstSpendActions (lctx : LayoutContext) (ctx : RuleContext) (counts : SpendCounts)
    (x : Pool) : Nat :=
  BundleLayout.firstSpendActions (lctx.style x) (lctx.form ctx counts x) (lctx.padding x)

/-- One more spend in the value pool `x` adds at most `max 1 (lctx.firstSpendActions ctx counts x)`
shielded logical actions to the transaction, whether the bundle of `x` is empty or not. The bound
holds for every padding. -/
theorem logicalActions_layout_addOne_le_firstSpend (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + max 1 (lctx.firstSpendActions ctx counts x) := by
  unfold firstSpendActions
  have heq := logicalActions_layout_addOne_add_le lctx ctx m counts x
  have hbundle := BundleLayout.logicalActions_ofCounts_succ_le_firstSpend (lctx.style x)
    (lctx.form ctx counts x) (lctx.padding x) (counts (.notes x))
    (ctx.payouts.outputCountIn m.destination x)
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

/-- One more spend in the value pool `x` adds at most `defaultPaddingMinimum` shielded
logical actions to the transaction, whether the bundle of `x` is empty or not, when the first
spend of the bundle of `x` adds at most `defaultPaddingMinimum` logical actions. -/
theorem logicalActions_layout_addOne_le_padding {lctx : LayoutContext} {ctx : RuleContext}
    {counts : SpendCounts} {x : Pool}
    (hfirst : lctx.firstSpendActions ctx counts x ≤ defaultPaddingMinimum)
    (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne (.notes x))).logicalActions ≤
      (lctx.layout ctx m counts).logicalActions + defaultPaddingMinimum := by
  have h := logicalActions_layout_addOne_le_firstSpend lctx ctx m counts x
  have hd : defaultPaddingMinimum = 2 := rfl
  omega

/-- A transaction with shielded change in a bundle in the form `BundleForm.padded` has at least the
larger of 1 and the padding minimum of that bundle as its shielded logical actions. Let the bundle
of the value pool `y` have that form. Every transaction with change in `y` that satisfies rule V2
has it there (`LayoutContext.form_eq_padded_of_changePool`). With the change outputs `outputs` in
`y`, the bundle of `y` holds at least one change output, and the transaction has at least
`max 1 ((lctx.style y).paddingMinimum (lctx.padding y))` shielded logical actions. -/
theorem padding_le_logicalActions_layout {lctx : LayoutContext} {ctx : RuleContext} {y : Pool}
    {counts : SpendCounts} (hform : lctx.form ctx counts y = .padded) (outputs : ChangeOutputs) :
    max 1 ((lctx.style y).paddingMinimum (lctx.padding y)) ≤
      (lctx.layout ctx (.shielded y outputs) counts).logicalActions := by
  have hcount := outputs.count_pos
  have ho := ChangeOutputs.outputCountIn_toShieldedChange ctx.payouts outputs y y
  rw [ite_eq_left rfl] at ho
  have hne : 0 < counts (.notes y) + ctx.payouts.outputCountIn
      (some (outputs.toShieldedChange y)) y := by
    omega
  have hbundle := BundleLayout.padding_le_logicalActions_ofCounts hne (lctx.style y)
    (lctx.padding y)
  rw [← hform, ← ChangeMode.destination_shielded, ← layout_apply] at hbundle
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

/-- One more spend in the value pool `x` adds at most `max 1 (lctx.firstSpendActions ctx counts x)`
to the total logical actions of the transaction, whether the bundle of `x` is empty or not. The
bound holds for every padding and under every fee rule `rule`. -/
theorem totalLogicalActions_layout_addOne_le_firstSpend (lctx : LayoutContext)
    (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) (x : Pool) (rule : FeeRule) :
    (lctx.layout ctx m (counts.addOne (.notes x))).totalLogicalActions rule ≤
      (lctx.layout ctx m counts).totalLogicalActions rule +
        max 1 (lctx.firstSpendActions ctx counts x) := by
  have h := logicalActions_layout_addOne_le_firstSpend lctx ctx m counts x
  unfold TransactionLayout.totalLogicalActions
  rw [layout_transparent_addOne_notes]
  omega

/-- One more spend in the value pool `x` adds at most `defaultPaddingMinimum` to the total
logical actions of the transaction, whether the bundle of `x` is empty or not, when the first
spend of the bundle of `x` adds at most `defaultPaddingMinimum` logical actions. The bound holds
under every fee rule `rule`. -/
theorem totalLogicalActions_layout_addOne_le_padding {lctx : LayoutContext}
    {ctx : RuleContext} {counts : SpendCounts} {x : Pool}
    (hfirst : lctx.firstSpendActions ctx counts x ≤ defaultPaddingMinimum)
    (m : ChangeMode) (rule : FeeRule) :
    (lctx.layout ctx m (counts.addOne (.notes x))).totalLogicalActions rule ≤
      (lctx.layout ctx m counts).totalLogicalActions rule + defaultPaddingMinimum := by
  have h := logicalActions_layout_addOne_le_padding hfirst m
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
  have heq := zip218Total_layout_addOne_add_le lctx ctx m counts x
  have hbundle := BundleLayout.zip218Count_ofCounts_succ_le (lctx.style x)
    (lctx.form ctx counts x) (lctx.padding x) hne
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
    {counts : SpendCounts} {x : Pool}
    (hfirst : lctx.firstSpendActions ctx counts x ≤ 1 + defaultPaddingMinimum)
    (m : ChangeMode) :
    (lctx.layout ctx m (counts.addOne (.notes x))).zip218Total ≤
      (lctx.layout ctx m counts).zip218Total + (1 + defaultPaddingMinimum) := by
  have heq := zip218Total_layout_addOne_add_le lctx ctx m counts x
  have hbundle := BundleLayout.zip218Count_ofCounts_succ_le_padding hfirst
    (counts (.notes x)) (ctx.payouts.outputCountIn m.destination x)
  rw [← layout_apply, ← layout_addOne_self] at hbundle
  omega

end LayoutContext

end InputSelection
