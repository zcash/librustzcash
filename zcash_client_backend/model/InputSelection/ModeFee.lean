import InputSelection.FeeRule
import InputSelection.LayoutSpend

/-!
# The mode fee under a fee rule

This module defines the mode fee of a change mode and spend counts under a fee rule
(`LayoutContext.modeFeeUnder`): the fee under the rule for the total logical actions of
the layout of the transaction. It defines the mode fee as an amount of type `Zatoshis`
(`LayoutContext.modeFeeUnder?`). The contexts of the rules with the mode fee under a fee
rule are in the module `ModeFeeContext`.

The module holds the laws of the mode fee:

* the mode fee depends on a candidate only through its spend counts;
* the mode fee does not fall when a spend count grows and the source classes stay the same, in a
  fixed change mode;
* the mode fee does not fall with further spends in one input class, also from the first input of
  the class, for the layout of the model (`LayoutContext.modeFeeUnder_addMany_le_addMany`);
* the mode fee does not fall when the number of change outputs grows, for fixed spend counts and a
  fixed value pool of the change, also from the change mode without a split
  (`ChangeMode.withoutSplit`) to the change mode (`LayoutContext.modeFeeUnder_withoutSplit_le`);
* the mode fee without a change output is at most the mode fee of every change mode, for the same
  spend counts (`LayoutContext.modeFeeUnder_le_of_not_hasChangeOutput`);
* one more spend costs at most the floor, in a value pool that is already a source.

It also holds the mode fee with the grace actions and the padding, the mode fee with the first spend
of an empty bundle for every padding, the condition under which the mode fee under the ZIP 317 rule
stays the same when the counts grow and the source classes do not change
(`LayoutContext.modeFeeUnder_zip317_eq_iff`).

The total logical actions of a transaction under a fee rule are its shielded logical actions plus
the logical actions of its transparent part under the rule (`TransactionLayout.totalLogicalActions`,
`FeeRule.transparentActions`). The transparent part holds the number of inputs of each
transparent input class and the sizes of the transparent outputs. Under a ZIP 317 rule, the mode fee
depends on the spend counts at the transparent input classes; under the fixed rule, the mode fee is
one constant.
-/

namespace InputSelection

/-! ## The mode fee -/

namespace LayoutContext

/-- The mode fee under a fee rule. The argument `lctx` is the layout context, `rule` is the
fee rule, `ctx` is the context of the rules, `m` is the change mode, and `counts` is the
spend counts. The result in zatoshis is
`rule.fee ((lctx.layout ctx m counts).totalLogicalActions rule)`: the fee under the rule for the
total logical actions of the layout. -/
def modeFeeUnder (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) : Nat :=
  rule.fee ((lctx.layout ctx m counts).totalLogicalActions rule)

/-- The checked mode fee: the mode fee under a fee rule as an amount of type `Zatoshis`.
The argument `lctx` is the layout context, `rule` is the fee rule, `ctx` is the context of
the rules, `m` is the change mode, and `counts` is the spend counts. The result is
`Zatoshis.ofNat? (lctx.modeFeeUnder rule ctx m counts)`: `none` when the mode fee exceeds
`MAX_MONEY`. In that case `fee_required` of `zip317::FeeRule` returns an error. The wallet
passes the result to `balanceInMode` as the fee argument. -/
def modeFeeUnder? (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) : Option Zatoshis :=
  Zatoshis.ofNat? (lctx.modeFeeUnder rule ctx m counts)

/-- The mode fee under a fee rule is the fee under the rule for the total logical actions
of the layout. -/
theorem modeFeeUnder_eq (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) :
    lctx.modeFeeUnder rule ctx m counts =
      rule.fee ((lctx.layout ctx m counts).totalLogicalActions rule) :=
  rfl

/-- An amount that the checked mode fee holds has the value of the mode fee. -/
theorem val_of_modeFeeUnder?_eq_some {lctx : LayoutContext} {rule : FeeRule}
    {ctx : RuleContext} {m : ChangeMode} {counts : SpendCounts} {fee : Zatoshis}
    (h : lctx.modeFeeUnder? rule ctx m counts = some fee) :
    fee.val = lctx.modeFeeUnder rule ctx m counts :=
  Zatoshis.val_of_ofNat?_eq_some h

/-- The checked mode fee holds an amount exactly when the mode fee is at most
`MAX_MONEY`. -/
theorem modeFeeUnder?_isSome_iff (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) :
    (lctx.modeFeeUnder? rule ctx m counts).isSome ↔
      lctx.modeFeeUnder rule ctx m counts ≤ MAX_MONEY :=
  Zatoshis.ofNat?_isSome_iff _

/-- The checked mode fee is `none` exactly when the mode fee exceeds `MAX_MONEY`. -/
theorem modeFeeUnder?_eq_none_iff (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) :
    lctx.modeFeeUnder? rule ctx m counts = none ↔
      MAX_MONEY < lctx.modeFeeUnder rule ctx m counts :=
  Zatoshis.ofNat?_eq_none_iff _

/-- The mode fee is at least the minimum fee of the rule, for every change mode and all
spend counts. -/
theorem minimumFee_le_modeFeeUnder (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) :
    rule.minimumFee ≤ lctx.modeFeeUnder rule ctx m counts :=
  rule.minimumFee_le_fee _

/-! ## The mode fee depends on a candidate only through its spend counts -/

/-- The mode fee depends on the context of the rules only through the closure states, the
number of payments in each value pool and the sizes of the transparent outputs. Let `ctx` and
`ctx'` have the same closure states, the same number of payments in each value pool and the same
sizes of the transparent outputs. Then the mode fees for `ctx` and `ctx'` are equal, for every
change mode and all spend counts. So the mode fee does not depend on the settings of rule V1, on
the values of the payments, or on the ZIP 233 amount. -/
theorem modeFeeUnder_congr {ctx ctx' : RuleContext} (hclosures : ctx.closures = ctx'.closures)
    (hpay : ∀ x, ctx.payouts.paymentCount x = ctx'.payouts.paymentCount x)
    (hout : ctx.payouts.transparentOutputSizes = ctx'.payouts.transparentOutputSizes)
    (lctx : LayoutContext) (rule : FeeRule) :
    lctx.modeFeeUnder rule ctx = lctx.modeFeeUnder rule ctx' := by
  funext m counts
  rw [modeFeeUnder_eq, modeFeeUnder_eq, layout_congr hclosures hpay hout]

/-- The mode fee does not depend on the dust action:
`lctx.modeFeeUnder rule (ctx.withDustAction action) = lctx.modeFeeUnder rule ctx`. -/
theorem modeFeeUnder_withDustAction (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (action : DustAction) :
    lctx.modeFeeUnder rule (ctx.withDustAction action) = lctx.modeFeeUnder rule ctx :=
  modeFeeUnder_congr rfl (fun _ => rfl) rfl lctx rule

/-- The mode fee does not depend on the input totals. The mode fee is a function of the
layout context, the fee rule, the context of the rules, the change mode and the spend
counts. For the same arguments, the mode fee is the same in every call. For two candidates
`c` and `c'` with the same spend counts, the mode fees are equal, whatever their input
totals. -/
theorem modeFeeUnder_eq_of_counts_eq {c c' : Candidate} (h : c.counts = c'.counts)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lctx.modeFeeUnder rule ctx m c.counts = lctx.modeFeeUnder rule ctx m c'.counts := by
  rw [h]

/-- The checked mode fee does not depend on the input totals. The checked mode fee is a
function of the layout context, the fee rule, the context of the rules, the change mode
and the spend counts. For the same arguments, the result is the same in every call: an
amount in every call, or `none` in every call. For two candidates `c` and `c'` with the
same spend counts, the checked mode fees are equal, whatever their input totals. -/
theorem modeFeeUnder?_eq_of_counts_eq {c c' : Candidate} (h : c.counts = c'.counts)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lctx.modeFeeUnder? rule ctx m c.counts = lctx.modeFeeUnder? rule ctx m c'.counts := by
  rw [h]

/-! ## The mode fee does not fall when the counts grow -/

/-- The mode fee does not fall when a spend count grows and the source classes stay the same, in a
fixed change mode. If `LeSameSources counts counts'` holds, then the mode fee for `counts` is at
most the mode fee for `counts'`. -/
theorem modeFeeUnder_le_of_counts_le {counts counts' : SpendCounts}
    (hcounts : LeSameSources counts counts') (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    lctx.modeFeeUnder rule ctx m counts ≤ lctx.modeFeeUnder rule ctx m counts' :=
  rule.fee_le_fee (TransactionLayout.totalLogicalActions_le
    (layout_numbersLe_of_counts_le hcounts lctx ctx m) rule)

/-- The mode fee does not fall with further spends in one input class, also from the first input of
the class. If `i ≤ n`, then the mode fee for `counts.addMany k i` is at most the mode fee for
`counts.addMany k n`. In the layout of the model (`LayoutContext.layout`), the form of a bundle
depends on the closure state of its value pool, and not on the inputs of other input classes. So the
claim holds also when `k` is not a source class of `counts`. For a source class, it is a case of
`LayoutContext.modeFeeUnder_le_of_counts_le`. -/
theorem modeFeeUnder_addMany_le_addMany (counts : SpendCounts) (k : InputClass) {i n : Nat}
    (h : i ≤ n) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lctx.modeFeeUnder rule ctx m (counts.addMany k i) ≤
      lctx.modeFeeUnder rule ctx m (counts.addMany k n) := by
  have ht : (lctx.transparentPart ctx m (counts.addMany k i)).NumbersLe
      (lctx.transparentPart ctx m (counts.addMany k n)) :=
    TransparentLayout.numbersLe_of_inputs_le
      (fun t => counts.addMany_le_addMany k h (.transparent t)) rfl rfl
  exact rule.fee_le_fee (TransactionLayout.totalLogicalActions_le
    (TransactionLayout.numbersLe_ofCounts lctx.style ctx.closures lctx.padding
      (fun x => counts.addMany_le_addMany k h (.notes x)) (fun _ => Nat.le_refl _) ht) rule)

/-- The mode fee does not fall when the number of change outputs grows, for fixed spend
counts and a fixed value pool of the change. If `a.count ≤ b.count`, then the mode fee for
the change outputs `a` in the value pool `y` is at most the mode fee for the change outputs
`b` in `y`. -/
theorem modeFeeUnder_le_of_count_le {a b : ChangeOutputs} (hab : a.count ≤ b.count)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (y : Pool)
    (counts : SpendCounts) :
    lctx.modeFeeUnder rule ctx (.shielded y a) counts ≤
      lctx.modeFeeUnder rule ctx (.shielded y b) counts :=
  rule.fee_le_fee (TransactionLayout.totalLogicalActions_le
    (layout_numbersLe_of_count_le hab lctx ctx y counts) rule)

/-- The mode fee of the change mode without a split (`ChangeMode.withoutSplit`) is at most the mode
fee of the change mode, for the same spend counts. -/
theorem modeFeeUnder_withoutSplit_le (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) :
    lctx.modeFeeUnder rule ctx m.withoutSplit counts ≤ lctx.modeFeeUnder rule ctx m counts :=
  rule.fee_le_fee (TransactionLayout.totalLogicalActions_le
    (layout_withoutSplit_numbersLe lctx ctx m counts) rule)

/-- The mode fee without a change output is at most the mode fee of every change mode `m'`, for the
same spend counts, in particular that of its successor. The change mode `m` has no change output.
The two mode fees are natural numbers, and can exceed `MAX_MONEY`. -/
theorem modeFeeUnder_le_of_not_hasChangeOutput {m : ChangeMode} (h : ¬ m.HasChangeOutput)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m' : ChangeMode)
    (counts : SpendCounts) :
    lctx.modeFeeUnder rule ctx m counts ≤ lctx.modeFeeUnder rule ctx m' counts :=
  rule.fee_le_fee (TransactionLayout.totalLogicalActions_le
    (layout_numbersLe_of_not_hasChangeOutput h lctx ctx m' counts) rule)

/-- The checked mode fee for larger spend counts holds an amount only if the checked mode fee for
smaller spend counts holds one, when the source classes are the same. Let
`LeSameSources counts counts'` hold. If the checked mode fee for `counts'` holds an amount, then the
checked mode fee for `counts` holds an amount. -/
theorem modeFeeUnder?_isSome_of_counts_le {lctx : LayoutContext} {rule : FeeRule}
    {ctx : RuleContext} {m : ChangeMode} {counts counts' : SpendCounts}
    (hcounts : LeSameSources counts counts')
    (hsome : (lctx.modeFeeUnder? rule ctx m counts').isSome) :
    (lctx.modeFeeUnder? rule ctx m counts).isSome := by
  rw [modeFeeUnder?_isSome_iff] at hsome ⊢
  exact Nat.le_trans (modeFeeUnder_le_of_counts_le hcounts lctx rule ctx m) hsome

/-! ## One more spend costs at most the floor -/

/-- One more spend in a non-empty bundle costs at most the floor. With one more spend in
the value pool `x`, whose bundle is not empty, the mode fee is at most the mode fee before
plus the floor. The bundle of `x` is not empty when
`0 < counts (.notes x) + ctx.payouts.outputCountIn m.destination x`. -/
theorem modeFeeUnder_addOne_le {ctx : RuleContext} {m : ChangeMode} {counts : SpendCounts}
    {x : Pool} (hne : 0 < counts (.notes x) + ctx.payouts.outputCountIn m.destination x)
    (lctx : LayoutContext) (rule : FeeRule) :
    lctx.modeFeeUnder rule ctx m (counts.addOne (.notes x)) ≤
      lctx.modeFeeUnder rule ctx m counts + rule.floor := by
  have h := rule.fee_le_add_floor (totalLogicalActions_layout_addOne_le hne lctx rule)
  rw [Nat.one_mul] at h
  exact h

/-- One more spend costs at most the floor. With one more spend in a value pool `x` that
is already a source (`0 < counts (.notes x)`), the mode fee is at most the mode fee before plus the
floor, in every change mode. -/
theorem modeFeeUnder_addOne_le_of_pos {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts (.notes x))
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lctx.modeFeeUnder rule ctx m (counts.addOne (.notes x)) ≤
      lctx.modeFeeUnder rule ctx m counts + rule.floor :=
  modeFeeUnder_addOne_le (by omega) lctx rule

/-- With one more spend in the value pool `x`, also the first spend of an empty bundle, the
mode fee is at most the mode fee before plus `max 1 (lctx.firstSpendActions ctx x)` times the
floor. The bound holds for every padding. -/
theorem modeFeeUnder_addOne_le_firstSpend (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    lctx.modeFeeUnder rule ctx m (counts.addOne (.notes x)) ≤
      lctx.modeFeeUnder rule ctx m counts + max 1 (lctx.firstSpendActions ctx x) * rule.floor :=
  rule.fee_le_add_floor (totalLogicalActions_layout_addOne_le_firstSpend lctx ctx m counts x rule)

/-- With one more spend in the value pool `x`, also the first spend of an empty bundle, the
mode fee is at most the mode fee before plus `defaultPaddingMinimum` times the floor, when the
first spend of the bundle of `x` adds at most `defaultPaddingMinimum` logical actions. -/
theorem modeFeeUnder_addOne_le_padding {lctx : LayoutContext} {ctx : RuleContext} {x : Pool}
    (hfirst : lctx.firstSpendActions ctx x ≤ defaultPaddingMinimum)
    (rule : FeeRule) (m : ChangeMode) (counts : SpendCounts) :
    lctx.modeFeeUnder rule ctx m (counts.addOne (.notes x)) ≤
      lctx.modeFeeUnder rule ctx m counts + defaultPaddingMinimum * rule.floor :=
  rule.fee_le_add_floor (totalLogicalActions_layout_addOne_le_padding hfirst m counts rule)

/-- The checked mode fee and one more spend. Let the value pool `x` be a source
(`0 < counts (.notes x)`). If the checked mode fee for `counts.addOne (.notes x)` is `none`, then
the mode fee for `counts` plus the floor exceeds `MAX_MONEY`. -/
theorem modeFeeUnder?_addOne_eq_none {lctx : LayoutContext} {rule : FeeRule}
    {ctx : RuleContext} {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts (.notes x))
    (hnone : lctx.modeFeeUnder? rule ctx m (counts.addOne (.notes x)) = none) :
    MAX_MONEY < lctx.modeFeeUnder rule ctx m counts + rule.floor := by
  rw [modeFeeUnder?_eq_none_iff] at hnone
  have h := modeFeeUnder_addOne_le_of_pos hpos lctx rule ctx m
  omega

/-- The checked mode fee for one more spend, without rule V0. Let the value pool `x` be a
source (`0 < counts (.notes x)`). If the mode fee for `counts` plus the floor is at most
`MAX_MONEY`, then the checked mode fee for `counts.addOne (.notes x)` holds an amount. -/
theorem modeFeeUnder?_addOne_isSome {lctx : LayoutContext} {rule : FeeRule}
    {ctx : RuleContext} {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts (.notes x))
    (hle : lctx.modeFeeUnder rule ctx m counts + rule.floor ≤ MAX_MONEY) :
    (lctx.modeFeeUnder? rule ctx m (counts.addOne (.notes x))).isSome := by
  rw [modeFeeUnder?_isSome_iff]
  exact Nat.le_trans (modeFeeUnder_addOne_le_of_pos hpos lctx rule ctx m) hle

/-! ## The grace actions and the padding -/

/-- With at most as many grace actions as the least logical actions of the bundle of the change, the
mode fee of shielded change outside the second stage of closure is the marginal fee times the total
logical actions. Let the rule be the ZIP 317 rule with the marginal fee `marginalFee`, the grace
actions `graceActions` and the rates `rates`. Let `graceActions ≤ max 1 (lctx.padding y).minimum`
when a builder takes a padding argument for the style of the bundle of `y`, and
`graceActions ≤ defaultPaddingMinimum` otherwise. Let the value pool `y` not be in the second stage
of closure. Then, for the change outputs `outputs` in `y`, the mode fee is `marginalFee` times the
total logical actions of the transaction. -/
theorem modeFeeUnder_zip317_of_graceActions_le {marginalFee graceActions : Nat}
    (rates : TransparentRates) {ctx : RuleContext} {lctx : LayoutContext} {y : Pool}
    (hgrace : (lctx.style y).takesPadding = true →
      graceActions ≤ max 1 (lctx.padding y).minimum)
    (hgraceDefault : (lctx.style y).takesPadding = false → graceActions ≤ defaultPaddingMinimum)
    (hclosure : ctx.closures y ≠ .secondStage) (outputs : ChangeOutputs) (counts : SpendCounts) :
    lctx.modeFeeUnder (.zip317 marginalFee graceActions rates) ctx (.shielded y outputs) counts =
      marginalFee * (lctx.layout ctx (.shielded y outputs) counts).totalLogicalActions
        (.zip317 marginalFee graceActions rates) := by
  have hpad := padding_le_logicalActions_layout hclosure lctx outputs counts
  have hle : graceActions ≤ max 1 ((lctx.style y).paddingMinimum (lctx.padding y)) := by
    cases htakes : (lctx.style y).takesPadding
    · have hg := hgraceDefault htakes
      have hm := BundleStyle.paddingMinimum_of_not_takesPadding htakes (lctx.padding y)
      omega
    · have hg := hgrace htakes
      have hm := BundleStyle.paddingMinimum_of_takesPadding htakes (lctx.padding y)
      omega
  have htotal : graceActions ≤
      (lctx.layout ctx (.shielded y outputs) counts).totalLogicalActions
        (.zip317 marginalFee graceActions rates) := by
    unfold TransactionLayout.totalLogicalActions
    omega
  rw [modeFeeUnder_eq, FeeRule.fee_zip317_of_graceActions_le htotal]

/-- The mode fee under the ZIP 317 rule with a positive marginal fee stays the same exactly when the
total logical actions stay the same or stay within the grace actions. Let `0 < marginalFee`, and let
`LeSameSources counts counts'` hold. Then the mode fee for `counts'` equals the mode fee for
`counts` exactly when the total logical actions of the layout with `counts'` equal those with
`counts`, or are at most `graceActions`. -/
theorem modeFeeUnder_zip317_eq_iff {marginalFee : Nat} (hpos : 0 < marginalFee)
    (graceActions : Nat) (rates : TransparentRates) {counts counts' : SpendCounts}
    (hcounts : LeSameSources counts counts') (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) :
    lctx.modeFeeUnder (.zip317 marginalFee graceActions rates) ctx m counts' =
        lctx.modeFeeUnder (.zip317 marginalFee graceActions rates) ctx m counts ↔
      (lctx.layout ctx m counts').totalLogicalActions (.zip317 marginalFee graceActions rates) =
          (lctx.layout ctx m counts).totalLogicalActions (.zip317 marginalFee graceActions rates) ∨
        (lctx.layout ctx m counts').totalLogicalActions (.zip317 marginalFee graceActions rates) ≤
          graceActions :=
  FeeRule.fee_zip317_eq_iff hpos
    (TransactionLayout.totalLogicalActions_le (layout_numbersLe_of_counts_le hcounts lctx ctx m)
      (.zip317 marginalFee graceActions rates))
    graceActions rates

end LayoutContext

end InputSelection
