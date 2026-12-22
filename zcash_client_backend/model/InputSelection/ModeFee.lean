import InputSelection.FeeRule
import InputSelection.Layout

/-!
# The mode fee under a fee rule

This module defines the mode fee of a change mode and spend counts under a fee rule
(`LayoutContext.modeFeeUnder`): the fee under the rule for the total logical actions of
the layout of the transaction. It defines the mode fee as an amount of type `Zatoshis`
(`LayoutContext.modeFeeUnder?`), the condition that the mode fee of a context of the
rules is the mode fee under a fee rule (`RuleContext.HasModeFee`), and the context of the
rules with that mode fee (`RuleContext.withModeFee`).

The module holds the laws of the mode fee:

* the mode fee depends on a candidate only through its spend counts;
* the mode fee does not fall when a spend count grows, in a fixed change mode;
* the mode fee does not fall when the number of change outputs grows, for fixed spend
  counts and a fixed value pool of the change;
* one more spend costs at most the floor, in a value pool that is already a source;
* with one more note worth more than the floor, in a source value pool, the surplus as a
  natural number is greater when rule V0 holds for the smaller candidate
  (`surplus_lt_of_addNote`). Without rule V0, the claim holds in the form with sums: the
  sum of the input totals minus the mode fee, as an integer, is greater
  (`sumPools_add_modeFeeUnder_add_le_of_addNote`).

The total logical actions of a transaction are its shielded logical actions plus its
logical actions outside the shielded bundles (`TransactionLayout.totalLogicalActions`).
In the model, the second number is `LayoutContext.transparentActions`, which does not
depend on the change mode or on the spend counts.
-/

namespace InputSelection

/-! ## The mode fee -/

namespace LayoutContext

/-- The mode fee under a fee rule. The argument `lctx` is the layout context, `rule` is the
fee rule, `ctx` is the context of the rules, `m` is the change mode, and `counts` is the
spend counts. The result in zatoshis is
`rule.fee (lctx.layout ctx m counts).totalLogicalActions`: the fee under the rule for the
total logical actions of the layout. -/
def modeFeeUnder (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode)
    (counts : SpendCounts) : Nat :=
  rule.fee (lctx.layout ctx m counts).totalLogicalActions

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
      rule.fee (lctx.layout ctx m counts).totalLogicalActions :=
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

/-- The mode fee depends on the context of the rules only through the closure states and
the number of payments in each value pool. Let `ctx` and `ctx'` have the same closure
states and the same number of payments in each value pool. Then the mode fees for `ctx`
and `ctx'` are equal, for every change mode and all spend counts. So the mode fee does not
depend on the settings of rule V1, on the values of the payments, or on the ZIP 233
amount. -/
theorem modeFeeUnder_congr {ctx ctx' : RuleContext} (hclosures : ctx.closures = ctx'.closures)
    (hpay : ∀ x, ctx.payouts.paymentCount x = ctx'.payouts.paymentCount x)
    (lctx : LayoutContext) (rule : FeeRule) :
    lctx.modeFeeUnder rule ctx = lctx.modeFeeUnder rule ctx' := by
  funext m counts
  rw [modeFeeUnder_eq, modeFeeUnder_eq, layout_congr hclosures hpay]

/-- The mode fee does not depend on the dust action:
`lctx.modeFeeUnder rule (ctx.withDustAction action) = lctx.modeFeeUnder rule ctx`. -/
theorem modeFeeUnder_withDustAction (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (action : DustAction) :
    lctx.modeFeeUnder rule (ctx.withDustAction action) = lctx.modeFeeUnder rule ctx :=
  modeFeeUnder_congr rfl (fun _ => rfl) lctx rule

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

/-- The mode fee does not fall when a spend count grows, in a fixed change mode. If
`counts x ≤ counts' x` for every value pool `x`, then the mode fee for `counts` is at most
the mode fee for `counts'`. -/
theorem modeFeeUnder_le_of_counts_le {counts counts' : SpendCounts}
    (hcounts : ∀ x, counts x ≤ counts' x) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    lctx.modeFeeUnder rule ctx m counts ≤ lctx.modeFeeUnder rule ctx m counts' :=
  rule.fee_le_fee (TransactionLayout.totalLogicalActions_le
    (layout_numbersLe_of_counts_le hcounts lctx ctx m))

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
    (layout_numbersLe_of_count_le hab lctx ctx y counts))

/-- The checked mode fee for larger spend counts holds an amount only if the checked mode
fee for smaller spend counts holds one. Let `counts x ≤ counts' x` for every value pool
`x`. If the checked mode fee for `counts'` holds an amount, then the checked mode fee for
`counts` holds an amount. -/
theorem modeFeeUnder?_isSome_of_counts_le {lctx : LayoutContext} {rule : FeeRule}
    {ctx : RuleContext} {m : ChangeMode} {counts counts' : SpendCounts}
    (hcounts : ∀ x, counts x ≤ counts' x)
    (hsome : (lctx.modeFeeUnder? rule ctx m counts').isSome) :
    (lctx.modeFeeUnder? rule ctx m counts).isSome := by
  rw [modeFeeUnder?_isSome_iff] at hsome ⊢
  exact Nat.le_trans (modeFeeUnder_le_of_counts_le hcounts lctx rule ctx m) hsome

/-! ## One more spend costs at most the floor -/

/-- One more spend in a non-empty bundle costs at most the floor. With one more spend in
the value pool `x`, whose bundle is not empty, the mode fee is at most the mode fee before
plus the floor. The bundle of `x` is not empty when
`0 < counts x + ctx.payouts.outputCountIn m.destination x`. -/
theorem modeFeeUnder_addOne_le {ctx : RuleContext} {m : ChangeMode} {counts : SpendCounts}
    {x : Pool} (hne : 0 < counts x + ctx.payouts.outputCountIn m.destination x)
    (lctx : LayoutContext) (rule : FeeRule) :
    lctx.modeFeeUnder rule ctx m (counts.addOne x) ≤
      lctx.modeFeeUnder rule ctx m counts + rule.floor := by
  have h := rule.fee_le_add_floor (totalLogicalActions_layout_addOne_le hne lctx)
  rw [Nat.one_mul] at h
  exact h

/-- One more spend costs at most the floor. With one more spend in a value pool `x` that
is already a source (`0 < counts x`), the mode fee is at most the mode fee before plus the
floor, in every change mode. -/
theorem modeFeeUnder_addOne_le_of_pos {counts : SpendCounts} {x : Pool} (hpos : 0 < counts x)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lctx.modeFeeUnder rule ctx m (counts.addOne x) ≤
      lctx.modeFeeUnder rule ctx m counts + rule.floor :=
  modeFeeUnder_addOne_le (by omega) lctx rule

/-- With one more spend in any value pool, also the first spend of an empty bundle, the
mode fee is at most the mode fee before plus `defaultPaddingMinimum` times the floor. -/
theorem modeFeeUnder_addOne_le_padding (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    lctx.modeFeeUnder rule ctx m (counts.addOne x) ≤
      lctx.modeFeeUnder rule ctx m counts + defaultPaddingMinimum * rule.floor :=
  rule.fee_le_add_floor (totalLogicalActions_layout_addOne_le_padding lctx ctx m counts x)

/-- The checked mode fee and one more spend. Let the value pool `x` be a source
(`0 < counts x`). If the checked mode fee for `counts.addOne x` is `none`, then the mode
fee for `counts` plus the floor exceeds `MAX_MONEY`. -/
theorem modeFeeUnder?_addOne_eq_none {lctx : LayoutContext} {rule : FeeRule}
    {ctx : RuleContext} {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts x) (hnone : lctx.modeFeeUnder? rule ctx m (counts.addOne x) = none) :
    MAX_MONEY < lctx.modeFeeUnder rule ctx m counts + rule.floor := by
  rw [modeFeeUnder?_eq_none_iff] at hnone
  have h := modeFeeUnder_addOne_le_of_pos hpos lctx rule ctx m
  omega

/-- The checked mode fee for one more spend, without rule V0. Let the value pool `x` be a
source (`0 < counts x`). If the mode fee for `counts` plus the floor is at most
`MAX_MONEY`, then the checked mode fee for `counts.addOne x` holds an amount. -/
theorem modeFeeUnder?_addOne_isSome {lctx : LayoutContext} {rule : FeeRule}
    {ctx : RuleContext} {m : ChangeMode} {counts : SpendCounts} {x : Pool}
    (hpos : 0 < counts x)
    (hle : lctx.modeFeeUnder rule ctx m counts + rule.floor ≤ MAX_MONEY) :
    (lctx.modeFeeUnder? rule ctx m (counts.addOne x)).isSome := by
  rw [modeFeeUnder?_isSome_iff]
  exact Nat.le_trans (modeFeeUnder_addOne_le_of_pos hpos lctx rule ctx m) hle

/-! ## The grace actions and the padding -/

/-- With at most `defaultPaddingMinimum` grace actions, the grace actions do not change
the mode fee of shielded change outside the second stage of closure. Let the rule be the
ZIP 317 rule with the marginal fee `marginalFee` and the grace actions `graceActions`, with
`graceActions ≤ defaultPaddingMinimum`. Let the value pool `y` not be in the second stage
of closure. Then, for the change outputs `outputs` in `y`, the mode fee is `marginalFee`
times the total logical actions of the transaction. -/
theorem modeFeeUnder_zip317_of_graceActions_le {marginalFee graceActions : Nat}
    {ctx : RuleContext} {y : Pool} (hgrace : graceActions ≤ defaultPaddingMinimum)
    (hclosure : ctx.closures y ≠ .secondStage) (lctx : LayoutContext)
    (outputs : ChangeOutputs) (counts : SpendCounts) :
    lctx.modeFeeUnder (.zip317 marginalFee graceActions) ctx (.shielded y outputs) counts =
      marginalFee * (lctx.layout ctx (.shielded y outputs) counts).totalLogicalActions := by
  have hpad := padding_le_logicalActions_layout hclosure lctx outputs counts
  have htotal : graceActions ≤
      (lctx.layout ctx (.shielded y outputs) counts).totalLogicalActions := by
    unfold TransactionLayout.totalLogicalActions
    omega
  rw [modeFeeUnder_eq, FeeRule.fee_zip317_of_graceActions_le htotal]

/-! ## The fixed rule -/

/-- Under a fixed rule, the mode fee is the fixed fee. Under the rule `fixed f`, the mode
fee is `f` for every change mode and all spend counts. -/
theorem modeFeeUnder_fixed (f : Nat) (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) :
    lctx.modeFeeUnder (.fixed f) ctx m counts = f :=
  rfl

/-- Under a fixed rule, one more spend never changes the mode fee, also the first spend of
an empty bundle. -/
theorem modeFeeUnder_addOne_fixed (f : Nat) (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) (counts : SpendCounts) (x : Pool) :
    lctx.modeFeeUnder (.fixed f) ctx m (counts.addOne x) =
      lctx.modeFeeUnder (.fixed f) ctx m counts :=
  rfl

end LayoutContext

/-! ## Contexts of the rules with the mode fee under a fee rule -/

namespace RuleContext

/-- The mode fee of a context of the rules is the mode fee under a fee rule. The argument
`ctx` is the context of the rules, `lctx` is the layout context, and `rule` is the fee
rule. The proposition is `ctx.modeFee = lctx.modeFeeUnder rule ctx`: for every change mode
and all spend counts, the mode fee of `ctx` is the fee under `rule` for the total logical
actions of the layout. -/
def HasModeFee (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) : Prop :=
  ctx.modeFee = lctx.modeFeeUnder rule ctx

/-- If `ctx` has the mode fee under `rule`, then `ctx.modeFee m counts` is
`lctx.modeFeeUnder rule ctx m counts` for every change mode `m` and all spend counts
`counts`. -/
theorem HasModeFee.modeFee_eq {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    (h : ctx.HasModeFee lctx rule) (m : ChangeMode) (counts : SpendCounts) :
    ctx.modeFee m counts = lctx.modeFeeUnder rule ctx m counts := by
  rw [h]

/-- The context of the rules with the mode fee under a fee rule. The argument `ctx` is the
context of the rules, `lctx` is the layout context, and `rule` is the fee rule. The result
is `ctx` with the field `modeFee` replaced by `lctx.modeFeeUnder rule ctx`. Every other
field of the result is the field of `ctx`. -/
def withModeFee (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) : RuleContext :=
  { ctx with modeFee := lctx.modeFeeUnder rule ctx }

/-- The mode fee of `ctx.withModeFee lctx rule` is `lctx.modeFeeUnder rule ctx`. -/
@[simp]
theorem withModeFee_modeFee (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) :
    (ctx.withModeFee lctx rule).modeFee = lctx.modeFeeUnder rule ctx :=
  rfl

/-- The closure states of `ctx.withModeFee lctx rule` are those of `ctx`. -/
@[simp]
theorem withModeFee_closures (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) :
    (ctx.withModeFee lctx rule).closures = ctx.closures :=
  rfl

/-- The payouts of `ctx.withModeFee lctx rule` are those of `ctx`. -/
@[simp]
theorem withModeFee_payouts (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) :
    (ctx.withModeFee lctx rule).payouts = ctx.payouts :=
  rfl

/-- The settings of rule V1 of `ctx.withModeFee lctx rule` are those of `ctx`. -/
@[simp]
theorem withModeFee_settings (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) :
    (ctx.withModeFee lctx rule).settings = ctx.settings :=
  rfl

/-- The layout for `ctx.withModeFee lctx rule` equals the layout for `ctx`, for every
layout context `lctx'`, change mode and spend counts. -/
theorem layout_withModeFee (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule)
    (lctx' : LayoutContext) (m : ChangeMode) (counts : SpendCounts) :
    lctx'.layout (ctx.withModeFee lctx rule) m counts = lctx'.layout ctx m counts :=
  LayoutContext.layout_congr rfl (fun _ => rfl) lctx' m counts

/-- The mode fee under `rule` for `ctx.withModeFee lctx rule` equals the mode fee under
`rule` for `ctx`. -/
theorem modeFeeUnder_withModeFee (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) :
    lctx.modeFeeUnder rule (ctx.withModeFee lctx rule) = lctx.modeFeeUnder rule ctx :=
  LayoutContext.modeFeeUnder_congr rfl (fun _ => rfl) lctx rule

/-- The context `ctx.withModeFee lctx rule` has the mode fee under `rule`. -/
theorem withModeFee_hasModeFee (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) :
    (ctx.withModeFee lctx rule).HasModeFee lctx rule :=
  (modeFeeUnder_withModeFee ctx lctx rule).symm

/-- A context that has the mode fee under `rule` equals its `withModeFee lctx rule`. -/
theorem withModeFee_eq_self {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    (h : ctx.HasModeFee lctx rule) : ctx.withModeFee lctx rule = ctx := by
  unfold withModeFee
  rw [← h]

/-- `withModeFee` twice is `withModeFee` once:
`(ctx.withModeFee lctx rule).withModeFee lctx rule = ctx.withModeFee lctx rule`. -/
theorem withModeFee_withModeFee (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) :
    (ctx.withModeFee lctx rule).withModeFee lctx rule = ctx.withModeFee lctx rule :=
  withModeFee_eq_self (withModeFee_hasModeFee ctx lctx rule)

/-- `withModeFee` and `withDustAction` commute:
`(ctx.withModeFee lctx rule).withDustAction action` equals
`(ctx.withDustAction action).withModeFee lctx rule`. -/
theorem withModeFee_withDustAction (ctx : RuleContext) (lctx : LayoutContext)
    (rule : FeeRule) (action : DustAction) :
    (ctx.withModeFee lctx rule).withDustAction action =
      (ctx.withDustAction action).withModeFee lctx rule := by
  show { ctx.withDustAction action with modeFee := lctx.modeFeeUnder rule ctx } = _
  rw [← LayoutContext.modeFeeUnder_withDustAction lctx rule ctx action]
  rfl

/-- A context that has the mode fee under `rule` keeps it under `withDustAction`. If `ctx`
has the mode fee under `rule`, then `ctx.withDustAction action` has it too. -/
theorem HasModeFee.withDustAction {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    (h : ctx.HasModeFee lctx rule) (action : DustAction) :
    (ctx.withDustAction action).HasModeFee lctx rule := by
  unfold HasModeFee
  rw [LayoutContext.modeFeeUnder_withDustAction, withDustAction_modeFee]
  exact h

/-! ## The cap on a surplus that the wallet adds to the fee -/

/-- The cap of rule V1 comes from the standard ZIP 317 rule. The argument `ctx` is the
context of the rules, and `marginalFee` is the marginal fee of the standard ZIP 317
schedule at the target height. The proposition is that `ctx.settings.maxSurplusToFee`
equals `(FeeRule.standard marginalFee).maxSurplusToFee`. The wallet takes this cap from
the standard ZIP 317 rule, whatever fee rule its change strategy uses, also for a fixed
fee. -/
def MaxSurplusToFeeStandard (ctx : RuleContext) (marginalFee : Nat) : Prop :=
  ctx.settings.maxSurplusToFee = (FeeRule.standard marginalFee).maxSurplusToFee

/-- `MaxSurplusToFeeStandard` is decidable. -/
instance (ctx : RuleContext) (marginalFee : Nat) :
    Decidable (ctx.MaxSurplusToFeeStandard marginalFee) :=
  inferInstanceAs
    (Decidable (ctx.settings.maxSurplusToFee = (FeeRule.standard marginalFee).maxSurplusToFee))

/-- `ctx.withModeFee lctx rule` has the cap of the standard rule exactly when `ctx` has
it. -/
theorem maxSurplusToFeeStandard_withModeFee_iff (ctx : RuleContext) (lctx : LayoutContext)
    (rule : FeeRule) (marginalFee : Nat) :
    (ctx.withModeFee lctx rule).MaxSurplusToFeeStandard marginalFee ↔
      ctx.MaxSurplusToFeeStandard marginalFee :=
  Iff.rfl

/-- `ctx.withDustAction action` has the cap of the standard rule exactly when `ctx` has
it. -/
theorem maxSurplusToFeeStandard_withDustAction_iff (ctx : RuleContext) (action : DustAction)
    (marginalFee : Nat) :
    (ctx.withDustAction action).MaxSurplusToFeeStandard marginalFee ↔
      ctx.MaxSurplusToFeeStandard marginalFee :=
  Iff.rfl

end RuleContext

/-! ## Admissible candidates have a checked mode fee -/

/-- An admissible candidate has a checked mode fee. Let `ctx` have the mode fee under
`rule`. If `c` is admissible in `m` in `ctx`, then the checked mode fee for `m` and
`c.counts` holds an amount. -/
theorem admissible_modeFeeUnder?_isSome {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {c : Candidate} {m : ChangeMode} (hfee : ctx.HasModeFee lctx rule)
    (h : Admissible ctx c m) : (lctx.modeFeeUnder? rule ctx m c.counts).isSome := by
  rw [LayoutContext.modeFeeUnder?_isSome_iff, ← hfee.modeFee_eq]
  exact admissible_modeFee_le_maxMoney h

/-! ## One more note in a source value pool -/

/-- One more note in a source value pool, without rule V0. Let `c'` be `c` with one more
note worth `v` in the value pool `x`, which is a source of `c`: `c'.counts` is
`c.counts.addOne x`, `c'.totals x` is `c.totals x + v`, and every other input total of `c'`
is that of `c`. Write `F` and `F'` for the mode fees under `rule` for `c.counts` and
`c'.counts`. Then `sumPools c.totals + F' + v` is at most
`sumPools c'.totals + F + rule.floor`. So `sumPools c'.totals - F'` exceeds
`sumPools c.totals - F` as integers when `rule.floor < v`. -/
theorem sumPools_add_modeFeeUnder_add_le_of_addNote {c c' : Candidate} {x : Pool} {v : Nat}
    (hpos : 0 < c.counts x) (hcounts : c'.counts = c.counts.addOne x)
    (htotal : c'.totals x = c.totals x + v) (hother : ∀ y, y ≠ x → c'.totals y = c.totals y)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    sumPools c.totals + lctx.modeFeeUnder rule ctx m c'.counts + v ≤
      sumPools c'.totals + lctx.modeFeeUnder rule ctx m c.counts + rule.floor := by
  have hsum := sumPools_eq_add_of_eq_add htotal hother
  have hfee : lctx.modeFeeUnder rule ctx m c'.counts ≤
      lctx.modeFeeUnder rule ctx m c.counts + rule.floor := by
    rw [hcounts]
    exact LayoutContext.modeFeeUnder_addOne_le_of_pos hpos lctx rule ctx m
  omega

/-- One more note in a source value pool keeps rule V0. Let `ctx` have the mode fee under
`rule`. Let `c'` be `c` with one more note worth `v` in the value pool `x`, which is a
source of `c`: `c'.counts` is `c.counts.addOne x`, `c'.totals x` is `c.totals x + v`, and
every other input total of `c'` is that of `c`. If `rule.floor ≤ v` and rule V0 holds for
`c`, then rule V0 holds for `c'`. -/
theorem ruleV0_of_addNote {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {m : ChangeMode} {c c' : Candidate} {x : Pool} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hpos : 0 < c.counts x) (hcounts : c'.counts = c.counts.addOne x)
    (htotal : c'.totals x = c.totals x + v) (hother : ∀ y, y ≠ x → c'.totals y = c.totals y)
    (hv : rule.floor ≤ v) (hv0 : RuleV0 ctx c m) : RuleV0 ctx c' m := by
  have h := sumPools_add_modeFeeUnder_add_le_of_addNote hpos hcounts htotal hother lctx rule
    ctx m
  have hF : ctx.modeFee = lctx.modeFeeUnder rule ctx := hfee
  unfold RuleV0 at hv0 ⊢
  rw [hF] at hv0 ⊢
  omega

/-- One more note worth at least the floor, in a source value pool, does not lower the
surplus. Let `ctx` have the mode fee under `rule`. Let `c'` be `c` with one more note worth
`v` in the value pool `x`, which is a source of `c`: `c'.counts` is `c.counts.addOne x`,
`c'.totals x` is `c.totals x + v`, and every other input total of `c'` is that of `c`. If
`rule.floor ≤ v`, then the surplus of `c` is at most the surplus of `c'`. -/
theorem surplus_le_of_addNote {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c c' : Candidate} {x : Pool} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hpos : 0 < c.counts x) (hcounts : c'.counts = c.counts.addOne x)
    (htotal : c'.totals x = c.totals x + v) (hother : ∀ y, y ≠ x → c'.totals y = c.totals y)
    (hv : rule.floor ≤ v) (m : ChangeMode) : ctx.surplus c m ≤ ctx.surplus c' m := by
  by_cases hv0 : RuleV0 ctx c m
  · have h := sumPools_add_modeFeeUnder_add_le_of_addNote hpos hcounts htotal hother lctx
      rule ctx m
    have hF : ctx.modeFee = lctx.modeFeeUnder rule ctx := hfee
    unfold RuleV0 at hv0
    unfold RuleContext.surplus
    rw [hF] at hv0 ⊢
    omega
  · rw [RuleContext.surplus_eq_zero_of_not_ruleV0 hv0]
    exact Nat.zero_le _

/-- The surplus grows. Let `ctx` have the mode fee under `rule`. Let `c'` be `c` with one
more note worth `v` in the value pool `x`, which is a source of `c`: `c'.counts` is
`c.counts.addOne x`, `c'.totals x` is `c.totals x + v`, and every other input total of `c'`
is that of `c`. If the note is worth more than the floor (`rule.floor < v`), and rule V0
holds for `c`, then rule V0 holds for `c'`, and the surplus of `c` is less than the surplus
of `c'`. -/
theorem surplus_lt_of_addNote {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {m : ChangeMode} {c c' : Candidate} {x : Pool} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hpos : 0 < c.counts x) (hcounts : c'.counts = c.counts.addOne x)
    (htotal : c'.totals x = c.totals x + v) (hother : ∀ y, y ≠ x → c'.totals y = c.totals y)
    (hv : rule.floor < v) (hv0 : RuleV0 ctx c m) :
    RuleV0 ctx c' m ∧ ctx.surplus c m < ctx.surplus c' m := by
  have hv0' := ruleV0_of_addNote hfee hpos hcounts htotal hother (Nat.le_of_lt hv) hv0
  have h := sumPools_add_modeFeeUnder_add_le_of_addNote hpos hcounts htotal hother lctx rule
    ctx m
  refine ⟨hv0', ?_⟩
  have hF : ctx.modeFee = lctx.modeFeeUnder rule ctx := hfee
  unfold RuleV0 at hv0
  unfold RuleContext.surplus
  rw [hF] at hv0 ⊢
  omega

/-- A checked mode fee for one more note. Let `ctx` have the mode fee under `rule`. Let `c'`
be `c` with one more note worth `v` in the value pool `x`, which is a source of `c`:
`c'.counts` is `c.counts.addOne x`, `c'.totals x` is `c.totals x + v`, and every other
input total of `c'` is that of `c`. If `rule.floor ≤ v`, rule V0 holds for `c`, and the
sum of the input totals of `c'` is at most `MAX_MONEY`, then the checked mode fee for `m`
and `c'.counts` holds an amount. -/
theorem modeFeeUnder?_isSome_of_addNote {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {m : ChangeMode} {c c' : Candidate} {x : Pool} {v : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hpos : 0 < c.counts x)
    (hcounts : c'.counts = c.counts.addOne x) (htotal : c'.totals x = c.totals x + v)
    (hother : ∀ y, y ≠ x → c'.totals y = c.totals y) (hv : rule.floor ≤ v)
    (hv0 : RuleV0 ctx c m) (hmax : sumPools c'.totals ≤ MAX_MONEY) :
    (lctx.modeFeeUnder? rule ctx m c'.counts).isSome := by
  have h := sumPools_add_modeFeeUnder_add_le_of_addNote hpos hcounts htotal hother lctx rule
    ctx m
  rw [LayoutContext.modeFeeUnder?_isSome_iff]
  have hF : ctx.modeFee = lctx.modeFeeUnder rule ctx := hfee
  unfold RuleV0 at hv0
  rw [hF] at hv0
  omega

end InputSelection
