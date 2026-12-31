import InputSelection.ClassFloor

/-!
# Contexts of the rules with the mode fee under a fee rule

This module defines the condition that the mode fee of a context of the rules is the mode
fee under a fee rule (`RuleContext.HasModeFee`), the context of the rules with that mode
fee (`RuleContext.withModeFee`), and the condition that the cap of rule V1 comes from the
standard rule (`RuleContext.MaxSurplusToFeeStandard`).

The module holds these theorems:

* the fields of `RuleContext.withModeFee` and its commutation with
  `RuleContext.withDustAction`;
* an admissible candidate has a checked mode fee (`admissible_modeFeeUnder?_isSome`);
* with one more input worth more than the floor of its class, the surplus as a natural number is
  greater when rule V0 holds for the smaller candidate (`surplus_lt_of_addInput`). The input is a
  note of a source value pool, or any transparent input, also the first of its class. Without rule
  V0, the claim holds in the form with sums: the sum of the input totals minus the mode fee, as an
  integer, is greater (`sumClasses_add_modeFeeUnder_add_le_of_addInput`);
* if rule V0 holds in a change mode, then rule V0 holds in the change mode without a split
  (`ChangeMode.withoutSplit`, `ruleV0_withoutSplit`), and the surplus in a change mode is at most
  the surplus in the change mode without a split (`RuleContext.surplus_le_surplus_withoutSplit`).
-/

namespace InputSelection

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

/-- Under a fee rule, the mode fee does not fall with one more spend in a source class. If `ctx` has
the mode fee under `rule`, and `0 < counts k`, then `ctx.modeFee m counts` is at most
`ctx.modeFee m (counts.addOne k)`, for every change mode `m`. -/
theorem HasModeFee.modeFee_le_addOne {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} (h : ctx.HasModeFee lctx rule) {counts : SpendCounts} {k : InputClass}
    (hpos : 0 < counts k) (m : ChangeMode) :
    ctx.modeFee m counts ≤ ctx.modeFee m (counts.addOne k) := by
  rw [h.modeFee_eq, h.modeFee_eq]
  exact LayoutContext.modeFeeUnder_le_of_counts_le (SpendCounts.leSameSources_addOne hpos) lctx rule
    ctx m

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
  LayoutContext.layout_congr rfl (fun _ => rfl) rfl lctx' m counts

/-- The mode fee under `rule` for `ctx.withModeFee lctx rule` equals the mode fee under
`rule` for `ctx`. -/
theorem modeFeeUnder_withModeFee (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) :
    lctx.modeFeeUnder rule (ctx.withModeFee lctx rule) = lctx.modeFeeUnder rule ctx :=
  LayoutContext.modeFeeUnder_congr rfl (fun _ => rfl) rfl lctx rule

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

/-- If `ctx` has the mode fee under `rule`, then so does `ctx.withDustAction action`. -/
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
equals `dustToFeeCapMinimumFees * (marginalFee * zip317GraceActions)`: the cap
`FeeRule.maxSurplusToFee` of the standard ZIP 317 rule at the target height, for its rates before
NU8 and from NU8 (`FeeRule.maxSurplusToFee_standard`). The wallet takes this cap from
the standard ZIP 317 rule, whatever fee rule its change strategy uses, also for a fixed
fee. -/
def MaxSurplusToFeeStandard (ctx : RuleContext) (marginalFee : Nat) : Prop :=
  ctx.settings.maxSurplusToFee = dustToFeeCapMinimumFees * (marginalFee * zip317GraceActions)

/-- `MaxSurplusToFeeStandard` is decidable. -/
instance (ctx : RuleContext) (marginalFee : Nat) :
    Decidable (ctx.MaxSurplusToFeeStandard marginalFee) :=
  inferInstanceAs (Decidable
    (ctx.settings.maxSurplusToFee = dustToFeeCapMinimumFees * (marginalFee * zip317GraceActions)))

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

/-! ## One more input -/

/-- One more input, without rule V0. Let `c.AddsInput c' k v` hold: `c'` is `c` with one more input
worth `v` in the input class `k`. If `k` is the notes of a value pool, let `c` have a note there
(`0 < c.counts k`). For a transparent input class, the input can be the first of the class. Write
`F` and `F'` for the mode fees under `rule` for `c.counts` and `c'.counts`. Then
`sumClasses c.totals + F' + v` is at most `sumClasses c'.totals + F + lctx.classFloor rule k`. So
`sumClasses c'.totals - F'` exceeds `sumClasses c.totals - F` as integers when
`lctx.classFloor rule k < v`. -/
theorem sumClasses_add_modeFeeUnder_add_le_of_addInput {c c' : Candidate} {k : InputClass} {v : Nat}
    (hadd : c.AddsInput c' k v) (hpos : k.pool?.isSome → 0 < c.counts k)
    (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    sumClasses c.totals + lctx.modeFeeUnder rule ctx m c'.counts + v ≤
      sumClasses c'.totals + lctx.modeFeeUnder rule ctx m c.counts + lctx.classFloor rule k := by
  have hsum := hadd.sumClasses_totals
  have hfee : lctx.modeFeeUnder rule ctx m c'.counts ≤
      lctx.modeFeeUnder rule ctx m c.counts + lctx.classFloor rule k := by
    rw [hadd.counts_eq]
    exact LayoutContext.modeFeeUnder_addOne_le_classFloor hpos lctx rule ctx m
  omega

/-- Rule V0 holds for a candidate with one more input when it holds for the candidate without that
input. Let `ctx` have the mode fee under `rule`. Let `c.AddsInput c' k v` hold. If the input class
`k` is the notes of a value pool, let `0 < c.counts k`. If `lctx.classFloor rule k ≤ v` and rule V0
holds for `c`, then rule V0 holds for `c'`. -/
theorem ruleV0_of_addInput {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {m : ChangeMode} {c c' : Candidate} {k : InputClass} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hadd : c.AddsInput c' k v) (hpos : k.pool?.isSome → 0 < c.counts k)
    (hv : lctx.classFloor rule k ≤ v)
    (hv0 : RuleV0 ctx c m) : RuleV0 ctx c' m := by
  have h := sumClasses_add_modeFeeUnder_add_le_of_addInput hadd hpos lctx rule ctx m
  have hF : ctx.modeFee = lctx.modeFeeUnder rule ctx := hfee
  unfold RuleV0 at hv0 ⊢
  rw [hF] at hv0 ⊢
  omega

/-- Rule V0 in the change mode without a split (`ChangeMode.withoutSplit`). Let `ctx` have the mode
fee under `rule`. If rule V0 holds for `c` in `m`, then rule V0 holds for `c` in `m.withoutSplit`.
-/
theorem ruleV0_withoutSplit {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c : Candidate} {m : ChangeMode} (hfee : ctx.HasModeFee lctx rule) (hv0 : RuleV0 ctx c m) :
    RuleV0 ctx c m.withoutSplit := by
  have hle := lctx.modeFeeUnder_withoutSplit_le rule ctx m c.counts
  have hF : ctx.modeFee = lctx.modeFeeUnder rule ctx := hfee
  unfold RuleV0 at hv0 ⊢
  rw [hF] at hv0 ⊢
  omega

/-- The surplus in the change mode without a split (`ChangeMode.withoutSplit`). Let `ctx` have the
mode fee under `rule`. Then the surplus of `c` in `m` is at most the surplus of `c` in
`m.withoutSplit`. -/
theorem RuleContext.surplus_le_surplus_withoutSplit {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} (hfee : ctx.HasModeFee lctx rule) (c : Candidate) (m : ChangeMode) :
    ctx.surplus c m ≤ ctx.surplus c m.withoutSplit := by
  have hle := lctx.modeFeeUnder_withoutSplit_le rule ctx m c.counts
  unfold RuleContext.surplus
  rw [hfee.modeFee_eq, hfee.modeFee_eq]
  omega

/-- With one more input worth at least the floor of its class, the surplus does not fall. Let `ctx`
have the mode fee under `rule`. Let `c.AddsInput c' k v` hold. If the input class `k` is the notes
of a value pool, let `0 < c.counts k`. If `lctx.classFloor rule k ≤ v`, then the surplus of `c` is
at most the surplus of `c'`. -/
theorem surplus_le_of_addInput {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c c' : Candidate} {k : InputClass} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hadd : c.AddsInput c' k v) (hpos : k.pool?.isSome → 0 < c.counts k)
    (hv : lctx.classFloor rule k ≤ v) (m : ChangeMode) :
    ctx.surplus c m ≤ ctx.surplus c' m := by
  by_cases hv0 : RuleV0 ctx c m
  · have h := sumClasses_add_modeFeeUnder_add_le_of_addInput hadd hpos lctx rule ctx m
    have hF : ctx.modeFee = lctx.modeFeeUnder rule ctx := hfee
    unfold RuleV0 at hv0
    unfold RuleContext.surplus
    rw [hF] at hv0 ⊢
    omega
  · rw [RuleContext.surplus_eq_zero_of_not_ruleV0 hv0]
    exact Nat.zero_le _

/-- The surplus grows. Let `ctx` have the mode fee under `rule`. Let `c.AddsInput c' k v` hold. If
the input class `k` is the notes of a value pool, let `0 < c.counts k`. If the input is worth more
than the floor of its class (`lctx.classFloor rule k < v`), and rule V0 holds for `c`, then rule V0
holds for `c'`, and the surplus of `c` is less than the surplus of `c'`. -/
theorem surplus_lt_of_addInput {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {m : ChangeMode} {c c' : Candidate} {k : InputClass} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hadd : c.AddsInput c' k v) (hpos : k.pool?.isSome → 0 < c.counts k)
    (hv : lctx.classFloor rule k < v) (hv0 : RuleV0 ctx c m) :
    RuleV0 ctx c' m ∧ ctx.surplus c m < ctx.surplus c' m := by
  have hv0' := ruleV0_of_addInput hfee hadd hpos (Nat.le_of_lt hv) hv0
  have h := sumClasses_add_modeFeeUnder_add_le_of_addInput hadd hpos lctx rule ctx m
  refine ⟨hv0', ?_⟩
  have hF : ctx.modeFee = lctx.modeFeeUnder rule ctx := hfee
  unfold RuleV0 at hv0
  unfold RuleContext.surplus
  rw [hF] at hv0 ⊢
  omega

/-- A checked mode fee for one more input. Let `ctx` have the mode fee under `rule`. Let
`c.AddsInput c' k v` hold. If the input class `k` is the notes of a value pool, let
`0 < c.counts k`. If `lctx.classFloor rule k ≤ v`, rule V0 holds for `c`, and the sum of the input
totals of `c'` is at most `MAX_MONEY`, then the checked mode fee for `m` and `c'.counts` holds an
amount. -/
theorem modeFeeUnder?_isSome_of_addInput {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {m : ChangeMode} {c c' : Candidate} {k : InputClass} {v : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hadd : c.AddsInput c' k v)
    (hpos : k.pool?.isSome → 0 < c.counts k)
    (hv : lctx.classFloor rule k ≤ v) (hv0 : RuleV0 ctx c m)
    (hmax : sumClasses c'.totals ≤ MAX_MONEY) :
    (lctx.modeFeeUnder? rule ctx m c'.counts).isSome := by
  have h := sumClasses_add_modeFeeUnder_add_le_of_addInput hadd hpos lctx rule ctx m
  rw [LayoutContext.modeFeeUnder?_isSome_iff]
  have hF : ctx.modeFee = lctx.modeFeeUnder rule ctx := hfee
  unfold RuleV0 at hv0
  rw [hF] at hv0
  omega

end InputSelection
