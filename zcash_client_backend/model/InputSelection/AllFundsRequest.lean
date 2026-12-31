import InputSelection.ResidualOutput
import InputSelection.SearchContext

/-!
# All-funds requests

An all-funds request asks the wallet to spend all funds in the input classes that it names, and
names one output that has what is left: the residual output (`ResidualOutput`). A send-max, a
shielding and a coinbase shielding are all-funds requests. This module defines a bound on the spend
counts (`PathBound`), an all-funds request (`AllFundsRequest`), and what the wallet computes from a
request and spend counts.

The fixed context of a request (`AllFundsRequest.context`) holds the other payouts, without the
residual output. For a residual `r`, the wallet puts the residual output at the value `r` into the
payouts, and the change mode of the request, without its split, takes the place of the lists of the
change strategy (`AllFundsRequest.contextWith`). So the layout, the limits, the mode fee, the rules
and the balance call of the model apply to an all-funds request. The policy of a change strategy for
transparent change has no effect on the request
(`AllFundsRequest.contextWith_requiresTransparentChange`). The numbers of the layout and the mode
fee do not depend on `r` (`AllFundsRequest.layout_rules`, `AllFundsRequest.modeFee_rules`). The
wallet computes them, and the source classes of the request, at the value 0 of the residual output.
No amount of the residual output is known at that time, and the wallet compares no value 0 with a
threshold.

The module also defines:

* the request with other permitted value pools (`AllFundsRequest.withPermitted`);
* the layout and the mode fee for spend counts (`AllFundsRequest.layoutOf`,
  `AllFundsRequest.modeFee`), and whether spend counts are within the limits and the bound of the
  request (`AllFundsRequest.withinLimits`). Smaller spend counts are within the limits when greater
  ones are (`AllFundsRequest.withinLimits_of_le`);
* the residual of a candidate as an integer, which can be less than 0
  (`AllFundsRequest.residualOf`). With one more input worth more than the floor of its class, the
  residual is greater (`AllFundsRequest.residualOf_lt_of_addsInput`);
* the least residual with which the wallet can answer the request (`AllFundsRequest.leastResidual`),
  which is positive (`AllFundsRequest.leastResidual_pos`);
* the preconditions of a request on which theorems depend (`AllFundsRequest.MeetsPreconditions`).
  They do not depend on the value of the residual output (`AllFundsRequest.guarantees_rules`), and
  under them the change goes to no value pool in the first stage of closure
  (`AllFundsRequest.closures_ne_firstStage`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-! ## The bound of a request on the spend counts -/

/-- A bound on the spend counts of all input classes together. If spend counts satisfy the bound,
then all spend counts that are at most those in every input class satisfy it. -/
structure PathBound where
  /-- Whether spend counts satisfy the bound. -/
  holds : SpendCounts → Bool
  /-- Spend counts satisfy the bound when they are at most, in every input class, spend counts that
  satisfy it. -/
  mono : ∀ counts counts' : SpendCounts, (∀ k, counts k ≤ counts' k) → holds counts' = true →
    holds counts = true

namespace PathBound

/-- The bound that all spend counts satisfy: that of a send-max and of a shielding. -/
def unbounded : PathBound where
  holds := fun _ => true
  mono := fun _ _ _ _ => rfl

/-- The bound of a coinbase shielding. The argument `limit` is the count of the caller. Spend
counts satisfy the bound when they have at most `limit` inputs in the input classes with coinbase
outputs, in all these classes together. -/
def coinbaseInputs (limit : Nat) : PathBound where
  holds := fun counts =>
    decide (((InputClass.all.filter InputClass.isCoinbase).map counts).sum ≤ limit)
  mono := fun _ _ hle h => decide_eq_true
    (Nat.le_trans (ListSum.sum_map_le_sum_map hle _) (of_decide_eq_true h))

end PathBound

/-! ## Requests -/

/-- An all-funds request. The request names its input classes through the fixed context: the notes
of the usable value pools of the request (`SearchContext.requestPools`), and the source classes of
the context. -/
structure AllFundsRequest where
  /-- The fixed context, with the other payouts and the ZIP 233 amount, and without the residual
  output. The wallet does not use its lists of change modes, its note selection or its value
  `requiresTransparentChange`. -/
  context : SearchContext
  /-- The residual output. -/
  residualOutput : ResidualOutput
  /-- The least value of the residual output, apart from the relay dust threshold and from rule
  V1. -/
  leastValue : Nat
  /-- The least value is positive. -/
  leastValue_pos : 0 < leastValue
  /-- The bound on the spend counts. -/
  pathBound : PathBound

namespace AllFundsRequest

/-- The request with other permitted value pools. The argument `q` is the request, and `pools` is
the value pools that the spend policy of the caller permits. The fixed context is
`q.context.withPermitted pools`, and every other value is that of `q`. -/
def withPermitted (q : AllFundsRequest) (pools : PoolSet) : AllFundsRequest :=
  { q with context := q.context.withPermitted pools }

/-- The fixed context with the residual output at a value. The argument `q` is the request, and `r`
is the value. The result has the payouts `q.residualOutput.payouts q.context.payouts r`. For every
kind of attempt and every source summary, it lists the change mode of the request without its split,
`q.residualOutput.changeMode.withoutSplit`, and no other. Its value `requiresTransparentChange` is
`false`, because an all-funds request does not depend on the policy for transparent change. Every
other value is that of `q.context`. -/
def contextWith (q : AllFundsRequest) (r : Nat) : SearchContext :=
  { q.context with
    payouts := q.residualOutput.payouts q.context.payouts r
    listedModes := fun _ _ => [q.residualOutput.changeMode.withoutSplit]
    requiresTransparentChange := false }

/-- The fixed context with the residual output does not depend on the value
`requiresTransparentChange` of the fixed context of the request. For every request `q`, every value
`b` of that field and every value `r` of the residual output, the request with `b` in its fixed
context has the fixed context `q.contextWith r`. So the request has the same source classes for both
values of the field, for the selection and for the free inputs. -/
theorem contextWith_requiresTransparentChange (q : AllFundsRequest) (b : Bool) (r : Nat) :
    { q with context := { q.context with requiresTransparentChange := b } }.contextWith r =
      q.contextWith r :=
  rfl

/-- The context of rules V0 to V3 with the residual output at a value. The argument `q` is the
request, and `r` is the value. An all-funds request has no attempt in the value pool of the
payments, so the result is the rule context of the kind `general`. -/
def rules (q : AllFundsRequest) (r : Nat) : RuleContext :=
  (q.contextWith r).ruleContext .general

/-- The change mode of the transaction. The argument `q` is the request. The result is
`q.residualOutput.changeMode`. -/
def mode (q : AllFundsRequest) : ChangeMode :=
  q.residualOutput.changeMode

/-- The least residual with which the wallet can answer the request. The argument `q` is the
request. The result is `q.residualOutput.leastResidual` for the settings of rule V1 and the least
value of `q`. It depends on no input. -/
def leastResidual (q : AllFundsRequest) : Nat :=
  q.residualOutput.leastResidual q.context.settings q.leastValue

/-- The least residual is positive. -/
theorem leastResidual_pos (q : AllFundsRequest) : 0 < q.leastResidual :=
  Nat.lt_of_lt_of_le q.leastValue_pos (q.residualOutput.leastValue_le_leastResidual _ _)

/-- The rule context has the mode fee under the fee rule of the request. -/
theorem rules_hasModeFee (q : AllFundsRequest) (r : Nat) :
    (q.rules r).HasModeFee q.context.layout q.context.feeRule :=
  (q.contextWith r).ruleContext_hasModeFee .general

/-! ## The layout, the mode fee and the limits -/

/-- The layout of a transaction. The argument `q` is the request, and `counts` is the spend counts.
The result is the layout in the change mode of the request, with the residual output. -/
def layoutOf (q : AllFundsRequest) (counts : SpendCounts) : TransactionLayout :=
  q.context.layout.layout (q.rules 0) q.mode counts

/-- The mode fee as a natural number. The argument `q` is the request, and `counts` is the spend
counts. The result is the fee under the fee rule of the request for `q.layoutOf counts`. -/
def modeFee (q : AllFundsRequest) (counts : SpendCounts) : Nat :=
  q.context.layout.modeFeeUnder q.context.feeRule (q.rules 0) q.mode counts

/-- The checked mode fee. The argument `q` is the request, and `counts` is the spend counts. The
result is `none` when the mode fee exceeds `MAX_MONEY`. -/
def modeFee? (q : AllFundsRequest) (counts : SpendCounts) : Option Zatoshis :=
  q.context.layout.modeFeeUnder? q.context.feeRule (q.rules 0) q.mode counts

/-- The layout with the residual output at any value `r` is `q.layoutOf counts`. -/
theorem layout_rules (q : AllFundsRequest) (r : Nat) (counts : SpendCounts) :
    q.context.layout.layout (q.rules r) q.mode counts = q.layoutOf counts :=
  LayoutContext.layout_congr (ctx := q.rules r) (ctx' := q.rules 0) rfl
    (fun y => q.residualOutput.paymentCount_payouts q.context.payouts r 0 y)
    (q.residualOutput.transparentOutputSizes_payouts q.context.payouts r 0) _ _ _

/-- The mode fee with the residual output at any value `r` is `q.modeFee counts`. -/
theorem modeFee_rules (q : AllFundsRequest) (r : Nat) (counts : SpendCounts) :
    (q.rules r).modeFee q.mode counts = q.modeFee counts := by
  rw [(q.rules_hasModeFee r).modeFee_eq, LayoutContext.modeFeeUnder_eq, layout_rules]
  rfl

/-- Whether spend counts are within the limits of the request. The argument `q` is the request, and
`counts` is the spend counts. The result is `true` when the layout is within the limits, and the
spend counts satisfy the bound of the request. No fee has a part in the test. -/
def withinLimits (q : AllFundsRequest) (counts : SpendCounts) : Bool :=
  decide (q.context.limits.WithinLimits q.context.layout (q.layoutOf counts)) &&
    q.pathBound.holds counts

/-- Spend counts are within the limits of the request exactly when the layout is within the limits
and the spend counts satisfy the bound. -/
theorem withinLimits_eq_true_iff (q : AllFundsRequest) (counts : SpendCounts) :
    q.withinLimits counts = true ↔
      q.context.limits.WithinLimits q.context.layout (q.layoutOf counts) ∧
        q.pathBound.holds counts = true := by
  rw [withinLimits, Bool.and_eq_true, decide_eq_true_iff]

/-- Smaller spend counts are within the limits of the request when greater ones are. The size
estimate satisfies `LayoutContext.EstimateMonotone`, and `counts` is at most `counts'`, with the
same source classes. -/
theorem withinLimits_of_le {q : AllFundsRequest} (hmono : q.context.layout.EstimateMonotone)
    {counts counts' : SpendCounts} (hle : LeSameSources counts counts')
    (h : q.withinLimits counts' = true) : q.withinLimits counts = true := by
  rw [withinLimits_eq_true_iff] at h ⊢
  exact ⟨Decidable.byContradiction fun hbreak =>
    Limits.not_withinLimits_of_counts_le hmono hbreak hle h.1, q.pathBound.mono _ _ hle.le h.2⟩

/-! ## The residual -/

/-- The residual of a candidate. The argument `q` is the request, and `c` is the candidate. The
result is the sum of the input totals, less the other payouts with the ZIP 233 amount, less the mode
fee. It is an integer, and can be less than 0. -/
def residualOf (q : AllFundsRequest) (c : Candidate) : Int :=
  (sumClasses c.totals : Int) - (q.context.payouts.total + q.modeFee c.counts : Nat)

/-- The residual of a candidate `c` is the sum of its input totals, less the other payouts with the
ZIP 233 amount, less the mode fee. -/
theorem residualOf_eq_sub (q : AllFundsRequest) (c : Candidate) : q.residualOf c =
    (sumClasses c.totals : Int) - (q.context.payouts.total + q.modeFee c.counts : Nat) :=
  rfl

/-- One more input. Let `c.AddsInput c' k v` hold. If the input class `k` is the notes of a value
pool, let `0 < c.counts k`. Let the input be worth more than the floor of its class. Then the
residual of `c'` is greater than the residual of `c`, also when both are less than 0. For a
transparent input class, the input can be the first of the class. -/
theorem residualOf_lt_of_addsInput (q : AllFundsRequest) {c c' : Candidate} {k : InputClass}
    {v : Nat} (hadd : c.AddsInput c' k v) (hpos : k.pool?.isSome → 0 < c.counts k)
    (hv : q.context.layout.classFloor q.context.feeRule k < v) :
    q.residualOf c < q.residualOf c' := by
  have h := sumClasses_add_modeFeeUnder_add_le_of_addInput hadd hpos q.context.layout
    q.context.feeRule (q.rules 0) q.mode
  unfold residualOf modeFee
  omega

/-- More value with the same spend counts. If `c.TotalsLe c'`, then the residual of `c` is at most
the residual of `c'`. -/
theorem residualOf_le_of_totalsLe (q : AllFundsRequest) {c c' : Candidate} (h : c.TotalsLe c') :
    q.residualOf c ≤ q.residualOf c' := by
  have hsum := sumClasses_le_sumClasses h.totals_le
  unfold residualOf
  rw [h.counts_eq]
  omega

/-! ## The preconditions -/

/-- The preconditions of a request on which theorems of the model depend: the guarantees of the
context of the rules (`RuleContext.Guarantees`) for the structure of the request. In particular, the
value pool of the residual output is usable, active and not in the first or the second stage of
closure, for a payment and for change; the account can receive change there, for change; and no
other payment is in a closed value pool. The wallet checks these facts before the selection. The
amount of the residual output is no part of a precondition.

The proposition is weaker than the test of a request before the selection. A wallet checks more
before the selection, and no theorem depends on it: the relay dust thresholds of the other payouts,
the bundles that the padding of the caller requires, and the rule for ephemeral receivers. The
wallet also checks for a send-max to a transparent recipient under a spend policy that permits
coinbase outputs alone. Such a request can satisfy the proposition, and it has no named input class.
The wallet returns an error of its own for it, also when the view is empty. -/
def MeetsPreconditions (q : AllFundsRequest) : Prop :=
  (q.rules 0).Guarantees

/-- `MeetsPreconditions` is decidable. -/
instance (q : AllFundsRequest) : Decidable q.MeetsPreconditions :=
  inferInstanceAs (Decidable (q.rules 0).Guarantees)

/-- Under the preconditions of the request, the rule context with the residual output at any value
`r` has the guarantees of a context of the rules. -/
theorem guarantees_rules {q : AllFundsRequest} (h : q.MeetsPreconditions) (r : Nat) :
    (q.rules r).Guarantees where
  usableActive := h.usableActive
  paymentsUsable := fun x hx => h.paymentsUsable x
    (Nat.lt_of_lt_of_eq hx (q.residualOutput.paymentCount_payouts q.context.payouts r 0 x))
  noClosedPoolPayment := fun x hx =>
    (q.residualOutput.paymentCount_payouts q.context.payouts r 0 x).trans
      (h.noClosedPoolPayment x hx)
  receiveChangeUsable := h.receiveChangeUsable
  listedCanReceiveChange := h.listedCanReceiveChange
  listedFirstStageOnlySource := h.listedFirstStageOnlySource

/-- Under the preconditions of the request, the change goes to no value pool in the first stage of
closure. The change mode of the request without its split is listed for a transaction without a
source value pool too. -/
theorem closures_ne_firstStage {q : AllFundsRequest} (h : q.MeetsPreconditions) {x : Pool}
    (hx : changePool q.mode.destination = some x) : q.context.closures x ≠ .firstStage :=
  fun hc => Bool.false_ne_true
    (h.listedFirstStageOnlySource (.ofPools fun _ => false) q.mode.withoutSplit
      (List.mem_singleton_self _) x (q.mode.changePool_withoutSplit.trans hx) hc).pools_eq_true

/-- Rule V3 holds for every candidate in the change mode of the request. -/
theorem ruleV3 (q : AllFundsRequest) (c : Candidate) (r : Nat) : RuleV3 (q.rules r) c q.mode :=
  List.mem_singleton_self q.residualOutput.changeMode.withoutSplit

end AllFundsRequest

end InputSelection
