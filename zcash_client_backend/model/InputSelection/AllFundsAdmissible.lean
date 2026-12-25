import InputSelection.AllFundsRequest
import InputSelection.BalanceCallFacts

/-!
# The admissible candidates of an all-funds request

This module defines the conditions under which the wallet can answer an all-funds request with a
candidate at a residual (`AllFundsRequest.AdmissibleAt`). One of them is that the balance call of
the model for the candidate succeeds, with the residual output at that value, with the whole
residual in the residual output, and with the mode fee as the fee that the transaction pays
(`AllFundsRequest.Delivers`).

The module holds these theorems:

* when the balance call succeeds in this way at `r`, then `r` is the residual of the candidate
  (`AllFundsRequest.Delivers.residualOf_eq`). For an admissible candidate, `r` is also at least the
  least residual of the request (`AllFundsRequest.AdmissibleAt.residualOf_eq`). These two theorems
  do not depend on the preconditions of the request;
* when the balance call at the residual of a candidate returns a balance, rule V1 at the surplus of
  the change returns the change values and the fee of the balance
  (`AllFundsRequest.applyRuleV1_of_balanceCall_eq_ok`);
* under the preconditions of the request (`AllFundsRequest.MeetsPreconditions`), for a candidate
  whose source value pools are usable and whose input totals are in the range, the balance call
  succeeds in this way at `r` exactly when `r` is the residual of the candidate and the residual
  output has the whole of it under rule V1 (`AllFundsRequest.delivers_iff`);
* under the same hypotheses, a candidate is admissible at `r` exactly when its spend counts are
  within the limits, `r` is its residual, and `r` is at least the least residual of the request
  (`AllFundsRequest.admissibleAt_iff`). The least residual depends on no candidate.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-- The balance call succeeds at a residual. The argument `q` is the request, `c` is the candidate,
and `r` is the residual. The proposition is that the balance call for `c`, with the residual output
at the value `r`, returns a balance whose change values sum to the change of the residual output at
`r` (`ResidualOutput.changeValue`), and whose fee is exactly the mode fee. -/
def Delivers (q : AllFundsRequest) (c : Candidate) (r : Nat) : Prop :=
  ∃ b, c.balanceCall q.context.layout q.context.feeRule (q.rules r) q.mode = .ok b ∧
    (b.changeValues.map Zatoshis.val).sum = q.residualOutput.changeValue r ∧
    b.feePaid.val = q.modeFee c.counts

/-- A candidate with which the wallet can answer an all-funds request, at a residual. The argument
`q` is the request, `c` is the candidate, and `r` is the residual. -/
structure AdmissibleAt (q : AllFundsRequest) (c : Candidate) (r : Nat) : Prop where
  /-- The spend counts are within the limits and the bound of the request. -/
  withinLimits : q.withinLimits c.counts = true
  /-- The residual output is worth at least its least value. -/
  leastValue_le : q.leastValue ≤ r
  /-- The residual output is worth at least its relay dust threshold. -/
  relayThreshold_le : q.residualOutput.relayThreshold ≤ r
  /-- The balance call succeeds, with the whole residual in the residual output and exactly the mode
  fee. -/
  delivers : q.Delivers c r

variable {q : AllFundsRequest} {c : Candidate} {r : Nat}

/-- The result of rule V1 for the candidate `c`, with the residual output at the value `r`. Let the
surplus of `c` be `s`. Then the result is that of rule V1 in the change mode of the request, at the
mode fee and the surplus `s`. -/
theorem ruleV1Result?_of_surplus_eq {s : Nat} (hs : (q.rules r).surplus c q.mode = s) :
    (q.rules r).ruleV1Result? c q.mode =
      q.residualOutput.changeMode.applyRuleV1 q.context.settings
        ((q.rules r).auxiliaryFee? q.mode c.counts) (q.modeFee c.counts) s := by
  rw [RuleContext.ruleV1Result?_eq, hs, modeFee_rules]
  rfl

/-- The input totals of a candidate with the residual `r`. If `r` is the residual of `c`, then the
input totals of `c` sum to the payouts with the residual output at `r`, the mode fee, and the value
of the change at `r`. -/
theorem sumClasses_totals_eq_of_residualOf_eq (hr : q.residualOf c = r) :
    sumClasses c.totals = (q.rules r).payouts.total + (q.rules r).modeFee q.mode c.counts +
      q.residualOutput.changeValue r := by
  have htotal : (q.rules r).payouts.total + q.residualOutput.changeValue r =
      q.context.payouts.total + r :=
    q.residualOutput.total_payouts_add_changeValue q.context.payouts r
  rw [modeFee_rules]
  rw [residualOf_eq_sub] at hr
  omega

/-- Rule V1 for a balance call at the residual. If `r` is the residual of `c`, and the balance call
for `c` with the residual output at `r` returns the balance `b`, then rule V1 at the mode fee and
the surplus `q.residualOutput.changeValue r` returns the change values and the fee of `b`. -/
theorem applyRuleV1_of_balanceCall_eq_ok {b : TransactionBalance} (hr : q.residualOf c = r)
    (hb : c.balanceCall q.context.layout q.context.feeRule (q.rules r) q.mode = .ok b) :
    q.residualOutput.changeMode.applyRuleV1 q.context.settings
        ((q.rules r).auxiliaryFee? q.mode c.counts) (q.modeFee c.counts)
        (q.residualOutput.changeValue r) =
      some { changeValues := b.changeValues.map Zatoshis.val, feePaid := b.feePaid.val } := by
  obtain ⟨inputs, hin, hagree, hbal⟩ :=
    Candidate.exists_balanceInMode_of_balanceCall_eq_ok (q.rules_hasModeFee r) hb
  have hv1 := balanceInMode_ok_applyRuleV1 hagree rfl hbal
  rw [hin] at hv1
  exact (ruleV1Result?_of_surplus_eq (RuleContext.surplus_eq_of_balance
    (sumClasses_totals_eq_of_residualOf_eq hr))).symm.trans hv1

/-- The residual at which the balance call succeeds. Let the balance call for `c` succeed at `r` as
in `AllFundsRequest.Delivers`. Then `r` is the residual of `c`, and rule V1 at the surplus
`q.residualOutput.changeValue r` returns some change values with exactly the mode fee. -/
theorem Delivers.residualOf_eq (h : q.Delivers c r) :
    q.residualOf c = r ∧ ∃ values,
      q.residualOutput.changeMode.applyRuleV1 q.context.settings
          ((q.rules r).auxiliaryFee? q.mode c.counts) (q.modeFee c.counts)
          (q.residualOutput.changeValue r) =
        some { changeValues := values, feePaid := q.modeFee c.counts } := by
  obtain ⟨b, hb, hsum, hpaid⟩ := h
  have htotal : (q.rules r).payouts.total + q.residualOutput.changeValue r =
      q.context.payouts.total + r :=
    q.residualOutput.total_payouts_add_changeValue q.context.payouts r
  obtain ⟨inputs, hin, _, hbal⟩ :=
    Candidate.exists_balanceInMode_of_balanceCall_eq_ok (q.rules_hasModeFee r) hb
  have hcons := balanceInMode_ok_conservation hbal
  rw [hin, hsum, hpaid] at hcons
  have hr : q.residualOf c = r := by
    rw [residualOf_eq_sub]
    omega
  exact ⟨hr, _, hpaid ▸ applyRuleV1_of_balanceCall_eq_ok hr hb⟩

/-- The residual of an admissible candidate. If `c` is admissible at `r`, then `r` is the residual
of `c` and is at least the least residual of the request. The theorem does not depend on the
preconditions of the request. -/
theorem AdmissibleAt.residualOf_eq (h : q.AdmissibleAt c r) :
    q.residualOf c = r ∧ q.leastResidual ≤ r :=
  ⟨h.delivers.residualOf_eq.1, (q.residualOutput.exists_applyRuleV1_changeValue_iff
    q.context.settings q.leastValue_pos _ _ r).mp
      ⟨h.leastValue_le, h.relayThreshold_le, h.delivers.residualOf_eq.2⟩⟩

/-- A balance call that returns a balance delivers the residual, when rule V1 has the residual
output whole.

Hypotheses: `r` is the residual of `c`; the balance call for `c` with the residual output at `r`
returns the balance `b`; and rule V1 at the surplus `q.residualOutput.changeValue r` returns some
change values with exactly the mode fee.

Conclusion: the balance call for `c` succeeds at `r` as in `AllFundsRequest.Delivers`. -/
theorem delivers_of_balanceCall_eq_ok {b : TransactionBalance} (hr : q.residualOf c = r)
    (hb : c.balanceCall q.context.layout q.context.feeRule (q.rules r) q.mode = .ok b)
    (hv1 : ∃ values, q.residualOutput.changeMode.applyRuleV1 q.context.settings
        ((q.rules r).auxiliaryFee? q.mode c.counts) (q.modeFee c.counts)
        (q.residualOutput.changeValue r) =
      some { changeValues := values, feePaid := q.modeFee c.counts }) : q.Delivers c r := by
  obtain ⟨values, hv1⟩ := hv1
  have hv1b := applyRuleV1_of_balanceCall_eq_ok hr hb
  have hsum : (b.changeValues.map Zatoshis.val).sum + b.feePaid.val =
      q.modeFee c.counts + q.residualOutput.changeValue r :=
    ChangeMode.applyRuleV1_sum_add_feePaid hv1b
  have hfee : q.modeFee c.counts = b.feePaid.val :=
    congrArg RuleV1Result.feePaid (Option.some.inj (hv1.symm.trans hv1b))
  exact ⟨b, hb, by omega, hfee.symm⟩

/-- The balance call and the residual.

Hypotheses: the request meets its preconditions; every source value pool of `c` is usable; and the
input totals of `c` sum to at most `MAX_MONEY`.

Conclusion: the balance call for `c` succeeds at `r` as in `AllFundsRequest.Delivers` exactly when
`r` is the residual of `c`, and rule V1 at the surplus `q.residualOutput.changeValue r` returns some
change values with exactly the mode fee. -/
theorem delivers_iff (hpre : q.MeetsPreconditions) (husable : (q.rules 0).SourcesUsable c)
    (hrange : sumClasses c.totals ≤ MAX_MONEY) (r : Nat) :
    q.Delivers c r ↔ q.residualOf c = r ∧ ∃ values,
      q.residualOutput.changeMode.applyRuleV1 q.context.settings
          ((q.rules r).auxiliaryFee? q.mode c.counts) (q.modeFee c.counts)
          (q.residualOutput.changeValue r) =
        some { changeValues := values, feePaid := q.modeFee c.counts } := by
  refine ⟨Delivers.residualOf_eq, fun ⟨hr, values, hv1⟩ => ?_⟩
  have hfee := q.rules_hasModeFee r
  have hbalance := sumClasses_totals_eq_of_residualOf_eq hr
  have hv1' := (ruleV1Result?_of_surplus_eq (RuleContext.surplus_eq_of_balance hbalance)).trans hv1
  have hadm : Admissible (q.rules r) c q.mode :=
    { v3 := q.ruleV3 c r
      inRange := hrange
      v0 := ruleV0_of_balance hbalance
      v2 := ruleV2_of_changePool_ne_firstStage (guarantees_rules hpre r) husable (q.ruleV3 c r)
        (fun x hx => closures_ne_firstStage hpre hx) _
      v1 := (RuleContext.ruleV1Result?_isSome_iff ..).mp (by rw [hv1']; rfl) }
  obtain ⟨b, hb⟩ := (Candidate.balanceCall_isOk_iff hfee c q.mode).mpr hadm
  exact delivers_of_balanceCall_eq_ok hr hb ⟨values, hv1⟩

/-- The conditions of an admissible candidate, with one bound on the residual.

Hypotheses: the request meets its preconditions; every source value pool of `c` is usable; and the
input totals of `c` sum to at most `MAX_MONEY`.

Conclusion: `c` is admissible at `r` exactly when the spend counts of `c` are within the limits of
the request, `r` is the residual of `c`, and `r` is at least the least residual of the request. -/
theorem admissibleAt_iff (hpre : q.MeetsPreconditions) (husable : (q.rules 0).SourcesUsable c)
    (hrange : sumClasses c.totals ≤ MAX_MONEY) (r : Nat) :
    q.AdmissibleAt c r ↔
      q.withinLimits c.counts = true ∧ q.residualOf c = r ∧ q.leastResidual ≤ r := by
  refine ⟨fun h => ⟨h.withinLimits, h.residualOf_eq⟩, fun ⟨hwithin, hr, hle⟩ => ?_⟩
  obtain ⟨hleast, hrelay, hv1⟩ := (q.residualOutput.exists_applyRuleV1_changeValue_iff
    q.context.settings q.leastValue_pos ((q.rules r).auxiliaryFee? q.mode c.counts)
    (q.modeFee c.counts) r).mpr hle
  exact ⟨hwithin, hleast, hrelay, (delivers_iff hpre husable hrange r).mpr ⟨hr, hv1⟩⟩

end AllFundsRequest

end InputSelection
