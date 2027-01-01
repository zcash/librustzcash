import InputSelection.AllFundsAdmissible
import InputSelection.FurtherTests

/-!
# The balance of a candidate at its residual

This module defines the function that tests a candidate for an all-funds request and returns its
balance (`AllFundsRequest.deliver?`). The wallet tests the range of the input totals, the limits and
the bound of the request, and the least residual. It then makes the balance call with the residual
output at the residual of the candidate. A test that fails and a call without a balance are no error
of the request: the function returns no balance, also when the fee rule returns an error. The module
also defines the facts of a proposal that delivers a residual (`AllFundsRequest.ProposalDelivers`).

The module holds these theorems:

* a candidate within the limits with a residual of at least the least residual, for which the
  balance call at the residual returns a balance, is admissible at the residual
  (`AllFundsRequest.admissibleAt_of_balanceCall_eq_ok`);
* for an admissible candidate with a balance, the residual output has the whole residual, and
  the transaction pays exactly the mode fee. For a shielding, the change values sum to the residual
  (`AllFundsRequest.AdmissibleAt.of_balanceCall_eq_ok`);
* the function returns a balance exactly when the candidate is admissible at some residual and the
  balance call there returns that balance (`AllFundsRequest.deliver?_eq_some_iff`). These theorems
  do not depend on the preconditions of the request;
* without a change memo, no change output of such a balance is worth 0
  (`AllFundsRequest.changeValues_pos_of_deliver?_eq_some`);
* under the preconditions, for a candidate whose source value pools are usable, the function returns
  some balance exactly when the input totals are in the range, the spend counts are within the
  limits, and the residual is at least the least residual (`AllFundsRequest.deliver?_isSome_iff`);
* a proposal that delivers a residual has the change and the fee of an admissible candidate
  (`AllFundsRequest.ProposalDelivers.balance`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-- The balance with which the wallet can answer a request with a candidate. The argument `q` is the
request, and `c` is the candidate. The wallet tests three conditions: the input totals of `c` are in
the range (`Candidate.InRange`); the spend counts of `c` are within the limits of the request; and
the residual of `c` is at least the least residual of the request. When one of them fails, the
result is `none`. Otherwise the wallet makes the balance call for `c` with the residual output at
the residual of `c`, and the result is the balance of the call (`BalanceCall.balance?`): `none` for
a failed test of the call and for an error. For input totals in the range, a mode fee of more than
`MAX_MONEY` leaves a residual less than 0, so the result is then `none` too. -/
def deliver? (q : AllFundsRequest) (c : Candidate) : Option TransactionBalance :=
  if c.InRange ∧ q.withinLimits c.counts = true ∧ (q.leastResidual : Int) ≤ q.residualOf c then
    (c.balanceCall q.context.layout q.context.feeRule (q.rules (q.residualOf c).toNat)
      q.mode).balance?
  else none

variable {q : AllFundsRequest} {c : Candidate} {b : TransactionBalance} {r : Nat}

/-- An admissible candidate from a balance call.

Hypotheses: the spend counts of `c` are within the limits of the request; `r` is the residual of
`c`, and is at least the least residual of the request; and the balance call for `c` with the
residual output at `r` returns the balance `b`.

Conclusion: `c` is admissible at `r`. -/
theorem admissibleAt_of_balanceCall_eq_ok (hwithin : q.withinLimits c.counts = true)
    (hr : q.residualOf c = r) (hle : q.leastResidual ≤ r)
    (hb : c.balanceCall q.context.layout q.context.feeRule (q.rules r) q.mode = .ok b) :
    q.AdmissibleAt c r :=
  have h := (q.residualOutput.exists_applyRuleV1_changeValue_iff q.context.settings
    q.leastValue_pos ((q.rules r).auxiliaryFee? q.mode c.counts) (q.modeFee c.counts) r).mpr hle
  ⟨hwithin, h.1, h.2.1, delivers_of_balanceCall_eq_ok hr hb h.2.2⟩

/-- The balance of an admissible candidate. Let `c` be admissible at `r`, and let the balance call
for `c` with the residual output at `r` return the balance `b`. Then the change values of `b` sum to
the value of the change at `r` (`ResidualOutput.changeValue`): `r` for shielded change, and 0 for a
residual output that is a payment. And the transaction pays exactly the mode fee. -/
theorem AdmissibleAt.of_balanceCall_eq_ok (h : q.AdmissibleAt c r)
    (hb : c.balanceCall q.context.layout q.context.feeRule (q.rules r) q.mode = .ok b) :
    (b.changeValues.map Zatoshis.val).sum = q.residualOutput.changeValue r ∧
      b.feePaid.val = q.modeFee c.counts := by
  obtain ⟨b', hb', hfacts⟩ := h.delivers
  rw [BalanceCall.ok.inj (hb.symm.trans hb')]
  exact hfacts

/-- The function returns the balance `b` exactly when, for some `r`, the candidate `c` is admissible
at `r` and the balance call for `c` with the residual output at `r` returns `b`. The value `r` is
the residual of `c` (`AllFundsRequest.AdmissibleAt.residualOf_eq`). -/
theorem deliver?_eq_some_iff : q.deliver? c = some b ↔ ∃ r, q.AdmissibleAt c r ∧
    c.balanceCall q.context.layout q.context.feeRule (q.rules r) q.mode = .ok b := by
  unfold deliver?
  constructor
  · intro h
    by_cases hcond : c.InRange ∧ q.withinLimits c.counts = true ∧
        (q.leastResidual : Int) ≤ q.residualOf c
    · rw [ite_eq_left hcond, BalanceCall.balance?_eq_some_iff] at h
      exact ⟨_, admissibleAt_of_balanceCall_eq_ok hcond.2.1 (by omega) (by omega) h, h⟩
    · rw [ite_eq_right hcond] at h
      nomatch h
  · intro ⟨r, hadm, hb⟩
    obtain ⟨hr, hle⟩ := hadm.residualOf_eq
    have hrange := ((Candidate.balanceCall_isOk_iff (q.rules_hasModeFee r) c q.mode).mp
      ⟨b, hb⟩).inRange
    rw [ite_eq_left ⟨⟨le_maxMoney_of_sumClasses_le hrange, hrange⟩, hadm.withinLimits, by omega⟩,
      BalanceCall.balance?_eq_some_iff, hr]
    exact hb

/-- Without a change memo, no change output is worth 0. If the function returns the balance `b` and
the caller gave no change memo, then each change value of `b` is positive. -/
theorem changeValues_pos_of_deliver?_eq_some (hmemo : q.context.settings.hasMemo = false)
    (h : q.deliver? c = some b) : ∀ val ∈ b.changeValues.map Zatoshis.val, 0 < val := by
  obtain ⟨r, hadm, hb⟩ := deliver?_eq_some_iff.mp h
  have hv1 := applyRuleV1_of_balanceCall_eq_ok hadm.residualOf_eq.1 hb
  exact fun val hval => (ChangeMode.applyRuleV1_allowsChangeValue hv1 val hval).resolve_right
    (Bool.eq_false_iff.mp hmemo)

/-- When the function returns a balance.

Hypotheses: the request meets its preconditions, and every source value pool of `c` is usable.

Conclusion: the function returns some balance exactly when the input totals of `c` sum to at most
`MAX_MONEY`, the spend counts of `c` are within the limits of the request, and the residual of `c`
is at least the least residual of the request. -/
theorem deliver?_isSome_iff (hpre : q.MeetsPreconditions) (husable : (q.rules 0).SourcesUsable c) :
    (q.deliver? c).isSome = true ↔ sumClasses c.totals ≤ MAX_MONEY ∧
      q.withinLimits c.counts = true ∧ (q.leastResidual : Int) ≤ q.residualOf c := by
  rw [Option.isSome_iff_exists]
  constructor
  · intro ⟨b, h⟩
    obtain ⟨r, hadm, hb⟩ := deliver?_eq_some_iff.mp h
    obtain ⟨hr, hle⟩ := hadm.residualOf_eq
    exact ⟨((Candidate.balanceCall_isOk_iff (q.rules_hasModeFee r) c q.mode).mp ⟨b, hb⟩).inRange,
      hadm.withinLimits, by omega⟩
  · intro ⟨hrange, hwithin, hle⟩
    have hadm := (admissibleAt_iff hpre husable hrange (q.residualOf c).toNat).mpr
      ⟨hwithin, by omega, by omega⟩
    obtain ⟨b, hb, _⟩ := hadm.delivers
    exact ⟨b, deliver?_eq_some_iff.mpr ⟨_, hadm, hb⟩⟩

/-! ## The proposals that deliver a residual -/

/-- A proposal delivers a residual in a request. The argument `q` is the request, `P` is the
proposal, and `r` is the residual. The structure holds three facts: the change mode, the balance,
and an admissible candidate. It says nothing about where the inputs of `P` come from. -/
structure ProposalDelivers (q : AllFundsRequest) (P : Proposal) (r : Nat) : Prop where
  /-- The change mode is that of the request. -/
  changeMode_eq : P.changeMode = q.mode
  /-- The balance is that of the balance call with the residual output at `r`. -/
  balance_eq : P.candidate.balanceCall q.context.layout q.context.feeRule (q.rules r) q.mode =
    .ok P.balance
  /-- The candidate of the proposal is admissible at `r`. So the residual output has the whole
  residual, and the transaction pays exactly the mode fee. -/
  admissible : q.AdmissibleAt P.candidate r

/-- The change and the fee of a proposal that delivers the residual `r`. The change values of its
balance sum to the value of the change at `r` (`ResidualOutput.changeValue`), and its transaction
pays exactly the mode fee. -/
theorem ProposalDelivers.balance {P : Proposal} (h : q.ProposalDelivers P r) :
    (P.balance.changeValues.map Zatoshis.val).sum = q.residualOutput.changeValue r ∧
      P.balance.feePaid.val = q.modeFee P.candidate.counts :=
  h.admissible.of_balanceCall_eq_ok h.balance_eq

end AllFundsRequest

end InputSelection
