import InputSelection.BalanceCallFacts
import InputSelection.ClassSelections

/-!
# The rules for a request by class

This module holds the theorems on rules V0, V2 and V3 for the transactions of a request by class.
The table for the excess (`excessUse?`) stands in the place of rule V1. The rule context is that
with the output of the request at a value (`ClassRequest.rules`).

* The payouts of the rule context are worth the value of the output
  (`ClassRequest.total_payouts_rules`), and the mode fee does not depend on that value
  (`ClassRequest.modeFee_rules`).
* A change output in a listed change mode is in the value pool of the change, which is open, and in
  which the account can receive change (`ClassRequest.of_changePool_eq_some`).
* The rule context has the guarantees of the rules (`ClassRequest.guarantees_rules`), rule V3 holds
  for every candidate in a listed change mode (`ClassRequest.ruleV3`), and rule V2 holds for every
  candidate with usable source value pools (`ClassRequest.ruleV2`).
* For input totals that are worth the output, the mode fee and the excess, rule V0 holds and the
  surplus is the excess (`ClassRequest.ruleV0_and_surplus_eq`).
* The ordinary call of the balance function returns the balance of the table under a condition on
  the auxiliary fee (`ClassRequest.balanceCall_eq_ok`). The condition is about a use that adds to
  the fee alone.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace ClassRequest

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {notes : Pool → List Note}
  {use : ExcessUse} {c : Candidate} {m : ChangeMode} {r : Nat}

/-- The payouts with the output of the request at the value `r` are worth `r`: the request has no
other payout. -/
theorem total_payouts_rules (q : ClassRequest) (r : Nat) : (q.rules r).payouts.total = r :=
  ((ResidualOutput.transparentOutput q.outputSize).total_payouts_add_changeValue
    q.allPart.context.payouts r).trans (Nat.zero_add r)

/-- The rule context has the mode fee of the request. -/
theorem rules_hasModeFee (q : ClassRequest) (r : Nat) :
    (q.rules r).HasModeFee q.context.layout q.context.feeRule :=
  (q.contextWith r).ruleContext_hasModeFee .general

/-- The mode fee does not depend on the value of the output. It is that of the residual context, for
any notes of the exact classes. -/
theorem modeFee_rules (q : ClassRequest) (r : Nat) (notes : Pool → List Note) (m : ChangeMode)
    (counts : SpendCounts) :
    (q.rules r).modeFee m counts = (q.residualContext notes m).modeFee counts := by
  show _ = q.context.layout.modeFeeUnder q.context.feeRule (q.rules 0) m counts
  rw [(q.rules_hasModeFee r).modeFee_eq, LayoutContext.modeFeeUnder_eq,
    LayoutContext.modeFeeUnder_eq,
    LayoutContext.layout_congr (ctx := q.rules r) (ctx' := q.rules 0) rfl (fun _ => rfl) rfl]

/-- The change output of a listed change mode. When the change mode `m` has a shielded change output
in the value pool `x`, then `x` is the value pool of the change, `x` is open, and the account can
receive change in `x`. -/
theorem of_changePool_eq_some (hm : m ∈ excessModes q.changePool?) {x : Pool}
    (hx : changePool m.destination = some x) :
    x = q.poolOfChange ∧ q.context.closures x = .notClosed ∧
      q.context.canReceiveChange x = true := by
  rcases mem_excessModes_iff.mp hm with rfl | ⟨y, hy, rfl⟩
  · nomatch hx
  · cases Option.some.inj hx
    obtain ⟨⟨_, hreceive, hopen⟩, hpool⟩ := Option.ite_none_right_eq_some.mp hy
    cases Option.some.inj hpool
    exact ⟨rfl, hopen, hreceive⟩

/-- The rule context has the guarantees of a context of the rules, under the assumptions. -/
theorem guarantees_rules (ha : q.Assumptions lists v) (r : Nat) : (q.rules r).Guarantees where
  usableActive := ha.usableActive
  paymentsUsable := fun _ h => absurd h (Nat.lt_irrefl 0)
  noClosedPoolPayment := fun _ _ => rfl
  receiveChangeUsable := ha.receiveChangeUsable
  listedCanReceiveChange := fun _ _ hm _ hx => (of_changePool_eq_some hm hx).2.2
  listedFirstStageSource := fun _ _ hm _ hx hc =>
    nomatch (of_changePool_eq_some hm hx).2.1.symm.trans hc

/-- Rule V3 holds for every candidate in a listed change mode. -/
theorem ruleV3 (hm : m ∈ excessModes q.changePool?) (c : Candidate) (r : Nat) :
    RuleV3 (q.rules r) c m := by
  have hself : m.withoutSplit = m := ChangeMode.withoutSplit_eq_self (by
    rcases mem_excessModes_iff.mp hm with rfl | ⟨_, _, rfl⟩
    · exact id
    · exact fun h => h rfl)
  show m.withoutSplit ∈ excessModes q.changePool?
  rw [hself]
  exact hm

/-- Rule V2 holds for every candidate with usable source value pools in a listed change mode, at
every surplus, under the assumptions. -/
theorem ruleV2 (ha : q.Assumptions lists v) (hm : m ∈ excessModes q.changePool?)
    (husable : (q.rules r).SourcesUsable c) (surplus : Nat) :
    RuleV2 (q.rules r).closures c.counts c.totals (q.rules r).payouts m.destination surplus :=
  ruleV2_of_changePool_ne_firstStage (guarantees_rules ha r) husable (ruleV3 hm c r)
    (fun _ hx hc => nomatch (of_changePool_eq_some hm hx).2.1.symm.trans hc) surplus

/-- Rule V0 and the surplus. When the value of the output with the candidate `c` is `r`, for the
notes `notes` of the exact classes and the change mode `m`, rule V0 holds, and the surplus is the
excess of `notes`. -/
theorem ruleV0_and_surplus_eq (hr : (q.residualContext notes m).residualOf c = r) :
    RuleV0 (q.rules r) c m ∧ (q.rules r).surplus c m = q.excess notes := by
  have hbalance : sumClasses c.totals =
      (q.rules r).payouts.total + (q.rules r).modeFee m c.counts + q.excess notes := by
    rw [total_payouts_rules, modeFee_rules q r notes]
    have h : (sumClasses c.totals : Int) -
      (q.excess notes + (q.residualContext notes m).modeFee c.counts : Nat) = r := hr
    omega
  exact ⟨ruleV0_of_balance hbalance, RuleContext.surplus_eq_of_balance hbalance⟩

/-- An ordinary call of the balance function.

Hypotheses: the assumptions hold; `use` is the use of the excess of `notes`; every source value pool
of the candidate `c` is usable; the input totals of `c` sum to at most `MAX_MONEY`; `r` is the value
of the output with `c`; and when the wallet adds a positive amount to the fee, the auxiliary fee is
available, and is at least the mode fee. With nothing added to the fee, the call needs no auxiliary
fee.

Conclusion: the call with the output of the request at `r`, in the change mode of `use`, returns the
balance `b`, for the balance `b` with the change values of `use` and the mode fee plus the amount
that `use` adds. -/
theorem balanceCall_eq_ok (ha : q.Assumptions lists v) (huse : q.exactUse? notes = some use)
    (husable : (q.rules r).SourcesUsable c) (hrange : sumClasses c.totals ≤ MAX_MONEY)
    (hr : (q.residualContext notes use.mode).residualOf c = r)
    (haux : 0 < use.addedToFee → ∃ aux, (q.rules r).auxiliaryFee? use.mode c.counts = some aux ∧
      (q.residualContext notes use.mode).modeFee c.counts ≤ aux.val)
    {b : TransactionBalance} (hchange : b.changeValues.map Zatoshis.val = use.changeValues)
    (hfee : b.feePaid.val =
      (q.residualContext notes use.mode).modeFee c.counts + use.addedToFee) :
    c.balanceCall q.context.layout q.context.feeRule (q.rules r) use.mode = .ok b := by
  have hm : use.mode ∈ excessModes q.changePool? := ExcessUse.mode_mem huse
  obtain ⟨hv0, hsurplus⟩ := ruleV0_and_surplus_eq hr
  have hv1 : (q.rules r).ruleV1Result? c use.mode = some
      { changeValues := use.changeValues
        feePaid := (q.residualContext notes use.mode).modeFee c.counts + use.addedToFee } := by
    rw [RuleContext.ruleV1Result?_eq, hsurplus, modeFee_rules q r notes]
    exact applyRuleV1_of_excessUse?_eq_some (settings := q.settings) rfl huse haux
  have hadm : Admissible (q.rules r) c use.mode :=
    { v3 := ruleV3 hm c r
      inRange := hrange
      v0 := hv0
      v2 := ruleV2 ha hm husable _
      v1 := (RuleContext.ruleV1Result?_isSome_iff ..).mp (by rw [hv1]; rfl) }
  obtain ⟨b', hb⟩ := (Candidate.balanceCall_isOk_iff (q.rules_hasModeFee r) c use.mode).mpr hadm
  obtain ⟨inputs, hin, hagree, hbal⟩ :=
    Candidate.exists_balanceInMode_of_balanceCall_eq_ok (q.rules_hasModeFee r) hb
  have hresult := balanceInMode_ok_applyRuleV1 hagree rfl hbal
  rw [hin, hv1] at hresult
  have heq := Option.some.inj hresult
  have hvalues := (List.map_inj_right fun _ _ => Zatoshis.ext).mp
    ((congrArg RuleV1Result.changeValues heq).symm.trans hchange.symm)
  have hpaid := Zatoshis.ext ((congrArg RuleV1Result.feePaid heq).symm.trans hfee.symm)
  rw [hb]
  cases b'
  cases hvalues
  cases hpaid
  rfl

end ClassRequest

end InputSelection
