import InputSelection.ClassFreeInputs

/-!
# The final proposal of a request by class

This module defines the function for a whole request by class (`ClassRequest.outcomeFinal`): the
function for the first proposal (`ClassRequest.outcome`), with the proposal with free inputs
(`ClassRequest.withFreeInputs`) in the place of the first proposal. A wallet returns the value of
`ClassRequest.outcomeFinal`. A failure and an error are those of the function for the first proposal
(`ClassRequest.outcomeFinal_eq_failure_iff`, `ClassRequest.outcomeFinal_eq_error_iff`,
`ClassRequest.outcomeFinal_eq_requestError_iff`): the step with free inputs has no error, and the
wallet does not make it without a first proposal. The wallet makes no choice of a split and no
sweep for a request by class.

Under the assumptions of `ClassRequest.Assumptions`, every proposal of the function has the facts of
the final proposal, for a first proposal with the facts of the first proposal
(`ClassRequest.exists_isFinal`). The module holds these theorems on the final proposal:

* the inputs of the first proposal come first (`ClassRequest.IsFinal.extends_first`), and the final
  proposal spends from the addresses of the first proposal (`ClassRequest.IsFinal.sameAddresses`).
  Each free transparent input has the class of a transparent input of the first proposal
  (`ClassRequest.IsFinal.exists_cls_eq_of_mem_furtherOutputs`);
* the output of the request has at least its least value, and the inputs are worth the output, the
  change and the fee paid (`ClassRequest.IsFinal.balance`);
* rules V0, V2 and V3 hold, with the table for the excess in the place of rule V1
  (`ClassRequest.IsFinal.rules`);
* the ordinary call of the balance function returns the balance, under a condition on the auxiliary
  fee for the spend counts of the final proposal (`ClassRequest.IsFinal.balanceCall_eq`).

The claims about the choice of the inputs are about the first proposal: the fewest notes of an exact
class, every eligible input of a class, and the greatest value of the second stage. The final
proposal is not claimed to leave the output with a greatest value.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace ClassRequest

/-! ## The function -/

/-- The function for a whole request by class. The argument `q` is the request, `reports` is the
reports of storage, and `lists` is the lists from storage. The result is the outcome of
`ClassRequest.outcome`, with the proposal with free inputs in the place of the first proposal. A
failure and an error stay the same. A wallet returns this value. -/
def outcomeFinal (q : ClassRequest) (reports : EverythingReports) (lists : SearchLists) :
    Except ClassRequestError (ProposalOutcome ClassReason) :=
  ProposalOutcome.mapResultOk (q.withFreeInputs lists) (q.outcome reports lists)

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {stage : ClassStage}
  {s : SelectedInputs} {P Q : Proposal} {reports : EverythingReports}

/-! ## The failures and the errors -/

/-- The function for the whole request returns a failure exactly when the function for the first
proposal returns it, with the same reason. -/
theorem outcomeFinal_eq_failure_iff (reason : Option ClassReason) :
    q.outcomeFinal reports lists = .ok (.failure reason) ↔
      q.outcome reports lists = .ok (.failure reason) :=
  ProposalOutcome.mapResultOk_eq_failure_iff reason

/-- The function for the whole request ends with an error of the search exactly when the function
for the first proposal does, with the same error. -/
theorem outcomeFinal_eq_error_iff (err : SearchError) :
    q.outcomeFinal reports lists = .ok (.error err) ↔ q.outcome reports lists = .ok (.error err) :=
  ProposalOutcome.mapResultOk_eq_searchError_iff err

/-- The function for the whole request returns an error of the request exactly when the function for
the first proposal returns it. -/
theorem outcomeFinal_eq_requestError_iff (err : ClassRequestError) :
    q.outcomeFinal reports lists = .error err ↔ q.outcome reports lists = .error err :=
  ProposalOutcome.mapResultOk_eq_error_iff err

/-! ## The final proposal -/

/-- The final proposal of the function.

Hypotheses: the assumptions hold (`ClassRequest.Assumptions`), and the function returns the proposal
`Q`.

Conclusion: the function for the first proposal returns some proposal `P`. It has the facts of
`ClassRequest.IsAnswer` for some stage and some selected inputs, which are the value of the stages.
And `Q` has the facts of `ClassRequest.IsFinal` for `P`. -/
theorem exists_isFinal (ha : q.Assumptions lists v)
    (h : q.outcomeFinal reports lists = .ok (.result Q)) :
    ∃ P stage s, q.outcome reports lists = .ok (.result P) ∧
      q.step reports lists = .selected s ∧ q.IsAnswer lists v stage s P ∧
        q.IsFinal lists v s P Q := by
  obtain ⟨P, hP, rfl⟩ := (ProposalOutcome.mapResultOk_eq_result_iff Q).mp h
  obtain ⟨stage, s, hstep, hanswer⟩ := exists_isAnswer ha hP
  exact ⟨P, stage, s, hP, hstep, hanswer, withFreeInputs_isFinal ha hanswer⟩

namespace IsFinal

/-- The inputs of the first proposal come first: its notes in each value pool are the first notes of
the final proposal, and its transparent inputs are the first ones of the final proposal. -/
theorem extends_first (h : q.IsFinal lists v s P Q) :
    (∀ x, P.notes x <+: Q.notes x) ∧ P.attempt.outputs <+: Q.attempt.outputs := by
  refine ⟨fun x => ?_, h.extendsOutputs.outputs_prefix⟩
  obtain ⟨j, hx⟩ := h.extendsNotes x
  rw [hx]
  exact List.prefix_append _ _

/-- The final proposal spends from the addresses of the first proposal: the transparent inputs of
`Q` have the same addresses as those of `P`. -/
theorem sameAddresses (h : q.IsFinal lists v s P Q) :
    SpendableOutput.SameAddresses Q.attempt.outputs P.attempt.outputs :=
  SearchContext.sameAddresses_of_extendsOutputs h.extendsOutputs

/-- A free transparent input of a request by class has the class of a transparent input of the first
proposal.

Hypotheses: `P` has the facts of a first proposal, and `Q` those of its final proposal; and `o` is a
further transparent input of `Q`.

Conclusion: some transparent input `p` of `P` has the address and the class of `o`. -/
theorem exists_cls_eq_of_mem_furtherOutputs (h : q.IsFinal lists v s P Q)
    (hP : q.IsAnswer lists v stage s P) {o : SpendableOutput}
    (ho : o ∈ Q.furtherOutputs P.attempt) :
    ∃ p ∈ P.attempt.outputs, o.address = p.address ∧ o.cls = p.cls := by
  obtain ⟨p, hp, heq, _⟩ :=
    SearchContext.exists_classSize_eq_of_mem_furtherOutputs h.extendsOutputs ho
  have hstatus : ∀ o : SpendableOutput, q.allPart.params.sourceClasses o.cls = true →
      o.coinbase = false := fun o hsource =>
    Bool.eq_false_iff.mpr fun hc =>
      nomatch (((SearchContext.isSourceClass_eq_true_iff _ _).mp hsource).2 hc).1
  refine ⟨p, hp, heq, ?_⟩
  rw [SpendableOutput.cls_eq_of_address_eq heq, hstatus o (h.mem_furtherOutputs o ho).1,
    ← hstatus p (hP.selection.mem_outputs p hp).1]
  rfl

/-- The value of the output and the balance of the final proposal. Let `P` have the facts of a first
proposal. Then the value of the output is at least its least value, and the inputs of `Q` are worth
the value of the output, the change values and the fee paid. -/
theorem balance (h : q.IsFinal lists v s P Q) (hP : q.IsAnswer lists v stage s P) :
    let value := (q.residualContext s.exactNotes s.use.mode).residualOf Q.candidate
    (q.leastValue : Int) ≤ value ∧
      (sumClasses Q.candidate.totals : Int) =
        value + (Q.balance.changeValues.map Zatoshis.val).sum + Q.balance.feePaid.val := by
  intro value
  have hvalue : value = _ := h.value_eq
  have hleast := hP.leastValue_le
  obtain ⟨hsum, _⟩ := hP.balance
  have htotal := h.extendsNotes.sumClasses_totals h.extendsOutputs.outputs_prefix
  change _ = sumClasses P.candidate.totals + _ at htotal
  rw [h.balance_eq]
  omega

/-! ## The rules -/

/-- Every source value pool of the final proposal is usable: it is one of the first proposal, or a
value pool of a class with "all". -/
theorem sourcesUsable (h : q.IsFinal lists v s P Q) (hP : q.IsAnswer lists v stage s P) (r : Nat) :
    (q.rules r).SourcesUsable Q.candidate := fun x hx => by
  obtain ⟨note, hnote⟩ := List.exists_mem_of_length_pos hx
  obtain ⟨j, heq⟩ := h.extendsNotes x
  rw [heq] at hnote
  rcases List.mem_append.mp hnote with hfirst | hfree
  · exact (Bool.and_eq_true_iff.mp (hP.selection.mem_notes x note hfirst).1).1
  · rw [← Proposal.furtherNotes_eq_of_append heq] at hfree
    exact ((notes_mem_over_iff x).mp (h.mem_allPart_of_mem_furtherNotes hfree)).1

/-- Rules V0, V2 and V3 hold for the final proposal, with the output of the request at its value
`r`.

Hypotheses: the assumptions hold; `P` has the facts of a first proposal, and `Q` those of its final
proposal; and `r` is the value of the output with the inputs of `Q`. By
`ClassRequest.IsFinal.balance`, that value is a natural number.

Conclusion: rule V0 holds, the surplus is the excess, rule V2 holds at the excess, and rule V3
holds, for the candidate and the change mode of `Q`. The theorem says nothing of rule V1: the table
for the excess stands in its place, and gives the use of the excess that `P` has. -/
theorem rules (ha : q.Assumptions lists v) (h : q.IsFinal lists v s P Q)
    (hP : q.IsAnswer lists v stage s P) {r : Nat}
    (hr : (q.residualContext s.exactNotes s.use.mode).residualOf Q.candidate = r) :
    RuleV0 (q.rules r) Q.candidate Q.changeMode ∧
      (q.rules r).surplus Q.candidate Q.changeMode = q.excess s.exactNotes ∧
      RuleV2 (q.rules r).closures Q.candidate.counts Q.candidate.totals (q.rules r).payouts
        Q.changeMode.destination (q.excess s.exactNotes) ∧
      RuleV3 (q.rules r) Q.candidate Q.changeMode := by
  have hm := ExcessUse.mode_mem hP.use_eq
  rw [h.changeMode_eq, hP.withinLimits_and_inRange.1]
  obtain ⟨hv0, hsurplus⟩ := ruleV0_and_surplus_eq hr
  exact ⟨hv0, hsurplus, ruleV2 ha hm (h.sourcesUsable hP r) _, ruleV3 hm _ r⟩

/-- The ordinary call of the balance function returns the balance of the final proposal.

Hypotheses: the assumptions hold; `P` has the facts of a first proposal, and `Q` those of its final
proposal; `r` is the value of the output with the inputs of `Q`; and when the wallet adds a positive
amount to the fee, the auxiliary fee for the spend counts of `Q` is available, and is at least the
mode fee. The auxiliary fee for the spend counts of `P` is not enough: a free input can leave the
mode fee as it is, and raise the auxiliary fee above `MAX_MONEY`.

Conclusion: the call for the candidate and the change mode of `Q`, with the output of the request at
`r`, returns the balance of `Q`. -/
theorem balanceCall_eq (ha : q.Assumptions lists v) (h : q.IsFinal lists v s P Q)
    (hP : q.IsAnswer lists v stage s P) {r : Nat}
    (hr : (q.residualContext s.exactNotes s.use.mode).residualOf Q.candidate = r)
    (haux : 0 < s.use.addedToFee → ∃ aux,
      (q.rules r).auxiliaryFee? Q.changeMode Q.candidate.counts = some aux ∧
        (q.residualContext s.exactNotes s.use.mode).modeFee Q.candidate.counts ≤ aux.val) :
    Q.candidate.balanceCall q.context.layout q.context.feeRule (q.rules r) Q.changeMode =
      .ok Q.balance := by
  rw [h.changeMode_eq, hP.withinLimits_and_inRange.1] at haux ⊢
  refine ClassRequest.balanceCall_eq_ok ha hP.use_eq (h.sourcesUsable hP r) h.inRange hr haux ?_ ?_
  · rw [h.balance_eq]
    exact hP.changeValues_eq
  · rw [h.balance_eq, h.modeFee_eq]
    exact hP.balance.2.2.1

end IsFinal

end ClassRequest

end InputSelection
