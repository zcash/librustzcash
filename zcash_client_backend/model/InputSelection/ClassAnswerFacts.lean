import InputSelection.ClassAnswer

/-!
# The theorems on the first proposal of a request by class

This module holds the theorems that follow from the facts of the first proposal of a request by
class (`ClassRequest.IsAnswer`):

* each exact class gives the fewest first notes of the list of the stage that are worth its amount.
  Their value is the amount and an excess, and the excesses sum to the excess of the request
  (`ClassRequest.IsAnswer.exactNotes`);
* a proposal of the first stage spends every eligible input of the view of each class with "all". A
  proposal of either stage spends every eligible input of each class with `everything`
  (`ClassRequest.IsAnswer.mem_notes`, `ClassRequest.IsAnswer.mem_outputs`);
* a proposal of the second stage is compared with selections of eligible inputs of the classes with
  `maxSpendable`, with the same fixed inputs and the same change mode. Of those that, with the fixed
  inputs, have at least one input and are within the limits, none leaves the output with more value
  (`ClassRequest.IsAnswer.le_valueOf_of_second`). The choice of the proposal is the first taken one
  with that value (`ClassRequest.IsAnswer.firstGreatestChoice_of_second`);
* the inputs are worth the output, the change and the fee paid, and the fee paid is the mode fee, or
  the mode fee and the excess (`ClassRequest.IsAnswer.balance`). The candidate is within the limits,
  and its input totals are in the range (`ClassRequest.IsAnswer.withinLimits_and_inRange`);
* a change output is in the value pool of the change, which is open
  (`ClassRequest.IsAnswer.changePool_open`), and rules V0, V2 and V3 hold
  (`ClassRequest.IsAnswer.rules`). The table for the excess stands in the place of rule V1;
* the ordinary call of the balance function returns the balance of the proposal, under a condition
  on the auxiliary fee (`ClassRequest.IsAnswer.balanceCall_eq`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace ClassRequest

namespace IsAnswer

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {stage : ClassStage}
  {s : SelectedInputs} {P : Proposal}

/-! ## The inputs -/

/-- The candidate of the proposal is that of the selected inputs. -/
theorem candidate_eq (h : q.IsAnswer lists v stage s P) : P.candidate = q.candidateOf lists s :=
  (of_proposal?_eq_some h.proposal_eq).2.2.1

/-- The notes of the exact classes. For an exact class `x`, the notes of the proposal are the fewest
first notes, worth at least the amount, of the list of the stage. They are worth the amount and an
excess `e x`. The excesses of all exact classes sum to the excess of the request. -/
theorem exactNotes (h : q.IsAnswer lists v stage s P) : ∃ e : Pool → Nat,
    sumPools e = q.excess s.exactNotes ∧ ∀ x, 0 < q.exactAmount x →
      fewestNotesWorth? (q.exactAmount x) (q.exactLists lists stage x) = some (P.notes x) ∧
        Note.valueSum (P.notes x) = q.exactAmount x + e x := by
  refine ⟨fun x => Note.valueSum (s.exactNotes x) - q.exactAmount x, rfl, fun x hx => ?_⟩
  have hnotes : P.notes x = s.exactNotes x := by
    rw [(of_proposal?_eq_some h.proposal_eq).1]
    exact ((notesOf_cases h.toIsSelection h.notes_eq x).resolve_right fun hzero =>
      Nat.ne_of_gt hx hzero.1).2
  rw [hnotes]
  have hworth := exactAmount_le_valueSum h.notes_eq x
  exact ⟨exactNotes?_eq_some_iff.mp h.notes_eq x, (Nat.add_sub_cancel' hworth).symm⟩

/-- The number of inputs of a class of which the proposal spends every eligible input. The class `k`
is a class with "all"; the stage is the first, or `k` is a class with `everything`. -/
theorem counts_eq (h : q.IsAnswer lists v stage s P) {k : InputClass}
    (hstage : stage = .first ∨ k ∈ q.everythingPart.classes) :
    s.counts k = q.allPart.eligibleCounts lists k := by
  rcases hstage with hfirst | hk
  · exact congrFun (h.counts_first hfirst) k
  · rw [h.counts_everything k hk, eligibleCounts_allPart_of_mem_everything hk]

/-- The proposal spends every eligible note of a class with "all".

Hypotheses: the assumptions hold; `x` is a value pool of which the request takes all notes; the
proposal is of the first stage, or the mode of `x` is `everything`; and `note` is an eligible note
of `x` in the view.

Conclusion: `note` is a note of the proposal. -/
theorem mem_notes (ha : q.Assumptions lists v) (h : q.IsAnswer lists v stage s P) {x : Pool}
    (hx : .notes x ∈ q.allPart.classes)
    (hstage : stage = .first ∨ .notes x ∈ q.everythingPart.classes) {note : Note}
    (hnote : note ∈ (v x).eligibleFor q.locks q.params.floor) : note ∈ P.notes x := by
  rw [(of_proposal?_eq_some h.proposal_eq).1]
  exact List.mem_append_left _ (AllFundsRequest.mem_firstNotes_of_le_length ha.allPart.agrees
    ((AllFundsRequest.notes_mem_classes_iff _ x).mp hx) (h.counts_eq hstage) (h.le_lengths _) hnote)

/-- The proposal spends every eligible output of a class with "all".

Hypotheses: the assumptions hold; `o` is an output of the view in a lock class of the policy, worth
more than the floor of its class; the request takes all inputs of that class; and the proposal is of
the first stage, or the mode of the class is `everything`.

Conclusion: `o` is a transparent input of the proposal. -/
theorem mem_outputs (ha : q.Assumptions lists v) (h : q.IsAnswer lists v stage s P)
    {o : SpendableOutput} (hclass : .transparent o.cls ∈ q.allPart.classes)
    (hstage : stage = .first ∨ .transparent o.cls ∈ q.everythingPart.classes)
    (hview : o ∈ q.locks.classes.flatMap v.outputs)
    (hvalue : q.params.outputFloor o.cls < o.value) : o ∈ P.attempt.outputs := by
  rw [(of_proposal?_eq_some h.proposal_eq).2.1]
  exact AllFundsRequest.mem_firstOutputs_of_le_length ha.allPart.agrees
    ((AllFundsRequest.transparent_mem_classes_iff _ _).mp hclass) (h.counts_eq hstage)
    (h.le_lengths _) hview hvalue

/-! ## The greatest value of the second stage -/

/-- The choice of a proposal of the second stage is the first taken choice with the greatest value.

Hypotheses: the assumptions hold, and the proposal is of the second stage.

Conclusion: some choice `counts` of the second selection, for the notes and the change mode of the
proposal, has these properties. The counts of the proposal are those of `counts` with every eligible
input of the classes with `everything`. The value of the output with every choice that the wallet
takes before `counts` is less than the value with the proposal, and that with no taken choice is
greater. -/
theorem firstGreatestChoice_of_second (ha : q.Assumptions lists v)
    (h : q.IsAnswer lists v .second s P) :
    let t := q.secondSelection lists s.exactNotes s.use.mode
    ∃ pre counts post, t.takenChoices = pre ++ counts :: post ∧
      (s.counts = fun k => counts k + q.everythingPart.eligibleCounts lists k) ∧
      (∀ other ∈ pre, t.residualOf (t.candidateOf other) < q.valueOf lists s) ∧
      ∀ other ∈ t.takenChoices, t.residualOf (t.candidateOf other) ≤ q.valueOf lists s := by
  intro t
  obtain ⟨_, c, hselect, hcounts⟩ := of_secondStage_eq_selected h.givenBy.2
  obtain ⟨pre, post, hsplit, hresidual, _, _, hgreatest, hfirst⟩ :=
    CountSelection.select_eq_some hselect
  have hmem : c.counts ∈ t.takenChoices := hsplit ▸ List.mem_append_right _ List.mem_cons_self
  obtain ⟨_, _, hmax⟩ := of_mem_takenChoices_secondSelection ha hmem
  have hvalue : q.valueOf lists s = c.residual := by
    rw [hresidual, candidateOf_eq_secondSelection hmax, ← hcounts, valueOf,
      candidateOf_eq_firstSelection h.mem_classes h.le_lengths s.use.mode]
    rfl
  rw [hvalue]
  exact ⟨pre, c.counts, post, hsplit, hcounts, hfirst, hgreatest⟩

/-- A proposal of the second stage leaves the output with the greatest value of the selections that,
with the fixed inputs, have at least one input and are within the limits.

Hypotheses: the assumptions hold; the proposal is of the second stage; `inputs` and `outputs` are a
selection of eligible inputs of the view in the classes with `maxSpendable`; and these inputs and
the fixed inputs of the second selection together have at least one input and are within the limits.
The fixed inputs are the notes of the exact classes of the proposal, and every eligible input of the
classes with `everything`.

Conclusion: the value of the output with these inputs is at most its value with the proposal. The
theorem compares selections with the same fixed inputs and the same change mode. It says nothing of
other notes of the exact classes, and nothing of a proposal of the first stage. -/
theorem le_valueOf_of_second (ha : q.Assumptions lists v) (h : q.IsAnswer lists v .second s P)
    {inputs : Pool → List Note} {outputs : List SpendableOutput}
    (hs : q.maxSpendablePart.EligibleSelection v inputs outputs) :
    let t := q.secondSelection lists s.exactNotes s.use.mode
    let c := (Candidate.ofNotes inputs outputs).add t.fixed
    (∃ k, 0 < c.counts k) → t.withinLimits c.counts = true →
      t.residualOf c ≤ q.valueOf lists s := by
  intro t c hsome hwithin
  obtain ⟨_, kept, hselect, _⟩ := of_secondStage_eq_selected h.givenBy.2
  obtain ⟨_, hkept, hle⟩ := secondSelection_greatest ha hselect hs hsome hwithin
  cases hkept
  obtain ⟨_, _, hsplit, hresidual, _⟩ := CountSelection.select_eq_some hselect
  obtain ⟨_, _, _, _, _, _, hgreatest⟩ := h.firstGreatestChoice_of_second ha
  refine Int.le_trans hle (hresidual ▸ hgreatest kept.counts ?_)
  exact hsplit ▸ List.mem_append_right _ List.mem_cons_self

/-! ## The balance -/

/-- The change values of the proposal are those of the use of the excess. -/
theorem changeValues_eq (h : q.IsAnswer lists v stage s P) :
    P.balance.changeValues.map Zatoshis.val = s.use.changeValues := by
  obtain ⟨_, hP', _, _, hchange, _⟩ := h.exists_proposal? h.leastValue_le
  cases h.proposal_eq.symm.trans hP'
  exact hchange

/-- The value, the change and the fee of the proposal.

* The inputs are worth the value of the output, the change values and the fee paid. The value of the
  output is an integer, and is at least the least value (`ClassRequest.IsAnswer.leastValue_le`).
* The change values and the amount added to the fee sum to the excess.
* The fee paid is the mode fee and the amount that the table adds.
* That amount is 0 or the excess, and is at most the cap `maxSurplusToFee`. -/
theorem balance (h : q.IsAnswer lists v stage s P) :
    (sumClasses P.candidate.totals : Int) = q.valueOf lists s +
        (P.balance.changeValues.map Zatoshis.val).sum + P.balance.feePaid.val ∧
      (P.balance.changeValues.map Zatoshis.val).sum + s.use.addedToFee = q.excess s.exactNotes ∧
      P.balance.feePaid.val =
        (q.residualContext s.exactNotes s.use.mode).modeFee P.candidate.counts +
          s.use.addedToFee ∧
      (s.use.addedToFee = 0 ∨ s.use.addedToFee = q.excess s.exactNotes) ∧
      s.use.addedToFee ≤ q.settings.maxSurplusToFee := by
  obtain ⟨P', hP', hcandidate, _, hchange, hfee⟩ := h.exists_proposal? h.leastValue_le
  cases h.proposal_eq.symm.trans hP'
  rw [hchange, hfee, hcandidate]
  exact ⟨h.sumClasses_totals_eq, ExcessUse.sum_changeValues_add_addedToFee h.use_eq, rfl,
    ExcessUse.addedToFee_cases h.use_eq⟩

/-- The candidate of the proposal is within the limits, in the change mode of the proposal, and its
input totals sum to at most `MAX_MONEY`. -/
theorem withinLimits_and_inRange (h : q.IsAnswer lists v stage s P) :
    P.changeMode = s.use.mode ∧
      (q.residualContext s.exactNotes P.changeMode).withinLimits P.candidate.counts = true ∧
      sumClasses P.candidate.totals ≤ MAX_MONEY := by
  have hmode := (of_proposal?_eq_some h.proposal_eq).2.2.2.1
  rw [hmode, h.candidate_eq]
  exact ⟨rfl, h.withinLimits, h.inRange⟩

/-! ## The rules -/

/-- A change output of the proposal is in the value pool of the change. That value pool is open, and
the account can receive change there. -/
theorem changePool_open (h : q.IsAnswer lists v stage s P) {x : Pool}
    (hx : changePool P.changeMode.destination = some x) :
    x = q.poolOfChange ∧ q.context.closures x = .notClosed ∧
      q.context.canReceiveChange x = true := by
  rw [h.withinLimits_and_inRange.1] at hx
  exact of_changePool_eq_some (ExcessUse.mode_mem h.use_eq) hx

/-- Every source value pool of the proposal is usable. -/
theorem sourcesUsable (h : q.IsAnswer lists v stage s P) (r : Nat) :
    (q.rules r).SourcesUsable P.candidate := fun x hx => by
  obtain ⟨note, hnote⟩ := List.exists_mem_of_length_pos hx
  exact (Bool.and_eq_true_iff.mp (h.selection.mem_notes x note hnote).1).1

/-- Rules V0, V2 and V3 hold for the proposal, with the output of the request at its value `r`.

Hypotheses: the assumptions hold, and `r` is the value of the output. By
`ClassRequest.IsAnswer.leastValue_le`, that value is a natural number.

Conclusion: rule V0 holds, the surplus is the excess, rule V2 holds at the excess, and rule V3
holds. The theorem says nothing of rule V1: the table for the excess stands in its place, and rule
V1 can refuse the surplus without an auxiliary fee. -/
theorem rules (ha : q.Assumptions lists v) (h : q.IsAnswer lists v stage s P) {r : Nat}
    (hr : q.valueOf lists s = r) :
    RuleV0 (q.rules r) P.candidate P.changeMode ∧
      (q.rules r).surplus P.candidate P.changeMode = q.excess s.exactNotes ∧
      RuleV2 (q.rules r).closures P.candidate.counts P.candidate.totals (q.rules r).payouts
        P.changeMode.destination (q.excess s.exactNotes) ∧
      RuleV3 (q.rules r) P.candidate P.changeMode := by
  have hm := ExcessUse.mode_mem h.use_eq
  rw [h.withinLimits_and_inRange.1]
  rw [valueOf, ← h.candidate_eq] at hr
  obtain ⟨hv0, hsurplus⟩ := ruleV0_and_surplus_eq hr
  exact ⟨hv0, hsurplus, ruleV2 ha hm (h.sourcesUsable r) _, ruleV3 hm _ r⟩

/-- The ordinary call of the balance function returns the balance of the proposal.

Hypotheses: the assumptions hold; `r` is the value of the output; and when the wallet adds a
positive amount to the fee, the auxiliary fee is available, and is at least the mode fee. With
nothing added to the fee, the call needs no auxiliary fee.

Conclusion: the call for the candidate and the change mode of the proposal, with the output of the
request at `r`, returns the balance of the proposal. -/
theorem balanceCall_eq (ha : q.Assumptions lists v) (h : q.IsAnswer lists v stage s P) {r : Nat}
    (hr : q.valueOf lists s = r)
    (haux : 0 < s.use.addedToFee → ∃ aux,
      (q.rules r).auxiliaryFee? P.changeMode P.candidate.counts = some aux ∧
        (q.residualContext s.exactNotes s.use.mode).modeFee P.candidate.counts ≤ aux.val) :
    P.candidate.balanceCall q.context.layout q.context.feeRule (q.rules r) P.changeMode =
      .ok P.balance := by
  obtain ⟨hmode, _, hrange⟩ := h.withinLimits_and_inRange
  rw [hmode] at haux ⊢
  rw [valueOf, ← h.candidate_eq] at hr
  exact ClassRequest.balanceCall_eq_ok ha h.use_eq (h.sourcesUsable r) hrange hr haux
    h.changeValues_eq h.balance.2.2.1

end IsAnswer

end ClassRequest

end InputSelection
