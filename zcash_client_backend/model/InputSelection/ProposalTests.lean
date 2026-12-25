import InputSelection.RequestProposal

/-!
# The tests of the proposal of a request

This module holds theorems about every change mode and every proposal, with and without a sweep:

* the proposal with further inputs passes the tests of a candidate with further inputs, and its
  transparent inputs are those of the attempt of the result followed by first uneconomic outputs of
  each class among whose outputs the wallet looks for free inputs
  (`SearchContext.addFurtherInputs_tested`). With a sweep, they are those of the attempt of the
  result alone (`SearchContext.sweep_attempt`);
* so does every proposal of a request, for the attempt of the result that the function for a request
  with its report returns (`SearchContext.proposeRequest_tested`), when the lists agree with a view.
  The theorem has no hypothesis on the lists with splits, on the sweep plan or on the guarantees of
  the fixed context;
* each such transparent input has a source class of the request
  (`SearchContext.isSourceClass_of_extendsOutputs`). For a proposal of a request, those of the
  result come first, each further one is worth at most the floor of its class, each is a spendable
  output of the view, and no outpoint occurs twice
  (`SearchContext.proposeRequest_transparentInputs`);
* the facts of the fee hold for every proposal of a request
  (`SearchContext.proposeRequest_feeFacts`), when the lists agree with a view.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt}
  {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
  {sweep? : Option SweepPlan} {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}

/-- The proposal with further inputs passes the tests of a candidate with further inputs
(`SearchContext.TestedProposal`), for some optional lists with splits. Its transparent inputs are
those that every candidate of `a` spends, followed by first uneconomic outputs of each class of
`sc.freeOutputClasses a m'`, for its change mode `m'` (`Proposal.ExtendsOutputs`). The hypothesis is
that the unswept proposal is sound for the list `sc.modesFor (splitsOf []) a.kind a.sourceSummary`.
-/
theorem addFurtherInputs_tested
    (hs : sc.ProposalSound v a (sc.modesFor (splitsOf []) a.kind a.sourceSummary) notes m b) :
    ∃ splits?, sc.TestedProposal splits? a
        (sc.addFurtherInputs lists splitsOf sweep? a notes m b) ∧
      (sc.addFurtherInputs lists splitsOf sweep? a notes m b).ExtendsOutputs a.outputs
        (sc.freeOutputClasses a (sc.addFurtherInputs lists splitsOf sweep? a notes m b).changeMode)
        (sc.uneconomicOutputsIn lists a) := by
  cases hplan : a.sweepPlan? sweep? with
  | none =>
    rw [addFurtherInputs_of_none hplan]
    have hk := sc.addFreeInputs_fold lists (splitsOf []) a notes m b
    refine ⟨splitsOf [], ?_, by rw [hk.changeMode_eq]; exact hk.extendsOutputs⟩
    rcases hk.unswept_or_testedProposal with heq | ⟨_, htested⟩
    · rw [heq]
      exact testedProposal_of_proposalSound hs
    · exact htested
  | some plan =>
    rw [addFurtherInputs_of_some hplan]
    cases h : sc.sweepLists? splitsOf a notes m b plan with
    | none =>
      rw [sweep_of_none h]
      exact ⟨splitsOf [], testedProposal_of_proposalSound hs, Proposal.extendsOutputs_of_eq rfl _ _⟩
    | some r =>
      obtain ⟨extra, m', b'⟩ := r
      obtain ⟨_, _, _, _, _, _, hbal⟩ := exists_of_sweepLists?_eq_some h
      rw [sweep_of_some h]
      exact ⟨splitsOf extra, testedProposal_of_sweepBalance? hs.sources
        (hs.notes_ne_nil (Attempt.sources_of_sweepPlan?_eq_some hplan)) hbal,
        Proposal.extendsOutputs_of_eq rfl _ _⟩

/-- Every proposal of a request passes the tests of a candidate with further inputs
(`SearchContext.TestedProposal`), for some optional lists with splits and the attempt of the result.
The result is the proposal `R` that the function for a request with its report returns
(`SearchContext.runRequestReport`), and `R.attempt` is an attempt of the search. The transparent
outputs of `P` are those that every candidate of `R.attempt` spends, followed by first uneconomic
outputs of each class of `sc.freeOutputClasses R.attempt P.changeMode`, in the order of the classes
(`Proposal.ExtendsOutputs`). The hypotheses are that the lists agree with the view `v`, and that the
function for the proposal of a request returns the result `P`. The theorem has no hypothesis on
`splitsOf` and `sweep?`. -/
theorem proposeRequest_tested (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    ∃ R splits?, sc.runRequestReport lists = .ok (.result R) ∧
      R.attempt ∈ sc.attempts lists ∧ sc.TestedProposal splits? R.attempt P ∧
      P.ExtendsOutputs R.attempt.outputs (sc.freeOutputClasses R.attempt P.changeMode)
        (sc.uneconomicOutputsIn lists R.attempt) := by
  obtain ⟨⟨a, notes, m, b⟩, hreport, hfinish⟩ := (proposeRequest_eq_result_iff ..).mp h
  obtain ⟨r, hrun, hr⟩ := (runRequestReport_eq_result_iff ..).mp hreport
  obtain ⟨_, _, ha, hsound, _⟩ := runRequest_result_sound hagree hrun hr
  rw [← hfinish]
  by_cases hp : ∃ mu bu, sc.unsweptProposal a notes m b
      ((splitsOf []).map fun f => f a.kind a.sourceSummary) = .passes mu bu
  · obtain ⟨mu, bu, hp⟩ := hp
    obtain ⟨_, _, _, hs, _⟩ := runRequest_unsweptProposal_sound hagree hrun hr hp
    rw [getD_map_eq_modesFor] at hs
    rw [finishProposal_of_passes hp]
    obtain ⟨splits?, ht, houtputs⟩ := addFurtherInputs_tested (lists := lists) (sweep? := sweep?) hs
    exact ⟨_, splits?, hreport, ha, ht, houtputs⟩
  · rw [finishProposal_of_not_passes fun mu bu he => hp ⟨mu, bu, he⟩]
    obtain ⟨splits?, ht, houtputs⟩ := addFurtherInputs_tested (lists := lists) (sweep? := sweep?)
      (splitsOf := fun _ => none) hsound
    exact ⟨_, splits?, hreport, ha, ht, houtputs⟩

/-- Every transparent input of a proposal has a source class of the request. Let `a` be an attempt
of the list, and let the transparent outputs that `P` spends be those that every candidate of `a`
spends, followed by first uneconomic outputs of each class of `sc.freeOutputClasses a m`. Then the
class of each of them is a source class of the request. -/
theorem isSourceClass_of_extendsOutputs {P : Proposal} (ha : a ∈ sc.attempts lists)
    (h : P.ExtendsOutputs a.outputs (sc.freeOutputClasses a m) (sc.uneconomicOutputsIn lists a)) :
    ∀ o ∈ P.attempt.outputs, sc.isSourceClass o.cls = true := by
  intro o ho
  obtain ⟨j, hj⟩ := h
  rw [hj] at ho
  rcases List.mem_append.mp ho with ho | ho
  · exact ((isOutputSet_of_mem_attempts ha).of_mem ho).1
  · obtain ⟨t, ht, ho⟩ := List.mem_flatMap.mp ho
    rw [(mem_uneconomicOutputsIn_iff.mp (List.mem_of_mem_take ho)).2.1]
    exact (Bool.and_eq_true_iff.mp ((sc.mem_freeOutputClasses_iff a m t).mp ht)).2

/-- The transparent inputs of every proposal of a request.

Hypotheses: the lists agree with the view `v`, and the function for the proposal of a request
returns the result `P`.

Conclusion: the function for a request with its report returns a result `R`. The transparent outputs
that every candidate of `R.attempt` spends are the first ones of `P`, each further one is worth at
most the floor of its class, and each transparent output that `P` spends is a spendable output of
the view in a lock class of `R.attempt`. No outpoint occurs twice among them, and the class of each
is a source class of the request. The theorem `SearchContext.proposeRequest_tested` has the order of
the further ones. The theorem holds for every `splitsOf`, and with and without a sweep. -/
theorem proposeRequest_transparentInputs (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    (∃ R, sc.runRequestReport lists = .ok (.result R) ∧
        R.attempt.outputs <+: P.attempt.outputs ∧
        (∀ o ∈ P.furtherOutputs R.attempt, o.value ≤ sc.params.outputFloor o.cls) ∧
        ∀ o ∈ P.attempt.outputs, ∃ c ∈ R.attempt.locks.classes, o ∈ v.outputs c) ∧
      (P.attempt.outputs.map SpendableOutput.outpoint).Nodup ∧
      ∀ o ∈ P.attempt.outputs, sc.isSourceClass o.cls = true := by
  obtain ⟨R, _, hreport, ha, _, houtputs⟩ := proposeRequest_tested hagree h
  have hprefix := houtputs.outputs_prefix
  have hsource := isSourceClass_of_extendsOutputs ha houtputs
  obtain ⟨j, hj⟩ := houtputs
  have hfurther : ∀ o ∈ P.furtherOutputs R.attempt,
      o ∈ sc.uneconomicOutputsIn lists R.attempt o.cls := by
    intro o ho
    rw [List.append_cancel_left ((Proposal.outputs_eq_append hprefix).symm.trans hj)] at ho
    obtain ⟨t, _, ho⟩ := List.mem_flatMap.mp ho
    have ho := List.mem_of_mem_take ho
    rw [(mem_uneconomicOutputsIn_iff.mp ho).2.1]
    exact ho
  refine ⟨⟨R, hreport, hprefix,
    fun o ho => (mem_uneconomicOutputsIn_iff.mp (hfurther o ho)).2.2, fun o ho => ?_⟩, ?_, hsource⟩
  · have hsourceO := hsource o ho
    rw [Proposal.outputs_eq_append hprefix] at ho
    rcases List.mem_append.mp ho with ho | ho
    · exact (isOutputSet_of_mem_attempts ha).mem_view hagree (locks_mem_of_mem_attempts ha) ho
    · exact List.mem_flatMap.mp (mem_view_of_mem_uneconomicOutputsIn
        (outputs_sublist_of_agreesWith hagree (locks_mem_of_mem_attempts ha) hsourceO).subset
        (hfurther o ho))
  · rw [hj]
    exact outpoints_nodup_append_uneconomicOutputs hagree ha P.changeMode j

/-- The facts of the fee hold for every proposal of a request (`SearchContext.FeeFacts`): its
transaction pays at least the mode fee, and at most `maxSurplusToFee` above it. The hypotheses are
that the lists agree with the view `v`, and that the function for the proposal of a request returns
the result `P`. -/
theorem proposeRequest_feeFacts (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    sc.FeeFacts P.attempt P.candidate P.changeMode P.balance := by
  obtain ⟨_, _, _, _, htested, _⟩ := proposeRequest_tested hagree h
  exact feeFacts_of_balanceCall htested.balanceCall_eq

end SearchContext

end InputSelection
