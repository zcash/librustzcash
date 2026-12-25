import InputSelection.RequestProposal

/-!
# The tests of the proposal of a request

This module holds theorems about every change mode and every proposal, with and without a sweep:

* the proposal with further inputs passes the tests of a candidate with further inputs, and its
  transparent outputs are those of the attempt of the result followed by first uneconomic outputs of
  each class among whose outputs the wallet looks for free inputs
  (`SearchContext.addFurtherInputs_tested`). With a sweep, they are those of the attempt of the
  result alone (`SearchContext.sweep_attempt`);
* so does every proposal of a request, for the attempt of the result that the function for a request
  with its report returns (`SearchContext.proposeRequest_tested`), when the lists agree with a view.
  The theorem has no hypothesis on the lists with splits, on the sweep plan or on the guarantees of
  the fixed context;
* each such transparent output has a source class of the request
  (`SearchContext.isSourceClass_of_extendsOutputs`);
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
(`SearchContext.TestedProposal`), for some optional lists with splits. Its transparent outputs are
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
    refine ⟨splitsOf [], ?_, by rw [hk.kept.changeMode_eq]; exact hk.extendsOutputs⟩
    rcases hk.unswept_or_tested with heq | ⟨_, htested⟩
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
