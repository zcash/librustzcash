import InputSelection.RequestProposal

/-!
# The tests of the proposal of a request

This module holds three theorems about every change mode and every proposal, with and without a
sweep:

* the proposal with further notes passes the tests of a candidate with further notes
  (`SearchContext.addFurtherNotes_tested`);
* so does every proposal of a request (`SearchContext.proposeRequest_tested`), when the lists agree
  with a view. The theorem has no hypothesis on the lists with splits, on the sweep plan or on the
  guarantees of the fixed context;
* the facts of the fee hold for every proposal of a request
  (`SearchContext.proposeRequest_feeFacts`), when the lists agree with a view.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt}
  {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
  {sweep? : Option SweepPlan} {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}

/-- The proposal with further notes passes the tests of a candidate with further notes
(`SearchContext.TestedProposal`), for some optional lists with splits. The hypothesis is that the
unswept proposal is sound for the list `sc.modesFor (splitsOf []) a.kind a.sourceSummary`. -/
theorem addFurtherNotes_tested
    (hs : sc.ProposalSound v a (sc.modesFor (splitsOf []) a.kind a.sourceSummary) notes m b) :
    ∃ splits?, sc.TestedProposal splits? a
      (sc.addFurtherNotes lists splitsOf sweep? a notes m b) := by
  cases hplan : a.sweepPlan? sweep? with
  | none =>
    rw [addFurtherNotes_of_none hplan]
    refine ⟨splitsOf [], ?_⟩
    rcases (sc.addFreeInputs_fold lists (splitsOf []) a notes m b).unswept_or_tested with
      heq | ⟨_, htested⟩
    · rw [heq]
      exact testedProposal_of_proposalSound hs
    · exact htested
  | some plan =>
    rw [addFurtherNotes_of_some hplan]
    cases h : sc.sweepLists? splitsOf a notes m b plan with
    | none =>
      rw [sweep_of_none h]
      exact ⟨splitsOf [], testedProposal_of_proposalSound hs⟩
    | some r =>
      obtain ⟨extra, m', b'⟩ := r
      obtain ⟨_, _, _, _, _, _, hbal⟩ := exists_of_sweepLists?_eq_some h
      rw [sweep_of_some h]
      exact ⟨splitsOf extra, testedProposal_of_sweepBalance? hs.sources
        (hs.notes_ne_nil (Attempt.sources_of_sweepPlan?_eq_some hplan)) hbal⟩

/-- Every proposal of a request passes the tests of a candidate with further notes
(`SearchContext.TestedProposal`), for some optional lists with splits and an attempt of the search
(`SearchContext.attempts`). The hypotheses are that the lists agree with the view `v`, and that the
function for the proposal of a request returns the result `P`. The theorem has no hypothesis on
`splitsOf` and `sweep?`. -/
theorem proposeRequest_tested (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    ∃ splits? a, a ∈ sc.attempts lists ∧ sc.TestedProposal splits? a P := by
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
    obtain ⟨splits?, ht⟩ := addFurtherNotes_tested (lists := lists) (sweep? := sweep?) hs
    exact ⟨splits?, a, ha, ht⟩
  · rw [finishProposal_of_not_passes fun mu bu he => hp ⟨mu, bu, he⟩]
    obtain ⟨splits?, ht⟩ := addFurtherNotes_tested (lists := lists) (sweep? := sweep?)
      (splitsOf := fun _ => none) hsound
    exact ⟨splits?, a, ha, ht⟩

/-- The facts of the fee hold for every proposal of a request (`SearchContext.FeeFacts`): its
transaction pays at least the mode fee, and at most `maxSurplusToFee` above it. The hypotheses are
that the lists agree with the view `v`, and that the function for the proposal of a request returns
the result `P`. -/
theorem proposeRequest_feeFacts (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    sc.FeeFacts P.attempt (Candidate.ofNotes P.notes P.attempt.outputs) P.changeMode P.balance := by
  obtain ⟨_, _, _, htested⟩ := proposeRequest_tested hagree h
  exact feeFacts_of_balanceCall htested.balanceCall_eq

end SearchContext

end InputSelection
