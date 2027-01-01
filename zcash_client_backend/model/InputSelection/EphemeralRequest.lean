import InputSelection.AllFundsFinal
import InputSelection.ProposalTests
import InputSelection.StrategyRequest

/-!
# Requests that name an ephemeral receiver

A request that names an ephemeral receiver has no value pool as a source, whatever value pools the
spend policy of the caller permits (`SearchContext.requestPools`). The spend from the named receiver
alone also has a condition on storage: the lists hold only outputs at that receiver. The model does
not connect the address of an output with a receiver that the request names, and has no theorem
about it.

The first group of theorems compares two requests that name an ephemeral receiver and differ in the
permitted value pools alone. The other arguments, such as the lists, the change strategy, the
reports of storage and the sweep plan, are the same:

* for a payment, the parameters of the call to storage, the error of the first check that fails, and
  the outcomes of the functions for a request, its report and its proposal, with a change strategy
  and without one, are the same (`SearchContext.functions_withPermitted`);
* for an all-funds request, the parameters of the call, the outcomes of the two functions for the
  first proposal, the proposal with free inputs and the balance of a candidate are the same
  (`AllFundsRequest.functions_withPermitted`). So are the final proposal
  (`AllFundsRequest.finalProposal_withPermitted`) and the outcomes of the two functions for a whole
  request (`AllFundsRequest.finalFunctions_withPermitted`);
* the proposal with a split is the same, and the request beside it has the other permitted value
  pools (`AllFundsRequest.splitProposal?_withPermitted`). This is so for the unswept proposal and
  its request too (`AllFundsRequest.unswept_withPermitted`).

The second group is about the notes of a proposal. A proposal has no note of a value pool that is no
value pool of the request: neither a note of the result, nor a free input, nor a note of a sweep:

* for a payment, when the lists agree with the view (`SearchContext.proposeRequest_notes_eq_nil`);
* for an all-funds request, under the assumptions of `AllFundsRequest.Assumptions`
  (`AllFundsRequest.maxSpendableFinal_notes_eq_nil`,
  `AllFundsRequest.everythingFinal_notes_eq_nil`).

A request that names an ephemeral receiver has no value pool
(`SearchContext.requestPools_of_ephemeral`). So its proposals have no note at all, under the same
conditions. For a request for everything that names an ephemeral receiver, no reported note of a
value pool that is not usable is a cause of a failure
(`AllFundsRequest.notUsableNotes_of_ephemeral`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
  {sweep? : Option SweepPlan}

/-! ## A payment and the permitted value pools -/

-- Without this line, Lean does not unfold a recursive function on a list that is a variable, and
-- `rfl` fails for every part but the first two. The line adds no axiom, and the kernel checks the
-- proof.
set_option smartUnfolding false in
/-- Two payments that name an ephemeral receiver and differ in the permitted value pools alone. Let
the request of the fixed context `sc` name an ephemeral receiver, and let `pools` be any set of
value pools. Then `sc.withPermitted pools` and `sc` have the same parameters of the call to storage
(`params`) and the same error of the first check that fails (`checkError?`). For the same other
arguments, they have the same outcome of each of these functions: the function for a request
(`runRequest`), its report (`runRequestReport`) and its proposal (`proposeRequest`); and these three
functions with a change strategy (`runRequestFor`, `runRequestReportFor`, `proposeRequestFor`). In
particular, these values are those of the same request with a spend policy that permits no value
pool. -/
theorem functions_withPermitted (h : 1 ≤ sc.transparentSources.ephemeralReceivers)
    (pools : PoolSet) :
    (sc.withPermitted pools).params = sc.params ∧
      (sc.withPermitted pools).checkError? = sc.checkError? ∧
      (sc.withPermitted pools).runRequest = sc.runRequest ∧
      (sc.withPermitted pools).runRequestReport = sc.runRequestReport ∧
      (sc.withPermitted pools).proposeRequest = sc.proposeRequest ∧
      (sc.withPermitted pools).runRequestFor = sc.runRequestFor ∧
      (sc.withPermitted pools).runRequestReportFor = sc.runRequestReportFor ∧
      (sc.withPermitted pools).proposeRequestFor = sc.proposeRequestFor := by
  obtain ⟨_, _, _, _, _, _, ⟨_, n, _, _⟩, _, _, _, _, _, _, _⟩ := sc
  cases n with
  | zero => exact absurd h (Nat.not_lt_zero _)
  | succ n => exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-! ## The notes of the proposal of a payment -/

/-- The proposal with further inputs has no note of a value pool that is no value pool of the
request.

Hypotheses: `x` is no value pool of the request (`SearchContext.requestPools`); `x` is no source
value pool of the attempt `a` of the result; and the result has no note in `x`.

Conclusion: the proposal `sc.addFurtherInputs lists splitsOf sweep? a notes mu bu` has no note in
`x`, with and without a sweep. -/
theorem addFurtherInputs_notes_eq_nil {a : Attempt} {notes : Pool → List Note} {mu : ChangeMode}
    {bu : TransactionBalance} {x : Pool} (hx : sc.requestPools x = false)
    (ha : a.sources x = false) (hnotes : notes x = []) :
    (sc.addFurtherInputs lists splitsOf sweep? a notes mu bu).notes x = [] := by
  cases hplan : sc.sweepPlan? a sweep? with
  | none =>
    rw [addFurtherInputs_of_none hplan]
    obtain ⟨j, hj⟩ := (sc.addFreeInputs_fold lists (splitsOf []) a notes mu bu).extendsNotes x
    have hsearch : sc.searchesFreeNotes a mu x = false := Bool.eq_false_iff.mpr fun h =>
      Bool.eq_false_iff.mp hx ((sc.searchesFreeNotes_eq_true_iff a mu x).mp h).2.1
    rw [hj, hnotes, freeNoteLists_of_not_searches hsearch, List.take_nil, List.append_nil]
  | some plan =>
    have hne : x ≠ plan.pool := fun h =>
      Bool.eq_false_iff.mp ha (h ▸ sources_of_sweepPlan?_eq_some hplan)
    rw [addFurtherInputs_of_some hplan]
    cases h : sc.sweepLists? splitsOf a notes mu bu plan with
    | none =>
      rw [sweep_of_none h]
      exact hnotes
    | some r =>
      obtain ⟨extra, m', b'⟩ := r
      rw [sweep_of_some h]
      exact (Fun.update_of_ne hne ..).trans hnotes

/-- The proposal of a payment has no note of a value pool that is no value pool of the request.

Hypotheses: the lists agree with the view `v`; the function for the proposal of a request returns
the result `P`; and `x` is no value pool of the request (`SearchContext.requestPools`).

Conclusion: `P` has no note in `x`. So no note of `x` is an input of the result, a free input or an
input of a sweep. The theorem holds for every `splitsOf` and every `sweep?`. -/
theorem proposeRequest_notes_eq_nil (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) {x : Pool}
    (hx : sc.requestPools x = false) : P.notes x = [] := by
  obtain ⟨⟨a, notes, m, b⟩, hreport, hfinish⟩ := (proposeRequest_eq_result_iff ..).mp h
  obtain ⟨r, hrun, hr⟩ := (runRequestReport_eq_result_iff ..).mp hreport
  obtain ⟨_, _, ha, hsound, _⟩ := runRequest_result_sound hagree hrun hr
  have hsrc : a.sources x = false := Bool.eq_false_iff.mpr fun h =>
    Bool.eq_false_iff.mp hx
      ((sc.queried_eq_true_iff x).mp (sc.queried_of_mem_attempts ha x h)).2.1
  have hnotes : notes x = [] := by
    have hcount := mt ((Candidate.ofNotes notes a.outputs).sources_eq_true_iff x).mpr
      (Bool.eq_false_iff.mp ((congrFun hsound.sources x).trans hsrc))
    exact List.eq_nil_of_length_eq_zero (Nat.eq_zero_of_not_pos hcount)
  rw [← hfinish]
  by_cases hp : ∃ mu bu, sc.unsweptProposal a notes m b
      ((splitsOf []).map fun f => f a.kind a.sourceSummary) = .passes mu bu
  · obtain ⟨mu, bu, hp⟩ := hp
    rw [finishProposal_of_passes hp]
    exact addFurtherInputs_notes_eq_nil hx hsrc hnotes
  · rw [finishProposal_of_not_passes fun mu bu he => hp ⟨mu, bu, he⟩]
    exact addFurtherInputs_notes_eq_nil hx hsrc hnotes

end SearchContext

namespace AllFundsRequest

variable {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}
  {modes? : Option (List ChangeMode)} {reports : EverythingReports} {P Q : Proposal} {r : Nat}

/-! ## An all-funds request and the permitted value pools -/

/-- Two all-funds requests that name an ephemeral receiver and differ in the permitted value pools
alone. Let the request `q` name an ephemeral receiver, and let `pools` be any set of value pools.
Then `q.withPermitted pools` and `q` have the same parameters of the call to storage (`params`). For
the same other arguments, they have the same outcome of the function for the inputs that one
transaction can spend (`maxSpendable`) and of the function for a request for everything
(`everything`), the same proposal with free inputs (`withFreeInputs`) and the same balance of a
candidate (`deliver?`). -/
theorem functions_withPermitted (h : 1 ≤ q.context.transparentSources.ephemeralReceivers)
    (pools : PoolSet) :
    (q.withPermitted pools).params = q.params ∧
      (q.withPermitted pools).maxSpendable = q.maxSpendable ∧
      (q.withPermitted pools).everything = q.everything ∧
      (q.withPermitted pools).withFreeInputs = q.withFreeInputs ∧
      (q.withPermitted pools).deliver? = q.deliver? := by
  obtain ⟨⟨_, _, _, _, _, _, ⟨_, n, _, _⟩, _, _, _, _, _, _, _⟩, _, _, _, _⟩ := q
  cases n with
  | zero => exact absurd h (Nat.not_lt_zero _)
  | succ n => exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-- The proposal with the split of a change mode, for another set of permitted value pools. Let the
request `q` name an ephemeral receiver. For `q.withPermitted pools`, the function returns the
proposal that it returns for `q`, and the request that it returns for `q` with the permitted value
pools `pools`. It returns `none` for both requests or for neither. -/
theorem splitProposal?_withPermitted (h : 1 ≤ q.context.transparentSources.ephemeralReceivers)
    (pools : PoolSet) (P : Proposal) (m : ChangeMode) :
    (q.withPermitted pools).splitProposal? P m =
      (q.splitProposal? P m).map fun p => (p.1.withPermitted pools, p.2) := by
  unfold splitProposal? splitRequest?
  change ((q.residualOutput.withSplit? m).map _).bind _ = _
  cases q.residualOutput.withSplit? m with
  | none => rfl
  | some out =>
    obtain ⟨_, _, _, _, hdeliver⟩ :=
      functions_withPermitted (q := { q with residualOutput := out }) h pools
    change ((({ q with residualOutput := out } : AllFundsRequest).withPermitted pools).deliver?
      P.candidate).map _ = _
    rw [hdeliver]
    simp only [Option.map_some, Option.bind_some, Option.map_map]
    rfl

/-- The unswept proposal, for another set of permitted value pools. Let the request `q` name an
ephemeral receiver, and let `pools` be any set of value pools. For `q.withPermitted pools`, the
function returns the unswept proposal that it returns for `q`, and the request that it returns for
`q` with the permitted value pools `pools`, for the same first proposal `P` and the same list of
change modes with splits. -/
theorem unswept_withPermitted (h : 1 ≤ q.context.transparentSources.ephemeralReceivers)
    (pools : PoolSet) (modes? : Option (List ChangeMode)) (P : Proposal) :
    (q.withPermitted pools).unswept modes? P =
      ((q.unswept modes? P).1.withPermitted pools, (q.unswept modes? P).2) := by
  have hsplit : (q.withPermitted pools).splitProposal? P =
      Option.map (fun p => (p.1.withPermitted pools, p.2)) ∘ q.splitProposal? P :=
    funext (splitProposal?_withPermitted h pools P)
  unfold unswept
  rw [hsplit, ← List.map_findSome?]
  change (Option.map _ ((q.modesBefore _).findSome? _)).getD _ = _
  cases (q.modesBefore (modes?.getD [])).findSome? (q.splitProposal? P) <;> rfl

/-- The final proposal, for another set of permitted value pools. Let the request `q` name an
ephemeral receiver. Then the final proposal of the first proposal `P` is the same for
`q.withPermitted pools` and for `q`, for the same lists and the same list of change modes with
splits. -/
theorem finalProposal_withPermitted (h : 1 ≤ q.context.transparentSources.ephemeralReceivers)
    (pools : PoolSet) (lists : SearchLists) (modes? : Option (List ChangeMode)) (P : Proposal) :
    (q.withPermitted pools).finalProposal lists modes? P = q.finalProposal lists modes? P := by
  have hcontext : (q.unswept modes? P).1.context = q.context := by
    rcases q.unswept_cases modes? P with ⟨heq, _⟩ | ⟨_, _, _, _, _, hm⟩
    · rw [heq]
    · generalize q.unswept modes? P = p at hm ⊢
      rw [(of_splitRequest?_eq_some (splitProposal?_eq_some_iff.mp hm).1).1]
  obtain ⟨_, _, _, hfree, _⟩ := functions_withPermitted (hcontext ▸ h) pools
  unfold finalProposal
  rw [unswept_withPermitted h]
  exact congrFun (congrFun hfree lists) _

/-- The two functions for a whole all-funds request, for another set of permitted value pools. Let
the request `q` name an ephemeral receiver, and let `pools` be any set of value pools. Then
`q.withPermitted pools` and `q` have the same outcome for the inputs that one transaction can spend
(`maxSpendableFinal`) and for everything (`everythingFinal`), for the same lists, the same reports
of storage and the same list of change modes with splits. In particular, the outcome is that of the
same request with a spend policy that permits no value pool. -/
theorem finalFunctions_withPermitted (h : 1 ≤ q.context.transparentSources.ephemeralReceivers)
    (pools : PoolSet) :
    (q.withPermitted pools).maxSpendableFinal = q.maxSpendableFinal ∧
      (q.withPermitted pools).everythingFinal = q.everythingFinal := by
  obtain ⟨_, hmax, heverything, _, _⟩ := functions_withPermitted h pools
  constructor
  · funext lists modes?
    unfold maxSpendableFinal
    rw [funext (finalProposal_withPermitted h pools lists modes?), hmax]
  · funext reports lists modes?
    unfold everythingFinal
    rw [funext (finalProposal_withPermitted h pools lists modes?), heverything]

/-! ## The notes of the proposal of an all-funds request -/

/-- The final proposal has no note of a value pool that the request does not name.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`); the first proposal `P` answers the
request at the residual `r` (`AllFundsRequest.IsAnswer`); and `x` is no named value pool
(`AllFundsRequest.namedPool`).

Conclusion: the final proposal has no note in `x`, neither a note of `P` nor a free input. -/
theorem finalProposal_notes_eq_nil (ha : q.Assumptions lists v) (hP : q.IsAnswer lists v P r)
    {x : Pool} (hx : q.namedPool x = false) :
    (q.finalProposal lists modes? P).notes x = [] := by
  have hnot : q.namedPool x ≠ true := Bool.eq_false_iff.mp hx
  obtain ⟨u, U, _, _, hU, hQ⟩ :=
    finalProposal_isFinal (modes? := modes?) ha.preconditions ha.agrees hP
  have hnamed : u.namedPool = q.namedPool := by
    rcases hU.request with rfl | ⟨m, hu⟩
    · rfl
    · rw [(of_splitRequest?_eq_some hu).1]
      rfl
  obtain ⟨j, hj⟩ := hQ.extendsNotes x
  have hfurther := hQ.mem_furtherNotes x
  rw [Proposal.furtherNotes_eq_of_append hj, hnamed] at hfurther
  rw [hj, hU.notes_eq, List.append_eq_nil_iff]
  exact ⟨List.eq_nil_iff_forall_not_mem.mpr fun n hn => hnot (hP.selection.mem_notes x n hn).1,
    List.eq_nil_iff_forall_not_mem.mpr fun n hn => hnot (hfurther n hn).1⟩

/-- For the inputs that one transaction can spend, the proposal has no note of a value pool that is
no value pool of the request.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`); the function returns the proposal
`Q`; and `x` is no value pool of the request (`SearchContext.requestPools`).

Conclusion: `Q` has no note in `x`. -/
theorem maxSpendableFinal_notes_eq_nil (ha : q.Assumptions lists v)
    (h : q.maxSpendableFinal lists modes? = .ok (.result Q)) {x : Pool}
    (hx : q.context.requestPools x = false) : Q.notes x = [] := by
  obtain ⟨P, hP, rfl⟩ := (ProposalOutcome.mapResultOk_eq_result_iff Q).mp h
  obtain ⟨_, hgreatest⟩ := greatestProposal_isGreatest ha ((maxSpendable_eq_result_iff P).mp hP).2
  exact finalProposal_notes_eq_nil ha hgreatest.toIsAnswer (namedPool_eq_false hx)

/-- For a request for everything, the proposal has no note of a value pool that is no value pool of
the request.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`); the function returns the proposal
`Q`; and `x` is no value pool of the request (`SearchContext.requestPools`).

Conclusion: `Q` has no note in `x`. -/
theorem everythingFinal_notes_eq_nil (ha : q.Assumptions lists v)
    (h : q.everythingFinal reports lists modes? = .ok (.result Q)) {x : Pool}
    (hx : q.context.requestPools x = false) : Q.notes x = [] := by
  obtain ⟨P, hP, rfl⟩ := (ProposalOutcome.mapResultOk_eq_result_iff Q).mp h
  obtain ⟨_, ⟨_, hanswer⟩, _⟩ := everything_isAnswer ha hP
  exact finalProposal_notes_eq_nil ha hanswer (namedPool_eq_false hx)

/-! ## The reports of storage -/

/-- With an ephemeral receiver named, no value pool is in the list of
`AllFundsRequest.notUsableNotes`, whatever storage reports. So no note of a value pool that is not
usable is a cause of the reason `inputsDoNotQualify`. -/
theorem notUsableNotes_of_ephemeral (h : 1 ≤ q.context.transparentSources.ephemeralReceivers)
    (reports : EverythingReports) : q.notUsableNotes reports = [] :=
  (notUsableNotes_eq_nil_iff q reports).mpr fun x hx =>
    absurd hx (Bool.eq_false_iff.mp (SearchContext.requestPools_of_ephemeral h x))

end AllFundsRequest

end InputSelection
