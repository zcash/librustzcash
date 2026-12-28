import InputSelection.SweepFacts
import InputSelection.FreeInputSound

/-!
# The proposal of a request

This module defines the function that returns the proposal of a request
(`SearchContext.proposeRequest`). Its outcome has the type of the outcome of the function for a
request with its report (`RequestOutcome`). For an error of the request, an error that ends the
search and a failure, the function returns what the function for a request with its report returns
(`SearchContext.runRequestReport`). For a result, the wallet finishes the proposal
(`SearchContext.finishProposal`):

* it chooses the change mode of the unswept proposal (`SearchContext.unsweptProposal`), over the
  lists with splits of the candidate of the result. When the choice returns no change mode or an
  error, the wallet keeps the change mode and the balance of the result, and adds the further inputs
  with no lists with splits for any candidate; for lists with splits, the choice always returns a
  change mode;
* it then adds further inputs (`SearchContext.addFurtherInputs`). The wallet sweeps exactly when it
  has a sweep plan, the managed value pool is the only source value pool of the result, and the
  policy of the change strategy is not `requireTransparentChange` (`SearchContext.sweepPlan?`).
  Otherwise it adds free inputs (`SearchContext.addFreeInputs`). A candidate of a sweep passes six
  tests (`SearchContext.sweepBalance?`): the range, the choice of the change mode, the change output
  of that change mode, the conditions of the plan on the layout, and the two conditions on the fee.
  The transaction of the candidate pays at most as much above its mode fee as the transaction of the
  unswept proposal, and at most the fee of the unswept proposal plus the total value of the notes of
  the sweep. When the wallet keeps no candidate of a sweep, the proposal is the unswept proposal,
  and the wallet then adds no free input.

The inputs of the function are the fixed context, the lists of the search, the function `splitsOf`
that returns the lists with splits for the further notes of a candidate, and the sweep plan. The
request to storage before the choice of the change mode is the one request with which the wallet
reads what the note-management policy needs, before it chooses the change mode of the unswept
proposal. The two failures of storage are two inputs. When storage gives no answer to the request to
storage before the choice of the change mode, `splitsOf` returns `none` for every list of further
notes, and the wallet has no sweep plan (`none`): the wallet adds free inputs. When storage gives no
answer to a query of a sweep, the sweep plan has no list (`lists := []`). When the wallet sweeps
with that plan, the proposal is the unswept proposal, with no free input.

The module holds these theorems:

* the choice between a sweep and free inputs (`SearchContext.sweepPlan?_eq_some_iff`,
  `SearchContext.sweepPlan?_eq_none_iff`, `SearchContext.sources_of_sweepPlan?_eq_some`), and the
  value of each step (`SearchContext.addFurtherInputs_of_some`,
  `SearchContext.addFurtherInputs_of_none`, `SearchContext.finishProposal_of_passes`,
  `SearchContext.finishProposal_of_not_passes`);
* with the policy `requireTransparentChange`, no sweep
  (`SearchContext.sweepPlan?_of_requiresTransparentChange`), and the same proposal of a request for
  every sweep plan as for none (`SearchContext.proposeRequest_of_requiresTransparentChange`);
* the outcome of the function for each outcome of the function for a request with its report
  (`SearchContext.proposeRequest_eq_error_iff`, `SearchContext.proposeRequest_eq_result_iff`,
  `SearchContext.proposeRequest_eq_failure_iff`, `SearchContext.proposeRequest_eq_searchError_iff`);
* for a result, the function returns a result, for every sweep plan and every lists with splits
  (`SearchContext.runRequest_proposeRequest`); without a sweep, the proposal is the proposal with
  free inputs, and with a sweep, the proposal of the sweep
  (`SearchContext.runRequest_finishProposal_of_none`,
  `SearchContext.runRequest_finishProposal_of_some`); each is sound
  (`SearchContext.runRequest_finishProposal_sound_of_none`,
  `SearchContext.runRequest_finishProposal_sound_of_some`); when the choice for the result returns
  no change mode or an error, the proposal is the one without lists with splits, and it is sound
  too, with no hypothesis on the lists with splits
  (`SearchContext.runRequest_finishProposal_fallback_sound_of_none`,
  `SearchContext.runRequest_finishProposal_fallback_sound_of_some`);
* for the reason "change would be dust", when the candidate of the record is sufficient with the
  dust action `allowDustChange` and its change mode is a lower-bound mode for an attempt with two or
  more source value pools, the request with that dust action has a result, when the fee rule returns
  no error (`SearchContext.DustReportFacts.proposeRequest_result`).

The module `ProposalTests` holds the theorem that every proposal of a request passes the tests of a
candidate with further inputs. No definition or theorem of this module names a particular value
pool.
-/

namespace InputSelection

/-! ## The choice between a sweep and free inputs -/

namespace SearchContext

/-- The sweep plan with which the wallet sweeps. The argument `sc` is the fixed context, `a` is the
attempt of the result, and `sweep?` is the sweep plan of the policy, or `none` without one. The
result is `sweep?` when two conditions hold, and `none` otherwise: the managed value pool of the
plan is the only source value pool of `a`, and `sc.requiresTransparentChange = false`. With the
policy `requireTransparentChange` of a change strategy, the change of a sweep is transparent. A
sweep could then move value from the managed value pool to the transparent change output. -/
def sweepPlan? (sc : SearchContext) (a : Attempt) (sweep? : Option SweepPlan) : Option SweepPlan :=
  sweep?.filter fun plan =>
    !sc.requiresTransparentChange && decide (a.sources = PoolSet.single plan.pool)

/-- The wallet sweeps with `plan` exactly when `sweep?` is `plan`,
`sc.requiresTransparentChange = false`, and the managed value pool of `plan` is the only source
value pool of `a`. -/
theorem sweepPlan?_eq_some_iff (sc : SearchContext) (a : Attempt) (sweep? : Option SweepPlan)
    (plan : SweepPlan) :
    sc.sweepPlan? a sweep? = some plan ↔
      sweep? = some plan ∧ sc.requiresTransparentChange = false ∧
        a.sources = PoolSet.single plan.pool := by
  rw [sweepPlan?, Option.filter_eq_some_iff, Bool.and_eq_true, Bool.not_eq_true',
    decide_eq_true_iff]

/-- When the wallet sweeps with `plan`, the managed value pool of `plan` is a source value pool of
`a`. -/
theorem sources_of_sweepPlan?_eq_some {sc : SearchContext} {a : Attempt}
    {sweep? : Option SweepPlan} {plan : SweepPlan} (h : sc.sweepPlan? a sweep? = some plan) :
    a.sources plan.pool = true := by
  obtain ⟨_, _, hsrc⟩ := (sweepPlan?_eq_some_iff sc a sweep? plan).mp h
  rw [hsrc]
  exact PoolSet.single_self plan.pool

/-- The wallet does not sweep exactly when, for every sweep plan `plan` that `sweep?` holds,
`sc.requiresTransparentChange = true` or the managed value pool of `plan` is not the only source
value pool of `a`. -/
theorem sweepPlan?_eq_none_iff (sc : SearchContext) (a : Attempt) (sweep? : Option SweepPlan) :
    sc.sweepPlan? a sweep? = none ↔
      ∀ plan, sweep? = some plan →
        sc.requiresTransparentChange = true ∨ a.sources ≠ PoolSet.single plan.pool := by
  rw [sweepPlan?, Option.filter_eq_none_iff]
  refine forall_congr' fun plan => imp_congr Iff.rfl ?_
  cases sc.requiresTransparentChange <;> simp

/-- With `sc.requiresTransparentChange = true`, the wallet does not sweep, for every attempt and
every sweep plan. -/
theorem sweepPlan?_of_requiresTransparentChange {sc : SearchContext}
    (h : sc.requiresTransparentChange = true) (a : Attempt) (sweep? : Option SweepPlan) :
    sc.sweepPlan? a sweep? = none :=
  (sweepPlan?_eq_none_iff sc a sweep?).mpr fun _ _ => .inl h

/-! ## The proposal of a result -/

/-- The proposal with further inputs. The argument `sc` is the fixed context, `lists` is the note
lists of the search, `splitsOf` is the function that returns the optional lists with splits for the
further notes of a candidate, `sweep?` is the sweep plan of the policy, `a` and `notes` are the
attempt and the notes of the result, and `mu` and `bu` are the change mode and the balance of the
unswept proposal. When the wallet sweeps with a plan `plan` (`SearchContext.sweepPlan?`), the result
is the proposal of the sweep `sc.sweep splitsOf a notes mu bu plan`. Otherwise the result is the
proposal with free inputs `sc.addFreeInputs lists (splitsOf []) a notes mu bu`. -/
def addFurtherInputs (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) (a : Attempt) (notes : Pool → List Note) (mu : ChangeMode)
    (bu : TransactionBalance) : Proposal :=
  match sc.sweepPlan? a sweep? with
  | some plan => sc.sweep splitsOf a notes mu bu plan
  | none => sc.addFreeInputs lists (splitsOf []) a notes mu bu

/-- The proposal of a result. The arguments `sc`, `lists`, `splitsOf` and `sweep?` are those of
`SearchContext.addFurtherInputs`, and `a`, `notes`, `m` and `b` are the attempt, the notes, the
change mode and the balance of the result. When the unswept proposal for the list
`(splitsOf []).map fun f => f a.kind a.sourceSummary` is `.passes mu bu`, the result is
`sc.addFurtherInputs lists splitsOf sweep? a notes mu bu`. With a list with splits for the list of
the change strategy for `a` (`SearchContext.SplitsFor`), the choice returns a change mode
(`SearchContext.runRequest_unsweptProposal_passes`). Over a list of change modes that is not a list
with splits, the choice for the candidate of the result can return no change mode, or an error. The
wallet then takes the change mode and the balance of the result as the unswept proposal, and uses no
lists with splits for the rest of the request: the result is
`sc.addFurtherInputs lists (fun _ => none) sweep? a notes m b`. The wallet returns no error: the
proposal is sound (`SearchContext.runRequest_finishProposal_fallback_sound_of_none`,
`SearchContext.runRequest_finishProposal_fallback_sound_of_some`). -/
def finishProposal (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) (a : Attempt) (notes : Pool → List Note) (m : ChangeMode)
    (b : TransactionBalance) : Proposal :=
  match sc.unsweptProposal a notes m b ((splitsOf []).map fun f => f a.kind a.sourceSummary) with
  | .passes mu bu => sc.addFurtherInputs lists splitsOf sweep? a notes mu bu
  | .noChangeMode => sc.addFurtherInputs lists (fun _ => none) sweep? a notes m b
  | .error _ => sc.addFurtherInputs lists (fun _ => none) sweep? a notes m b

/-- The finished proposal of a result, as a function of the proposal of the result. The arguments
`sc`, `lists`, `splitsOf` and `sweep?` are those of `SearchContext.addFurtherInputs`, and `P` is the
proposal of the result: its attempt, its notes, its change mode and its balance. The value is
`sc.finishProposal lists splitsOf sweep? P.attempt P.notes P.changeMode P.balance`. -/
def finishResult (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) (P : Proposal) : Proposal :=
  sc.finishProposal lists splitsOf sweep? P.attempt P.notes P.changeMode P.balance

/-- The outcome of a request with its finished proposal. The arguments `sc`, `lists`, `splitsOf`
and `sweep?` are those of `SearchContext.addFurtherInputs`. The last argument is an outcome of the
function for a request with its report. For `.result P`, where `P` is the result of the search, the
value is `.result` of the finished proposal
`sc.finishProposal lists splitsOf sweep? P.attempt P.notes P.changeMode P.balance`. A failure and an
error stay as they are. -/
def finishOutcome (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) : RequestOutcome → RequestOutcome :=
  ProposalOutcome.mapResult (sc.finishResult lists splitsOf sweep?)

/-- The proposal of a request. The arguments are those of `SearchContext.addFurtherInputs`. The
result is the error of the request when `sc.runRequestReport lists` returns one, and
`.ok (sc.finishOutcome lists splitsOf sweep? o)` when it returns the outcome `o`. -/
def proposeRequest (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) : Except RequestError RequestOutcome :=
  ProposalOutcome.mapResultOk (sc.finishResult lists splitsOf sweep?) (sc.runRequestReport lists)

variable {sc : SearchContext} {lists : SearchLists} {v v' : WalletView}
  {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
  {sweep? : Option SweepPlan} {a : Attempt} {notes : Pool → List Note} {m mu : ChangeMode}
  {b bu : TransactionBalance}

/-! ### The value of each step -/

/-- With a sweep plan with which the wallet sweeps, the proposal with further inputs is the proposal
of the sweep. -/
theorem addFurtherInputs_of_some {plan : SweepPlan} (h : sc.sweepPlan? a sweep? = some plan) :
    sc.addFurtherInputs lists splitsOf sweep? a notes mu bu =
      sc.sweep splitsOf a notes mu bu plan := by
  rw [addFurtherInputs, h]

/-- Without a sweep plan with which the wallet sweeps, the proposal with further inputs is the
proposal with free inputs. -/
theorem addFurtherInputs_of_none (h : sc.sweepPlan? a sweep? = none) :
    sc.addFurtherInputs lists splitsOf sweep? a notes mu bu =
      sc.addFreeInputs lists (splitsOf []) a notes mu bu := by
  rw [addFurtherInputs, h]

/-- When the unswept proposal is `.passes mu bu`, the proposal of the result is the proposal with
further inputs for `mu` and `bu`. -/
theorem finishProposal_of_passes
    (h : sc.unsweptProposal a notes m b ((splitsOf []).map fun f => f a.kind a.sourceSummary) =
      .passes mu bu) :
    sc.finishProposal lists splitsOf sweep? a notes m b =
      sc.addFurtherInputs lists splitsOf sweep? a notes mu bu := by
  rw [finishProposal, h]

/-- When the unswept proposal is no change mode or an error, the wallet finishes the proposal as it
does without lists with splits: the proposal of the result is the proposal with further inputs for
the change mode and the balance of the result, with no lists with splits for any candidate. -/
theorem finishProposal_of_not_passes
    (h : ∀ mu bu, sc.unsweptProposal a notes m b
      ((splitsOf []).map fun f => f a.kind a.sourceSummary) ≠
      .passes mu bu) :
    sc.finishProposal lists splitsOf sweep? a notes m b =
      sc.addFurtherInputs lists (fun _ => none) sweep? a notes m b := by
  cases hu : sc.unsweptProposal a notes m b
    ((splitsOf []).map fun f => f a.kind a.sourceSummary) with
  | passes mu bu => exact absurd hu (h mu bu)
  | noChangeMode => rw [finishProposal, hu]
  | error e => rw [finishProposal, hu]

/-- With `sc.requiresTransparentChange = true`, the proposal of a request does not depend on the
sweep plan. The function returns the same value for every `sweep?` as for `none`. -/
theorem proposeRequest_of_requiresTransparentChange (h : sc.requiresTransparentChange = true)
    (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) :
    sc.proposeRequest lists splitsOf sweep? = sc.proposeRequest lists splitsOf none := by
  have hfurther : ∀ splitsOf a notes mu bu,
      sc.addFurtherInputs lists splitsOf sweep? a notes mu bu =
        sc.addFurtherInputs lists splitsOf none a notes mu bu := fun splitsOf a notes mu bu => by
    rw [addFurtherInputs_of_none (sweepPlan?_of_requiresTransparentChange h a sweep?),
      addFurtherInputs_of_none (sweepPlan?_of_requiresTransparentChange h a none)]
  have hfinish : sc.finishResult lists splitsOf sweep? = sc.finishResult lists splitsOf none := by
    funext P
    simp only [finishResult, finishProposal, hfurther]
  rw [proposeRequest, proposeRequest, hfinish]

/-! ### The outcome of the function -/

/-- The errors of a request. The function returns the error `err` exactly when the function for a
request with its report returns `err`. -/
theorem proposeRequest_eq_error_iff (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) (err : RequestError) :
    sc.proposeRequest lists splitsOf sweep? = .error err ↔
      sc.runRequestReport lists = .error err :=
  ProposalOutcome.mapResultOk_eq_error_iff err

/-- A result. The function returns the result `.result P` exactly when the function for a request
with its report returns a result `.result R` with
`sc.finishProposal lists splitsOf sweep? R.attempt R.notes R.changeMode R.balance = P`. -/
theorem proposeRequest_eq_result_iff (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) (P : Proposal) :
    sc.proposeRequest lists splitsOf sweep? = .ok (.result P) ↔
      ∃ R, sc.runRequestReport lists = .ok (.result R) ∧
        sc.finishProposal lists splitsOf sweep? R.attempt R.notes R.changeMode R.balance = P :=
  ProposalOutcome.mapResultOk_eq_result_iff P

/-- A failure. The function returns the failure with the reason `r` exactly when the function for a
request with its report returns it. -/
theorem proposeRequest_eq_failure_iff (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) (r : Option FailureReason) :
    sc.proposeRequest lists splitsOf sweep? = .ok (.failure r) ↔
      sc.runRequestReport lists = .ok (.failure r) :=
  ProposalOutcome.mapResultOk_eq_failure_iff r

/-- An error that ends the search. The function returns `.ok (.error e)` exactly when the function
for a request with its report returns it. -/
theorem proposeRequest_eq_searchError_iff (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) (e : SearchError) :
    sc.proposeRequest lists splitsOf sweep? = .ok (.error e) ↔
      sc.runRequestReport lists = .ok (.error e) :=
  ProposalOutcome.mapResultOk_eq_searchError_iff e

/-! ### The proposal of a result -/

/-- A result for every result. If the function for a request returns the value `r` of a search, and
the outcome of `r` is `.result a notes m b`, then the function returns the result
`sc.finishProposal lists splitsOf sweep? a notes m b`, for every `splitsOf` and every `sweep?`:
never an error and never a failure. -/
theorem runRequest_proposeRequest {r : SearchRun} (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b) (splitsOf : List Note →
      Option (AttemptKind → SourceSummary → List ChangeMode)) (sweep? : Option SweepPlan) :
    sc.proposeRequest lists splitsOf sweep? =
      .ok (.result (sc.finishProposal lists splitsOf sweep? a notes m b)) := by
  rw [proposeRequest, (runRequestReport_eq_result_iff ..).mpr ⟨r, h, hr⟩]
  rfl

/-- Without a sweep, the proposal with free inputs. If the function for a request returns a result,
`splitsOf []` holds lists with splits, and the wallet does not sweep (`SearchContext.sweepPlan?`),
then the unswept proposal is `.passes mu bu`, and the proposal of the result is the proposal with
free inputs `sc.addFreeInputs lists (splitsOf []) a notes mu bu`. -/
theorem runRequest_finishProposal_of_none {r : SearchRun} (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b) (hsplits : sc.SplitsFor (splitsOf []))
    (hplan : sc.sweepPlan? a sweep? = none) :
    ∃ mu bu,
      sc.unsweptProposal a notes m b ((splitsOf []).map fun f => f a.kind a.sourceSummary) =
        .passes mu bu ∧
      sc.finishProposal lists splitsOf sweep? a notes m b =
        sc.addFreeInputs lists (splitsOf []) a notes mu bu := by
  obtain ⟨mu, bu, hp, _⟩ :=
    runRequest_unsweptProposal_passes h hr
      (listWithSplits_of_mem_map hsplits a.kind a.sourceSummary)
  exact ⟨mu, bu, hp, by rw [finishProposal_of_passes hp, addFurtherInputs_of_none hplan]⟩

/-- With a sweep, the proposal of the sweep. If the function for a request returns a result,
`splitsOf []` holds lists with splits, and the wallet sweeps with `plan`
(`SearchContext.sweepPlan?`), then the unswept proposal is `.passes mu bu`, and the proposal of the
result is the proposal of the sweep `sc.sweep splitsOf a notes mu bu plan`. -/
theorem runRequest_finishProposal_of_some {r : SearchRun} {plan : SweepPlan}
    (h : sc.runRequest lists = .ok r) (hr : r.outcome = .result a notes m b)
    (hsplits : sc.SplitsFor (splitsOf [])) (hplan : sc.sweepPlan? a sweep? = some plan) :
    ∃ mu bu,
      sc.unsweptProposal a notes m b ((splitsOf []).map fun f => f a.kind a.sourceSummary) =
        .passes mu bu ∧
      sc.finishProposal lists splitsOf sweep? a notes m b =
        sc.sweep splitsOf a notes mu bu plan := by
  obtain ⟨mu, bu, hp, _⟩ :=
    runRequest_unsweptProposal_passes h hr
      (listWithSplits_of_mem_map hsplits a.kind a.sourceSummary)
  exact ⟨mu, bu, hp, by rw [finishProposal_of_passes hp, addFurtherInputs_of_some hplan]⟩

/-- Soundness without a sweep.

Hypotheses: the fixed context has the guarantees; the lists agree with the view `v`; the function
for a request returns the value `r` of a search; the outcome of `r` is `.result a notes m b`; the
unswept proposal is `.passes mu bu`; and the wallet does not sweep (`SearchContext.sweepPlan?`).

Conclusion: the proposal of the result is a sound proposal with free inputs
(`SearchContext.FreeInputsSound`) for the lists with splits `splitsOf []`, the change mode `mu` and
the balance `bu`. The theorem has no hypothesis on a sweep plan. -/
theorem runRequest_finishProposal_sound_of_none {r : SearchRun} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hp : sc.unsweptProposal a notes m b ((splitsOf []).map fun f => f a.kind a.sourceSummary) =
      .passes mu bu)
    (hplan : sc.sweepPlan? a sweep? = none) :
    sc.FreeInputsSound v lists (splitsOf []) a notes mu bu
      (sc.finishProposal lists splitsOf sweep? a notes m b) := by
  rw [finishProposal_of_passes hp, addFurtherInputs_of_none hplan]
  exact runRequest_addFreeInputs_sound hg hagree h hr hp

/-- Soundness with a sweep.

Hypotheses: the lists agree with the view `v`; the function for a request returns the value `r` of a
search; the outcome of `r` is `.result a notes m b`; the unswept proposal is `.passes mu bu`; the
wallet sweeps with `plan` (`SearchContext.sweepPlan?`); and the lists of `plan` satisfy
`SweepPlan.ListsValid` for a view `v'`.

Conclusion: write `P` for the proposal of the sweep `sc.sweep splitsOf a notes mu bu plan` and `e`
for its further notes in the managed value pool. The proposal of the result is `P`, and `P` is a
sound proposal with further inputs (`SearchContext.FurtherInputsSound`), with the lists with splits
`splitsOf []` of the unswept proposal and `splitsOf e` of the tests of `P`, and with the further
notes `e` in the managed value pool and no further note in any other value pool. -/
theorem runRequest_finishProposal_sound_of_some {r : SearchRun} {plan : SweepPlan}
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hp : sc.unsweptProposal a notes m b ((splitsOf []).map fun f => f a.kind a.sourceSummary) =
      .passes mu bu)
    (hplan : sc.sweepPlan? a sweep? = some plan) (hvalid : plan.ListsValid v' a notes) :
    sc.finishProposal lists splitsOf sweep? a notes m b = sc.sweep splitsOf a notes mu bu plan ∧
      sc.FurtherInputsSound v lists (splitsOf [])
        (splitsOf ((sc.sweep splitsOf a notes mu bu plan).furtherNotes notes plan.pool)) a notes
        mu bu (Fun.update (fun _ => [])
          plan.pool ((sc.sweep splitsOf a notes mu bu plan).furtherNotes notes plan.pool))
        (sc.sweep splitsOf a notes mu bu plan) := by
  obtain ⟨_, _, ha, hs, _⟩ := runRequest_unsweptProposal_sound hagree h hr hp
  rw [getD_map_eq_modesFor] at hs
  have hx := sources_of_sweepPlan?_eq_some hplan
  exact ⟨by rw [finishProposal_of_passes hp, addFurtherInputs_of_some hplan],
    sweep_sound hs ha hx hvalid⟩

/-- Soundness without lists with splits for the result and without a sweep.

Hypotheses: the fixed context has the guarantees; the lists agree with the view `v`; the function
for a request returns the value `r` of a search; the outcome of `r` is `.result a notes m b`; the
choice for the candidate of the result over the list of `splitsOf []` returns no change mode or an
error; and the wallet does not sweep (`SearchContext.sweepPlan?`).

Conclusion: the proposal of the result is a sound proposal with free inputs
(`SearchContext.FreeInputsSound`) with no lists with splits, the change mode `m` and the balance
`b`. Here `m` and `b` are the change mode and the balance from which the wallet starts; the
finished proposal can have another balance. The theorem has no hypothesis on the lists with splits
and none on a sweep plan. -/
theorem runRequest_finishProposal_fallback_sound_of_none {r : SearchRun} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hnp : ∀ mu bu, sc.unsweptProposal a notes m b
      ((splitsOf []).map fun f => f a.kind a.sourceSummary) ≠
      .passes mu bu) (hplan : sc.sweepPlan? a sweep? = none) :
    sc.FreeInputsSound v lists none a notes m b
      (sc.finishProposal lists splitsOf sweep? a notes m b) := by
  rw [finishProposal_of_not_passes hnp, addFurtherInputs_of_none hplan]
  exact runRequest_addFreeInputs_sound (splits? := none) hg hagree h hr rfl

/-- Soundness without lists with splits for the result and with a sweep.

Hypotheses: the lists agree with the view `v`; the function for a request returns the value `r` of a
search; the outcome of `r` is `.result a notes m b`; the choice for the candidate of the result over
the list of `splitsOf []` returns no change mode or an error; the wallet sweeps with `plan`
(`SearchContext.sweepPlan?`); and the lists of `plan` satisfy `SweepPlan.ListsValid` for a view
`v'`.

Conclusion: write `P` for the proposal of the sweep with no lists with splits
`sc.sweep (fun _ => none) a notes m b plan`, and `e` for its further notes in the managed value
pool. The proposal of the result is `P`, and `P` is a sound proposal with further inputs
(`SearchContext.FurtherInputsSound`) with no lists with splits, with the further notes `e` in the
managed value pool and no further note in any other value pool. Here `m` and `b` are the change mode
and the balance from which the wallet starts; the finished proposal can have another change mode and
another balance. The theorem has no hypothesis on the lists with splits. -/
theorem runRequest_finishProposal_fallback_sound_of_some {r : SearchRun} {plan : SweepPlan}
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hnp : ∀ mu bu, sc.unsweptProposal a notes m b
      ((splitsOf []).map fun f => f a.kind a.sourceSummary) ≠
      .passes mu bu) (hplan : sc.sweepPlan? a sweep? = some plan)
        (hvalid : plan.ListsValid v' a notes) :
    sc.finishProposal lists splitsOf sweep? a notes m b =
        sc.sweep (fun _ => none) a notes m b plan ∧
      sc.FurtherInputsSound v lists none none a notes m b
        (Fun.update (fun _ => [])
          plan.pool ((sc.sweep (fun _ => none) a notes m b plan).furtherNotes notes plan.pool))
        (sc.sweep (fun _ => none) a notes m b plan) := by
  obtain ⟨_, _, ha, hs, _⟩ := runRequest_result_sound hagree h hr
  have hx := sources_of_sweepPlan?_eq_some hplan
  exact ⟨by rw [finishProposal_of_not_passes hnp, addFurtherInputs_of_some hplan],
    sweep_sound (splitsOf := fun _ => none) hs ha hx hvalid⟩

/-! ### The reason "change would be dust" -/

/-- The proposal for the reason "change would be dust". Under the hypotheses of
`SearchContext.DustReportFacts.unsweptProposal_passes`, the function for the fixed context
`sc.withDustAction .allowDustChange` returns a result, for every `splitsOf` and every `sweep?`. -/
theorem DustReportFacts.proposeRequest_result {run : SearchRun} {rec : AttemptRecord}
    {surplus : Zatoshis} {threshold : Option Zatoshis}
    (hfacts : sc.DustReportFacts lists v run rec surplus threshold)
    (hsuff : Sufficient ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
      rec.record.candidate rec.record.changeMode)
    (hlb : 2 ≤ rec.attempt.sources.card →
      sc.LowerBoundModeFor rec.attempt rec.record.changeMode)
    (hnofee : ∀ a' ∈ (sc.withDustAction .allowDustChange).searched lists,
      ¬ (sc.withDustAction .allowDustChange).FeeErrorCall lists a')
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) :
    ∃ P, (sc.withDustAction .allowDustChange).proposeRequest lists splitsOf sweep? =
      .ok (.result P) := by
  obtain ⟨r, a, notes, m, b, hrun, hr, _⟩ := hfacts.unsweptProposal_passes hsuff hlb hnofee
  exact ⟨_, runRequest_proposeRequest hrun hr splitsOf sweep?⟩

end SearchContext

end InputSelection
