import InputSelection.ReasonChoice
import InputSelection.Request
import InputSelection.Proposal

/-!
# The report of a search without a result, and the function for a request with its report

This module defines the report that the wallet makes when the search over the attempts of a request
has no result (`SearchContext.failureReport`), and the function for a request with that report
(`SearchContext.runRequestReport`, with its outcome `RequestOutcome`).

When the search has a record of the kind `RecordKind.withChange`, the wallet reports the reason
"change would be dust" with the surplus of the record and the change threshold of the change mode of
the record (`SearchContext.dustReason`), and makes no all-notes call. Otherwise, when the search has
a record of the kind `RecordKind.withoutChange`, the wallet reports the reason "the surplus has no
destination" with the surplus of that record, and makes no all-notes call. Without a record, the
wallet makes the all-notes calls (`SearchContext.allNotesCalls`): an error of a call ends the
reporting with that error, and otherwise the wallet chooses the reason from the entries
(`SearchContext.chooseReason`).

For an error of the request, a result of the search and an error that ends the search, the value of
the function for a request with its report is that error or result, unchanged. For a search without
a result, its outcome is the report of the search with the records of the search: a failure with its
reason, a failure with no reason, or the error of an all-notes call. The wallet reads the records
only when the search has no result.

The module holds these theorems:

* the report with a record of the kind `RecordKind.withChange` is the reason "change would be dust",
  whatever the record of the other kind is, and whatever the all-notes calls would return
  (`SearchContext.failureReport_of_withChange_eq_some`); the report with a record of the kind
  `RecordKind.withoutChange` alone is the reason "the surplus has no destination"
  (`SearchContext.failureReport_of_withoutChange_eq_some`); and the report without a record is the
  error of the calls or the choice from their entries (`SearchContext.failureReport_empty`,
  `SearchContext.failureReport_eq_error_iff`, `SearchContext.failureReport_empty_eq_ok_iff`), with
  the cases in `SearchContext.failureReport_cases`;
* the function for a request returns an error of the request, a result, an error that ends the
  search, and a failure, each exactly in its case (`SearchContext.runRequestReport_eq_error_iff`,
  `SearchContext.runRequestReport_eq_result_iff`,
  `SearchContext.runRequestReport_eq_searchError_iff`,
  `SearchContext.runRequestReport_eq_failure_iff`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The report -/

namespace SearchContext

/-- The reason "change would be dust" for a record of the kind `RecordKind.withChange` of the
search. The argument `sc` is the fixed context, and `rec` is the record with its attempt. The result
holds the surplus of the record, and the change threshold of the change mode of the record as an
amount, for the dust output policy of the rule context of the attempt of the record: `none` when
that change threshold exceeds `MAX_MONEY`. -/
def dustReason (sc : SearchContext) (rec : AttemptRecord) : FailureReason :=
  .changeWouldBeDust rec.record.surplus
    (rec.record.changeMode.changeThreshold? (sc.attemptContext rec.attempt).settings.dustPolicy)

/-- The report of a search without a result. The argument `sc` is the fixed context, `lists` is the
note lists of the search, and `records` holds the records of the search. With the record `rec` of
the kind `RecordKind.withChange`, the result is `.ok (some (sc.dustReason rec))`. Without a record
of that kind, and with the record `rec` of the kind `RecordKind.withoutChange`, the result is the
reason "the surplus has no destination" with the surplus of `rec`. In both cases the wallet makes no
all-notes call. Without a record, the result is the error of the all-notes calls when a call ends
the search, and otherwise `.ok` of the choice of the reason from their entries, which is `none` when
no reason applies. -/
def failureReport (sc : SearchContext) (lists : SearchLists) (records : Records AttemptRecord) :
    Except SearchError (Option FailureReason) :=
  match records.withChange with
  | some rec => .ok (some (sc.dustReason rec))
  | none =>
    match records.withoutChange with
    | some rec => .ok (some (.surplusHasNoDestination rec.record.surplus))
    | none => (sc.allNotesCalls lists).map (sc.chooseReason lists)

variable {sc : SearchContext} {lists : SearchLists}

/-- The report with the record `rec` of the kind `withChange` is the reason "change would be dust"
with the values of `rec`, whatever the record of the other kind is, and whatever the all-notes calls
would return. -/
theorem failureReport_of_withChange_eq_some {records : Records AttemptRecord} {rec : AttemptRecord}
    (h : records.withChange = some rec) :
    sc.failureReport lists records = .ok (some (sc.dustReason rec)) := by
  rw [failureReport, h]

/-- The report without a record of the kind `withChange`, and with the record `rec` of the kind
`withoutChange`, is the reason "the surplus has no destination" with the surplus of `rec`, whatever
the all-notes calls would return. -/
theorem failureReport_of_withoutChange_eq_some {records : Records AttemptRecord}
    {rec : AttemptRecord} (h : records.withChange = none) (h' : records.withoutChange = some rec) :
    sc.failureReport lists records =
      .ok (some (.surplusHasNoDestination rec.record.surplus)) := by
  rw [failureReport, h]
  dsimp only
  rw [h']

/-- The report without a record is the choice of the reason from the all-notes calls:
`(sc.allNotesCalls lists).map (sc.chooseReason lists)`. -/
theorem failureReport_empty (sc : SearchContext) (lists : SearchLists) :
    sc.failureReport lists .empty = (sc.allNotesCalls lists).map (sc.chooseReason lists) :=
  rfl

/-- The three cases of the report. One of these facts holds for the records `records`:

* some record `rec` is the record of the kind `withChange`, and the report is the reason "change
  would be dust" with the values of `rec`;
* there is no record of the kind `withChange`, some record `rec` is the record of the kind
  `withoutChange`, and the report is the reason "the surplus has no destination" with the surplus of
  `rec`;
* there is no record. -/
theorem failureReport_cases (sc : SearchContext) (lists : SearchLists)
    (records : Records AttemptRecord) :
    (∃ rec, records.withChange = some rec ∧
        sc.failureReport lists records = .ok (some (sc.dustReason rec))) ∨
      (records.withChange = none ∧ ∃ rec, records.withoutChange = some rec ∧
        sc.failureReport lists records =
          .ok (some (.surplusHasNoDestination rec.record.surplus))) ∨
      records = .empty := by
  cases h : records.withChange with
  | some rec => exact Or.inl ⟨rec, rfl, failureReport_of_withChange_eq_some h⟩
  | none =>
    cases h' : records.withoutChange with
    | some rec =>
      exact Or.inr (Or.inl ⟨rfl, rec, rfl, failureReport_of_withoutChange_eq_some h h'⟩)
    | none => exact Or.inr (Or.inr (Records.eq_empty_of_none h h'))

/-- The report is the error `e` exactly when there is no record and the all-notes calls end with
`e`. -/
theorem failureReport_eq_error_iff (sc : SearchContext) (lists : SearchLists)
    (records : Records AttemptRecord) (e : SearchError) :
    sc.failureReport lists records = .error e ↔
      records = .empty ∧ sc.allNotesCalls lists = .error e := by
  constructor
  · intro h
    rcases failureReport_cases sc lists records with ⟨_, _, hr⟩ | ⟨_, _, _, hr⟩ | hrec
    · rw [hr] at h
      nomatch h
    · rw [hr] at h
      nomatch h
    · rw [hrec, failureReport_empty] at h
      refine ⟨hrec, ?_⟩
      cases hc : sc.allNotesCalls lists with
      | error e' =>
        rw [hc] at h
        exact congrArg _ (Except.error.inj h)
      | ok entries =>
        rw [hc] at h
        nomatch h
  · intro ⟨hrec, hc⟩
    rw [hrec, failureReport_empty, hc]
    rfl

/-- The report without a record is `.ok r` exactly when the all-notes calls return the entries
`entries` and the choice of the reason from them is `r`. -/
theorem failureReport_empty_eq_ok_iff (sc : SearchContext) (lists : SearchLists)
    (r : Option FailureReason) :
    sc.failureReport lists .empty = .ok r ↔
      ∃ entries, sc.allNotesCalls lists = .ok entries ∧ sc.chooseReason lists entries = r := by
  rw [failureReport_empty]
  cases sc.allNotesCalls lists with
  | error e => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  | ok entries =>
    constructor
    · intro h
      exact ⟨entries, rfl, Except.ok.inj h⟩
    · intro ⟨entries', h, hr⟩
      rw [← Except.ok.inj h] at hr
      rw [← hr]
      rfl

end SearchContext

/-! ## The function for a request with its report -/

/-- The outcome of the function for a request with its report, and of the proposal of a request,
when the request has no error. -/
inductive RequestOutcome where
  /-- A result, as a proposal. For the function for a request with its report, `proposal` is the
  result of the search: the candidate of its notes passes the evaluation in its change mode, with
  its balance. For the proposal of a request (`SearchContext.proposeRequest`), `proposal` is the
  finished proposal, after the choice of the change mode and with any further notes. -/
  | result (proposal : Proposal)
  /-- The search has no result, and the report holds the reason `reason`, or no reason when
  `reason` is `none`. -/
  | failure (reason : Option FailureReason)
  /-- A call of the balance function or a step of a binary search ends the search, or an all-notes
  call ends the reporting, with the error `err`. -/
  | error (err : SearchError)

/-- Equality of outcomes is decidable. Two results are equal exactly when their proposals are
equal; two failures exactly when their reasons are equal; two errors exactly when their errors are
equal. For the proposals, the instance is that of `Proposal`, and `decide` can evaluate it. -/
instance : DecidableEq RequestOutcome
  | .result P, .result P' => decidable_of_iff (P = P') (by rw [RequestOutcome.result.injEq])
  | .failure r, .failure r' => decidable_of_iff (r = r') (by rw [RequestOutcome.failure.injEq])
  | .error e, .error e' => decidable_of_iff (e = e') (by rw [RequestOutcome.error.injEq])
  | .result _, .failure _ => isFalse fun h => nomatch h
  | .result _, .error _ => isFalse fun h => nomatch h
  | .failure _, .result _ => isFalse fun h => nomatch h
  | .failure _, .error _ => isFalse fun h => nomatch h
  | .error _, .result _ => isFalse fun h => nomatch h
  | .error _, .failure _ => isFalse fun h => nomatch h

namespace SearchContext

/-- The outcome of a request for a value of the search over the attempts. The argument `sc` is the
fixed context, `lists` is the note lists of the search, and `run` is the value of the search. The
result is `.result` of the proposal with the attempt `a`, the notes `notes`, the change mode `m` and
the balance `b` for the outcome `.result a notes m b`, and `.error e` for the outcome `.error e`: a
result or an error takes precedence over the records. For the outcome `.noResult`, the result is the
report `sc.failureReport lists run.records`: `.failure r` for `.ok r`, and `.error e` for
`.error e`. -/
def reportOutcome (sc : SearchContext) (lists : SearchLists) (run : SearchRun) : RequestOutcome :=
  match run.outcome with
  | .result a notes m b =>
    .result { attempt := a, notes := notes, changeMode := m, balance := b }
  | .error e => .error e
  | .noResult =>
    match sc.failureReport lists run.records with
    | .ok r => .failure r
    | .error e => .error e

/-- The function for a request with its report. The argument `sc` is the fixed context, and `lists`
is the note lists of the search. The result is the error of the request when
`sc.runRequest lists` returns one, and `.ok (sc.reportOutcome lists run)` when it returns the value
`run` of the search over the attempts. -/
def runRequestReport (sc : SearchContext) (lists : SearchLists) :
    Except RequestError RequestOutcome :=
  (sc.runRequest lists).map (sc.reportOutcome lists)

variable {sc : SearchContext} {lists : SearchLists}

/-- The outcome for a value of the search with a result is that result, as a proposal. -/
theorem reportOutcome_of_result (sc : SearchContext) (lists : SearchLists) {run : SearchRun}
    {a : Attempt} {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : run.outcome = .result a notes m b) :
    sc.reportOutcome lists run =
      .result { attempt := a, notes := notes, changeMode := m, balance := b } := by
  rw [reportOutcome, h]

/-- The outcome for a value of the search that ends with an error is that error. -/
theorem reportOutcome_of_error (sc : SearchContext) (lists : SearchLists) {run : SearchRun}
    {e : SearchError} (h : run.outcome = .error e) :
    sc.reportOutcome lists run = .error e := by
  rw [reportOutcome, h]

/-- The outcome for a value of the search without a result is the report with the records of the
search: `.failure r` for the report `.ok r`. -/
theorem reportOutcome_of_noResult_of_ok {run : SearchRun} {r : Option FailureReason}
    (h : run.outcome = .noResult) (hr : sc.failureReport lists run.records = .ok r) :
    sc.reportOutcome lists run = .failure r := by
  rw [reportOutcome, h]
  dsimp only
  rw [hr]

/-- The outcome for a value of the search without a result is the report with the records of the
search: `.error e` for the report `.error e`. -/
theorem reportOutcome_of_noResult_of_error {run : SearchRun} {e : SearchError}
    (h : run.outcome = .noResult) (hr : sc.failureReport lists run.records = .error e) :
    sc.reportOutcome lists run = .error e := by
  rw [reportOutcome, h]
  dsimp only
  rw [hr]

/-- The errors of a request. The function for a request with its report returns the error `err`
exactly when `sc.runRequest lists` returns `err`. -/
theorem runRequestReport_eq_error_iff (sc : SearchContext) (lists : SearchLists)
    (err : RequestError) :
    sc.runRequestReport lists = .error err ↔ sc.runRequest lists = .error err := by
  rw [runRequestReport]
  cases sc.runRequest lists with
  | error err' =>
    show (Except.error err' : Except RequestError RequestOutcome) = .error err ↔ _
    rw [Except.error.injEq, Except.error.injEq]
  | ok run => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

/-- The function for a request with its report returns `.ok o` exactly when `sc.runRequest lists`
returns a value `run` of the search with `sc.reportOutcome lists run = o`. -/
theorem runRequestReport_eq_ok_iff (sc : SearchContext) (lists : SearchLists)
    (o : RequestOutcome) :
    sc.runRequestReport lists = .ok o ↔
      ∃ run, sc.runRequest lists = .ok run ∧ sc.reportOutcome lists run = o := by
  rw [runRequestReport]
  cases sc.runRequest lists with
  | error err => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  | ok run =>
    constructor
    · intro h
      exact ⟨run, rfl, Except.ok.inj h⟩
    · intro ⟨run', h, ho⟩
      rw [← Except.ok.inj h] at ho
      rw [← ho]
      rfl

/-- The outcome of a request for a value of the search is a result exactly when the outcome of the
search is that result: the proposal with the attempt `a`, the notes `notes`, the change mode `m`
and the balance `b`. -/
theorem reportOutcome_eq_result_iff (sc : SearchContext) (lists : SearchLists) (run : SearchRun)
    (a : Attempt) (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.reportOutcome lists run =
        .result { attempt := a, notes := notes, changeMode := m, balance := b } ↔
      run.outcome = .result a notes m b := by
  constructor
  · intro h
    cases ho : run.outcome with
    | result a' n' m' b' =>
      rw [reportOutcome_of_result sc lists ho, RequestOutcome.result.injEq, Proposal.mk.injEq] at h
      obtain ⟨ha, hn, hm, hb⟩ := h
      rw [ha, hn, hm, hb]
    | error e => rw [reportOutcome_of_error sc lists ho] at h; nomatch h
    | noResult =>
      cases hr : sc.failureReport lists run.records with
      | ok r => rw [reportOutcome_of_noResult_of_ok ho hr] at h; nomatch h
      | error e => rw [reportOutcome_of_noResult_of_error ho hr] at h; nomatch h
  · exact reportOutcome_of_result sc lists

/-- The outcome of a request for a value of the search is the error `e` exactly when the search ends
with `e`, or the search has no result and the report with its records is the error `e`. -/
theorem reportOutcome_eq_error_iff (sc : SearchContext) (lists : SearchLists) (run : SearchRun)
    (e : SearchError) :
    sc.reportOutcome lists run = .error e ↔
      run.outcome = .error e ∨
        (run.outcome = .noResult ∧ sc.failureReport lists run.records = .error e) := by
  constructor
  · intro h
    cases ho : run.outcome with
    | result a n m b => rw [reportOutcome_of_result sc lists ho] at h; nomatch h
    | error e' =>
      rw [reportOutcome_of_error sc lists ho] at h
      exact Or.inl (by rw [RequestOutcome.error.inj h])
    | noResult =>
      cases hr : sc.failureReport lists run.records with
      | ok r => rw [reportOutcome_of_noResult_of_ok ho hr] at h; nomatch h
      | error e' =>
        rw [reportOutcome_of_noResult_of_error ho hr] at h
        exact Or.inr ⟨rfl, by rw [RequestOutcome.error.inj h]⟩
  · intro h
    rcases h with ho | ⟨ho, hr⟩
    · exact reportOutcome_of_error sc lists ho
    · exact reportOutcome_of_noResult_of_error ho hr

/-- The outcome of a request for a value of the search is the failure with the reason `r` exactly
when the search has no result and the report with its records is `.ok r`. -/
theorem reportOutcome_eq_failure_iff (sc : SearchContext) (lists : SearchLists) (run : SearchRun)
    (r : Option FailureReason) :
    sc.reportOutcome lists run = .failure r ↔
      run.outcome = .noResult ∧ sc.failureReport lists run.records = .ok r := by
  constructor
  · intro h
    cases ho : run.outcome with
    | result a n m b => rw [reportOutcome_of_result sc lists ho] at h; nomatch h
    | error e => rw [reportOutcome_of_error sc lists ho] at h; nomatch h
    | noResult =>
      cases hr : sc.failureReport lists run.records with
      | ok r' =>
        rw [reportOutcome_of_noResult_of_ok ho hr] at h
        exact ⟨rfl, by rw [RequestOutcome.failure.inj h]⟩
      | error e => rw [reportOutcome_of_noResult_of_error ho hr] at h; nomatch h
  · intro ⟨ho, hr⟩
    exact reportOutcome_of_noResult_of_ok ho hr

/-- A result. The function for a request with its report returns `.ok (.result P)` for the proposal
`P` with the attempt `a`, the notes `notes`, the change mode `m` and the balance `b` exactly when
`sc.runRequest lists` returns a value of the search with the result `.result a notes m b`. -/
theorem runRequestReport_eq_result_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.runRequestReport lists =
        .ok (.result { attempt := a, notes := notes, changeMode := m, balance := b }) ↔
      ∃ run, sc.runRequest lists = .ok run ∧ run.outcome = .result a notes m b := by
  rw [runRequestReport_eq_ok_iff]
  exact exists_congr fun run => and_congr_right fun _ =>
    reportOutcome_eq_result_iff sc lists run a notes m b

/-- An error that ends the search. The function for a request with its report returns
`.ok (.error e)` exactly when `sc.runRequest lists` returns a value of the search that ends with
`e`, or a value of the search with no result and no record, and the all-notes calls end with `e`. -/
theorem runRequestReport_eq_searchError_iff (sc : SearchContext) (lists : SearchLists)
    (e : SearchError) :
    sc.runRequestReport lists = .ok (.error e) ↔
      ∃ run, sc.runRequest lists = .ok run ∧
        (run.outcome = .error e ∨
          (run.outcome = .noResult ∧ run.records = .empty ∧
            sc.allNotesCalls lists = .error e)) := by
  rw [runRequestReport_eq_ok_iff]
  refine exists_congr fun run => and_congr_right fun _ => ?_
  rw [reportOutcome_eq_error_iff sc lists, failureReport_eq_error_iff]

/-- A failure. The function for a request with its report returns `.ok (.failure r)` exactly when
`sc.runRequest lists` returns a value of the search without a result whose report with its records
is `.ok r`. -/
theorem runRequestReport_eq_failure_iff (sc : SearchContext) (lists : SearchLists)
    (r : Option FailureReason) :
    sc.runRequestReport lists = .ok (.failure r) ↔
      ∃ run, sc.runRequest lists = .ok run ∧ run.outcome = .noResult ∧
        sc.failureReport lists run.records = .ok r := by
  rw [runRequestReport_eq_ok_iff]
  exact exists_congr fun run => and_congr_right fun _ => reportOutcome_eq_failure_iff sc lists run r

end SearchContext

end InputSelection
