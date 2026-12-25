import InputSelection.EvaluationRecord

/-!
# The run over a list of candidates of an attempt

This module defines the outcome of a search within an attempt (`AttemptOutcome`), the value of such
a search (`AttemptRun`), and the run over a list of candidates (`SearchContext.runCandidates`). The
wallet holds each candidate as its notes in each value pool, and evaluates the candidates of the
list in order (`SearchContext.evaluate`). The wallet stops at the first candidate that passes the
evaluation, and at the first evaluation that ends with an error. Otherwise it goes on with the
records that the evaluation returns. The candidates that the wallet evaluates are
`SearchContext.runEvaluated`. A search that ends with an error and keeps the records is
`AttemptRun.ofError`, and a search followed by a further search after no result is
`AttemptRun.andThen`.

The module holds these theorems:

* the value of `AttemptRun.andThen` in each case, and its associativity
  (`AttemptRun.andThen_of_noResult` and the theorems after it);
* the value of the run for each first candidate of the list (`SearchContext.runCandidates_nil` and
  the lemmas after it); the run over two lists is the run over the first followed by the run over
  the second (`SearchContext.runCandidates_append`), with the form for a first list whose candidates
  have the outcome "no change mode passes" (`SearchContext.runCandidates_append_of_noChangeMode`,
  `SearchContext.runEvaluated_append`).

The outcomes of a run are in the module `CandidateOutcomes`. The records after a run, and a sound
result of a search within an attempt, are in the module `RunResults`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The outcome and the value of a search within an attempt -/

/-- The outcome of a search within an attempt. -/
inductive AttemptOutcome where
  /-- A candidate passes the evaluation. The argument `notes` is the notes of the candidate in each
value pool, and the candidate is `Candidate.ofNotes notes a.outputs`. The candidate passes in the
change mode `changeMode`, with the balance `balance`. -/
  | result (notes : Pool → List Note) (changeMode : ChangeMode) (balance : TransactionBalance)
  /-- No candidate passes the evaluation, and no call of the balance function ends the search. -/
  | noResult
  /-- A call of the balance function ends the search with the error `err`. -/
  | error (err : SearchError)

/-- Equality of outcomes is decidable. Two results are equal exactly when their notes, change modes
and balances are equal; two errors are equal exactly when their errors are equal. For the notes, the
instance is `Pool.decEqFun`, and `decide` can evaluate it. -/
instance : DecidableEq AttemptOutcome
  | .result n m b, .result n' m' b' =>
    decidable_of_iff (n = n' ∧ m = m' ∧ b = b') (by rw [AttemptOutcome.result.injEq])
  | .noResult, .noResult => isTrue rfl
  | .error e, .error e' => decidable_of_iff (e = e') (by rw [AttemptOutcome.error.injEq])
  | .result _ _ _, .noResult => isFalse fun h => nomatch h
  | .result _ _ _, .error _ => isFalse fun h => nomatch h
  | .noResult, .result _ _ _ => isFalse fun h => nomatch h
  | .noResult, .error _ => isFalse fun h => nomatch h
  | .error _, .result _ _ _ => isFalse fun h => nomatch h
  | .error _, .noResult => isFalse fun h => nomatch h

/-- The value of a search within an attempt: its outcome, and the records that the wallet has after
the search. -/
structure AttemptRun where
  /-- The outcome of the search. -/
  outcome : AttemptOutcome
  /-- The records of the candidates that fail rule V1, after the search. -/
  records : Records SurplusRecord

namespace AttemptRun

/-- The value of a search that ends with an error and keeps the records. The argument `e` is the
error, and `records` holds the records before the search. The outcome is `.error e`, and the records
are `records`. The wallet builds such a value when a search for the least count returns an error. -/
def ofError (e : SearchError) (records : Records SurplusRecord) : AttemptRun :=
  { outcome := .error e, records := records }

/-- The value of a search followed by a further search. The argument `r` is the value of the first
search, and `k` is the value of the further search as a function of the records before it. When the
outcome of `r` is `.noResult`, the result is `k r.records`. Otherwise the result is `r`: a result or
an error ends the search. -/
def andThen (r : AttemptRun) (k : Records SurplusRecord → AttemptRun) : AttemptRun :=
  match r.outcome with
  | .noResult => k r.records
  | _ => r

/-- After a search without a result, the further search runs with the records of the first. -/
theorem andThen_of_noResult {r : AttemptRun} (h : r.outcome = .noResult)
    (k : Records SurplusRecord → AttemptRun) : r.andThen k = k r.records := by
  rw [andThen, h]

/-- After a search with a result or an error, the further search does not run. -/
theorem andThen_of_ne {r : AttemptRun} (h : r.outcome ≠ .noResult)
    (k : Records SurplusRecord → AttemptRun) : r.andThen k = r := by
  unfold andThen
  cases hout : r.outcome with
  | result notes m b => rfl
  | noResult => exact absurd hout h
  | error e => rfl

/-- A search that ends with an error is not followed by a further search. -/
theorem ofError_andThen (e : SearchError) (records : Records SurplusRecord)
    (k : Records SurplusRecord → AttemptRun) : (ofError e records).andThen k = ofError e records :=
  andThen_of_ne (fun h => AttemptOutcome.noConfusion h) k

/-- `andThen` is associative: a search followed by two further searches, in either grouping, has
the same value. -/
theorem andThen_assoc (r : AttemptRun) (k k' : Records SurplusRecord → AttemptRun) :
    (r.andThen k).andThen k' = r.andThen fun records => (k records).andThen k' := by
  by_cases h : r.outcome = .noResult
  · rw [andThen_of_noResult h, andThen_of_noResult h]
  · rw [andThen_of_ne h, andThen_of_ne h, andThen_of_ne h]

end AttemptRun

namespace SearchContext

/-! ## The run over a list of candidates -/

/-- The outcome of the evaluation of the candidate of a list of notes for each value pool. The
argument `sc` is the fixed context, `a` is the attempt, and `notes` holds the notes of the candidate
in each value pool. The result is the outcome of
`sc.evaluate a (Candidate.ofNotes notes a.outputs) .empty`. The outcome does not depend on the
records before the evaluation (`SearchContext.evaluate_outcome_eq`). -/
abbrev candidateOutcome (sc : SearchContext) (a : Attempt) (notes : Pool → List Note) :
    EvaluationOutcome :=
  (sc.evaluate a (Candidate.ofNotes notes a.outputs) .empty).outcome

/-- The records after the evaluation, with no record before it, of the candidate of a list of notes
for each value pool. The arguments are those of `SearchContext.candidateOutcome`. The result holds
the records of `sc.evaluate a (Candidate.ofNotes notes a.outputs) .empty`. -/
abbrev candidateRecords (sc : SearchContext) (a : Attempt) (notes : Pool → List Note) :
    Records SurplusRecord :=
  (sc.evaluate a (Candidate.ofNotes notes a.outputs) .empty).records

/-- The run over a list of candidates. The argument `sc` is the fixed context, `a` is the attempt,
the list holds the notes of each candidate in each value pool, in the order of the search, and
`records` holds the records before the run. For the empty list, the outcome is `.noResult`, and the
records are `records`. For a list `notes :: rest`, the wallet evaluates
`Candidate.ofNotes notes a.outputs` with `records`:

* if the evaluation passes in the change mode `m` with the balance `b`, the outcome is
  `.result notes m b`, and the records are those of the evaluation;
* if the evaluation ends with the error `e`, the outcome is `.error e`, and the records are those of
  the evaluation;
* if no change mode passes, the result is the run over `rest` with the records of the evaluation. -/
def runCandidates (sc : SearchContext) (a : Attempt) :
    List (Pool → List Note) → Records SurplusRecord → AttemptRun
  | [], records => { outcome := .noResult, records := records }
  | notes :: rest, records =>
    match (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).outcome with
    | .passes m b =>
      { outcome := .result notes m b
        records := (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).records }
    | .error e =>
      { outcome := .error e, records :=
        (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).records }
    | .noChangeMode =>
      runCandidates sc a rest (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).records

/-- The candidates that the wallet evaluates in the run over a list. The argument `sc` is the fixed
context, `a` is the attempt, and the list holds the notes of each candidate in each value pool. For
the empty list, the result is empty. For a list `notes :: rest`: if the outcome of the evaluation of
`Candidate.ofNotes notes a.outputs` is `.noChangeMode`, the result is `notes` followed by the result
for `rest`; otherwise the result is `[notes]`. -/
def runEvaluated (sc : SearchContext) (a : Attempt) :
    List (Pool → List Note) → List (Pool → List Note)
  | [] => []
  | notes :: rest =>
    match sc.candidateOutcome a notes with
    | .noChangeMode => notes :: runEvaluated sc a rest
    | _ => [notes]

variable {sc : SearchContext} {a : Attempt}

/-! ### The value for each first candidate -/

/-- For the empty list, the outcome is `.noResult`, and the records are unchanged. -/
theorem runCandidates_nil (sc : SearchContext) (a : Attempt) (records : Records SurplusRecord) :
    sc.runCandidates a [] records = { outcome := .noResult, records := records } :=
  rfl

/-- A first candidate that passes the evaluation in `m` with the balance `b`: the outcome is
`.result notes m b`. -/
theorem runCandidates_cons_of_passes {notes : Pool → List Note} {records : Records SurplusRecord}
    {m : ChangeMode} {b : TransactionBalance}
    (h : (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).outcome = .passes m b)
    (rest : List (Pool → List Note)) :
    sc.runCandidates a (notes :: rest) records =
      { outcome := .result notes m b
        records := (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).records } := by
  rw [runCandidates, h]

/-- A first candidate whose evaluation ends with the error `e`: the outcome is `.error e`. -/
theorem runCandidates_cons_of_error {notes : Pool → List Note} {records : Records SurplusRecord}
    {e : SearchError}
    (h : (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).outcome = .error e)
    (rest : List (Pool → List Note)) :
    sc.runCandidates a (notes :: rest) records =
      { outcome := .error e
        records := (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).records } := by
  rw [runCandidates, h]

/-- A first candidate for which no change mode passes: the wallet goes on with the rest of the list
and the records of the evaluation. -/
theorem runCandidates_cons_of_noChangeMode {notes : Pool → List Note}
    {records : Records SurplusRecord}
    (h : (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).outcome = .noChangeMode)
    (rest : List (Pool → List Note)) :
    sc.runCandidates a (notes :: rest) records =
      sc.runCandidates a rest
        (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).records := by
  rw [runCandidates, h]

/-- The wallet evaluates no candidate of the empty list. -/
theorem runEvaluated_nil (sc : SearchContext) (a : Attempt) : sc.runEvaluated a [] = [] :=
  rfl

/-- A first candidate for which no change mode passes: the wallet evaluates it and goes on. -/
theorem runEvaluated_cons_of_noChangeMode {notes : Pool → List Note}
    (h : sc.candidateOutcome a notes = .noChangeMode) (rest : List (Pool → List Note)) :
    sc.runEvaluated a (notes :: rest) = notes :: sc.runEvaluated a rest := by
  rw [runEvaluated, h]

/-- A first candidate whose evaluation passes or ends with an error: the wallet evaluates it and
no candidate after it. -/
theorem runEvaluated_cons_of_ne {notes : Pool → List Note}
    (h : sc.candidateOutcome a notes ≠ .noChangeMode) (rest : List (Pool → List Note)) :
    sc.runEvaluated a (notes :: rest) = [notes] := by
  rw [runEvaluated]
  cases hc : sc.candidateOutcome a notes with
  | passes m b => rfl
  | error e => rfl
  | noChangeMode => exact absurd hc h

/-- Every candidate that the wallet evaluates is a candidate of the list. -/
theorem mem_of_mem_runEvaluated {notes : Pool → List Note} :
    ∀ {l : List (Pool → List Note)}, notes ∈ sc.runEvaluated a l → notes ∈ l
  | [], h => absurd h List.not_mem_nil
  | n :: rest, h => by
    by_cases hn : sc.candidateOutcome a n = .noChangeMode
    · rw [runEvaluated_cons_of_noChangeMode hn] at h
      cases List.mem_cons.mp h with
      | inl heq => rw [heq]; exact List.mem_cons_self
      | inr hmem => exact List.mem_cons_of_mem n (mem_of_mem_runEvaluated hmem)
    · rw [runEvaluated_cons_of_ne hn, List.mem_singleton] at h
      rw [h]
      exact List.mem_cons_self

/-! ### Candidates for which no change mode passes -/

/-- The outcome of an evaluation with any records is the outcome of the evaluation that starts with
no record. -/
theorem evaluate_outcome_eq_candidateOutcome (sc : SearchContext) (a : Attempt)
    (notes : Pool → List Note) (records : Records SurplusRecord) :
    (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).outcome =
      sc.candidateOutcome a notes :=
  evaluate_outcome_eq sc a _ records .empty

/-- The run over two lists is the run over the first, followed by the run over the second when the
first has no result: `sc.runCandidates a (l₁ ++ l₂) records` is
`(sc.runCandidates a l₁ records).andThen (sc.runCandidates a l₂)`. -/
theorem runCandidates_append (sc : SearchContext) (a : Attempt) :
    ∀ (l₁ l₂ : List (Pool → List Note)) (records : Records SurplusRecord),
      sc.runCandidates a (l₁ ++ l₂) records =
        (sc.runCandidates a l₁ records).andThen (sc.runCandidates a l₂)
  | [], _, _ => rfl
  | n :: rest, l₂, records => by
    rw [List.cons_append]
    cases hout : (sc.evaluate a (Candidate.ofNotes n a.outputs) records).outcome with
    | passes m b =>
      rw [runCandidates_cons_of_passes hout, runCandidates_cons_of_passes hout,
        AttemptRun.andThen_of_ne (fun h => AttemptOutcome.noConfusion h)]
    | error e =>
      rw [runCandidates_cons_of_error hout, runCandidates_cons_of_error hout,
        AttemptRun.andThen_of_ne (fun h => AttemptOutcome.noConfusion h)]
    | noChangeMode =>
      rw [runCandidates_cons_of_noChangeMode hout, runCandidates_cons_of_noChangeMode hout]
      exact runCandidates_append sc a rest l₂ _

/-- A run over a list for whose candidates no change mode passes has no result. -/
theorem runCandidates_outcome_of_forall_noChangeMode :
    ∀ {l : List (Pool → List Note)}, (∀ n ∈ l, sc.candidateOutcome a n = .noChangeMode) →
      ∀ records : Records SurplusRecord, (sc.runCandidates a l records).outcome = .noResult
  | [], _, _ => rfl
  | n :: rest, hall, records => by
    have h0 : (sc.evaluate a (Candidate.ofNotes n a.outputs) records).outcome = .noChangeMode :=
      (evaluate_outcome_eq_candidateOutcome sc a n records).trans (hall n List.mem_cons_self)
    rw [runCandidates_cons_of_noChangeMode h0]
    exact runCandidates_outcome_of_forall_noChangeMode
      (fun n' hn' => hall n' (List.mem_cons_of_mem n hn')) _

/-- The run over `pre ++ l`, when no change mode passes for any candidate of `pre`, is the run over
`l` with the records after the run over `pre`. -/
theorem runCandidates_append_of_noChangeMode {pre : List (Pool → List Note)}
    (hpre : ∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) (l : List (Pool → List Note))
    (records : Records SurplusRecord) :
    sc.runCandidates a (pre ++ l) records =
      sc.runCandidates a l (sc.runCandidates a pre records).records := by
  rw [runCandidates_append,
    AttemptRun.andThen_of_noResult (runCandidates_outcome_of_forall_noChangeMode hpre records)]

/-- The candidates that the wallet evaluates in the run over `pre ++ l`, when no change mode passes
for any candidate of `pre`, are the candidates of `pre` followed by those of the run over `l`. -/
theorem runEvaluated_append {pre : List (Pool → List Note)}
    (hpre : ∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) (l : List (Pool → List Note)) :
    sc.runEvaluated a (pre ++ l) = pre ++ sc.runEvaluated a l := by
  induction pre with
  | nil => rfl
  | cons n pre ih =>
    rw [List.cons_append, runEvaluated_cons_of_noChangeMode (hpre n List.mem_cons_self),
      ih (fun n' hn' => hpre n' (List.mem_cons_of_mem n hn')), List.cons_append]

/-- The first candidate for which a change mode passes or an error ends the evaluation. No change
mode passes for any candidate of `l`, or `l` is `pre ++ notes :: post`, no change mode passes for
any candidate of `pre`, and the outcome of `notes` is not `.noChangeMode`. -/
theorem noChangeMode_or_exists_first (sc : SearchContext) (a : Attempt)
    (l : List (Pool → List Note)) :
    (∀ n ∈ l, sc.candidateOutcome a n = .noChangeMode) ∨
      ∃ pre notes post, l = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes ≠ .noChangeMode := by
  cases hf : l.find? (fun n => decide (sc.candidateOutcome a n ≠ .noChangeMode)) with
  | none =>
    refine Or.inl fun n hn => ?_
    have hnot := List.find?_eq_none.mp hf n hn
    rw [decide_eq_true_iff] at hnot
    exact Decidable.of_not_not hnot
  | some notes =>
    obtain ⟨hp, pre, post, hl, hpre⟩ := List.find?_eq_some_iff_append.mp hf
    refine Or.inr ⟨pre, notes, post, hl, fun n hn => ?_, of_decide_eq_true hp⟩
    exact Decidable.of_not_not (of_decide_eq_false (Eq.mp (Bool.not_eq_true' _) (hpre n hn)))

end SearchContext

end InputSelection
