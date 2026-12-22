import InputSelection.EvaluationTheorems

/-!
# The run over a list of candidates of an attempt

This module defines the outcome of a search within an attempt (`AttemptOutcome`), the value of such
a search (`AttemptRun`), and the run over a list of candidates (`SearchContext.runCandidates`). The
wallet holds each candidate as its notes in each value pool, and evaluates the candidates of the
list in order (`SearchContext.evaluate`). The wallet stops at the first candidate that passes the
evaluation, and at the first evaluation that ends with an error. Otherwise it goes on with the
record that the evaluation returns. The candidates that the wallet evaluates are
`SearchContext.runEvaluated`. A search that ends with an error and keeps the record is
`AttemptRun.ofError`, and a search followed by a further search after no result is
`AttemptRun.andThen`.

The module holds these theorems:

* the value of `AttemptRun.andThen` in each case, and its associativity
  (`AttemptRun.andThen_of_noResult` and the theorems after it);
* the value of the run for each first candidate of the list (`SearchContext.runCandidates_nil` and
  the lemmas after it); the run over two lists is the run over the first followed by the run over
  the second (`SearchContext.runCandidates_append`), with the form for a first list whose candidates
  have the outcome "no change mode passes" (`SearchContext.runCandidates_append_of_noChangeMode`,
  `SearchContext.runEvaluated_append`); the three outcomes of a run
  (`SearchContext.runCandidates_outcome_cases`);
* a result: the first candidate of the list whose evaluation passes, after candidates whose
  outcome is "no change mode passes", with no candidate evaluated after it
  (`SearchContext.runCandidates_outcome_eq_result_iff`, `SearchContext.runCandidates_result`);
* an error: the error of the first evaluation that ends with one
  (`SearchContext.runCandidates_outcome_eq_error_iff`, `SearchContext.runCandidates_error`);
* no result: every candidate of the list has the outcome "no change mode passes"
  (`SearchContext.runCandidates_outcome_eq_noResult_iff`, `SearchContext.runCandidates_noResult`);
* an evaluated candidate whose evaluation ends with an error ends the run with that error
  (`SearchContext.runCandidates_outcome_of_mem_runEvaluated`).

The record after a run, and a sound result of a search within an attempt, are in the module
`RunResults`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The outcome and the value of a search within an attempt -/

/-- The outcome of a search within an attempt. -/
inductive AttemptOutcome where
  /-- A candidate passes the evaluation. The argument `notes` is the notes of the candidate in each
  value pool, and the candidate is `Candidate.ofNotes notes`. The candidate passes in the change
  mode `changeMode`, with the balance `balance`. -/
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

/-- The value of a search within an attempt: its outcome and the record of a candidate whose
change would be dust after it. -/
structure AttemptRun where
  /-- The outcome of the search. -/
  outcome : AttemptOutcome
  /-- The record of a candidate whose change would be dust, after the search. -/
  record : Option DustRecord

namespace AttemptRun

/-- The value of a search that ends with an error and keeps the record. The argument `e` is the
error, and `record` is the record before the search. The outcome is `.error e`, and the record is
`record`. The wallet builds such a value when a search for the least count returns an error. -/
def ofError (e : SearchError) (record : Option DustRecord) : AttemptRun :=
  { outcome := .error e, record := record }

/-- The value of a search followed by a further search. The argument `r` is the value of the first
search, and `k` is the value of the further search as a function of the record before it. When the
outcome of `r` is `.noResult`, the result is `k r.record`. Otherwise the result is `r`: a result or
an error ends the search. -/
def andThen (r : AttemptRun) (k : Option DustRecord → AttemptRun) : AttemptRun :=
  match r.outcome with
  | .noResult => k r.record
  | _ => r

/-- After a search without a result, the further search runs with its record. -/
theorem andThen_of_noResult {r : AttemptRun} (h : r.outcome = .noResult)
    (k : Option DustRecord → AttemptRun) : r.andThen k = k r.record := by
  rw [andThen, h]

/-- After a search with a result or an error, the further search does not run. -/
theorem andThen_of_ne {r : AttemptRun} (h : r.outcome ≠ .noResult)
    (k : Option DustRecord → AttemptRun) : r.andThen k = r := by
  unfold andThen
  cases hout : r.outcome with
  | result notes m b => rfl
  | noResult => exact absurd hout h
  | error e => rfl

/-- A search that ends with an error is not followed by a further search. -/
theorem ofError_andThen (e : SearchError) (record : Option DustRecord)
    (k : Option DustRecord → AttemptRun) : (ofError e record).andThen k = ofError e record :=
  andThen_of_ne (fun h => AttemptOutcome.noConfusion h) k

/-- The outcome and the record of `r.andThen k`: those of `k r.record` when the outcome of `r` is
`.noResult`, and those of `r` otherwise. -/
theorem andThen_outcome_record (r : AttemptRun) (k : Option DustRecord → AttemptRun) :
    (r.outcome = .noResult ∧ (r.andThen k).outcome = (k r.record).outcome ∧
        (r.andThen k).record = (k r.record).record) ∨
      (r.outcome ≠ .noResult ∧ (r.andThen k).outcome = r.outcome ∧
        (r.andThen k).record = r.record) := by
  by_cases h : r.outcome = .noResult
  · rw [andThen_of_noResult h]
    exact Or.inl ⟨h, rfl, rfl⟩
  · rw [andThen_of_ne h]
    exact Or.inr ⟨h, rfl, rfl⟩

/-- `andThen` is associative: a search followed by two further searches, in either grouping, has
the same value. -/
theorem andThen_assoc (r : AttemptRun) (k k' : Option DustRecord → AttemptRun) :
    (r.andThen k).andThen k' = r.andThen fun record => (k record).andThen k' := by
  by_cases h : r.outcome = .noResult
  · rw [andThen_of_noResult h, andThen_of_noResult h]
  · rw [andThen_of_ne h, andThen_of_ne h, andThen_of_ne h]

end AttemptRun

namespace SearchContext

/-! ## The run over a list of candidates -/

/-- The outcome of the evaluation of the candidate of a list of notes for each value pool. The
argument `sc` is the fixed context, `a` is the attempt, and `notes` holds the notes of the candidate
in each value pool. The result is the outcome of `sc.evaluate a (Candidate.ofNotes notes) none`. The
outcome does not depend on the record (`SearchContext.evaluate_outcome_eq`). -/
abbrev candidateOutcome (sc : SearchContext) (a : Attempt) (notes : Pool → List Note) :
    EvaluationOutcome :=
  (sc.evaluate a (Candidate.ofNotes notes) none).outcome

/-- The record after the evaluation, with no record before it, of the candidate of a list of notes
for each value pool. The arguments are those of `SearchContext.candidateOutcome`. The result is the
record of `sc.evaluate a (Candidate.ofNotes notes) none`. -/
abbrev candidateRecord (sc : SearchContext) (a : Attempt) (notes : Pool → List Note) :
    Option DustRecord :=
  (sc.evaluate a (Candidate.ofNotes notes) none).record

/-- The run over a list of candidates. The argument `sc` is the fixed context, `a` is the attempt,
the list holds the notes of each candidate in each value pool, in the order of the search, and
`record` is the record before the run. For the empty list, the outcome is `.noResult`, and the
record is `record`. For a list `notes :: rest`, the wallet evaluates `Candidate.ofNotes notes` with
`record`:

* if the evaluation passes in the change mode `m` with the balance `b`, the outcome is
  `.result notes m b`, and the record is the record of the evaluation;
* if the evaluation ends with the error `e`, the outcome is `.error e`, and the record is the record
  of the evaluation;
* if no change mode passes, the result is the run over `rest` with the record of the
  evaluation. -/
def runCandidates (sc : SearchContext) (a : Attempt) :
    List (Pool → List Note) → Option DustRecord → AttemptRun
  | [], record => { outcome := .noResult, record := record }
  | notes :: rest, record =>
    match (sc.evaluate a (Candidate.ofNotes notes) record).outcome with
    | .passes m b =>
      { outcome := .result notes m b
        record := (sc.evaluate a (Candidate.ofNotes notes) record).record }
    | .error e =>
      { outcome := .error e, record := (sc.evaluate a (Candidate.ofNotes notes) record).record }
    | .noChangeMode =>
      runCandidates sc a rest (sc.evaluate a (Candidate.ofNotes notes) record).record

/-- The candidates that the wallet evaluates in the run over a list. The argument `sc` is the fixed
context, `a` is the attempt, and the list holds the notes of each candidate in each value pool. For
the empty list, the result is empty. For a list `notes :: rest`: if the outcome of the evaluation of
`Candidate.ofNotes notes` is `.noChangeMode`, the result is `notes` followed by the result for
`rest`; otherwise the result is `[notes]`. -/
def runEvaluated (sc : SearchContext) (a : Attempt) :
    List (Pool → List Note) → List (Pool → List Note)
  | [] => []
  | notes :: rest =>
    match sc.candidateOutcome a notes with
    | .noChangeMode => notes :: runEvaluated sc a rest
    | _ => [notes]

variable {sc : SearchContext} {a : Attempt}

/-! ### The value for each first candidate -/

/-- For the empty list, the outcome is `.noResult`, and the record is unchanged. -/
theorem runCandidates_nil (sc : SearchContext) (a : Attempt) (record : Option DustRecord) :
    sc.runCandidates a [] record = { outcome := .noResult, record := record } :=
  rfl

/-- A first candidate that passes the evaluation in `m` with the balance `b`: the outcome is
`.result notes m b`. -/
theorem runCandidates_cons_of_passes {notes : Pool → List Note} {record : Option DustRecord}
    {m : ChangeMode} {b : TransactionBalance}
    (h : (sc.evaluate a (Candidate.ofNotes notes) record).outcome = .passes m b)
    (rest : List (Pool → List Note)) :
    sc.runCandidates a (notes :: rest) record =
      { outcome := .result notes m b
        record := (sc.evaluate a (Candidate.ofNotes notes) record).record } := by
  rw [runCandidates, h]

/-- A first candidate whose evaluation ends with the error `e`: the outcome is `.error e`. -/
theorem runCandidates_cons_of_error {notes : Pool → List Note} {record : Option DustRecord}
    {e : SearchError} (h : (sc.evaluate a (Candidate.ofNotes notes) record).outcome = .error e)
    (rest : List (Pool → List Note)) :
    sc.runCandidates a (notes :: rest) record =
      { outcome := .error e
        record := (sc.evaluate a (Candidate.ofNotes notes) record).record } := by
  rw [runCandidates, h]

/-- A first candidate for which no change mode passes: the wallet goes on with the rest of the list
and the record of the evaluation. -/
theorem runCandidates_cons_of_noChangeMode {notes : Pool → List Note} {record : Option DustRecord}
    (h : (sc.evaluate a (Candidate.ofNotes notes) record).outcome = .noChangeMode)
    (rest : List (Pool → List Note)) :
    sc.runCandidates a (notes :: rest) record =
      sc.runCandidates a rest (sc.evaluate a (Candidate.ofNotes notes) record).record := by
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

/-- The outcome of an evaluation with any record is the outcome of the evaluation that starts with
no record. -/
theorem evaluate_outcome_eq_candidateOutcome (sc : SearchContext) (a : Attempt)
    (notes : Pool → List Note) (record : Option DustRecord) :
    (sc.evaluate a (Candidate.ofNotes notes) record).outcome = sc.candidateOutcome a notes :=
  evaluate_outcome_eq sc a _ record none

/-- The run over two lists is the run over the first, followed by the run over the second when the
first has no result: `sc.runCandidates a (l₁ ++ l₂) record` is
`(sc.runCandidates a l₁ record).andThen (sc.runCandidates a l₂)`. -/
theorem runCandidates_append (sc : SearchContext) (a : Attempt) :
    ∀ (l₁ l₂ : List (Pool → List Note)) (record : Option DustRecord),
      sc.runCandidates a (l₁ ++ l₂) record =
        (sc.runCandidates a l₁ record).andThen (sc.runCandidates a l₂)
  | [], _, _ => rfl
  | n :: rest, l₂, record => by
    rw [List.cons_append]
    cases hout : (sc.evaluate a (Candidate.ofNotes n) record).outcome with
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
      ∀ record : Option DustRecord, (sc.runCandidates a l record).outcome = .noResult
  | [], _, _ => rfl
  | n :: rest, hall, record => by
    have h0 : (sc.evaluate a (Candidate.ofNotes n) record).outcome = .noChangeMode :=
      (evaluate_outcome_eq_candidateOutcome sc a n record).trans (hall n List.mem_cons_self)
    rw [runCandidates_cons_of_noChangeMode h0]
    exact runCandidates_outcome_of_forall_noChangeMode
      (fun n' hn' => hall n' (List.mem_cons_of_mem n hn')) _

/-- The run over `pre ++ l`, when no change mode passes for any candidate of `pre`, is the run over
`l` with the record after the run over `pre`. -/
theorem runCandidates_append_of_noChangeMode {pre : List (Pool → List Note)}
    (hpre : ∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) (l : List (Pool → List Note))
    (record : Option DustRecord) :
    sc.runCandidates a (pre ++ l) record =
      sc.runCandidates a l (sc.runCandidates a pre record).record := by
  rw [runCandidates_append,
    AttemptRun.andThen_of_noResult (runCandidates_outcome_of_forall_noChangeMode hpre record)]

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

/-! ### The outcome of a run -/

/-- The three outcomes of a run. Either no change mode passes for any candidate of the list and the
outcome is `.noResult`; or the list is `pre ++ notes :: post`, no change mode passes for any
candidate of `pre`, and the outcome of the run is the result or the error of the evaluation of
`Candidate.ofNotes notes`. -/
theorem runCandidates_outcome_cases (sc : SearchContext) (a : Attempt)
    (l : List (Pool → List Note)) (record : Option DustRecord) :
    ((∀ n ∈ l, sc.candidateOutcome a n = .noChangeMode) ∧
        (sc.runCandidates a l record).outcome = .noResult) ∨
      (∃ pre notes post m b, l = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .passes m b ∧
        (sc.runCandidates a l record).outcome = .result notes m b) ∨
      ∃ pre notes post e, l = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .error e ∧
        (sc.runCandidates a l record).outcome = .error e := by
  cases noChangeMode_or_exists_first sc a l with
  | inl hall =>
    exact Or.inl ⟨hall, runCandidates_outcome_of_forall_noChangeMode hall record⟩
  | inr hex =>
    obtain ⟨pre, n, post, hl, hpre, hnot⟩ := hex
    have hout := evaluate_outcome_eq_candidateOutcome sc a n
      (sc.runCandidates a pre record).record
    subst hl
    rw [runCandidates_append_of_noChangeMode hpre]
    cases hn : sc.candidateOutcome a n with
    | passes m b =>
      rw [hn] at hout
      rw [runCandidates_cons_of_passes hout]
      exact Or.inr (Or.inl ⟨pre, n, post, m, b, rfl, hpre, hn, rfl⟩)
    | error e =>
      rw [hn] at hout
      rw [runCandidates_cons_of_error hout]
      exact Or.inr (Or.inr ⟨pre, n, post, e, rfl, hpre, hn, rfl⟩)
    | noChangeMode => exact absurd hn hnot

/-- The run has the outcome `.result notes m b` exactly when the list is `pre ++ notes :: post`, no
change mode passes for any candidate of `pre`, and the evaluation of `Candidate.ofNotes notes`
passes in `m` with the balance `b`. -/
theorem runCandidates_outcome_eq_result_iff (sc : SearchContext) (a : Attempt)
    (l : List (Pool → List Note)) (record : Option DustRecord) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) :
    (sc.runCandidates a l record).outcome = .result notes m b ↔
      ∃ pre post, l = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .passes m b := by
  constructor
  · intro h
    rcases runCandidates_outcome_cases sc a l record with
      ⟨_, hrun⟩ | ⟨pre, n, post, m', b', hl, hpre, hn, hrun⟩ | ⟨_, _, _, _, _, _, _, hrun⟩
    · exact absurd (hrun.symm.trans h) (fun h' => nomatch h')
    · obtain ⟨hnotes, hm, hb⟩ := AttemptOutcome.result.inj (hrun.symm.trans h)
      rw [← hnotes, ← hm, ← hb]
      exact ⟨pre, post, hl, hpre, hn⟩
    · exact absurd (hrun.symm.trans h) (fun h' => nomatch h')
  · intro ⟨pre, post, hl, hpre, hpass⟩
    rw [hl, runCandidates_append_of_noChangeMode hpre, runCandidates_cons_of_passes
      ((evaluate_outcome_eq_candidateOutcome ..).trans hpass)]

/-- The run has the outcome `.error e` exactly when the list is `pre ++ notes :: post`, no change
mode passes for any candidate of `pre`, and the evaluation of `Candidate.ofNotes notes` ends with
`e`. -/
theorem runCandidates_outcome_eq_error_iff (sc : SearchContext) (a : Attempt)
    (l : List (Pool → List Note)) (record : Option DustRecord) (e : SearchError) :
    (sc.runCandidates a l record).outcome = .error e ↔
      ∃ pre notes post, l = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .error e := by
  constructor
  · intro h
    rcases runCandidates_outcome_cases sc a l record with
      ⟨_, hrun⟩ | ⟨_, _, _, _, _, _, _, _, hrun⟩ | ⟨pre, n, post, e', hl, hpre, hn, hrun⟩
    · exact absurd (hrun.symm.trans h) (fun h' => nomatch h')
    · exact absurd (hrun.symm.trans h) (fun h' => nomatch h')
    · rw [← AttemptOutcome.error.inj (hrun.symm.trans h)]
      exact ⟨pre, n, post, hl, hpre, hn⟩
  · intro ⟨pre, notes, post, hl, hpre, herr⟩
    rw [hl, runCandidates_append_of_noChangeMode hpre, runCandidates_cons_of_error
      ((evaluate_outcome_eq_candidateOutcome ..).trans herr)]

/-- The run has the outcome `.noResult` exactly when no change mode passes for any candidate of the
list. -/
theorem runCandidates_outcome_eq_noResult_iff (sc : SearchContext) (a : Attempt)
    (l : List (Pool → List Note)) (record : Option DustRecord) :
    (sc.runCandidates a l record).outcome = .noResult ↔
      ∀ n ∈ l, sc.candidateOutcome a n = .noChangeMode := by
  constructor
  · intro h
    rcases runCandidates_outcome_cases sc a l record with
      ⟨hall, _⟩ | ⟨_, _, _, _, _, _, _, _, hrun⟩ | ⟨_, _, _, _, _, _, _, hrun⟩
    · exact hall
    · exact absurd (hrun.symm.trans h) (fun h' => nomatch h')
    · exact absurd (hrun.symm.trans h) (fun h' => nomatch h')
  · intro hall
    exact runCandidates_outcome_of_forall_noChangeMode hall record

/-- A result. If the run returns `.result notes m b`, then the list is `pre ++ notes :: post`, no
change mode passes for any candidate of `pre`, and the evaluation of `Candidate.ofNotes notes`
passes in `m` with the balance `b`. The wallet evaluates the candidates of `pre` and `notes`, and no
candidate after `notes`. -/
theorem runCandidates_result {l : List (Pool → List Note)} {record : Option DustRecord}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : (sc.runCandidates a l record).outcome = .result notes m b) :
    ∃ pre post, l = pre ++ notes :: post ∧
      (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
      sc.candidateOutcome a notes = .passes m b ∧ sc.runEvaluated a l = pre ++ [notes] := by
  obtain ⟨pre, post, hl, hpre, hpass⟩ := (runCandidates_outcome_eq_result_iff ..).mp h
  refine ⟨pre, post, hl, hpre, hpass, ?_⟩
  rw [hl, runEvaluated_append hpre,
    runEvaluated_cons_of_ne (fun h' => nomatch hpass.symm.trans h')]

/-- An error. If the run returns `.error e`, then the list is `pre ++ notes :: post`, no change mode
passes for any candidate of `pre`, and the evaluation of `Candidate.ofNotes notes` ends with `e`.
The wallet evaluates the candidates of `pre` and `notes`, and no candidate after `notes`. -/
theorem runCandidates_error {l : List (Pool → List Note)} {record : Option DustRecord}
    {e : SearchError} (h : (sc.runCandidates a l record).outcome = .error e) :
    ∃ pre notes post, l = pre ++ notes :: post ∧
      (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
      sc.candidateOutcome a notes = .error e ∧ sc.runEvaluated a l = pre ++ [notes] := by
  obtain ⟨pre, notes, post, hl, hpre, herr⟩ := (runCandidates_outcome_eq_error_iff ..).mp h
  refine ⟨pre, notes, post, hl, hpre, herr, ?_⟩
  rw [hl, runEvaluated_append hpre,
    runEvaluated_cons_of_ne (fun h' => nomatch herr.symm.trans h')]

/-- No result. If the run returns `.noResult`, then no change mode passes for any candidate of the
list, and the wallet evaluates every candidate of the list. -/
theorem runCandidates_noResult {l : List (Pool → List Note)} {record : Option DustRecord}
    (h : (sc.runCandidates a l record).outcome = .noResult) :
    (∀ n ∈ l, sc.candidateOutcome a n = .noChangeMode) ∧ sc.runEvaluated a l = l := by
  have hall := (runCandidates_outcome_eq_noResult_iff ..).mp h
  refine ⟨hall, ?_⟩
  rw [← List.append_nil l, runEvaluated_append hall, runEvaluated_nil]

/-- An evaluated candidate whose evaluation ends with an error ends the run with that error. If the
wallet evaluates the candidate of `notes` in the run over `l` (`notes ∈ sc.runEvaluated a l`), and
that evaluation ends with `e`, then the run returns `.error e`, for every record before it. -/
theorem runCandidates_outcome_of_mem_runEvaluated {l : List (Pool → List Note)}
    {notes : Pool → List Note} {e : SearchError} (hmem : notes ∈ sc.runEvaluated a l)
    (herr : sc.candidateOutcome a notes = .error e) (record : Option DustRecord) :
    (sc.runCandidates a l record).outcome = .error e := by
  rcases runCandidates_outcome_cases sc a l record with ⟨hall, _⟩ |
    ⟨_, _, _, _, _, _, _, _, hrun⟩ | ⟨_, _, _, _, _, _, _, hrun⟩
  · rw [hall notes (mem_of_mem_runEvaluated hmem)] at herr
    nomatch herr
  · obtain ⟨pre, _, _, hpre, hpass, hev⟩ := runCandidates_result hrun
    rw [hev, List.mem_append, List.mem_singleton] at hmem
    rcases hmem with hp | heq
    · rw [hpre notes hp] at herr
      nomatch herr
    · rw [heq, hpass] at herr
      nomatch herr
  · obtain ⟨pre, _, _, _, hpre, herr', hev⟩ := runCandidates_error hrun
    rw [hev, List.mem_append, List.mem_singleton] at hmem
    rcases hmem with hp | heq
    · rw [hpre notes hp] at herr
      nomatch herr
    · rw [heq, herr'] at herr
      rw [hrun, EvaluationOutcome.error.inj herr]

end SearchContext

end InputSelection
