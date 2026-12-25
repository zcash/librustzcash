import InputSelection.CandidateRun

/-!
# The outcomes of the run over a list of candidates

This module holds the theorems about the outcome of the run over a list of candidates of an attempt
(`SearchContext.runCandidates` of the module `CandidateRun`):

* the three outcomes of a run (`SearchContext.runCandidates_outcome_cases`);
* a result: the first candidate of the list whose evaluation passes, after candidates whose
  outcome is "no change mode passes", with no candidate evaluated after it
  (`SearchContext.runCandidates_outcome_eq_result_iff`, `SearchContext.runCandidates_result`);
* an error: the error of the first evaluation that ends with one
  (`SearchContext.runCandidates_outcome_eq_error_iff`, `SearchContext.runCandidates_error`);
* no result: every candidate of the list has the outcome "no change mode passes"
  (`SearchContext.runCandidates_outcome_eq_noResult_iff`, `SearchContext.runCandidates_noResult`);
* an evaluated candidate whose evaluation ends with an error ends the run with that error
  (`SearchContext.runCandidates_outcome_of_mem_runEvaluated`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {a : Attempt}

/-! ### The outcome of a run -/

/-- The three outcomes of a run. Either no change mode passes for any candidate of the list and the
outcome is `.noResult`; or the list is `pre ++ notes :: post`, no change mode passes for any
candidate of `pre`, and the outcome of the run is the result or the error of the evaluation of
`Candidate.ofNotes notes a.outputs`. -/
theorem runCandidates_outcome_cases (sc : SearchContext) (a : Attempt)
    (l : List (Pool → List Note)) (records : Records SurplusRecord) :
    ((∀ n ∈ l, sc.candidateOutcome a n = .noChangeMode) ∧
        (sc.runCandidates a l records).outcome = .noResult) ∨
      (∃ pre notes post m b, l = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .passes m b ∧
        (sc.runCandidates a l records).outcome = .result notes m b) ∨
      ∃ pre notes post e, l = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .error e ∧
        (sc.runCandidates a l records).outcome = .error e := by
  cases noChangeMode_or_exists_first sc a l with
  | inl hall =>
    exact Or.inl ⟨hall, runCandidates_outcome_of_forall_noChangeMode hall records⟩
  | inr hex =>
    obtain ⟨pre, n, post, hl, hpre, hnot⟩ := hex
    have hout := evaluate_outcome_eq_candidateOutcome sc a n
      (sc.runCandidates a pre records).records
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
change mode passes for any candidate of `pre`, and the evaluation of
`Candidate.ofNotes notes a.outputs` passes in `m` with the balance `b`. -/
theorem runCandidates_outcome_eq_result_iff (sc : SearchContext) (a : Attempt)
    (l : List (Pool → List Note)) (records : Records SurplusRecord) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) :
    (sc.runCandidates a l records).outcome = .result notes m b ↔
      ∃ pre post, l = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .passes m b := by
  constructor
  · intro h
    rcases runCandidates_outcome_cases sc a l records with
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
mode passes for any candidate of `pre`, and the evaluation of `Candidate.ofNotes notes a.outputs`
ends with `e`. -/
theorem runCandidates_outcome_eq_error_iff (sc : SearchContext) (a : Attempt)
    (l : List (Pool → List Note)) (records : Records SurplusRecord) (e : SearchError) :
    (sc.runCandidates a l records).outcome = .error e ↔
      ∃ pre notes post, l = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .error e := by
  constructor
  · intro h
    rcases runCandidates_outcome_cases sc a l records with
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
    (l : List (Pool → List Note)) (records : Records SurplusRecord) :
    (sc.runCandidates a l records).outcome = .noResult ↔
      ∀ n ∈ l, sc.candidateOutcome a n = .noChangeMode := by
  constructor
  · intro h
    rcases runCandidates_outcome_cases sc a l records with
      ⟨hall, _⟩ | ⟨_, _, _, _, _, _, _, _, hrun⟩ | ⟨_, _, _, _, _, _, _, hrun⟩
    · exact hall
    · exact absurd (hrun.symm.trans h) (fun h' => nomatch h')
    · exact absurd (hrun.symm.trans h) (fun h' => nomatch h')
  · intro hall
    exact runCandidates_outcome_of_forall_noChangeMode hall records

/-- A result. If the run returns `.result notes m b`, then the list is `pre ++ notes :: post`, no
change mode passes for any candidate of `pre`, and the evaluation of
`Candidate.ofNotes notes a.outputs` passes in `m` with the balance `b`. The wallet evaluates the
candidates of `pre` and `notes`, and no candidate after `notes`. -/
theorem runCandidates_result {l : List (Pool → List Note)} {records : Records SurplusRecord}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : (sc.runCandidates a l records).outcome = .result notes m b) :
    ∃ pre post, l = pre ++ notes :: post ∧
      (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
      sc.candidateOutcome a notes = .passes m b ∧ sc.runEvaluated a l = pre ++ [notes] := by
  obtain ⟨pre, post, hl, hpre, hpass⟩ := (runCandidates_outcome_eq_result_iff ..).mp h
  refine ⟨pre, post, hl, hpre, hpass, ?_⟩
  rw [hl, runEvaluated_append hpre,
    runEvaluated_cons_of_ne (fun h' => nomatch hpass.symm.trans h')]

/-- An error. If the run returns `.error e`, then the list is `pre ++ notes :: post`, no change mode
passes for any candidate of `pre`, and the evaluation of `Candidate.ofNotes notes a.outputs` ends
with `e`. The wallet evaluates the candidates of `pre` and `notes`, and no candidate after `notes`.
-/
theorem runCandidates_error {l : List (Pool → List Note)} {records : Records SurplusRecord}
    {e : SearchError} (h : (sc.runCandidates a l records).outcome = .error e) :
    ∃ pre notes post, l = pre ++ notes :: post ∧
      (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
      sc.candidateOutcome a notes = .error e ∧ sc.runEvaluated a l = pre ++ [notes] := by
  obtain ⟨pre, notes, post, hl, hpre, herr⟩ := (runCandidates_outcome_eq_error_iff ..).mp h
  refine ⟨pre, notes, post, hl, hpre, herr, ?_⟩
  rw [hl, runEvaluated_append hpre,
    runEvaluated_cons_of_ne (fun h' => nomatch herr.symm.trans h')]

/-- No result. If the run returns `.noResult`, then no change mode passes for any candidate of the
list, and the wallet evaluates every candidate of the list. -/
theorem runCandidates_noResult {l : List (Pool → List Note)} {records : Records SurplusRecord}
    (h : (sc.runCandidates a l records).outcome = .noResult) :
    (∀ n ∈ l, sc.candidateOutcome a n = .noChangeMode) ∧ sc.runEvaluated a l = l := by
  have hall := (runCandidates_outcome_eq_noResult_iff ..).mp h
  refine ⟨hall, ?_⟩
  rw [← List.append_nil l, runEvaluated_append hall, runEvaluated_nil]

/-- An evaluated candidate whose evaluation ends with an error ends the run with that error. If the
wallet evaluates the candidate of `notes` in the run over `l` (`notes ∈ sc.runEvaluated a l`), and
that evaluation ends with `e`, then the run returns `.error e`, whatever the records before it. -/
theorem runCandidates_outcome_of_mem_runEvaluated {l : List (Pool → List Note)}
    {notes : Pool → List Note} {e : SearchError} (hmem : notes ∈ sc.runEvaluated a l)
    (herr : sc.candidateOutcome a notes = .error e) (records : Records SurplusRecord) :
    (sc.runCandidates a l records).outcome = .error e := by
  rcases runCandidates_outcome_cases sc a l records with ⟨hall, _⟩ |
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
