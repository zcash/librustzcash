import InputSelection.CandidateOutcomes

/-!
# The records after a run over candidates, and a sound result

This module holds the theorems about the records after the run over a list of candidates
(`SearchContext.runCandidates`), and defines a sound proposal for a list of change modes
(`SearchContext.ProposalSound`) and a sound result of a search within an attempt
(`SearchContext.ResultSound`): a sound proposal for the list of change modes that the change
strategy lists for the attempt.

* The record of a kind after the run is the record of that kind that the run starts with, if any,
  and otherwise the record of that kind of the first evaluated candidate whose evaluation sets one
  (`SearchContext.runCandidates_record`). The outcome does not depend on the records before the run
  (`SearchContext.runCandidates_outcome_eq`).
* A result of a run over candidates that are selections of the attempt with its source value pools
  is sound (`SearchContext.runCandidates_result_sound`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {a : Attempt}

/-! ## The records and the outcome -/

/-- A first candidate whose evaluation passes or ends with an error: the records after the run are
those of its evaluation. -/
theorem runCandidates_cons_records_of_ne {notes : Pool → List Note}
    (h : sc.candidateOutcome a notes ≠ .noChangeMode) (rest : List (Pool → List Note))
    (records : Records SurplusRecord) :
    (sc.runCandidates a (notes :: rest) records).records =
      (sc.evaluate a (Candidate.ofNotes notes a.outputs) records).records := by
  have hout := evaluate_outcome_eq_candidateOutcome sc a notes records
  cases hn : sc.candidateOutcome a notes with
  | passes m b =>
    rw [hn] at hout
    rw [runCandidates_cons_of_passes hout]
  | error e =>
    rw [hn] at hout
    rw [runCandidates_cons_of_error hout]
  | noChangeMode => exact absurd hn h

/-- The record of a kind after the run. The record of the kind `k` after the run that starts with
`records` is that of `records` when `records` has one. Otherwise it is the record of the kind `k` of
the first candidate that the wallet evaluates, in the order of the list, whose evaluation sets
one. -/
theorem runCandidates_record (sc : SearchContext) (a : Attempt) (k : RecordKind) :
    ∀ (l : List (Pool → List Note)) (records : Records SurplusRecord),
      (sc.runCandidates a l records).records.get k =
        (records.get k).or
          ((sc.runEvaluated a l).findSome? fun notes => (sc.candidateRecords a notes).get k)
  | [], records => by
    rw [runCandidates_nil, runEvaluated_nil, List.findSome?_nil, Option.or_none]
  | n :: rest, records => by
    have hrec : (sc.evaluate a (Candidate.ofNotes n a.outputs) records).records.get k =
        (records.get k).or ((sc.candidateRecords a n).get k) := by
      rw [evaluate_records_eq_or, Records.get_or]
    have hfirst : ∀ l : List (Pool → List Note),
        (n :: l).findSome? (fun notes => (sc.candidateRecords a notes).get k) =
          ((sc.candidateRecords a n).get k).or
            (l.findSome? fun notes => (sc.candidateRecords a notes).get k) := by
      intro l
      rw [List.findSome?_cons]
      cases (sc.candidateRecords a n).get k with
      | none => rfl
      | some d => rfl
    by_cases hn : sc.candidateOutcome a n = .noChangeMode
    · have hout := (evaluate_outcome_eq_candidateOutcome sc a n records).trans hn
      rw [runCandidates_cons_of_noChangeMode hout, runEvaluated_cons_of_noChangeMode hn, hfirst,
        runCandidates_record sc a k rest, hrec, Option.or_assoc]
    · rw [runCandidates_cons_records_of_ne hn, runEvaluated_cons_of_ne hn, hfirst,
        List.findSome?_nil, Option.or_none]
      exact hrec

/-- The outcome of the run does not depend on the records before the run: the runs over `l` with the
records `r` and `r'` have the same outcome. -/
theorem runCandidates_outcome_eq (sc : SearchContext) (a : Attempt) (l : List (Pool → List Note))
    (r r' : Records SurplusRecord) :
    (sc.runCandidates a l r).outcome = (sc.runCandidates a l r').outcome := by
  rcases runCandidates_outcome_cases sc a l r with
    ⟨hall, hrun⟩ | ⟨pre, n, post, m, b, hl, hpre, hn, hrun⟩ | ⟨pre, n, post, e, hl, hpre, hn, hrun⟩
  · rw [hrun, (runCandidates_outcome_eq_noResult_iff sc a l r').mpr hall]
  · rw [hrun, (runCandidates_outcome_eq_result_iff sc a l r' n m b).mpr ⟨pre, post, hl, hpre, hn⟩]
  · rw [hrun, (runCandidates_outcome_eq_error_iff sc a l r' e).mpr ⟨pre, n, post, hl, hpre, hn⟩]

/-! ## A sound proposal and a sound result of a search within an attempt -/

/-- A sound proposal for a list of change modes. The argument `sc` is the fixed context, `v` is the
view, `a` is the attempt, `modes` is a list of change modes, `notes` holds the notes of the
candidate in each value pool, `m` is the change mode, and `b` is the balance. The structure holds
eight facts: a selection of the eligible notes of `a` in the view holds `notes`; the candidate
`Candidate.ofNotes notes a.outputs` has the source value pools of `a`; `m` is a change mode of
`modes`; the candidate passes the limit test in `m`; the candidate is admissible in `m` in the rule
context of `a`; the call of the balance function returns `b`; the value is conserved; and rule V2
holds for the change of `b`. -/
structure ProposalSound (sc : SearchContext) (v : WalletView) (a : Attempt)
    (modes : List ChangeMode) (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    Prop where
  /-- A selection of the eligible notes of the attempt in the view holds the notes. -/
  selection : ∃ s : Selection
    (v.attemptEligible sc.params.floor a.sources a.locks a.outputs), s.notes = notes
  /-- The candidate has the source value pools of the attempt. -/
  sources : (Candidate.ofNotes notes a.outputs).sources = a.sources
  /-- The change mode is a change mode of the list. -/
  listed : m ∈ modes
  /-- The candidate passes the limit test in the change mode. -/
  limitTest : sc.PassesLimitTest a (Candidate.ofNotes notes a.outputs) m
  /-- The candidate is admissible in the change mode, in the rule context of the attempt. -/
  admissible : Admissible (sc.attemptContext a) (Candidate.ofNotes notes a.outputs) m
  /-- The call of the balance function returns the balance. -/
  balance : sc.balanceCall a (Candidate.ofNotes notes a.outputs) m = .ok b
  /-- The input totals sum to the payouts with the ZIP 233 amount, the fee of the balance, and the
  values of its change outputs. -/
  conservation : sumClasses (Candidate.ofNotes notes a.outputs).totals =
    sc.payouts.total + b.feePaid.val + (b.changeValues.map Zatoshis.val).sum
  /-- Rule V2 holds for the change of the balance. -/
  ruleV2 : RuleV2 sc.closures (Candidate.ofNotes notes a.outputs).counts
    (Candidate.ofNotes notes a.outputs).totals
    sc.payouts m.destination (b.changeValues.map Zatoshis.val).sum

/-- A sound result of a search within an attempt. The argument `sc` is the fixed context, `v` is the
view, `a` is the attempt, `notes` holds the notes of the candidate in each value pool, `m` is the
change mode, and `b` is the balance. The proposition is
`sc.ProposalSound v a (sc.listedModes a.kind a.sourceSummary) notes m b`: the eight facts of a sound
proposal for the list of change modes that the change strategy lists for `a`. So a selection of the
eligible notes of `a` in the view holds `notes`; the candidate `Candidate.ofNotes notes a.outputs`
has the source value pools of `a`; the change strategy lists `m` for `a`; the candidate passes the
limit test in `m`; the candidate is admissible in `m` in the rule context of `a`; the call of the
balance function returns `b`; the value is conserved; and rule V2 holds for the change of `b`. -/
abbrev ResultSound (sc : SearchContext) (v : WalletView) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) : Prop :=
  sc.ProposalSound v a (sc.listedModes a.kind a.sourceSummary) notes m b

/-- A result of a run is sound. Let every candidate of the list be the notes of a selection of the
eligible notes of the attempt `a` in the view `v`, with the source value pools of `a`. If the run
returns `.result notes m b`, then `sc.ResultSound v a notes m b` holds. -/
theorem runCandidates_result_sound {v : WalletView} {l : List (Pool → List Note)}
    {records : Records SurplusRecord} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance}
    (hl : ∀ n ∈ l,
      (∃ s : Selection
        (v.attemptEligible sc.params.floor a.sources a.locks a.outputs), s.notes = n) ∧
        (Candidate.ofNotes n a.outputs).sources = a.sources)
    (h : (sc.runCandidates a l records).outcome = .result notes m b) :
    sc.ResultSound v a notes m b := by
  obtain ⟨pre, post, hlist, _, hpass, _⟩ := runCandidates_result h
  have hmem : notes ∈ l := by
    rw [hlist]
    exact List.mem_append_right pre List.mem_cons_self
  obtain ⟨hsel, hsrc⟩ := hl notes hmem
  obtain ⟨_, _, _, _, hlim, hcall, _⟩ := evaluate_passes hpass
  exact
    { selection := hsel
      sources := hsrc
      listed := evaluate_passes_mem hpass
      limitTest := hlim
      admissible := evaluate_passes_admissible hpass
      balance := hcall
      conservation := evaluate_passes_conservation hpass
      ruleV2 := evaluate_passes_ruleV2 hpass }

end SearchContext

end InputSelection
