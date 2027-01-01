import InputSelection.ReportEntries
import InputSelection.ListPerm

/-!
# The reason "limit exceeded"

This module holds the theorems about a report with the reason "limit exceeded". The wallet reads
the reason from the first entry of the all-notes calls that covers the payouts and whose layout
breaks a limit.

* The all-notes candidate within the limits: let the search within an attempt of the list return no
  result, and let the candidate of all eligible notes of the attempt be within the limits in a
  change mode that the change strategy lists for the attempt. Then the wallet evaluated a candidate
  with the spend counts and the input totals of that candidate, and no change mode passes for it
  (`SearchContext.allNotes_mem_runEvaluated_of_withinLimits`). The spend counts are then at most the
  caps, under a size estimate with the properties of `LayoutContext.ValidEstimate`. For each
  value pool, the notes that the wallet evaluated are a permutation of the eligible notes of the
  attempt (`SearchContext.allNotes_perm_of_withinLimits`).
* The candidate of an entry within the limits is a candidate that the wallet evaluated in the search
  within the attempt of the entry, when the search has no result
  (`SearchContext.candidate_evaluated_of_mem_allNotesCalls`).
* When the search has no result and no record, an entry that covers the payouts within the limits
  has no change output, the wallet does not admit its surplus, and a later change mode of the list
  breaks a limit for its candidate (`SearchContext.noChangeOutput_of_entryLayout_withinLimits`).
* The report: when the function for a request with its report returns "limit exceeded" with the
  limit `k`, the entry that the wallet reads is the first entry that covers the payouts and breaks a
  limit, and `k` is the first limit that its layout breaks (`SearchContext.LimitReportFacts`,
  `SearchContext.runRequestReport_limitExceeded_facts`).
* The byte budget is never the limit of the report "limit exceeded"
  (`SearchContext.runRequestReport_limitExceeded_ne_transparentInputBytes`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {entries : List AllNotesEntry}

/-- The all-notes candidate within the limits after no result. Let the lists agree with the view,
let the size estimate satisfy `LayoutContext.ValidEstimate`, and let `a` be an attempt of the list
whose search returns no result. Let the candidate of all eligible notes of `a` in the view pass the
limit test in a change mode `m` that the change strategy lists for `a`. Then the wallet evaluated,
in the search within `a`, notes `notes` whose candidate, with the outputs of `a`, is that all-notes
candidate, and no change mode passes for it. -/
theorem allNotes_mem_runEvaluated_of_withinLimits (hagree : lists.AgreesWith v sc.params)
    (hvalid : sc.layout.ValidEstimate) {a : Attempt} (ha : a ∈ sc.attempts lists)
    (hno : sc.attemptOutcome lists a = .noResult) {m : ChangeMode}
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary)
    (hwithin : sc.PassesLimitTest a
      (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate m) :
    ∃ notes ∈ sc.runEvaluated a (sc.attemptCandidates lists a),
      Candidate.ofNotes notes a.outputs =
          (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate ∧
        sc.candidateOutcome a notes = .noChangeMode := by
  rcases sc.attemptSearch_cases lists a .empty with ⟨hmembers, _, hsteps⟩ |
    ⟨x, hsrc, hsearch, hsteps⟩ | ⟨x, hlast, _, hsearch, hsteps⟩
  · have hcands : sc.attemptCandidates lists a = [fun _ => []] := by
      rw [attemptCandidates, hsteps, candidatesWithoutNotes_of_mem_attempts ha hmembers]
      rfl
    have hall := (attemptSearch_outcome_eq_noResult_iff ..).mp hno
    rw [hcands] at hall ⊢
    have hnc := hall.1 _ List.mem_cons_self
    refine ⟨fun _ => [], ?_, ?_, hnc⟩
    · rw [runEvaluated_cons_of_noChangeMode hnc]
      exact List.mem_cons_self
    · rw [Selection.candidate, notes_eq_nil_of_no_source hmembers]
      rfl
  · have h : (sc.oneSourceSearch lists a x .empty).outcome = .noResult := by
      rw [← hsearch]
      exact hno
    have hcands : sc.attemptCandidates lists a = sc.oneSourceCandidates lists a x := by
      rw [attemptCandidates, hsteps, AttemptStep.candidatesOf, AttemptStep.candidatesOf,
        List.append_nil]
    obtain ⟨notes, hmem, hcand, hnc, _⟩ :=
      oneSourceSearch_noResult_allNotes_of_withinLimits hagree ha hvalid hsrc h hm hwithin
    rw [hcands]
    exact ⟨notes, hmem, hcand, hnc⟩
  · have h : (sc.severalSourceSearch lists a x .empty).outcome = .noResult := by
      rw [← hsearch]
      exact hno
    have hcands : sc.attemptCandidates lists a = sc.severalSourceCandidates lists a x := by
      rw [attemptCandidates, hsteps]
      rfl
    have hfit : ∀ y, a.sources y = true →
        ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes
          y).length ≤ sc.cap y :=
      fun y _ => Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos y) hwithin
    rw [hcands]
    exact severalSourceSearch_noResult_allNotes hagree ha h hfit

/-- The notes that the wallet evaluated are the eligible notes. Under the hypotheses of
`SearchContext.allNotes_mem_runEvaluated_of_withinLimits`, the wallet evaluated, in the search
within `a`, notes `notes` with no passing change mode, such that `notes y` is a permutation of the
eligible notes of `a` in the view in each value pool `y`. -/
theorem allNotes_perm_of_withinLimits (hagree : lists.AgreesWith v sc.params)
    (hvalid : sc.layout.ValidEstimate) {a : Attempt} (ha : a ∈ sc.attempts lists)
    (hno : sc.attemptOutcome lists a = .noResult) {m : ChangeMode}
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary)
    (hwithin : sc.PassesLimitTest a
      (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate m) :
    ∃ notes ∈ sc.runEvaluated a (sc.attemptCandidates lists a),
      (∀ y, (notes y).Perm
        ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes y)) ∧
        sc.candidateOutcome a notes = .noChangeMode := by
  obtain ⟨notes, hmem, hcand, hnc⟩ :=
    allNotes_mem_runEvaluated_of_withinLimits hagree hvalid ha hno hm hwithin
  obtain ⟨s, hs, _⟩ := selection_of_mem_attemptCandidates hagree ha (mem_of_mem_runEvaluated hmem)
  refine ⟨notes, hmem, fun y => ?_, hnc⟩
  have hlen : (notes y).length =
      ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes y).length :=
    congrFun (congrArg Candidate.counts hcand) (.notes y)
  rw [← hs] at hlen ⊢
  exact ListPerm.perm_of_subset_of_length_eq (s.distinctPositions y).nodup
    ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).distinctPositions y).nodup
    (s.mem_eligible y) hlen

/-- The candidate of a call within the limits is a candidate that the wallet evaluated.

Hypotheses: the lists agree with the view and pass the test of the range; the size estimate
satisfies `LayoutContext.ValidEstimate`; the search of the request returns no result; the all-notes
calls return the entries `entries`; and the candidate of the entry `e` passes the limit test in the
change mode of `e`.

Conclusion: the wallet evaluated the candidate of `e`, as the candidate of some notes `notes`, in
the search within the attempt of `e`, and no change mode passes for it. -/
theorem candidate_evaluated_of_mem_allNotesCalls (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (hvalid : sc.layout.ValidEstimate)
    (hno : (sc.search lists).outcome = .noResult) (h : sc.allNotesCalls lists = .ok entries)
    {e : AllNotesEntry} (he : e ∈ entries)
    (hlim : sc.PassesLimitTest e.attempt e.candidate e.changeMode) :
    ∃ notes ∈ sc.runEvaluated e.attempt (sc.attemptCandidates lists e.attempt),
      Candidate.ofNotes notes e.attempt.outputs = e.candidate ∧
        sc.candidateOutcome e.attempt notes = .noChangeMode := by
  obtain ⟨ha, hm, _⟩ := entry_pair_of_mem_allNotesCalls h he
  have hcand := candidate_eq_of_mem_allNotesCalls hagree hpass h he
  obtain ⟨hall, _⟩ := search_noResult hno
  rw [hcand] at hlim ⊢
  exact allNotes_mem_runEvaluated_of_withinLimits hagree hvalid ha (hall _ ha) hm hlim

/-- An entry within the limits that covers the payouts, after a search with no result and no record.

Hypotheses: the lists agree with the view; the size estimate satisfies
`LayoutContext.ValidEstimate`; the function for a request returns the value `run` of a search with
no result and no record; the all-notes calls return the entries `entries`; and the entry `e` of
`entries` covers the payouts, with a layout within the limits.

Conclusion: the change mode of `e` has no change output, and the result of `e` is the error
`.changeBelowThreshold s` for some surplus `s`. The change strategy lists, for the attempt of `e`, a
change mode `m₀` without a change output, and a change mode after `m₀` that breaks a limit for the
candidate of `e`. For a list with one change mode without a change output, `m₀` is the change mode
of `e`. So every entry with a change output that covers the payouts breaks a limit. -/
theorem noChangeOutput_of_entryLayout_withinLimits (hagree : lists.AgreesWith v sc.params)
    (hvalid : sc.layout.ValidEstimate) {run : SearchRun} (hrun : sc.runRequest lists = .ok run)
    (hno : run.outcome = .noResult) (hrec : run.records = .empty)
    (h : sc.allNotesCalls lists = .ok entries) {e : AllNotesEntry} (he : e ∈ entries)
    (hcov : e.CoversPayouts) (hwithin : sc.limits.WithinLimits sc.layout (sc.entryLayout e)) :
    ¬ e.changeMode.HasChangeOutput ∧ (∃ s, e.result = .error (.changeBelowThreshold s)) ∧
      ∃ m₀ ∈ sc.listedModes e.attempt.kind e.attempt.sourceSummary, ¬ m₀.HasChangeOutput ∧
        ∃ m ∈ laterModes m₀ (sc.listedModes e.attempt.kind e.attempt.sourceSummary),
          ¬ sc.PassesLimitTest e.attempt e.candidate m := by
  obtain ⟨_, hpass, hsearch⟩ := (sc.runRequest_eq_ok_iff lists run).mp hrun
  rw [← hsearch] at hno hrec
  obtain ⟨_, hm, _⟩ := entry_pair_of_mem_allNotesCalls h he
  obtain ⟨notes, hmem, hnotes, hnc⟩ :=
    candidate_evaluated_of_mem_allNotesCalls hagree hpass hvalid hno h he hwithin
  obtain ⟨hfailsAll, _⟩ := evaluate_noChangeMode hnc
  obtain ⟨hfails, _⟩ := hfailsAll e.changeMode hm
  rw [hnotes] at hfails
  rcases hcov with ⟨b, hb⟩ | ⟨s, hs⟩
  · rcases hfails with hn | ⟨_, hf⟩
    · exact absurd hwithin hn
    · rw [balanceCall_eq_ok_of_mem_allNotesCalls h he hb] at hf
      nomatch hf
  · have hset : sc.SetsRecord e.attempt (Candidate.ofNotes notes e.attempt.outputs)
        e.changeMode.recordKind e.changeMode := by
      rw [hnotes]
      exact ⟨rfl, hwithin, s, balanceCall_eq_fails_of_mem_allNotesCalls h he hs⟩
    have hnot : ¬ (e.changeMode.recordKind = .withoutChange →
        ∀ m₀ ∈ sc.listedModes e.attempt.kind e.attempt.sourceSummary, ¬ m₀.HasChangeOutput →
          ∀ m ∈ laterModes m₀ (sc.listedModes e.attempt.kind e.attempt.sourceSummary),
            sc.PassesLimitTest e.attempt (Candidate.ofNotes notes e.attempt.outputs) m) := by
      intro hlater
      have hsome := search_record_isSome_of_setsRecord hno
        (mem_attempts_of_mem_reportAttempts (attempt_mem_reportAttempts_of_mem_allNotesCalls h he))
        hmem hnc hm hset hlater
      rw [hrec, Records.get_empty] at hsome
      nomatch hsome
    rw [hnotes] at hnot
    have hk : e.changeMode.recordKind = .withoutChange :=
      Decidable.byContradiction fun hk => hnot fun h => absurd h hk
    refine ⟨(ChangeMode.recordKind_eq_withoutChange_iff _).mp hk, ⟨s, hs⟩, ?_⟩
    apply Decidable.byContradiction
    intro hex
    exact hnot fun _ m₀ hm₀ hno₀ m' hm' =>
      Decidable.byContradiction fun hn => hex ⟨m₀, hm₀, hno₀, m', hm', hn⟩

/-- The facts of a report "limit exceeded" with the limit `k`. The arguments are the fixed context
`sc`, the lists of the search `lists`, the limit `k`, the entries `entries` of the all-notes calls,
and the decomposition `pre ++ e :: post` of `entries` at the entry `e` that the wallet reads. -/
structure LimitReportFacts (sc : SearchContext) (lists : SearchLists) (k : Limit)
    (entries pre : List AllNotesEntry) (e : AllNotesEntry) (post : List AllNotesEntry) :
    Prop where
  /-- The all-notes calls return the entries `entries`. -/
  calls : sc.allNotesCalls lists = .ok entries
  /-- The layout of every entry with a change output that covers the payouts breaks a limit. -/
  breaks : ∀ e' ∈ entries, e'.CoversPayouts → e'.changeMode.HasChangeOutput →
    ¬ sc.limits.WithinLimits sc.layout (sc.entryLayout e')
  /-- The entries are `pre ++ e :: post`. -/
  entriesEq : entries = pre ++ e :: post
  /-- The layout of an entry before `e` that covers the payouts is within the limits. So such an
  entry has no change output, by the field `breaks`. -/
  before : ∀ e' ∈ pre, e'.CoversPayouts → sc.limits.WithinLimits sc.layout (sc.entryLayout e')
  /-- The entry `e` covers the payouts, so it is the first entry that covers them and breaks a
  limit. -/
  covers : e.CoversPayouts
  /-- The limit `k` is the first limit that the layout of `e` breaks. -/
  firstBreak : sc.limits.firstBreak? sc.layout (sc.entryLayout e) = some k
  /-- The layout of `e` breaks `k`. -/
  breaksLimit : ¬ sc.limits.Respects sc.layout (sc.entryLayout e) k
  /-- The layout of `e` respects every limit that precedes `k` in `Limit.order`. -/
  respectsBefore : ∀ k', Limit.Precedes k' k → sc.limits.Respects sc.layout (sc.entryLayout e) k'

/-- The reason "limit exceeded".

Hypotheses: the lists agree with the view; the size estimate satisfies
`LayoutContext.ValidEstimate`; and the function for a request with its report returns a failure
with the reason "limit exceeded" and the limit `k`.

Conclusion: the all-notes calls return entries `entries`, and `entries` is `pre ++ e :: post` with
the facts of `SearchContext.LimitReportFacts`: every entry with a change output that covers the
payouts breaks a limit, `e` is the first entry that covers the payouts and breaks a limit, and `k`
is the first limit that the layout of `e` breaks. -/
theorem runRequestReport_limitExceeded_facts (hagree : lists.AgreesWith v sc.params)
    (hvalid : sc.layout.ValidEstimate) {k : Limit}
    (h : sc.runRequestReport lists = .ok (.failure (some (.limitExceeded k)))) :
    ∃ entries pre e post, sc.LimitReportFacts lists k entries pre e post := by
  obtain ⟨run, entries, hrun, hno, hrec, _, hcalls, hchoice⟩ :=
    exists_entries_of_runRequestReport_eq_failure (fun _ _ h' => FailureReason.noConfusion h')
      (fun _ _ h' => FailureReason.noConfusion h') h
  have hbreak : ∀ e ∈ entries, e.CoversPayouts → e.changeMode.HasChangeOutput →
      ¬ sc.limits.WithinLimits sc.layout (sc.entryLayout e) :=
    fun _ he hcov hchange hwithin => (noChangeOutput_of_entryLayout_withinLimits hagree hvalid hrun
      hno hrec hcalls he hcov hwithin).1 hchange
  obtain ⟨pre, e, post, hl, hpre, hcov, hk⟩ :=
    (sc.chooseReason_eq_limitExceeded_iff lists entries k).mp hchoice
  exact ⟨entries, pre, e, post,
    { calls := hcalls
      breaks := hbreak
      entriesEq := hl
      before := hpre
      covers := hcov
      firstBreak := hk
      breaksLimit := Limits.not_respects_of_firstBreak?_eq_some hk
      respectsBefore := fun _ hprec =>
        Limits.respects_of_precedes_of_firstBreak?_eq_some hk hprec }⟩

/-- The byte budget is never the limit of a report "limit exceeded". If the function for a request
with its report returns a failure with the reason "limit exceeded" and the limit `k`, then `k` is
not the byte budget of the transparent inputs. -/
theorem runRequestReport_limitExceeded_ne_transparentInputBytes {k : Limit}
    (h : sc.runRequestReport lists = .ok (.failure (some (.limitExceeded k)))) :
    k ≠ .transparentInputBytes := by
  obtain ⟨_, entries, _, _, _, _, hcalls, hchoice⟩ :=
    exists_entries_of_runRequestReport_eq_failure (fun _ _ h' => FailureReason.noConfusion h')
      (fun _ _ h' => FailureReason.noConfusion h') h
  obtain ⟨pre, e, post, hl, _, _, hk⟩ :=
    (sc.chooseReason_eq_limitExceeded_iff lists entries k).mp hchoice
  have he : e ∈ entries := by
    rw [hl]
    exact List.mem_append_right _ List.mem_cons_self
  intro hkt
  rw [hkt] at hk
  obtain ⟨ha, _, _⟩ := entry_pair_of_mem_allNotesCalls hcalls he
  exact Limits.not_respects_of_firstBreak?_eq_some hk
    ((isOutputSet_of_mem_attempts ha).respects_transparentInputBytes
      (counts_transparent_of_mem_allNotesCalls hcalls he) _ _)

end SearchContext

end InputSelection
