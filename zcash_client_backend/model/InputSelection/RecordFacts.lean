import InputSelection.ReportLimit

/-!
# The facts of a record of a search

The wallet has at most one record of each kind (`RecordKind`) after the search over the attempts of
a request. This module holds the facts of such a record (`SearchContext.RecordFacts`,
`SearchContext.record_facts_of_runRequest`). The record holds an attempt of the list, the candidate
of a selection of the eligible notes of that attempt with a note in each source value pool, which
the wallet evaluated in that attempt, and a listed change mode that is not a split. In that change
mode the candidate passes the limit test, rules V3, V0 and V2 hold, and the wallet does not admit
the surplus under rule V1.

For a search without a result and without a record of the kind `RecordKind.withChange`, a record of
the kind `RecordKind.withoutChange` says why each later change mode of the list did not pass: the
layout is within the limits, and rule V0 or rule V2 fails for a change output
(`SearchContext.record_laterModes_of_runRequest`).

The module also holds the facts of the report "the surplus has no destination"
(`SearchContext.runRequestReport_surplusHasNoDestination_facts`). The report is about a record of
the kind `RecordKind.withoutChange`, or about an entry of the all-notes calls
(`SearchContext.EntrySurplusFacts`). The report also has whether the change strategy lists a change
mode with a change output for the attempt of that record or entry. Let the fixed context have the
guarantees, let the lists agree with the view, and let the size estimate be valid. Then these facts
hold:

* the list for the attempt of an entry of a report has a change mode with a change output
  (`SearchContext.EntrySurplusFacts.listsChangeOutput`);
* for the candidate of that entry, rule V0 or rule V2 fails in each such change mode
  (`SearchContext.EntrySurplusFacts.not_ruleV0_or_not_ruleV2`);
* when the list for the attempt of a report has no such change mode, the report is about a record,
  and the list is the change mode without a change output alone
  (`SearchContext.runRequestReport_not_listed_facts`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}

/-- The facts of a record of a search. The arguments are the fixed context `sc`, the lists of the
search `lists`, the view `v`, the kind `k` of the record, and the record `rec`. Write `a` for the
attempt of `rec`, `m` for the change mode of `rec`, and `c` for the candidate of `rec`. The facts in
a rule context hold in the rule context of `a`. -/
structure RecordFacts (sc : SearchContext) (lists : SearchLists) (v : WalletView)
    (k : RecordKind) (rec : AttemptRecord) : Prop where
  /-- The attempt `a` is an attempt of the list. -/
  attemptMem : rec.attempt ∈ sc.attempts lists
  /-- The change strategy lists `m` for `a`. -/
  listed : rec.record.changeMode ∈ sc.listedModes rec.attempt.kind rec.attempt.sourceSummary
  /-- The change mode `m` has the kind `k`. -/
  kindEq : rec.record.changeMode.recordKind = k
  /-- The change mode `m` is not a split. -/
  notSplit : ¬ rec.record.changeMode.IsSplit
  /-- Some selection `s` of the eligible notes of `a` in the view holds a note in each source value
  pool of `a`. The wallet evaluated the notes of `s` in the search within `a`, the evaluation of the
  candidate of `s` that starts with no record ends with the record `rec.record` of the kind `k`, and
  `c` is the candidate of `s`. -/
  selection : ∃ s : Selection (v.attemptEligible sc.params.floor rec.attempt.sources
      rec.attempt.locks rec.attempt.outputs),
    (∀ y, rec.attempt.sources y = true → s.notes y ≠ []) ∧
    s.notes ∈ sc.runEvaluated rec.attempt (sc.attemptCandidates lists rec.attempt) ∧
    (sc.evaluate rec.attempt s.candidate .empty).records.get k = some rec.record ∧
    rec.record.candidate = s.candidate
  /-- The candidate `c` passes the limit test in `m`. -/
  limitTest : sc.PassesLimitTest rec.attempt rec.record.candidate rec.record.changeMode
  /-- Rule V3 holds for `c` in `m`. -/
  ruleV3 : RuleV3 (sc.attemptContext rec.attempt) rec.record.candidate rec.record.changeMode
  /-- The input totals of `c` sum to at most `MAX_MONEY`. -/
  inRange : sumClasses rec.record.candidate.totals ≤ MAX_MONEY
  /-- Rule V0 holds for `c` in `m`. -/
  ruleV0 : RuleV0 (sc.attemptContext rec.attempt) rec.record.candidate rec.record.changeMode
  /-- Rule V2 at the surplus holds for `c` in `m`. -/
  ruleV2 : (sc.attemptContext rec.attempt).RuleV2Holds rec.record.candidate rec.record.changeMode
  /-- The surplus of `rec` is the surplus of `c` in `m`. -/
  surplusEq : rec.record.surplus.val =
    (sc.attemptContext rec.attempt).surplus rec.record.candidate rec.record.changeMode
  /-- Rule V1 does not hold for `c` in `m`. -/
  notRuleV1 : ¬ (sc.attemptContext rec.attempt).RuleV1Holds rec.record.candidate
    rec.record.changeMode

/-- The facts of a record. Let the fixed context have the guarantees, let the lists agree with the
view, and let the function for a request return the value `run` of a search with the record `rec` of
the kind `k`. Then the facts of `SearchContext.RecordFacts` hold for `k` and `rec`. -/
theorem record_facts_of_runRequest (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    {run : SearchRun} (hrun : sc.runRequest lists = .ok run) {k : RecordKind} {rec : AttemptRecord}
    (hrec : run.records.get k = some rec) : sc.RecordFacts lists v k rec := by
  obtain ⟨_, _, hsearch⟩ := (sc.runRequest_eq_ok_iff lists run).mp hrun
  rw [← hsearch] at hrec
  obtain ⟨_, ha, _, notes, hmem, hev, hcand, hk, hm, hlim, hv3, hmax, hv0, hv2, hv1, hs⟩ :=
    search_record_facts hrec
  obtain ⟨s, hsnotes, hsrc⟩ :=
    selection_of_mem_attemptCandidates hagree ha (mem_of_mem_runEvaluated hmem)
  subst hsnotes
  have hnote : ∀ y, rec.attempt.sources y = true → s.notes y ≠ [] := by
    intro y hy hnil
    have hpos : 0 < (Candidate.ofNotes s.notes rec.attempt.outputs).counts (.notes y) := by
      rw [← Candidate.sources_eq_true_iff, hsrc]
      exact hy
    rw [Candidate.ofNotes_counts, hnil] at hpos
    exact Nat.lt_irrefl 0 hpos
  rw [← hcand] at hlim hv3 hmax hv0 hv2 hv1 hs
  exact
    { attemptMem := ha
      listed := hm
      kindEq := hk
      notSplit := (hg.baseLists rec.attempt.kind rec.attempt.sourceSummary).noSplit _ hm
      selection := ⟨s, hnote, hmem, hev, hcand⟩
      limitTest := hlim
      ruleV3 := hv3
      inRange := hmax
      ruleV0 := hv0
      ruleV2 := hv2
      surplusEq := hs
      notRuleV1 := hv1 }

/-- The change modes after the change mode of a record of the kind `RecordKind.withoutChange`.

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the function for a
request returns the value `run` of a search without a result and without a record of the kind
`RecordKind.withChange`; and `rec` is the record of the kind `RecordKind.withoutChange`.

Conclusion: let `m` be a change mode after the change mode of `rec` in the list of the change
strategy for the attempt of `rec` (`SearchContext.laterModes`). For the candidate of `rec`, `m`
passes the limit test, and the call of the balance function for `m` returns a failed test. When `m`
has a change output, rule V0 or rule V2 fails in `m`: rule V1 alone does not fail there, because the
search would then have a record of the kind `RecordKind.withChange`. -/
theorem record_laterModes_of_runRequest (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    {run : SearchRun} (hrun : sc.runRequest lists = .ok run) (hno : run.outcome = .noResult)
    (hnone : run.records.withChange = none) {rec : AttemptRecord}
    (hrec : run.records.withoutChange = some rec) :
    ∀ m ∈ laterModes rec.record.changeMode
        (sc.listedModes rec.attempt.kind rec.attempt.sourceSummary),
      sc.PassesLimitTest rec.attempt rec.record.candidate m ∧
        (∃ err, sc.balanceCall rec.attempt rec.record.candidate m = .fails err) ∧
        (m.HasChangeOutput → ¬ RuleV0 (sc.attemptContext rec.attempt) rec.record.candidate m ∨
          ¬ (sc.attemptContext rec.attempt).RuleV2Holds rec.record.candidate m) := by
  obtain ⟨_, _, hsearch⟩ := (sc.runRequest_eq_ok_iff lists run).mp hrun
  rw [← hsearch] at hno hnone hrec
  have hget : (sc.search lists).records.get .withoutChange = some rec := hrec
  obtain ⟨_, ha, _, notes, hmem, hev, hcand, _⟩ := search_record_facts hget
  obtain ⟨_, _, _, s₀, hl, hpre, hk₀, hlim₀, hcm₀, hlater, hd⟩ :=
    (evaluate_record_eq_some_iff ..).mp hev
  have hreport : rec.attempt ∈ sc.reportAttempts lists := by
    obtain ⟨_, hsearched, hrecords⟩ := search_noResult_reportAttempts hno
    rw [hrecords, searchFrom_record, hsearched] at hget
    obtain ⟨a, ha', hrecA⟩ := List.exists_of_findSome?_eq_some hget
    rw [attemptRecords, Records.get_map] at hrecA
    obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp hrecA
    rw [← heq]
    exact ha'
  obtain ⟨hall, _⟩ := search_noResult hno
  obtain ⟨hout, _⟩ := (attemptSearch_outcome_eq_noResult_iff ..).mp (hall _ ha)
  have hnc := hout _ (mem_of_mem_runEvaluated hmem)
  obtain ⟨hfails, _⟩ := evaluate_noChangeMode hnc
  obtain ⟨_, _, hsrc⟩ := selection_of_mem_attemptCandidates hagree ha (mem_of_mem_runEvaluated hmem)
  intro m hm
  rw [hd, hl, laterModes_of_setsRecord ⟨hk₀, hlim₀, s₀, hcm₀⟩ hpre] at hm
  rw [hcand]
  have hlim := hlater rfl m hm
  have hlisted : m ∈ sc.listedModes rec.attempt.kind rec.attempt.sourceSummary := by
    rw [hl]
    exact List.mem_append_right _ (List.mem_cons_of_mem _ hm)
  obtain ⟨hf, _⟩ := hfails m hlisted
  obtain ⟨_, hf⟩ := hf.resolve_left fun hn => hn hlim
  obtain ⟨err, herr⟩ := (BalanceCall.isFails_eq_true_iff _).mp hf
  refine ⟨hlim, ⟨err, herr⟩, fun hchange => ?_⟩
  have hfee := sc.ruleContext_hasModeFee rec.attempt.kind
  have hsearchError := ((Candidate.balanceCall_eq_fails_iff ..).mp herr).2
  cases err with
  | valueTooLow r =>
    obtain ⟨_, _, _, hv0, _⟩ := Candidate.balanceCall_eq_fails_valueTooLow hfee herr
    exact Or.inl hv0
  | closedPoolDeposit x r =>
    obtain ⟨_, _, _, hv2, _⟩ := Candidate.balanceCall_eq_fails_closedPoolDeposit hfee herr
    exact Or.inr fun hall => hv2 (hall x)
  | changeBelowThreshold s =>
    have hk : m.recordKind = .withChange := by
      cases hk : m.recordKind with
      | withChange => rfl
      | withoutChange => exact absurd hchange ((ChangeMode.recordKind_eq_withoutChange_iff _).mp hk)
    have hsome := search_record_isSome_of_setsRecord hno hreport hmem hnc hlisted
      ⟨hk, hlim, s, herr⟩ (fun h => nomatch h)
    have hn : (sc.search lists).records.get .withChange = none := hnone
    rw [hn] at hsome
    nomatch hsome
  | changeModeNotPermitted =>
    exact absurd herr (balanceCall_ne_changeModeNotPermitted
      ((hg.baseLists rec.attempt.kind rec.attempt.sourceSummary).noSplit m hlisted) hlisted
      (Attempt.sourceSummary_ofNotes hsrc))
  | feeUnavailable => nomatch hsearchError
  | inputTotalOutOfRange => nomatch hsearchError

/-- The facts of a report "the surplus has no destination" from an all-notes call, with the surplus
`surplus`. The arguments are the fixed context `sc`, the lists of the search `lists`, the surplus,
the entries `entries` of the all-notes calls, and the decomposition `pre ++ e :: post` of `entries`
at the entry `e` that the wallet reads. -/
structure EntrySurplusFacts (sc : SearchContext) (lists : SearchLists) (surplus : Zatoshis)
    (entries pre : List AllNotesEntry) (e : AllNotesEntry) (post : List AllNotesEntry) :
    Prop where
  /-- The all-notes calls return the entries `entries`. -/
  calls : sc.allNotesCalls lists = .ok entries
  /-- The layout of every entry that covers the payouts is within the limits. -/
  within : ∀ e' ∈ entries, e'.CoversPayouts →
    sc.limits.WithinLimits sc.layout (sc.entryLayout e')
  /-- The entries are `pre ++ e :: post`. -/
  entriesEq : entries = pre ++ e :: post
  /-- The result of no entry of `pre` is an error `.changeBelowThreshold s`. -/
  before : ∀ e' ∈ pre, ∀ s, e'.result ≠ .error (.changeBelowThreshold s)
  /-- The result of `e` is the error `.changeBelowThreshold surplus`. -/
  resultEq : e.result = .error (.changeBelowThreshold surplus)
  /-- The change mode of `e` has no change output. -/
  noChangeOutput : ¬ e.changeMode.HasChangeOutput
  /-- The change strategy lists, for the attempt of `e`, a change mode `m₀` without a change output,
  and a change mode after `m₀` that breaks a limit for the candidate of `e`. -/
  laterBreaks : ∃ m₀ ∈ sc.listedModes e.attempt.kind e.attempt.sourceSummary,
    ¬ m₀.HasChangeOutput ∧
      ∃ m ∈ laterModes m₀ (sc.listedModes e.attempt.kind e.attempt.sourceSummary),
        ¬ sc.PassesLimitTest e.attempt e.candidate m

/-- The list of a report from an all-notes call has a change mode with a change output. Let the
facts of `SearchContext.EntrySurplusFacts` hold for the entry `e`, and let `SuccessorsFollow` hold
for the list of the change strategy for the attempt of `e`. Then that list has a change mode with a
change output. -/
theorem EntrySurplusFacts.listsChangeOutput {surplus : Zatoshis}
    {entries pre post : List AllNotesEntry} {e : AllNotesEntry}
    (h : sc.EntrySurplusFacts lists surplus entries pre e post)
    (hs : SuccessorsFollow (sc.listedModes e.attempt.kind e.attempt.sourceSummary)) :
    ListsChangeOutput (sc.listedModes e.attempt.kind e.attempt.sourceSummary) := by
  obtain ⟨m₀, hm₀, _, m, hm, _⟩ := h.laterBreaks
  refine Decidable.byContradiction fun hno => ?_
  have hl := hs.eq_noChangeOutput_of_not_listsChangeOutput (List.ne_nil_of_mem hm₀) hno
  rw [hl] at hm₀ hm
  rw [List.mem_singleton.mp hm₀] at hm
  exact absurd (laterModes_append (pre := []) List.not_mem_nil [] ▸ hm) List.not_mem_nil

/-- The change modes with a change output, for a report from an all-notes call.

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the size estimate
satisfies `LayoutContext.ValidEstimate`; the function for a request returns the value `run` of a
search without a result and without a record; and the facts of `SearchContext.EntrySurplusFacts`
hold for the entry `e`.

Conclusion: let `m` be a change mode with a change output that the change strategy lists for the
attempt of `e`. Then rule V0 or rule V2 fails in `m` for the candidate of `e`. A report from a
record has the same fact for the change modes after that of the record
(`SearchContext.record_laterModes_of_runRequest`). -/
theorem EntrySurplusFacts.not_ruleV0_or_not_ruleV2 (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hvalid : sc.layout.ValidEstimate) {run : SearchRun}
    (hrun : sc.runRequest lists = .ok run) (hno : run.outcome = .noResult)
    (hrec : run.records = .empty) {surplus : Zatoshis} {entries pre post : List AllNotesEntry}
    {e : AllNotesEntry} (h : sc.EntrySurplusFacts lists surplus entries pre e post) :
    ∀ m ∈ sc.listedModes e.attempt.kind e.attempt.sourceSummary, m.HasChangeOutput →
      ¬ RuleV0 (sc.attemptContext e.attempt) e.candidate m ∨
        ¬ (sc.attemptContext e.attempt).RuleV2Holds e.candidate m := by
  intro m hm hchange
  have he : e ∈ entries := by
    rw [h.entriesEq]
    exact List.mem_append_cons_self
  obtain ⟨_, hpass, _⟩ := (sc.runRequest_eq_ok_iff lists run).mp hrun
  have hp : (e.attempt, m) ∈ sc.allNotesPairs lists :=
    (sc.mem_allNotesPairs_iff lists _).mpr
      ⟨attempt_mem_reportAttempts_of_mem_allNotesCalls h.calls he, hm,
        (hg.baseLists _ _).noSplit m hm⟩
  obtain ⟨e', he', hpair⟩ := exists_entry_of_mem_allNotesPairs h.calls hp
  obtain ⟨ha, hmode⟩ := Prod.mk.inj hpair
  have hcand : e'.candidate = e.candidate := by
    rw [candidate_eq_of_mem_allNotesCalls hagree hpass h.calls he',
      candidate_eq_of_mem_allNotesCalls hagree hpass h.calls he, ha]
  have hnot : ¬ e'.CoversPayouts := fun hcov =>
    (noChangeOutput_of_entryLayout_withinLimits hagree hvalid hrun hno hrec h.calls he' hcov
      (h.within e' he' hcov)).1 (hmode ▸ hchange)
  have hfee := sc.ruleContext_hasModeFee e.attempt.kind
  rcases result_cases_of_mem_allNotesCalls hagree hpass h.calls he' with
    hr | hr | ⟨x, r, hr⟩ | ⟨r, hr⟩
  · exact absurd (Or.inl hr) hnot
  · exact absurd (Or.inr hr) hnot
  · have hcall := balanceCall_eq_fails_of_mem_allNotesCalls h.calls he' hr
    rw [ha, hcand, hmode] at hcall
    obtain ⟨_, _, _, hv2, _⟩ := Candidate.balanceCall_eq_fails_closedPoolDeposit hfee hcall
    exact Or.inr fun hall => hv2 (hall x)
  · have hcall := balanceCall_eq_fails_of_mem_allNotesCalls h.calls he' hr
    rw [ha, hcand, hmode] at hcall
    obtain ⟨_, _, _, hv0, _⟩ := Candidate.balanceCall_eq_fails_valueTooLow hfee hcall
    exact Or.inl hv0

/-- The reason "the surplus has no destination".

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the size estimate
satisfies `LayoutContext.ValidEstimate`; and the function for a request with its report returns a
failure with that reason, the surplus `surplus` and the value `listed`.

Conclusion: the function for a request returns a value `run` of a search without a result and
without a record of the kind `RecordKind.withChange`. One of two cases holds:

* the search has the record `rec` of the kind `RecordKind.withoutChange`, `surplus` is the surplus
  of `rec`, `listed` is `true` exactly when the change strategy lists a change mode with a change
  output for the attempt of `rec`, and the facts of `SearchContext.RecordFacts` hold for `rec`;
* the search has no record, `listed` is `true`, and the all-notes calls return entries with the
  facts of `SearchContext.EntrySurplusFacts` for `surplus`. -/
theorem runRequestReport_surplusHasNoDestination_facts (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hvalid : sc.layout.ValidEstimate) {surplus : Zatoshis}
    {listed : Bool} (h : sc.runRequestReport lists =
      .ok (.failure (some (.surplusHasNoDestination surplus listed)))) :
    ∃ run, sc.runRequest lists = .ok run ∧ run.outcome = .noResult ∧
      run.records.withChange = none ∧
      ((∃ rec, run.records.withoutChange = some rec ∧ surplus = rec.record.surplus ∧
          (listed = true ↔ ListsChangeOutput
            (sc.listedModes rec.attempt.kind rec.attempt.sourceSummary)) ∧
          sc.RecordFacts lists v .withoutChange rec) ∨
        (run.records = .empty ∧ listed = true ∧ ∃ entries pre e post,
          sc.EntrySurplusFacts lists surplus entries pre e post)) := by
  obtain ⟨run, hrun, hno, hrep⟩ := (sc.runRequestReport_eq_failure_iff lists _).mp h
  rcases failureReport_cases sc lists run.records with ⟨_, _, hr⟩ | ⟨hnone, rec, hrec, hr⟩ | hrec
  · rw [hr] at hrep
    nomatch hrep
  · rw [hr] at hrep
    obtain ⟨hs, hlisted⟩ :=
      FailureReason.surplusHasNoDestination.inj (Option.some.inj (Except.ok.inj hrep))
    exact ⟨run, hrun, hno, hnone, Or.inl ⟨rec, hrec, hs.symm,
      by rw [← hlisted]; exact decide_eq_true_iff,
      record_facts_of_runRequest (k := .withoutChange) hg hagree hrun hrec⟩⟩
  · have hempty := hrec
    rw [hrec, failureReport_empty_eq_ok_iff] at hrep
    obtain ⟨entries, hcalls, hchoice⟩ := hrep
    obtain ⟨hlisted, hwithin, pre, e, post, hl, hpre, hs⟩ :=
      (sc.chooseReason_eq_surplusHasNoDestination_iff lists entries surplus listed).mp hchoice
    have he : e ∈ entries := by
      rw [hl]
      exact List.mem_append_cons_self
    have hcov : e.CoversPayouts := Or.inr ⟨surplus, hs⟩
    obtain ⟨hchange, _, hbreak⟩ := noChangeOutput_of_entryLayout_withinLimits hagree hvalid hrun hno
      hempty hcalls he hcov (hwithin e he hcov)
    exact ⟨run, hrun, hno, by rw [hempty]; rfl, Or.inr ⟨hempty, hlisted, entries, pre, e, post,
      { calls := hcalls
        within := hwithin
        entriesEq := hl
        before := hpre
        resultEq := hs
        noChangeOutput := hchange
        laterBreaks := hbreak }⟩⟩

/-- The reason "the surplus has no destination" for a list without a change output.

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the size estimate
satisfies `LayoutContext.ValidEstimate`; and the function for a request with its report returns a
failure with that reason, the surplus `surplus` and the value `false`.

Conclusion: the function for a request returns the value `run` of a search with a record `rec` of
the kind `RecordKind.withoutChange`, `surplus` is the surplus of `rec`, and the facts of
`SearchContext.RecordFacts` hold for `rec`. The list of the change strategy for the attempt of `rec`
is the change mode without a change output alone, and that change mode has no successor. -/
theorem runRequestReport_not_listed_facts (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hvalid : sc.layout.ValidEstimate) {surplus : Zatoshis}
    (h : sc.runRequestReport lists =
      .ok (.failure (some (.surplusHasNoDestination surplus false)))) :
    ∃ run rec, sc.runRequest lists = .ok run ∧ run.records.withoutChange = some rec ∧
      surplus = rec.record.surplus ∧ sc.RecordFacts lists v .withoutChange rec ∧
      sc.listedModes rec.attempt.kind rec.attempt.sourceSummary = [.noChangeOutput none] := by
  obtain ⟨run, hrun, _, _, ⟨rec, hrec, hs, hlisted, hfacts⟩ | ⟨_, hlisted, _⟩⟩ :=
    runRequestReport_surplusHasNoDestination_facts hg hagree hvalid h
  · exact ⟨run, rec, hrun, hrec, hs, hfacts,
      (hg.baseLists _ _).successorsFollow.eq_noChangeOutput_of_not_listsChangeOutput
        (List.ne_nil_of_mem hfacts.listed) fun hl => nomatch hlisted.mpr hl⟩
  · nomatch hlisted

end SearchContext

end InputSelection
