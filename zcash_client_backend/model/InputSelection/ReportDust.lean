import InputSelection.ReportEntries

/-!
# The reason "change would be dust"

This module holds the theorems about a report with the reason "change would be dust". The wallet
reports the reason from the record of the kind `RecordKind.withChange` of the search, and makes no
all-notes call.

* A request with the dust action "allow dust change": let a selection of eligible notes of an
  attempt of the list, with a note in each source value pool, pass the limit test in a change mode
  that is not a split, and let it be sufficient there with that dust action. Then the function for a
  request for the fixed context `sc.withDustAction .allowDustChange` returns a result or an error
  that ends the search, when the change mode is a lower-bound mode for an attempt with two or more
  source value pools (`SearchContext.runRequest_allowDustChange`).
* The record: the record of that kind holds an attempt of the list, the candidate of a selection of
  its eligible notes with a note in each source value pool, which the wallet evaluated in that
  attempt, and a listed change mode that is not a split in which the candidate passes the limit test
  and rules V3, V0 and V2, and rule V1 does not admit the surplus (`SearchContext.DustRecordFacts`,
  `SearchContext.record_facts_of_runRequest`).
* The report: when the function for a request with its report returns "change would be dust", the
  values of the report are the surplus of the record and the change threshold of its change mode,
  and, for a candidate of the record that is sufficient in the change mode of the record with the
  dust action "allow dust change", the claims about a request with that dust action hold
  (`SearchContext.DustReportFacts`, `SearchContext.runRequestReport_changeWouldBeDust_facts`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}

/-! ## A request with the dust action "allow dust change" -/

/-- A request with the dust action "allow dust change".

Hypotheses: the fixed context `sc` has the guarantees; every value pool whose bundle the padding of
the caller requires is usable; the lists agree with the view and pass the test of the range; the
size estimate satisfies `LayoutContext.ValidEstimate`; `a` is an attempt of the list; the selection
`s` of the eligible notes of `a` holds a note in each source value pool of `a`; the change mode `m`
is not a split; in the rule context of `a`, the candidate of `s` passes the limit test in `m`; in
that rule context with the dust action `.allowDustChange`, the candidate is sufficient in `m`; and
`m` is a lower-bound mode for `a` when `a` has two or more source value pools.

Conclusion: the function for a request for the fixed context `sc.withDustAction .allowDustChange`
returns the value `r` of a search, and the outcome of `r` is not `.noResult`. If no call of the
wallet in the search within an attempt that the wallet searches for that fixed context returns the
error of the fee rule, the outcome is a result. -/
theorem runRequest_allowDustChange (hg : sc.Guarantees) (hreq : sc.RequiredBundlesUsable)
    (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) (hvalid : sc.layout.ValidEstimate)
    {a : Attempt} (ha : a ∈ sc.attempts lists)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks)}
    (hnote : ∀ y, a.sources y = true → s.notes y ≠ []) {m : ChangeMode} (hns : ¬ m.IsSplit)
    (hlim : sc.PassesLimitTest a s.candidate m)
    (hsuff : Sufficient ((sc.attemptContext a).withDustAction .allowDustChange) s.candidate m)
    (hlb : 2 ≤ a.sources.card → sc.LowerBoundModeFor a m) :
    (∃ r, (sc.withDustAction .allowDustChange).runRequest lists = .ok r ∧
        r.outcome ≠ .noResult) ∧
      ((∀ a' ∈ (sc.withDustAction .allowDustChange).searched lists,
          ¬ (sc.withDustAction .allowDustChange).FeeErrorCall lists a') →
        ∃ r, (sc.withDustAction .allowDustChange).runRequest lists = .ok r ∧
          ∃ a' notes m' b, r.outcome = .result a' notes m' b) := by
  have hg' := hg.withDustAction .allowDustChange
  have hreq' := (sc.requiredBundlesUsable_withDustAction .allowDustChange).mpr hreq
  have hagree' : lists.AgreesWith v (sc.withDustAction .allowDustChange).params := by
    rw [params_withDustAction]
    exact hagree
  have hpass' : lists.passesRange (sc.withDustAction .allowDustChange).params = true := by
    rw [params_withDustAction]
    exact hpass
  have ha' : (sc.withDustAction .allowDustChange).AttemptOf
      ((sc.withDustAction .allowDustChange).viewPools v) a := by
    rw [← mem_attempts_iff_of_agreesWith hagree', attempts_withDustAction]
    exact ha
  have hwithin : sc.limits.WithinLimits sc.layout (sc.layout.layout
      ((sc.withDustAction .allowDustChange).attemptContext a) m s.candidate.counts) := by
    rw [attemptContext_eq, ruleContext_withDustAction, LayoutContext.layout_congr
      (ctx := (sc.ruleContext a.kind).withDustAction .allowDustChange)
      (ctx' := sc.ruleContext a.kind) rfl (fun _ => rfl) rfl]
    exact hlim
  have hsuff :
      Sufficient ((sc.withDustAction .allowDustChange).attemptContext a) s.candidate m := by
    rw [attemptContext_eq, ruleContext_withDustAction]
    exact hsuff
  exact ⟨runRequest_ne_noResult hg' hreq' hagree' hpass' hvalid ha' hnote hns hlb hsuff hwithin,
    runRequest_result_of_searched hg' hreq' hagree' hpass' hvalid ha' hnote hns hlb hsuff
      hwithin⟩

/-! ## The record -/

/-- The facts of the record `rec` of a search. The arguments are the fixed context `sc`, the note
lists `lists`, the view `v`, and the record `rec`. Write `a` for the attempt of `rec`, `m` for the
change mode of `rec`, and `c` for the candidate of `rec`. The facts in a rule context hold in the
rule context of `a`. -/
structure DustRecordFacts (sc : SearchContext) (lists : SearchLists) (v : WalletView)
    (rec : AttemptRecord) : Prop where
  /-- The attempt `a` is an attempt of the list. -/
  attemptMem : rec.attempt ∈ sc.attempts lists
  /-- The change strategy lists `m` for `a`. -/
  listed : rec.record.changeMode ∈ sc.changeModes rec.attempt.kind rec.attempt.sources
  /-- The change mode `m` is not a split. -/
  notSplit : ¬ rec.record.changeMode.IsSplit
  /-- Some selection `s` of the eligible notes of `a` in the view holds a note in each source value
  pool of `a`. The wallet evaluated the notes of `s` in the search within `a`, the evaluation of the
  candidate of `s` that starts with no record ends with the record `rec.record` of the kind
  `RecordKind.withChange`, and `c` is the candidate of `s`. -/
  selection : ∃ s : Selection (v.attemptEligible sc.params.floor rec.attempt.sources
      rec.attempt.locks),
    (∀ y, rec.attempt.sources y = true → s.notes y ≠ []) ∧
    s.notes ∈ sc.runEvaluated rec.attempt (sc.attemptCandidates lists rec.attempt) ∧
    (sc.evaluate rec.attempt s.candidate .empty).records.withChange = some rec.record ∧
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
  /-- Rule V1 does not admit the surplus of `c` in `m`. -/
  notRuleV1 : ¬ (sc.attemptContext rec.attempt).RuleV1Holds rec.record.candidate
    rec.record.changeMode
  /-- When `m` has one shielded change output, `c` is admissible in `m` in the rule context of `a`
  with the dust action `.allowDustChange`. -/
  admissibleAllowDust : rec.record.changeMode.IsOneShieldedOutput →
    Admissible ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
      rec.record.candidate rec.record.changeMode
  /-- When `m` has one shielded change output, `c` is sufficient in `m` in the rule context of `a`
  with the dust action `.allowDustChange`. -/
  sufficientAllowDust : rec.record.changeMode.IsOneShieldedOutput →
    Sufficient ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
      rec.record.candidate rec.record.changeMode

/-- The facts of the record. Let the fixed context have the guarantees, let the lists agree with the
view, and let the function for a request return the value `run` of a search with the record `rec` of
the kind `RecordKind.withChange`. Then the facts of `SearchContext.DustRecordFacts` hold for `rec`.
-/
theorem record_facts_of_runRequest (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    {run : SearchRun} (hrun : sc.runRequest lists = .ok run) {rec : AttemptRecord}
    (hrec : run.records.withChange = some rec) : sc.DustRecordFacts lists v rec := by
  obtain ⟨_, _, hsearch⟩ := (sc.runRequest_eq_ok_iff lists run).mp hrun
  rw [← hsearch] at hrec
  obtain ⟨_, ha, _, notes, hmem, hev, hcand, _, hm, hlim, hv3, hmax, hv0, hv2, hv1, hs⟩ :=
    search_record_facts (k := .withChange) hrec
  obtain ⟨s, hsnotes, hsrc⟩ :=
    selection_of_mem_attemptCandidates hagree ha (mem_of_mem_runEvaluated hmem)
  subst hsnotes
  have hnote : ∀ y, rec.attempt.sources y = true → s.notes y ≠ [] := by
    intro y hy hnil
    have hpos : 0 < (Candidate.ofNotes s.notes).counts (.notes y) := by
      rw [← Candidate.sources_eq_true_iff, hsrc]
      exact hy
    rw [Candidate.ofNotes_counts, hnil] at hpos
    exact Nat.lt_irrefl 0 hpos
  rw [← hcand] at hlim hv3 hmax hv0 hv2 hv1 hs
  have hns := (hg.baseLists rec.attempt.kind rec.attempt.sources).noSplit rec.record.changeMode hm
  have hallow : rec.record.changeMode.IsOneShieldedOutput →
      Admissible ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
        rec.record.candidate rec.record.changeMode ∧
      Sufficient ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
        rec.record.candidate rec.record.changeMode := by
    intro hone
    obtain ⟨x, hmode⟩ := hone.exists_eq
    rw [hmode] at hv3 hv0 hv2 ⊢
    exact ⟨admissible_withDustAction_allowDustChange hv3 hmax hv0 hv2,
      sufficient_withDustAction_allowDustChange hv3 hmax hv0 hv2⟩
  exact
    { attemptMem := ha
      listed := hm
      notSplit := hns
      selection := ⟨s, hnote, hmem, hev, hcand⟩
      limitTest := hlim
      ruleV3 := hv3
      inRange := hmax
      ruleV0 := hv0
      ruleV2 := hv2
      surplusEq := hs
      notRuleV1 := hv1
      admissibleAllowDust := fun h => (hallow h).1
      sufficientAllowDust := fun h => (hallow h).2 }

/-! ## The report -/

/-- The facts of a report "change would be dust" with the surplus `surplus` and the change threshold
`threshold`. The arguments are the fixed context `sc`, the note lists `lists`, the view `v`, the
value `run` of the search, its record `rec` of the kind `RecordKind.withChange`, and the two values
of the report. -/
structure DustReportFacts (sc : SearchContext) (lists : SearchLists) (v : WalletView)
    (run : SearchRun) (rec : AttemptRecord) (surplus : Zatoshis) (threshold : Option Zatoshis) :
    Prop where
  /-- The function for a request returns `run`. -/
  runEq : sc.runRequest lists = .ok run
  /-- The search has no result. -/
  noResult : run.outcome = .noResult
  /-- The record of the kind `RecordKind.withChange` of the search is `rec`. -/
  recordEq : run.records.withChange = some rec
  /-- The surplus of the report is the surplus of `rec`. -/
  surplusEq : surplus = rec.record.surplus
  /-- The change threshold of the report is the change threshold of the change mode of `rec`, as
  an amount, for the dust output policy of the rule context of the attempt of `rec`. -/
  thresholdEq : threshold = rec.record.changeMode.changeThreshold?
    (sc.attemptContext rec.attempt).settings.dustPolicy
  /-- The facts of `SearchContext.DustRecordFacts` hold for `rec`. -/
  record : sc.DustRecordFacts lists v rec
  /-- A request with the dust action `.allowDustChange`. Let the candidate of `rec` be sufficient in
  the change mode of `rec` in the rule context of the attempt of `rec` with that dust action, which
  `SearchContext.DustRecordFacts.sufficientAllowDust` states for one shielded change output. Let the
  change mode of `rec` be a lower-bound mode for the attempt of `rec` when that attempt has two or
  more source value pools. Then the function for a request for `sc.withDustAction .allowDustChange`
  returns a result or an error that ends the search, and a result when no call of the wallet in the
  search within an attempt that the wallet searches for that fixed context returns the error of the
  fee rule. -/
  allowDustRequest :
    Sufficient ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
      rec.record.candidate rec.record.changeMode →
    (2 ≤ rec.attempt.sources.card →
      sc.LowerBoundModeFor rec.attempt rec.record.changeMode) →
    (∃ r, (sc.withDustAction .allowDustChange).runRequest lists = .ok r ∧
        r.outcome ≠ .noResult) ∧
      ((∀ a' ∈ (sc.withDustAction .allowDustChange).searched lists,
          ¬ (sc.withDustAction .allowDustChange).FeeErrorCall lists a') →
        ∃ r, (sc.withDustAction .allowDustChange).runRequest lists = .ok r ∧
          ∃ a' notes m' b, r.outcome = .result a' notes m' b)

/-- The reason "change would be dust".

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the size estimate
satisfies `LayoutContext.ValidEstimate`; and the function for a request with its report returns a
failure with the reason "change would be dust", with the surplus `surplus` and the change threshold
`threshold`.

Conclusion: the function for a request returns a value `run` of a search without a result, whose
record `rec` of the kind `RecordKind.withChange` has the facts of `SearchContext.DustReportFacts`:
the values of the report are the surplus of `rec` and the change threshold of its change mode; the
facts of `SearchContext.DustRecordFacts` hold for `rec`; and the claims about a request with the
dust action `.allowDustChange` hold when the candidate of `rec` is sufficient in the change mode of
`rec` with that dust action. -/
theorem runRequestReport_changeWouldBeDust_facts (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hvalid : sc.layout.ValidEstimate)
    {surplus : Zatoshis} {threshold : Option Zatoshis}
    (h : sc.runRequestReport lists = .ok (.failure (some (.changeWouldBeDust surplus threshold)))) :
    ∃ run rec, sc.DustReportFacts lists v run rec surplus threshold := by
  obtain ⟨run, hrun, hno, hrep⟩ := (sc.runRequestReport_eq_failure_iff lists _).mp h
  obtain ⟨hc, hpass, _⟩ := (sc.runRequest_eq_ok_iff lists run).mp hrun
  cases hrec : run.records.withChange with
  | none =>
    rw [failureReport_eq_ok_iff_of_withChange_eq_none hrec] at hrep
    obtain ⟨entries, _, hchoice⟩ := hrep
    exact absurd hchoice (sc.chooseReason_ne_changeWouldBeDust entries surplus threshold)
  | some rec =>
    rw [failureReport_of_withChange_eq_some hrec] at hrep
    have hreason : sc.dustReason rec = .changeWouldBeDust surplus threshold :=
      Option.some.inj (Except.ok.inj hrep)
    rw [dustReason, FailureReason.changeWouldBeDust.injEq] at hreason
    obtain ⟨hsurplus, hthreshold⟩ := hreason
    have hfacts := record_facts_of_runRequest hg hagree hrun hrec
    obtain ⟨s, hnote, _, _, hcand⟩ := hfacts.selection
    refine ⟨run, rec,
      { runEq := hrun
        noResult := hno
        recordEq := hrec
        surplusEq := hsurplus.symm
        thresholdEq := hthreshold.symm
        record := hfacts
        allowDustRequest := fun hsuff hlb => ?_ }⟩
    have hlim := hfacts.limitTest
    rw [hcand] at hlim hsuff
    exact runRequest_allowDustChange hg hc.requiredBundlesUsable hagree hpass hvalid
      hfacts.attemptMem hnote hfacts.notSplit hlim hsuff hlb

end SearchContext

end InputSelection
