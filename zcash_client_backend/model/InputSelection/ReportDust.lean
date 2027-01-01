import InputSelection.RecordFacts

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
  attempt, and a listed change mode that is not a split. In that change mode the candidate passes
  the limit test, rules V3, V0 and V2 hold, and the wallet does not admit the surplus under rule V1
  (`SearchContext.DustRecordFacts`, `SearchContext.dustRecord_facts_of_runRequest`, with the facts
  of a record of any kind in the module `RecordFacts`).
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

Hypotheses: the fixed context `sc` has the guarantees; the checks of the request pass; the lists
agree with the view and pass the test of the range; the size estimate satisfies
`LayoutContext.ValidEstimate`; `a` is an attempt of the list; the selection `s` of the eligible
notes of `a` holds a note in each source value pool of `a`; the change mode `m` is not a split; in
the rule context of `a`, the candidate of `s` passes the limit test in `m`; in that rule context
with the dust action `.allowDustChange`, the candidate is sufficient in `m`; and `m` is a
lower-bound mode for `a` when `a` has two or more source value pools.

Conclusion: the function for a request for the fixed context `sc.withDustAction .allowDustChange`
returns the value `r` of a search, and the outcome of `r` is not `.noResult`. If no call of the
wallet in the search within an attempt that the wallet searches for that fixed context returns the
error of the fee rule, the outcome is a result. -/
theorem runRequest_allowDustChange (hg : sc.Guarantees) (hc : sc.PassesChecks)
    (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (hvalid : sc.layout.ValidEstimate)
    {a : Attempt} (ha : a ∈ sc.attempts lists)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)}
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
  have hc' := (sc.passesChecks_withDustAction .allowDustChange).mpr hc
  have hagree' : lists.AgreesWith v (sc.withDustAction .allowDustChange).params := by
    rw [params_withDustAction]
    exact hagree
  have hpass' : (sc.withDustAction .allowDustChange).passesRange lists = true := hpass
  have ha' : (sc.withDustAction .allowDustChange).AttemptOf
      ((sc.withDustAction .allowDustChange).viewPools v)
      ((sc.withDustAction .allowDustChange).rounds lists) a := by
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
  exact ⟨runRequest_ne_noResult hg' hc' hagree' hpass' hvalid ha' hnote hns hlb hsuff hwithin,
    runRequest_result_of_searched hg' hc' hagree' hpass' hvalid ha' hnote hns hlb hsuff
      hwithin⟩

/-! ## The record -/

/-- The facts of the record `rec` of the kind `RecordKind.withChange` of a search. The arguments are
the fixed context `sc`, the lists of the search `lists`, the view `v`, and the record `rec`. Write
`a` for the attempt of `rec`, `m` for the change mode of `rec`, and `c` for the candidate of `rec`.
The structure holds the facts of a record of that kind (`SearchContext.RecordFacts`), and two facts
about the dust action `.allowDustChange`. -/
structure DustRecordFacts (sc : SearchContext) (lists : SearchLists) (v : WalletView)
    (rec : AttemptRecord) : Prop extends sc.RecordFacts lists v .withChange rec where
  /-- When `m` has one shielded change output, and the surplus of the record is positive or the
  caller gave a change memo, `c` is admissible in `m` in the rule context of `a` with the dust
  action `.allowDustChange`. -/
  admissibleAllowDust : rec.record.changeMode.IsOneShieldedOutput →
    sc.settings.AllowsChangeValue rec.record.surplus.val →
    Admissible ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
      rec.record.candidate rec.record.changeMode
  /-- When `m` has one shielded change output, and the surplus of the record is positive or the
  caller gave a change memo, `c` is sufficient in `m` in the rule context of `a` with the dust
  action `.allowDustChange`. -/
  sufficientAllowDust : rec.record.changeMode.IsOneShieldedOutput →
    sc.settings.AllowsChangeValue rec.record.surplus.val →
    Sufficient ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
      rec.record.candidate rec.record.changeMode

/-- The facts of the record of the kind `RecordKind.withChange`. Let the fixed context have the
guarantees, let the lists agree with the view, and let the function for a request return the value
`run` of a search with the record `rec` of that kind. Then the facts of
`SearchContext.DustRecordFacts` hold for `rec`. -/
theorem dustRecord_facts_of_runRequest (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    {run : SearchRun} (hrun : sc.runRequest lists = .ok run) {rec : AttemptRecord}
    (hrec : run.records.withChange = some rec) : sc.DustRecordFacts lists v rec := by
  have hfacts := record_facts_of_runRequest (k := .withChange) hg hagree hrun hrec
  have hallow : rec.record.changeMode.IsOneShieldedOutput →
      sc.settings.AllowsChangeValue rec.record.surplus.val →
      Admissible ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
        rec.record.candidate rec.record.changeMode ∧
      Sufficient ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
        rec.record.candidate rec.record.changeMode := by
    intro hone hvalue
    rw [hfacts.surplusEq] at hvalue
    have hv3 := hfacts.ruleV3
    have hv0 := hfacts.ruleV0
    have hv2 := hfacts.ruleV2
    obtain ⟨x, hmode⟩ := hone.exists_eq
    rw [hmode] at hv3 hv0 hv2 hvalue ⊢
    exact ⟨admissible_withDustAction_allowDustChange hv3 hfacts.inRange hv0 hv2 hvalue,
      sufficient_withDustAction_allowDustChange hv3 hfacts.inRange hv0 hv2 hvalue⟩
  exact
    { toRecordFacts := hfacts
      admissibleAllowDust := fun h hvalue => (hallow h hvalue).1
      sufficientAllowDust := fun h hvalue => (hallow h hvalue).2 }

/-! ## The report -/

/-- The facts of a report "change would be dust" with the surplus `surplus` and the change threshold
`threshold`. The arguments are the fixed context `sc`, the lists of the search `lists`, the view
`v`, the value `run` of the search, its record `rec` of the kind `RecordKind.withChange`, and the
two values of the report. -/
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
  an amount, for the settings of rule V1 of the rule context of the attempt of `rec`. -/
  thresholdEq : threshold = rec.record.changeMode.changeThreshold?
    (sc.attemptContext rec.attempt).settings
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
  rcases failureReport_cases sc lists run.records with ⟨rec, hrec, hr⟩ | ⟨_, _, _, hr⟩ | hrec
  rotate_left
  · rw [hr] at hrep
    nomatch hrep
  · rw [hrec, failureReport_empty_eq_ok_iff] at hrep
    obtain ⟨entries, _, hchoice⟩ := hrep
    exact absurd hchoice (sc.chooseReason_ne_changeWouldBeDust lists entries surplus threshold)
  · rw [hr] at hrep
    have hreason : sc.dustReason rec = .changeWouldBeDust surplus threshold :=
      Option.some.inj (Except.ok.inj hrep)
    rw [dustReason, FailureReason.changeWouldBeDust.injEq] at hreason
    obtain ⟨hsurplus, hthreshold⟩ := hreason
    have hfacts := dustRecord_facts_of_runRequest hg hagree hrun hrec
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
    exact runRequest_allowDustChange hg hc hagree hpass hvalid
      hfacts.attemptMem hnote hfacts.notSplit hlim hsuff hlb

end SearchContext

end InputSelection
