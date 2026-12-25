import InputSelection.ProposalTests

/-!
# Transparent change in reports and proposals

This module holds the theorems about transparent change in the report "change would be dust" and in
the proposal of a request:

* the report: the candidate of the record is sufficient with the dust action `allowDustChange`
  exactly when the surplus is at least the relay dust threshold of the change output
  (`SearchContext.DustRecordFacts.sufficientAllowDust_transparent_iff`), and the request with that
  dust action then has a result, when the fee rule returns no error
  (`SearchContext.DustReportFacts.proposeRequest_result_transparent`);
* the balance: a balance with transparent change has one change value, at least the relay dust
  threshold, and pays exactly the mode fee (`SearchContext.transparentChange_of_balanceCall`);
* the proposal: no proposal of a request has a transparent change output below its relay dust
  threshold (`SearchContext.proposeRequest_transparentChange`), because every proposal passes the
  tests of the module `ProposalTests`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt}

/-! ## The reason "change would be dust" -/

/-- The record of the kind `RecordKind.withChange` for transparent change. Let the facts of
`SearchContext.DustRecordFacts` hold for the record `rec`, and let the change mode of `rec` be the
transparent change output `o`. Then the candidate of `rec` is sufficient in that change mode, in the
rule context of the attempt of `rec` with the dust action `.allowDustChange`, exactly when the
surplus of `rec` is at least the relay dust threshold of `o`. -/
theorem DustRecordFacts.sufficientAllowDust_transparent_iff {rec : AttemptRecord}
    (hrec : sc.DustRecordFacts lists v rec) {o : TransparentChange}
    (hm : rec.record.changeMode = .transparent o) :
    Sufficient ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
        rec.record.candidate rec.record.changeMode ↔
      relayDustThreshold o.size ≤ rec.record.surplus.val := by
  have hv3 := hrec.ruleV3
  have hv0 := hrec.ruleV0
  have hv2 := hrec.ruleV2
  rw [hrec.surplusEq]
  rw [hm] at hv3 hv0 hv2 ⊢
  exact (sufficient_iff_admissible_transparent ..).trans
    (admissible_transparent_allowDustChange_iff hv3 hrec.inRange hv0 hv2)

/-- The proposal for a report "change would be dust" with transparent change.

Hypotheses: the facts of `SearchContext.DustReportFacts` hold for the record `rec` and the surplus
`surplus` of the report; the change mode of `rec` is the transparent change output `o`; the surplus
is at least the relay dust threshold of `o`; and no call of the wallet in the search within an
attempt that the wallet searches for the fixed context `sc.withDustAction .allowDustChange` returns
the error of the fee rule.

Conclusion: the function `SearchContext.proposeRequest` for that fixed context returns a result, for
every `splitsOf` and every `sweep?`. The theorem has no hypothesis on a lower-bound mode, because
transparent change is one for every attempt. -/
theorem DustReportFacts.proposeRequest_result_transparent {run : SearchRun} {rec : AttemptRecord}
    {surplus : Zatoshis} {threshold : Option Zatoshis}
    (hfacts : sc.DustReportFacts lists v run rec surplus threshold) {o : TransparentChange}
    (hm : rec.record.changeMode = .transparent o) (hle : relayDustThreshold o.size ≤ surplus.val)
    (hnofee : ∀ a' ∈ (sc.withDustAction .allowDustChange).searched lists,
      ¬ (sc.withDustAction .allowDustChange).FeeErrorCall lists a')
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) :
    ∃ P, (sc.withDustAction .allowDustChange).proposeRequest lists splitsOf sweep? =
      .ok (.result P) := by
  rw [hfacts.surplusEq] at hle
  exact hfacts.proposeRequest_result
    ((hfacts.record.sufficientAllowDust_transparent_iff hm).mpr hle)
    (fun _ => by
      rw [hm]
      exact sc.lowerBoundModeFor_transparent rec.attempt o) hnofee splitsOf sweep?

/-! ## The balance of a proposal -/

/-- The balance with transparent change. If the call of the balance function for the candidate `c`
in the transparent change output `o`, in the rule context of the attempt `a`, returns `b`, then `b`
has one change value, which is at least the relay dust threshold of `o`, and the fee of `b` is
exactly the mode fee of `c`. -/
theorem transparentChange_of_balanceCall {c : Candidate} {o : TransparentChange}
    {b : TransactionBalance} (hb : sc.balanceCall a c (.transparent o) = .ok b) :
    (∃ value, b.changeValues = [value] ∧ relayDustThreshold o.size ≤ value.val) ∧
      b.feePaid.val =
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) (.transparent o) c.counts := by
  have hv1 := ruleV1Result?_of_balanceCall hb
  rw [RuleContext.ruleV1Result?_eq, (sc.ruleContext_hasModeFee a.kind).modeFee_eq] at hv1
  obtain ⟨hres, hle⟩ := ChangeMode.applyRuleV1_transparent hv1
  obtain ⟨hvalues, hfee⟩ := RuleV1Result.mk.inj hres
  obtain ⟨value, hvalue, hval⟩ := List.map_eq_singleton_iff.mp hvalues
  exact ⟨⟨value, hvalue, by rw [hval]; exact hle⟩, hfee⟩

variable {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
  {sweep? : Option SweepPlan}

/-! ## The proposals of a request -/

/-- No proposal has a transparent change output below its relay dust threshold.

Hypotheses: the lists agree with the view `v`; the function for the proposal of a request returns
the result `P`; and the change mode of `P` is the transparent change output `o`.

Conclusion: the balance of `P` has one change value, which is at least the relay dust threshold of
`o`, and the transaction of `P` pays exactly the mode fee. The theorem holds with and without a
sweep, and has no hypothesis on `splitsOf` and `sweep?`. -/
theorem proposeRequest_transparentChange (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) {o : TransparentChange}
    (hm : P.changeMode = .transparent o) :
    (∃ value, P.balance.changeValues = [value] ∧ relayDustThreshold o.size ≤ value.val) ∧
      P.balance.feePaid.val = sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext P.attempt)
        P.changeMode (Candidate.ofNotes P.notes).counts := by
  obtain ⟨splits?, a, htested⟩ := proposeRequest_tested hagree h
  have hb := htested.tests.balance
  rw [← htested.attempt_eq, hm] at hb
  rw [hm]
  exact transparentChange_of_balanceCall hb

end SearchContext

end InputSelection
