import InputSelection.NoChangeFacts
import InputSelection.FreeInputFee
import InputSelection.ProposalTests

/-!
# Reports and proposals without a change output

This module holds the theorems about a change mode without a change output in the report of a search
and in the proposal of a request:

* the record of the kind `RecordKind.withoutChange` has a change mode without a change output and a
  positive surplus, and the inputs of its candidate are worth the payouts, the mode fee and that
  surplus (`SearchContext.RecordFacts.noChangeOutput`). The same holds for the candidate of the
  reason "the surplus has no destination", from a record or from an all-notes call
  (`SearchContext.runRequestReport_surplusHasNoDestination_noChangeOutput`);
* a balance without a change output has no change value, and its fee is the mode fee plus the
  surplus (`SearchContext.noChangeOutput_of_balanceCall`); the same holds for the balance of every
  proposal without a change output (`SearchContext.proposeRequest_noChangeOutput`);
* a proposal without a change output has no further input. Without a sweep, it has no free input
  (`SearchContext.runRequest_finishProposal_of_not_hasChangeOutput`). With a sweep, it has no
  further note (`SearchContext.sweep_hasChangeOutput` of the module `SweepFacts`), and the wallet
  adds no free input.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt}

/-! ## The record and the report -/

/-- The record of the kind `RecordKind.withoutChange`. Let the facts of `SearchContext.RecordFacts`
hold for that kind and the record `rec`. Then the change mode of `rec` is
`noChangeOutput successor?` for some `successor?`; the surplus of `rec` is positive; and the input
totals of the candidate of `rec` sum to the payouts with the ZIP 233 amount, plus the mode fee, plus
that surplus. -/
theorem RecordFacts.noChangeOutput {rec : AttemptRecord}
    (h : sc.RecordFacts lists v .withoutChange rec) :
    (∃ successor?, rec.record.changeMode = .noChangeOutput successor?) ∧
      0 < rec.record.surplus.val ∧
      sumClasses rec.record.candidate.totals =
        sc.payouts.total +
          sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext rec.attempt) rec.record.changeMode
            rec.record.candidate.counts +
          rec.record.surplus.val := by
  obtain ⟨successor?, hm⟩ := ChangeMode.exists_eq_of_not_hasChangeOutput
    ((ChangeMode.recordKind_eq_withoutChange_iff _).mp h.kindEq)
  refine ⟨⟨successor?, hm⟩, Nat.pos_of_ne_zero fun hzero => h.notRuleV1 ?_, ?_⟩
  · rw [h.surplusEq] at hzero
    rw [hm] at hzero ⊢
    exact ruleV1Holds_noChangeOutput_of_surplus_eq_zero hzero
  · have hbal := ruleV0_balance h.ruleV0
    rw [(sc.ruleContext_hasModeFee rec.attempt.kind).modeFee_eq, ruleContext_payouts] at hbal
    rw [h.surplusEq]
    exact hbal

/-- The reason "the surplus has no destination" is about a change mode without a change output.

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the size estimate
satisfies `LayoutContext.ValidEstimate`; and the function for a request with its report returns a
failure with that reason, the surplus `surplus` and the value `listed`.

Conclusion: the surplus is positive, and there are an attempt `a` of the list, a candidate `c`
and a `successor?` with these properties:

* `listed` is `true` exactly when the change strategy lists a change mode with a change output for
  `a`;
* the change strategy lists `noChangeOutput successor?` for `a`, `c` passes the limit test in it,
  and rule V1 does not hold for `c` in it;
* the input totals of `c` sum to the payouts with the ZIP 233 amount, plus the mode fee without a
  change output, plus `surplus`. -/
theorem runRequestReport_surplusHasNoDestination_noChangeOutput (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hvalid : sc.layout.ValidEstimate) {surplus : Zatoshis}
    {listed : Bool} (h : sc.runRequestReport lists =
      .ok (.failure (some (.surplusHasNoDestination surplus listed)))) :
    0 < surplus.val ∧ ∃ a ∈ sc.attempts lists, ∃ c successor?,
      (listed = true ↔ ListsChangeOutput (sc.listedModes a.kind a.sourceSummary)) ∧
      .noChangeOutput successor? ∈ sc.listedModes a.kind a.sourceSummary ∧
      sc.PassesLimitTest a c (.noChangeOutput successor?) ∧
      ¬ (sc.attemptContext a).RuleV1Holds c (.noChangeOutput successor?) ∧
      sumClasses c.totals = sc.payouts.total +
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) (.noChangeOutput successor?)
          c.counts + surplus.val := by
  obtain ⟨_, _, _, _, hcases⟩ := runRequestReport_surplusHasNoDestination_facts hg hagree hvalid h
  rcases hcases with
    ⟨rec, _, hs, hlisted, hfacts⟩ | ⟨_, hlisted, entries, pre, e, post, hfacts⟩
  · obtain ⟨⟨successor?, hm⟩, hpos, hsum⟩ := hfacts.noChangeOutput
    have hl := hfacts.listed
    have hlim := hfacts.limitTest
    have hv1 := hfacts.notRuleV1
    rw [hm] at hl hlim hv1 hsum
    rw [hs]
    exact ⟨hpos, rec.attempt, hfacts.attemptMem, _, successor?, hlisted, hl, hlim, hv1, hsum⟩
  · have he : e ∈ entries := by
      rw [hfacts.entriesEq]
      exact List.mem_append_cons_self
    obtain ⟨ha, hl, _⟩ := entry_pair_of_mem_allNotesCalls hfacts.calls he
    obtain ⟨_, _, hv0, _, hv1, hs⟩ := Candidate.balanceCall_eq_fails_changeBelowThreshold
      (sc.ruleContext_hasModeFee e.attempt.kind)
      (balanceCall_eq_fails_of_mem_allNotesCalls hfacts.calls he hfacts.resultEq)
    obtain ⟨successor?, hm⟩ := ChangeMode.exists_eq_of_not_hasChangeOutput hfacts.noChangeOutput
    have hlim : sc.PassesLimitTest e.attempt e.candidate e.changeMode :=
      hfacts.within e he (Or.inr ⟨_, hfacts.resultEq⟩)
    have hbal := ruleV0_balance hv0
    rw [(sc.ruleContext_hasModeFee e.attempt.kind).modeFee_eq, ruleContext_payouts, ← hs] at hbal
    rw [hm] at hl hlim hbal hs hv1
    refine ⟨Nat.pos_of_ne_zero fun hzero => hv1 ?_, e.attempt, ha, e.candidate, successor?,
      iff_of_true hlisted (hfacts.listsChangeOutput
        (hg.baseLists e.attempt.kind e.attempt.sourceSummary).successorsFollow), hl,
      hlim, hv1, hbal⟩
    rw [hs] at hzero
    exact ruleV1Holds_noChangeOutput_of_surplus_eq_zero hzero

/-! ## The balance and the fee of a proposal -/

/-- The balance without a change output. If the call of the balance function for the candidate `c`
in a change mode `m` without a change output, in the rule context of the attempt `a`, returns `b`,
then `b` has no change value, and the fee of `b` is the mode fee of `c` plus its surplus. -/
theorem noChangeOutput_of_balanceCall {c : Candidate} {m : ChangeMode} {b : TransactionBalance}
    (hchange : ¬ m.HasChangeOutput) (hb : sc.balanceCall a c m = .ok b) :
    b.changeValues = [] ∧
      b.feePaid.val = sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts +
        (sc.attemptContext a).surplus c m := by
  obtain ⟨successor?, hm⟩ := ChangeMode.exists_eq_of_not_hasChangeOutput hchange
  subst hm
  have hv1 := ruleV1Result?_of_balanceCall hb
  rw [RuleContext.ruleV1Result?_eq, (sc.ruleContext_hasModeFee a.kind).modeFee_eq] at hv1
  obtain ⟨hvalues, hfee⟩ := RuleV1Result.mk.inj (eq_of_noChangeRuleV1_eq_some hv1)
  exact ⟨List.map_eq_nil_iff.mp hvalues, hfee⟩

variable {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
  {sweep? : Option SweepPlan}

/-- A proposal without a change output. Let the lists agree with the view `v`, let the function for
the proposal of a request return the result `P`, and let the change mode of `P` have no change
output. Then the balance of `P` has no change value, and the transaction of `P` pays the mode fee
plus the surplus. -/
theorem proposeRequest_noChangeOutput (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P))
    (hchange : ¬ P.changeMode.HasChangeOutput) :
    P.balance.changeValues = [] ∧
      P.balance.feePaid.val =
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext P.attempt) P.changeMode
            P.candidate.counts +
          (sc.attemptContext P.attempt).surplus P.candidate P.changeMode := by
  obtain ⟨_, _, _, _, htested, _⟩ := proposeRequest_tested hagree h
  exact noChangeOutput_of_balanceCall hchange htested.balanceCall_eq

/-! ## No free input -/

/-- A proposal without a change output has no free input.

Hypotheses: the fixed context has the guarantees; the lists agree with the view `v`; the function
for a request returns the value `r` of a search; the outcome of `r` is `.result a notes m b`; the
unswept proposal is `.passes mu bu`; the change mode `mu` has no change output; and the wallet does
not sweep (`SearchContext.sweepPlan?`).

Conclusion: the proposal of the result is the unswept proposal, with the attempt `a`, the notes
`notes`, the change mode `mu` and the balance `bu`. -/
theorem runRequest_finishProposal_of_not_hasChangeOutput {r : SearchRun} {notes : Pool → List Note}
    {m mu : ChangeMode} {b bu : TransactionBalance} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hp : sc.unsweptProposal a notes m b ((splitsOf []).map fun f => f a.kind a.sourceSummary) =
      .passes mu bu)
    (hchange : ¬ mu.HasChangeOutput) (hplan : sc.sweepPlan? a sweep? = none) :
    sc.finishProposal lists splitsOf sweep? a notes m b =
      { attempt := a, notes := notes, changeMode := mu, balance := bu } :=
  FreeInputsSound.eq_unswept_of_not_hasChangeOutput
    (runRequest_finishProposal_sound_of_none hg hagree h hr hp hplan) hchange

end SearchContext

end InputSelection
