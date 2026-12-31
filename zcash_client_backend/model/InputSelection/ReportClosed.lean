import InputSelection.ReportLimit

/-!
# The reason "closed value pool"

This module holds the theorems about a report with the reason "closed value pool". The wallet reads
the value pool from the first entry of the all-notes calls whose result is the error
`ModeError.closedPoolDeposit`.

* Rule V2 for a selection, in a rule context with the mode fee under a fee rule. Let `x` be a value
  pool in the first stage of closure, and let the change go to `x`. Let the payouts with the ZIP 233
  amount, plus the mode fee of the candidate of all eligible notes of an attempt with the source
  value pool `x`, be 0. Then rule V2 fails at `x` for every selection of the eligible notes with a
  note in each source value pool of the attempt (`Selection.not_ruleV2At_of_outflow_eq_zero`).
* An entry with the error `ModeError.closedPoolDeposit` at `x`, for lists that agree with the view
  and pass the test of the range: the candidate of all eligible notes of its attempt passes rule V0
  in its change mode, and rule V2 fails at `x` and holds at every value pool before `x`
  (`SearchContext.ClosedEntryFacts`, `SearchContext.closedPoolDeposit_facts_of_mem_allNotesCalls`).
  Under the guarantees, `x` is in the first stage of closure, the change of the entry goes to `x`,
  and the attempt of the entry has the kind `general`. The notes of `x` are the only source class of
  the candidate, by rule V3, so the attempt has the only source value pool `x` and no transparent
  output. The payouts with the ZIP 233 amount, plus the mode fee, are 0, because rule V2 holds when
  they are positive. So rule V2 fails at `x` for every selection of the eligible notes of the
  attempt with a note in `x`.
* The report, for lists that agree with the view and a size estimate that satisfies
  `LayoutContext.ValidEstimate`: when the function for a request with its report returns "closed
  value pool" with the value pool `x`, no entry covers the payouts, and the first entry with that
  error has these facts (`SearchContext.ClosedReportFacts`,
  `SearchContext.runRequestReport_closedValuePool_facts`).
* The fee rule: under the guarantees, a request with this report has a fee rule with the minimum fee
  0 (`SearchContext.minimumFee_eq_zero_of_closedValuePool`). The condition is necessary and not
  sufficient: with a payment of a positive value, the same fee rule can give a result.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Rule V2 for a selection of eligible notes -/

/-- Rule V2 fails for every selection when no value leaves the transaction.

Hypotheses: `ctx` has the mode fee under `rule`; the value pool `x` is in the first stage of
closure; the change of `m` goes to `x`; `E` holds the eligible notes of an attempt over the floor
`floor`, and `x` is a source value pool of the attempt; the payouts with the ZIP 233 amount, plus
the mode fee in `m` of the candidate of all eligible notes, are 0; and the selection `s` of `E`
holds a note in each source value pool of the attempt.

Conclusion: rule V2 at the surplus fails at `x` for the candidate of `s` in `m`. -/
theorem Selection.not_ruleV2At_of_outflow_eq_zero {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {m : ChangeMode} {x : Pool} {floor : Nat} {E : EligibleNotes floor}
    (hfee : ctx.HasModeFee lctx rule) (hx : ctx.closures x = .firstStage)
    (hdest : changePool m.destination = some x)
    (hzero : ctx.payouts.total + ctx.modeFee m E.allNotes.candidate.counts = 0)
    {s : Selection E} (hsome : ∀ y, E.attemptSources y = true → s.notes y ≠ [])
    (hsrc : E.attemptSources x = true) :
    ¬ RuleV2At ctx.closures s.candidate.counts s.candidate.totals ctx.payouts m.destination
      (ctx.surplus s.candidate m) x := by
  have hfeeLe : ctx.modeFee m s.candidate.counts ≤ ctx.modeFee m E.allNotes.candidate.counts := by
    rw [hfee.modeFee_eq, hfee.modeFee_eq]
    exact LayoutContext.modeFeeUnder_le_of_counts_le (s.leSameSources_allNotes hsome) lctx rule ctx
      m
  have hv0 : RuleV0 ctx s.candidate m := by
    unfold RuleV0
    omega
  rw [ruleV2At_form2_iff hx hdest ((s.countsAgree_candidate.totals_pos_iff (.notes x)).mpr
    (List.length_pos_iff.mpr (hsome x hsrc))) (fun k => (s.countsAgree_candidate k).mp)
    (ruleV0_balance hv0)]
  have hle := ctx.payouts.outflowExcept_le_total_add_fee (ctx.modeFee m s.candidate.counts) x
  omega

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {entries : List AllNotesEntry} {e : AllNotesEntry}

/-! ## An entry with the error "closed pool deposit" -/

/-- The facts of an entry `e` with the error `.closedPoolDeposit x`. The arguments are the fixed
context `sc`, the view `v`, the entry `e` and the value pool `x`. Write `a` for the attempt of `e`,
`m` for its change mode, and `A` for its candidate. The facts hold in the rule context of `a`. -/
structure ClosedEntryFacts (sc : SearchContext) (v : WalletView) (e : AllNotesEntry) (x : Pool) :
    Prop where
  /-- Rule V0 holds for `A` in `m`: the candidate is worth at least the payouts with the ZIP 233
  amount plus the mode fee of `A` in `m`. -/
  ruleV0 : RuleV0 (sc.attemptContext e.attempt) e.candidate e.changeMode
  /-- Rule V2 at the surplus fails at `x` for `A` in `m`. -/
  notRuleV2 : ¬ RuleV2At sc.closures e.candidate.counts e.candidate.totals sc.payouts
    e.changeMode.destination ((sc.attemptContext e.attempt).surplus e.candidate e.changeMode) x
  /-- Rule V2 at the surplus holds for `A` in `m` at every value pool before `x` in the pool
  order. -/
  ruleV2Before : ∀ y, y.index < x.index →
    RuleV2At sc.closures e.candidate.counts e.candidate.totals sc.payouts
      e.changeMode.destination ((sc.attemptContext e.attempt).surplus e.candidate e.changeMode) y
  /-- Under the guarantees, `x` is in the first stage of closure. -/
  firstStage : sc.Guarantees → sc.closures x = .firstStage
  /-- Under the guarantees, the change of `m` goes to `x`. -/
  changePoolEq : sc.Guarantees → changePool e.changeMode.destination = some x
  /-- Under the guarantees, `a` has the kind `general`. -/
  kindEq : sc.Guarantees → e.attempt.kind = .general
  /-- Under the guarantees, the notes of `x` are the only source class of `A`. -/
  onlySource : sc.Guarantees → e.candidate.sourceSummary.OnlySource x
  /-- Under the guarantees, `x` is the only source value pool of `a`. -/
  sourcesEq : sc.Guarantees → e.attempt.sources = PoolSet.single x
  /-- Under the guarantees, `a` has no transparent output: `a.outputs = []`. -/
  outputsEq : sc.Guarantees → e.attempt.outputs = []
  /-- Under the guarantees, the payouts with the ZIP 233 amount, plus the mode fee of `A` in `m`,
  are 0. -/
  outflowEq : sc.Guarantees →
    sc.payouts.total + (sc.attemptContext e.attempt).modeFee e.changeMode e.candidate.counts = 0
  /-- Under the guarantees, for every selection `s` of the eligible notes of `a` with a note in `x`,
  rule V2 at the surplus fails at `x` for the candidate of `s` in `m`. -/
  selections : sc.Guarantees → ∀ s : Selection
      (v.attemptEligible sc.params.floor e.attempt.sources e.attempt.locks e.attempt.outputs),
      s.notes x ≠ [] →
      ¬ RuleV2At sc.closures s.candidate.counts s.candidate.totals sc.payouts
        e.changeMode.destination ((sc.attemptContext e.attempt).surplus s.candidate e.changeMode) x

/-- The facts of an entry with the error `.closedPoolDeposit x`. Let the lists agree with the view
and pass the test of the range, let the all-notes calls return the entries `entries`, and let the
result of the entry `e` of `entries` be the error `.closedPoolDeposit x`. Then the facts of
`SearchContext.ClosedEntryFacts` hold for `e` and `x`. -/
theorem closedPoolDeposit_facts_of_mem_allNotesCalls (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) {x : Pool}
    (hr : e.result = .error (.closedPoolDeposit x)) : sc.ClosedEntryFacts v e x := by
  obtain ⟨ha, _, _⟩ := entry_pair_of_mem_allNotesCalls h he
  have hfee := sc.ruleContext_hasModeFee e.attempt.kind
  have hcand := candidate_eq_of_mem_allNotesCalls hagree hpass h he
  obtain ⟨hv3, _, hv0, hfail, hbefore⟩ := Candidate.balanceCall_eq_fails_closedPoolDeposit hfee
    (balanceCall_eq_fails_of_mem_allNotesCalls h he hr)
  have hsrc : e.candidate.sources = e.attempt.sources := by
    rw [hcand]
    exact Selection.sources_candidate_eq_of_ne_nil
      fun y hy => sc.attemptNotes_ne_nil_of_mem_attempts hagree ha hy
  have husable := sourcesUsable_of_mem_attempts ha hsrc
  have hfirst : sc.Guarantees → sc.closures x = .firstStage := fun hg =>
    closures_eq_firstStage_of_not_ruleV2At (hg.rules e.attempt.kind) husable hv3 hfail
  have hdest : sc.Guarantees → changePool e.changeMode.destination = some x := fun hg =>
    Decidable.byContradiction fun hne =>
      hfail (ruleV2At_of_changePool_ne (hg.rules e.attempt.kind) husable hv3 hne _)
  have hagreeC : e.candidate.CountsAgree := by
    rw [hcand]
    exact Selection.countsAgree_candidate _
  have honly : sc.Guarantees → e.candidate.sourceSummary.OnlySource x := fun hg =>
    ruleV3_firstStage_onlySource (hg.rules e.attempt.kind).listedFirstStageOnlySource hv3 x
      (hfirst hg) (hdest hg)
  have hsummary : e.candidate.sourceSummary = e.attempt.sourceSummary := by
    rw [hcand] at hsrc ⊢
    exact Attempt.sourceSummary_ofNotes hsrc
  have hzero : sc.Guarantees → sc.payouts.total +
      (sc.attemptContext e.attempt).modeFee e.changeMode e.candidate.counts = 0 := fun hg =>
    Nat.eq_zero_of_not_pos fun hpos =>
      hfail ((ruleV2Holds_iff_of_changePool_firstStage (hg.rules e.attempt.kind) hagreeC husable
        hv3 hv0 (hfirst hg) (hdest hg)).mpr hpos x)
  have hsources : sc.Guarantees → e.attempt.sources = PoolSet.single x := fun hg =>
    hsrc.symm.trans (honly hg).1
  have hsingle : sc.Guarantees → ∀ y, e.attempt.sources y = true ↔ y = x := fun hg y => by
    rw [hsources hg]
    exact PoolSet.single_eq_true_iff x y
  refine
    { ruleV0 := hv0
      notRuleV2 := hfail
      ruleV2Before := hbefore
      firstStage := hfirst
      changePoolEq := hdest
      kindEq := fun hg => ?_
      onlySource := honly
      sourcesEq := hsources
      outputsEq := fun hg => ?_
      outflowEq := hzero
      selections := fun hg _ hnote => Selection.not_ruleV2At_of_outflow_eq_zero hfee (hfirst hg)
        (hdest hg) (hcand ▸ hzero hg) (fun y hy => (hsingle hg y).mp hy ▸ hnote)
        ((hsingle hg x).mpr rfl) }
  · cases hk : e.attempt.kind with
    | general => rfl
    | paymentPool =>
      exact absurd (ruleV2_of_mem_attempts_of_paymentPool hg ha hk hsrc hv3 _ x) hfail
  · have hnone := (honly hg).2
    rw [hsummary] at hnone
    cases ho : e.attempt.outputs with
    | nil => rfl
    | cons o os =>
      rw [Attempt.sourceSummary, ho] at hnone
      nomatch hnone

/-! ## The report -/

/-- The facts of a report "closed value pool" with the value pool `x`. The arguments are the fixed
context `sc`, the lists of the search `lists`, the view `v`, the value pool `x`, the entries
`entries` of the all-notes calls, and their decomposition `pre ++ e :: post` at the entry `e` that
the wallet reads. -/
structure ClosedReportFacts (sc : SearchContext) (lists : SearchLists) (v : WalletView) (x : Pool)
    (entries pre : List AllNotesEntry) (e : AllNotesEntry) (post : List AllNotesEntry) :
    Prop where
  /-- The all-notes calls return the entries `entries`. -/
  calls : sc.allNotesCalls lists = .ok entries
  /-- No entry covers the payouts. -/
  noneCovers : ∀ e' ∈ entries, ¬ e'.CoversPayouts
  /-- The entries are `pre ++ e :: post`. -/
  entriesEq : entries = pre ++ e :: post
  /-- The result of no entry of `pre` is an error `.closedPoolDeposit y`. -/
  before : ∀ e' ∈ pre, ∀ y, e'.result ≠ .error (.closedPoolDeposit y)
  /-- The result of `e` is the error `.closedPoolDeposit x`. -/
  resultEq : e.result = .error (.closedPoolDeposit x)
  /-- The candidate of `e` is the candidate of all eligible notes of its attempt in the view. -/
  candidateEq : e.candidate =
    (v.attemptEligible sc.params.floor e.attempt.sources e.attempt.locks
      e.attempt.outputs).allNotes.candidate
  /-- The facts of `SearchContext.ClosedEntryFacts` hold for `e` and `x`. -/
  entry : sc.ClosedEntryFacts v e x

/-- The reason "closed value pool".

Hypotheses: the lists agree with the view; the size estimate satisfies
`LayoutContext.ValidEstimate`; and the function for a request with its report returns a failure
with the reason "closed value pool" and the value pool `x`.

Conclusion: the all-notes calls return entries `entries`, and `entries` is `pre ++ e :: post` with
the facts of `SearchContext.ClosedReportFacts`: no entry covers the payouts, `e` is the first entry
with the error `.closedPoolDeposit x`, its candidate is the candidate of all eligible notes of its
attempt, and the facts of `SearchContext.ClosedEntryFacts` hold for it. -/
theorem runRequestReport_closedValuePool_facts (hagree : lists.AgreesWith v sc.params)
    (hvalid : sc.layout.ValidEstimate) {x : Pool}
    (h : sc.runRequestReport lists = .ok (.failure (some (.closedValuePool x)))) :
    ∃ entries pre e post, sc.ClosedReportFacts lists v x entries pre e post := by
  obtain ⟨run, entries, hrun, hno, hrec, hpass, hcalls, hchoice⟩ :=
    exists_entries_of_runRequestReport_eq_failure (fun _ _ h' => FailureReason.noConfusion h')
      (fun _ _ h' => FailureReason.noConfusion h') h
  obtain ⟨hwithin, hnoSurplus, pre, e, post, hl, hpre, hr⟩ :=
    (sc.chooseReason_eq_closedValuePool_iff lists entries x).mp hchoice
  have hnone : ∀ e' ∈ entries, ¬ e'.CoversPayouts := fun e' he' hcov => by
    obtain ⟨_, ⟨s, hs⟩, _⟩ := noChangeOutput_of_entryLayout_withinLimits hagree hvalid hrun hno hrec
      hcalls he' hcov (hwithin e' he' hcov)
    exact hnoSurplus e' he' s hs
  have he : e ∈ entries := by
    rw [hl]
    exact List.mem_append_cons_self
  exact ⟨entries, pre, e, post,
    { calls := hcalls
      noneCovers := hnone
      entriesEq := hl
      before := hpre
      resultEq := hr
      candidateEq := candidate_eq_of_mem_allNotesCalls hagree hpass hcalls he
      entry := closedPoolDeposit_facts_of_mem_allNotesCalls hagree hpass hcalls he hr }⟩

/-- The fee rule of a request with the reason "closed value pool".

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the size estimate
satisfies `LayoutContext.ValidEstimate`; and the function for a request with its report returns a
failure with the reason "closed value pool" and the value pool `x`.

Conclusion: the minimum fee of the fee rule is 0. So, under the first three hypotheses, a wallet
whose fee rule has a positive minimum fee never reports this reason. The converse is false: with the
minimum fee 0, a request with a positive payment can have a result. -/
theorem minimumFee_eq_zero_of_closedValuePool (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hvalid : sc.layout.ValidEstimate) {x : Pool}
    (h : sc.runRequestReport lists = .ok (.failure (some (.closedValuePool x)))) :
    sc.feeRule.minimumFee = 0 := by
  obtain ⟨_, _, e, _, hf⟩ := runRequestReport_closedValuePool_facts hagree hvalid h
  have hzero := hf.entry.outflowEq hg
  rw [attemptContext_eq, (sc.ruleContext_hasModeFee e.attempt.kind).modeFee_eq] at hzero
  have hle := sc.layout.minimumFee_le_modeFeeUnder sc.feeRule (sc.ruleContext e.attempt.kind)
    e.changeMode e.candidate.counts
  omega

end SearchContext

end InputSelection
