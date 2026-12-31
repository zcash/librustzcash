import InputSelection.ReportLimit

/-!
# The reason "closed value pool"

This module holds the theorems about a report with the reason "closed value pool". The wallet reads
the value pool from the first entry of the all-notes calls whose result is the error
`ModeError.closedPoolDeposit`.

* Rule V2 for a selection, in a rule context with the mode fee under a fee rule. Let `x` be a value
  pool in the first stage of closure. Let the change go to `x`, and let `x` be the only source value
  pool of an attempt. Let the candidate of all eligible notes of the attempt pass rule V0, and let
  rule V2 fail at `x` for that candidate. Then rule V2 fails at `x` for every selection of the
  eligible notes with a note in each source value pool that passes rule V0
  (`Selection.not_ruleV2At_of_allNotes`). When the attempt has another source value pool, a
  selection with fewer notes can pass rule V2.
* An entry with the error `ModeError.closedPoolDeposit` at `x`, for lists that agree with the view
  and pass the test of the range: the candidate of all eligible notes of its attempt passes rule V0
  in its change mode, and rule V2 fails at `x` and holds at every value pool before `x`
  (`SearchContext.ClosedEntryFacts`, `SearchContext.closedPoolDeposit_facts_of_mem_allNotesCalls`).
  Every source value pool of that candidate is usable, and its spend counts and input totals agree.
  So under the guarantees, `x` is in the first stage of closure, the change of the entry goes to
  `x`, the attempt of the entry has the kind `general`, and the payouts with the ZIP 233 amount,
  plus the mode fee, are at most the sum of the input totals of the input classes other than the
  notes of `x`.
* The report, for lists that agree with the view and a size estimate that satisfies
  `LayoutContext.ValidEstimate`: when the function for a request with its report returns "closed
  value pool" with the value pool `x`, no entry covers the payouts, and the first entry with that
  error has these facts (`SearchContext.ClosedReportFacts`,
  `SearchContext.runRequestReport_closedValuePool_facts`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Rule V2 for a selection of eligible notes -/

/-- Rule V2 fails for every selection when it fails for all eligible notes.

Hypotheses: `ctx` has the mode fee under `rule`; `E` holds the eligible notes of an attempt over the
floor `floor`; the selection `s` of `E` holds a note in each source value pool of the attempt; rule
V0 holds in `m` for the candidate of `s` and for the candidate of all eligible notes; the value pool
`x` is in the first stage of closure; the change of `m` goes to `x`, and `x` is the only source
value pool of the attempt; and rule V2 at the surplus fails at `x` for the candidate of all eligible
notes in `m`.

Conclusion: rule V2 at the surplus fails at `x` for the candidate of `s` in `m`. -/
theorem Selection.not_ruleV2At_of_allNotes {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {m : ChangeMode} {x : Pool} {floor : Nat} {E : EligibleNotes floor}
    (hfee : ctx.HasModeFee lctx rule) {s : Selection E}
    (hsome : ∀ y, E.attemptSources y = true → s.notes y ≠ [])
    (hv0 : RuleV0 ctx s.candidate m) (hv0A : RuleV0 ctx E.allNotes.candidate m)
    (hx : ctx.closures x = .firstStage)
    (hdest : changePool m.destination = some x) (hsrc : E.attemptSources = PoolSet.single x)
    (hA : ¬ RuleV2At ctx.closures E.allNotes.candidate.counts E.allNotes.candidate.totals
      ctx.payouts m.destination (ctx.surplus E.allNotes.candidate m) x) :
    ¬ RuleV2At ctx.closures s.candidate.counts s.candidate.totals ctx.payouts m.destination
      (ctx.surplus s.candidate m) x := by
  have hsx : E.attemptSources x = true := by
    rw [hsrc]
    exact PoolSet.single_self x
  have hnotes : E.notes x ≠ [] := by
    obtain ⟨n, hn⟩ := List.exists_mem_of_ne_nil (s.notes x) (hsome x hsx)
    exact List.ne_nil_of_mem (s.mem_eligible x n hn)
  have hpos : ∀ s' : Selection E, s'.notes x ≠ [] → 0 < s'.candidate.totals (.notes x) :=
    fun s' hs' => (s'.countsAgree_candidate.totals_pos_iff (.notes x)).mpr
      (List.length_pos_iff.mpr hs')
  have hzero : ∀ (s' : Selection E) (y : Pool), y ≠ x → s'.candidate.totals (.notes y) = 0 := by
    intro s' y hy
    have hys : E.attemptSources y = false := by
      rw [hsrc]
      exact (PoolSet.single_eq_false_iff x y).mpr hy
    exact (s'.countsAgree_candidate (.notes y)).mp (s'.counts_eq_zero_of_not_source hys)
  have hexcept : sumClassesExcept s.candidate.totals (.notes x) =
      sumClassesExcept E.allNotes.candidate.totals (.notes x) := by
    refine sumClassesExcept_congr fun j hj => ?_
    revert hj
    refine InputClass.of_notes_of_pool?_eq_none (P := fun j => j ≠ .notes x →
      s.candidate.totals j = E.allNotes.candidate.totals j) (fun y hy => ?_)
      (fun k hk _ => Selection.totals_eq_of_pool?_eq_none _ _ hk) j
    have hyx : y ≠ x := fun h => hy (congrArg InputClass.notes h)
    rw [hzero s y hyx, hzero E.allNotes y hyx]
  rw [ruleV2At_form2_iff hx hdest (hpos E.allNotes hnotes)
    (fun k => (E.allNotes.countsAgree_candidate k).mp) (ruleV0_balance hv0A),
    E.allNotes.countsAgree_candidate.sumClassesExcept_eq_zero_iff] at hA
  rw [ruleV2At_form2_iff hx hdest (hpos s (hsome x hsx))
    (fun k => (s.countsAgree_candidate k).mp) (ruleV0_balance hv0),
    s.countsAgree_candidate.sumClassesExcept_eq_zero_iff]
  have hfeeLe : ctx.modeFee m s.candidate.counts ≤ ctx.modeFee m E.allNotes.candidate.counts := by
    rw [hfee.modeFee_eq, hfee.modeFee_eq]
    exact LayoutContext.modeFeeUnder_le_of_counts_le (Candidate.ofNotes_counts_le s.counts_le _)
      lctx rule ctx m
  unfold Payouts.outflowExcept at hA ⊢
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
  /-- Under the guarantees, the payouts with the ZIP 233 amount plus the mode fee of `A` in `m` are
  at most the sum of the input totals of `A` in the input classes other than the notes of `x`. When
  `x` is the only source value pool of `a`, that sum is the total value of the transparent outputs
  that every candidate of `a` spends, so 0 when `a` has no such output. -/
  outflowLe : sc.Guarantees →
    sc.payouts.total + (sc.attemptContext e.attempt).modeFee e.changeMode e.candidate.counts ≤
      sumClassesExcept e.candidate.totals (.notes x)
  /-- Under the guarantees, let `x` be the only source value pool of `a`. For every selection `s` of
  the eligible notes of `a` with a note in each source value pool of `a`, if rule V0 holds for the
  candidate of `s` in `m`, then rule V2 at the surplus fails at `x` for the candidate of `s`. -/
  selections : sc.Guarantees → e.attempt.sources = PoolSet.single x →
    ∀ s : Selection
      (v.attemptEligible sc.params.floor e.attempt.sources e.attempt.locks e.attempt.outputs),
      (∀ y, e.attempt.sources y = true → s.notes y ≠ []) →
      RuleV0 (sc.attemptContext e.attempt) s.candidate e.changeMode →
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
  refine
    { ruleV0 := hv0
      notRuleV2 := hfail
      ruleV2Before := hbefore
      firstStage := hfirst
      changePoolEq := hdest
      kindEq := fun hg => ?_
      outflowLe := fun hg => Nat.le_trans (Nat.le_of_not_lt fun hlt =>
        hfail ((ruleV2Holds_iff_of_changePool_firstStage (hg.rules e.attempt.kind) hagreeC husable
          hv3 hv0 (hfirst hg) (hdest hg)).mpr hlt x)) (Nat.zero_le _)
      selections := fun hg honly s hsome hv0s => ?_ }
  · cases hk : e.attempt.kind with
    | general => rfl
    | paymentPool =>
      exact absurd (ruleV2_of_mem_attempts_of_paymentPool hg ha hk hsrc hv3 _ x) hfail
  · rw [hcand] at hv0 hfail
    exact Selection.not_ruleV2At_of_allNotes hfee hsome hv0s hv0 (hfirst hg) (hdest hg) honly hfail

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

end SearchContext

end InputSelection
