import InputSelection.RequestErrors
import InputSelection.SeveralSourceComplete

/-!
# Completeness of the function for a request, and the preference of the order

This module holds the theorems about the completeness of the function for a request
(`SearchContext.runRequest`), and the preference of the order of the attempts.

* Completeness: let the checks of the request pass, and let some attempt that the wallet makes in
  the view have a selection of eligible notes with a note in each source value pool, sufficient in a
  change mode that is not a split and within the limits there. Let the lists agree with the view and
  pass the test of the range. Then the function for a request returns a result or an error that ends
  the search, not "no result" (`SearchContext.runRequest_ne_noResult`). The result need not be for
  that attempt: an earlier attempt can have a result. The theorem covers the attempts of the rounds
  with notes, and each set of transparent outputs alone
  (`SearchContext.runRequest_ne_noResult_of_outputsAlone`). It makes no claim about notes beside a
  first set other than the last: no attempt of the list has them
  (`SearchContext.outputs_of_source_of_mem_attempts` of the module `AttemptOutputs`).
* An error of the fee rule: the checked mode fee at the caps (`SearchContext.capCounts`,
  `SearchContext.FeeAtCaps`) is a condition that the wallet can check, and under it no call of the
  wallet returns the error of the fee rule (`SearchContext.not_feeErrorCall`). The checked mode fee
  for every spend counts up to the caps implies the condition (`SearchContext.feeAtCaps_of_forall`).
  Under the hypotheses of completeness and this condition, the function for a request returns a
  result (`SearchContext.runRequest_result`). The same holds when no call of the wallet in an
  attempt that it searches returns the error of the fee rule
  (`SearchContext.runRequest_result_of_searched`), and so when no such call exists in any attempt
  of the list (`SearchContext.runRequest_result_of_not_feeErrorCall`). The condition covers the
  evaluations and the steps of the searches for the least count within the attempts. It gives no
  guarantee for a call that the wallet makes for a report with more spends in a source value pool
  than the cap of that value pool.
* The preference of the order: a result of the search over the attempts of a request comes from the
  first attempt, in the order of `SearchContext.attempts`, whose search does not return "no result"
  (`SearchContext.search_result` of the module `RequestSearch`). So the search within every attempt
  with the preferred lock class alone returns no result when the result comes from an attempt with
  both lock classes (`SearchContext.search_result_preferredLocks`). Within a group, the search
  within every attempt with an earlier set of transparent outputs returns no result
  (`SearchContext.search_result_earlierOutputs`), the search within the attempt of the kind
  `paymentPool` returns no result when the result comes from an attempt of the kind `general`
  (`SearchContext.search_result_paymentPool`), and so does the search within every attempt of the
  kind `general` with the same set and fewer source value pools
  (`SearchContext.search_result_fewerSources`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}

/-! ## Completeness -/

/-- Completeness of the function for a request.

Hypotheses: the checks of the request pass (`SearchContext.PassesChecks`); the lists agree with the
view and pass the test of the range; the size estimate satisfies `LayoutContext.ValidEstimate`; the
attempt `a` satisfies the conditions for an attempt in the view
(`sc.AttemptOf (sc.viewPools v) (sc.rounds lists) a`); the selection `s` of the eligible notes of
`a` has a note in each source value pool of `a`, is sufficient in the change mode `m`, which is not
a split, in the rule context of `a`, and its layout in `m` is within the limits.

Conclusion: the function for a request returns the value `r` of a search, and the outcome of `r` is
not `.noResult`: it is a result, for `a` or for an earlier attempt, or an error that ends the
search. -/
theorem runRequest_ne_noResult (hc : sc.PassesChecks)
    (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (hvalid : sc.layout.ValidEstimate)
    {a : Attempt} (ha : sc.AttemptOf (sc.viewPools v) (sc.rounds lists) a)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : ∀ y, a.sources y = true → s.notes y ≠ []) (hns : ¬ m.IsSplit)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts)) :
    ∃ r, sc.runRequest lists = .ok r ∧ r.outcome ≠ .noResult := by
  have ha' : a ∈ sc.attempts lists := (mem_attempts_iff_of_agreesWith hagree a).mpr ha
  refine ⟨sc.search lists,
    runRequest_of_passesRange hc hpass, fun hno => ?_⟩
  obtain ⟨hall, _⟩ := search_noResult hno
  have hnone : sc.attemptOutcome lists a = .noResult := hall a ha'
  rcases attemptSearch_result_or_error hagree hpass ha' hvalid hnote hns hsuff hwithin .empty
    with ⟨notes, m', b, hres⟩ | ⟨e, herr⟩
  · exact AttemptOutcome.noConfusion (hnone.symm.trans hres)
  · exact AttemptOutcome.noConfusion (hnone.symm.trans herr)

/-- Completeness for a set of transparent outputs alone.

Hypotheses: the checks of the request pass; the lists agree with the view and pass the test of the
range; the size estimate satisfies `LayoutContext.ValidEstimate`; `r` is a round of the request with
a transparent output; and the candidate of the outputs of `r` without a note is sufficient in the
change mode `m`, which is not a split, in the rule context of the kind `general`, and its layout in
`m` is within the limits.

Conclusion: the function for a request returns the value of a search whose outcome is not
`.noResult`. The statement holds for every round, also for a round without notes. -/
theorem runRequest_ne_noResult_of_outputsAlone (hc : sc.PassesChecks)
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (hvalid : sc.layout.ValidEstimate) {r : Round} (hr : r ∈ sc.rounds lists)
    (houtputs : r.outputs ≠ []) {m : ChangeMode} (hns : ¬ m.IsSplit)
    (hsuff : Sufficient (sc.ruleContext .general) (Candidate.ofNotes (fun _ => []) r.outputs) m)
    (hwithin : sc.limits.WithinLimits sc.layout (sc.layout.layout (sc.ruleContext .general) m
      (Candidate.ofNotes (fun _ => []) r.outputs).counts)) :
    ∃ run, sc.runRequest lists = .ok run ∧ run.outcome ≠ .noResult := by
  let a : Attempt :=
    { sources := fun _ => false, locks := r.locks, kind := .general, outputs := r.outputs }
  have hmembers : a.sources.members = [] := by
    refine List.eq_nil_iff_forall_not_mem.mpr fun x hx => ?_
    exact Bool.false_ne_true ((PoolSet.mem_members_iff a.sources x).mp hx)
  obtain ⟨⟨s, hs⟩, hsource⟩ := selection_of_mem_candidatesWithoutNotes v sc.params.floor hmembers
    ((a.mem_candidatesWithoutNotes_iff _).mpr ⟨houtputs, rfl⟩)
  have hcand : s.candidate = Candidate.ofNotes (fun _ => []) r.outputs := by
    rw [Selection.candidate, hs]
    rfl
  have hlisted := (ruleV3_attemptContext_iff_mem (a := a)
    (Attempt.sourceSummary_ofNotes hsource) hns).mp hsuff.admissible.v3
  exact runRequest_ne_noResult (a := a) (s := s) (m := m) hc hagree hpass hvalid
    (.outputsAlone hr houtputs (List.ne_nil_of_mem hlisted))
    (fun _ hy => absurd hy Bool.false_ne_true) hns (hcand ▸ hsuff) (hcand ▸ hwithin)

/-! ## The checked mode fee at the caps -/

/-- The spend counts at the caps of the source value pools of an attempt. The argument `sc` is the
fixed context, and `a` is the attempt. The result is `sc.cap y` in the notes of each source value
pool `y` of `a`, 0 in the notes of every other value pool, and the number of the transparent outputs
that every candidate of `a` spends in each transparent input class. -/
def capCounts (sc : SearchContext) (a : Attempt) : SpendCounts :=
  InputClass.ofParts (fun y => if a.sources y then sc.cap y else 0)
    (SpendableOutput.countIn a.outputs)

/-- In the notes of a source value pool `y` of `a`, `sc.capCounts a` is the cap of `y`. -/
theorem capCounts_of_source {a : Attempt} {y : Pool} (hy : a.sources y = true) :
    sc.capCounts a (.notes y) = sc.cap y :=
  ite_eq_left hy

/-- In the notes of a value pool `y` that is not a source value pool of `a`, `sc.capCounts a` is
0. -/
theorem capCounts_of_not_source {a : Attempt} {y : Pool} (hy : a.sources y = false) :
    sc.capCounts a (.notes y) = 0 :=
  ite_eq_right (by rw [hy]; exact Bool.false_ne_true)

/-- The checked mode fee is present at the caps. The argument `sc` is the fixed context, and `lists`
is the lists of the search. The proposition is that for every attempt `a` of the list and every
change mode `m` that the change strategy lists for `a`, the checked mode fee
`sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m (sc.capCounts a)` is present. The
condition covers the evaluations and the steps of the searches for the least counts within the
attempts. It does not cover a call for the candidate of all eligible notes of an attempt with more
eligible notes than the cap of a source value pool: the wallet makes such a call only for a report.
-/
def FeeAtCaps (sc : SearchContext) (lists : SearchLists) : Prop :=
  ∀ a ∈ sc.attempts lists, ∀ m ∈ sc.listedModes a.kind a.sourceSummary,
    (sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m (sc.capCounts a)).isSome = true

/-- `FeeAtCaps` is decidable. -/
instance (sc : SearchContext) (lists : SearchLists) : Decidable (sc.FeeAtCaps lists) :=
  inferInstanceAs (Decidable (∀ a ∈ sc.attempts lists, ∀ m ∈ sc.listedModes a.kind a.sourceSummary,
    (sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m (sc.capCounts a)).isSome = true))

/-- The checked mode fee for every spend counts up to the caps implies `FeeAtCaps`. Let the checked
mode fee be present for every attempt of the list, every listed change mode and all spend counts `n`
with `n k ≤ InputClass.ofParts sc.cap (SpendableOutput.countIn a.outputs) k` in every input class
`k`: at most the cap of `y` in the notes of each value pool `y`, and at most the number of the
transparent outputs that every candidate of `a` spends in each transparent input class. Then
`sc.FeeAtCaps lists` holds. -/
theorem feeAtCaps_of_forall
    (h : ∀ a ∈ sc.attempts lists, ∀ m ∈ sc.listedModes a.kind a.sourceSummary, ∀ n : SpendCounts,
      (∀ k, n k ≤ InputClass.ofParts sc.cap (SpendableOutput.countIn a.outputs) k) →
        (sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m n).isSome = true) :
    sc.FeeAtCaps lists := by
  intro a ha m hm
  refine h a ha m hm (sc.capCounts a) (InputClass.ofParts_le_ofParts (fun y => ?_) _)
  split <;> omega

/-- Under `FeeAtCaps`, the mode fee of spend counts at most `sc.capCounts a`, with the same source
classes, is at most `MAX_MONEY`, for an attempt `a` of the list and a listed change mode `m`. -/
theorem modeFeeUnder_le_of_feeAtCaps (hfee : sc.FeeAtCaps lists) {a : Attempt}
    (ha : a ∈ sc.attempts lists) {m : ChangeMode} (hm : m ∈ sc.listedModes a.kind a.sourceSummary)
    {n : SpendCounts} (hn : LeSameSources n (sc.capCounts a)) :
    sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m n ≤ MAX_MONEY :=
  Nat.le_trans (LayoutContext.modeFeeUnder_le_of_counts_le hn _ _ _ _)
    ((LayoutContext.modeFeeUnder?_isSome_iff ..).mp (hfee a ha m hm))

/-- Spend counts with the source value pools of an attempt, and `sc.capCounts a`. Let the candidate
`c` have the source value pools of `a`, let its spend count be at most `sc.capCounts a` in the notes
of each source value pool of `a`, and let the two be equal in every input class without a value
pool. Then the spend counts of `c` are at most `sc.capCounts a`, with the same source classes. -/
theorem leSameSources_capCounts {a : Attempt} {c : Candidate} (hsrc : c.sources = a.sources)
    (hcap : ∀ y, a.sources y = true → c.counts (.notes y) ≤ sc.cap y)
    (hfixed : ∀ k, k.pool? = none → c.counts k = sc.capCounts a k) :
    LeSameSources c.counts (sc.capCounts a) := by
  have hpos : ∀ y, 0 < c.counts (.notes y) ↔ a.sources y = true := fun y =>
    hsrc ▸ (c.sources_eq_true_iff y).symm
  refine .of_le (InputClass.of_notes_of_pool?_eq_none (fun y => ?_) fun k hk =>
    Nat.le_of_eq (hfixed k hk)) (InputClass.of_notes_of_pool?_eq_none (fun y h => ?_)
      fun k hk h => hfixed k hk ▸ h)
  · cases hy : a.sources y with
    | false =>
      have hnot := (not_congr (hpos y)).mpr (Bool.eq_false_iff.mp hy)
      rw [capCounts_of_not_source hy]
      omega
    | true =>
      rw [capCounts_of_source hy]
      exact hcap y hy
  · cases hy : a.sources y with
    | false =>
      rw [capCounts_of_not_source hy] at h
      exact absurd h (Nat.lt_irrefl 0)
    | true => exact (hpos y).mpr hy

/-- A candidate with the source value pools of `a` that passes the limit test in a change mode has
spend counts at most `sc.capCounts a`, with the same source classes, under a size estimate with the
properties of `LayoutContext.ValidEstimate`, when its spend count in every input class without a
value pool is that of `sc.capCounts a`. -/
theorem counts_le_capCounts_of_passesLimitTest (hvalid : sc.layout.ValidEstimate) {a : Attempt}
    {c : Candidate} (hsrc : c.sources = a.sources)
    (hfixed : ∀ k, k.pool? = none → c.counts k = sc.capCounts a k) {m : ChangeMode}
    (hlim : sc.PassesLimitTest a c m) : LeSameSources c.counts (sc.capCounts a) :=
  leSameSources_capCounts hsrc
    (fun y _ => Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos y) hlim) hfixed

/-- The members of the families of an attempt of the list with a positive count have spend counts at
most `sc.capCounts a`, with the same source classes, for lists that agree with the view, the last
value pool `x` of `a`, and a choice of earlier counts `n`. -/
theorem counts_memberNotes_le_capCounts (hagree : lists.AgreesWith v sc.params) {a : Attempt}
    (ha : a ∈ sc.attempts lists) {x : Pool} (hlast : a.lastPool? = some x) {n : NoteCounts}
    (hn : n ∈ sc.earlierChoices lists a) (o : FamilyOrder) {k : Nat} (hk : 1 ≤ k) :
    LeSameSources (sc.memberCandidate lists a n x o k).counts (sc.capCounts a) := by
  have hx := Attempt.source_of_lastPool? hlast
  obtain ⟨hin, _⟩ := (mem_earlierChoices_iff hagree ha hlast n).mp hn
  have hearlier : ∀ y, y ≠ x → a.sources y = true → 1 ≤ n y := fun y hy hs => (hin y hs hy).1
  have hsrc : (sc.memberCandidate lists a n x o k).sources = a.sources := by
    cases o with
    | byAge => exact ageMember_sources_of_mem_attempts hagree ha hx hearlier hk
    | byValue => exact valueMember_sources_of_mem_attempts hagree ha hx hearlier hk
  refine leSameSources_capCounts hsrc (fun y hy => ?_)
    fun _ hj => InputClass.ofParts_eq_of_pool?_eq_none _ _ _ hj
  rw [memberCandidate, Candidate.ofNotes_counts, SearchLists.memberNotes]
  by_cases hyx : y = x
  · rw [hyx, Fun.update_self]
    have hlen : (lists.familyList sc.params a.locks x o).length ≤ sc.cap x := by
      cases o with
      | byAge =>
        rw [SearchLists.familyList, length_eligibleByAge_of_mem_attempts hagree ha hx]
        exact Nat.min_le_left _ _
      | byValue =>
        rw [SearchLists.familyList, length_eligibleByValue_of_mem_attempts hagree ha hx]
        exact Nat.min_le_left _ _
    exact Nat.le_trans (List.length_take_le' _ _) hlen
  · rw [Fun.update_of_ne hyx, SearchLists.earlierNotes_of_source hy]
    have hlen := length_eligibleByValue_of_mem_attempts hagree ha hy
    exact Nat.le_trans (List.length_take_le' _ _) (by rw [hlen]; exact Nat.min_le_left _ _)

/-- No call of the wallet returns the error of the fee rule under `FeeAtCaps`. Let the lists agree
with the view, let the size estimate satisfy `LayoutContext.ValidEstimate`, let `a` be an attempt of
the list, and let `sc.FeeAtCaps lists` hold. Then no call in the search within `a` returns the error
of the fee rule: no evaluation and no step of a search for a least count. This theorem covers the
evaluations and the steps of the searches for the least count within the attempts. It gives no
guarantee for a call that the wallet makes for a report with more spends in a source value pool than
the cap of that value pool. The spend counts at the caps (`SearchContext.capCounts`) hold the
transparent outputs that every candidate of the attempt spends. -/
theorem not_feeErrorCall (hagree : lists.AgreesWith v sc.params)
    (hvalid : sc.layout.ValidEstimate) {a : Attempt} (ha : a ∈ sc.attempts lists)
    (hfee : sc.FeeAtCaps lists) : ¬ sc.FeeErrorCall lists a := by
  intro hcall
  cases hcall with
  | evaluation hmem _ hm hlim hc =>
    obtain ⟨_, _, hgt⟩ := (Candidate.balanceCall_eq_ends_feeUnavailable_iff ..).mp hc
    obtain ⟨_, _, hsrc⟩ :=
      selection_of_mem_attemptCandidates hagree ha (mem_of_mem_runEvaluated hmem)
    have hle := modeFeeUnder_le_of_feeAtCaps hfee ha hm
      (counts_le_capCounts_of_passesLimitTest hvalid hsrc
        (fun _ hj => InputClass.ofParts_eq_of_pool?_eq_none _ _ _ hj) hlim)
    omega
  | @leastCountStep x n o m k ppre ppost mpre mpost kpre kpost hlast _ hpairs _ hmodes _ hprobes _
      hstep =>
    obtain ⟨_, _, hgt⟩ := (Candidate.balanceCall_eq_ends_feeUnavailable_iff ..).mp
      ((Candidate.searchStep_eq_error_iff ..).mp hstep)
    have hm : m ∈ sc.searchedModes a := by rw [hmodes]; exact List.mem_append_cons_self
    obtain ⟨hlisted, _⟩ := (mem_searchedModes_iff ..).mp hm
    obtain ⟨hk, _⟩ := LeastCount.mem_probes
      (hprobes ▸ List.mem_append_cons_self : k ∈ LeastCount.probes _ _ _)
    have hle := modeFeeUnder_le_of_feeAtCaps hfee ha hlisted
      (counts_memberNotes_le_capCounts hagree ha hlast
        (mem_earlierChoices_of_mem_familyPairs (hpairs ▸ List.mem_append_cons_self)) o hk)
    omega

/-- Completeness of the function for a request when no call of the search returns the error of the
fee rule.

Hypotheses: those of `SearchContext.runRequest_ne_noResult`, and no call of the wallet in the search
within an attempt that the wallet searches (`SearchContext.searched`) returns the error of the fee
rule (`SearchContext.FeeErrorCall`).

Conclusion: the function for a request returns the value `r` of a search whose outcome is a
result. -/
theorem runRequest_result_of_searched (hc : sc.PassesChecks)
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (hvalid : sc.layout.ValidEstimate) {a : Attempt}
    (ha : sc.AttemptOf (sc.viewPools v) (sc.rounds lists) a)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : ∀ y, a.sources y = true → s.notes y ≠ []) (hns : ¬ m.IsSplit)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts))
    (hnoerr : ∀ a' ∈ sc.searched lists, ¬ sc.FeeErrorCall lists a') :
    ∃ r, sc.runRequest lists = .ok r ∧
      ∃ a' notes m' b, r.outcome = .result a' notes m' b := by
  obtain ⟨r, hr, hne⟩ :=
    runRequest_ne_noResult hc hagree hpass hvalid ha hnote hns hsuff hwithin
  refine ⟨r, hr, ?_⟩
  cases ho : r.outcome with
  | result a' notes m' b => exact ⟨a', notes, m', b, rfl⟩
  | noResult => exact absurd ho hne
  | error e =>
    obtain ⟨_, pre, a'', _, _, _, _, hsearched, hcall⟩ := runRequest_error hagree hr ho
    exact absurd hcall (hnoerr a'' (by
      rw [hsearched]
      exact List.mem_append_right pre (List.mem_singleton.mpr rfl)))

/-- Completeness of the function for a request when no call returns the error of the fee rule in an
attempt of the list.

Hypotheses: those of `SearchContext.runRequest_ne_noResult`, and no call of the wallet in the search
within an attempt of the list returns the error of the fee rule (`SearchContext.FeeErrorCall`).

Conclusion: the function for a request returns the value `r` of a search whose outcome is a
result. -/
theorem runRequest_result_of_not_feeErrorCall
    (hc : sc.PassesChecks) (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (hvalid : sc.layout.ValidEstimate)
    {a : Attempt} (ha : sc.AttemptOf (sc.viewPools v) (sc.rounds lists) a)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : ∀ y, a.sources y = true → s.notes y ≠ []) (hns : ¬ m.IsSplit)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts))
    (hnoerr : ∀ a' ∈ sc.attempts lists, ¬ sc.FeeErrorCall lists a') :
    ∃ r, sc.runRequest lists = .ok r ∧
      ∃ a' notes m' b, r.outcome = .result a' notes m' b :=
  runRequest_result_of_searched hc hagree hpass hvalid ha hnote hns hsuff hwithin
    fun a' ha' => hnoerr a' (mem_of_mem_searchedFrom ha')

/-- Completeness of the function for a request without an error of the fee rule.

Hypotheses: those of `SearchContext.runRequest_ne_noResult`, and the checked mode fee is present at
the caps (`SearchContext.FeeAtCaps`).

Conclusion: the function for a request returns the value `r` of a search whose outcome is a result.
The spend counts at the caps (`SearchContext.capCounts`) hold the transparent outputs that every
candidate of the attempt spends. -/
theorem runRequest_result (hc : sc.PassesChecks)
    (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (hvalid : sc.layout.ValidEstimate)
    {a : Attempt} (ha : sc.AttemptOf (sc.viewPools v) (sc.rounds lists) a)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : ∀ y, a.sources y = true → s.notes y ≠ []) (hns : ¬ m.IsSplit)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts))
    (hfee : sc.FeeAtCaps lists) :
    ∃ r, sc.runRequest lists = .ok r ∧
      ∃ a' notes m' b, r.outcome = .result a' notes m' b :=
  runRequest_result_of_not_feeErrorCall hc hagree hpass hvalid ha hnote hns hsuff hwithin
    fun _ ha' => not_feeErrorCall hagree hvalid ha' hfee

/-! ## The preference of the order -/

/-- An attempt before the attempt of a result, in the order of the list. Let the search over the
attempts of a request return `.result a notes m b`, and let a relation `R` hold for each two
attempts of the list, the earlier first. Let `a'` be an attempt of the list other than `a`, and let
`R a a'` fail. Then the search within `a'` returns no result. -/
theorem search_noResult_of_not_rel {a a' : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} {R : Attempt → Attempt → Prop}
    (h : (sc.search lists).outcome = .result a notes m b)
    (hpair : (sc.attempts lists).Pairwise R) (ha' : a' ∈ sc.attempts lists) (hne : a' ≠ a)
    (hR : ¬ R a a') : sc.attemptOutcome lists a' = .noResult := by
  obtain ⟨pre, post, hl, hpre, _, _⟩ := search_result h
  rw [hl] at hpair ha'
  rcases List.mem_append.mp ha' with hmem | hmem
  · exact hpre a' hmem
  · rcases List.mem_cons.mp hmem with heq | hpost
    · exact absurd heq hne
    · obtain ⟨_, hcons, _⟩ := List.pairwise_append.mp hpair
      exact absurd ((List.pairwise_cons.mp hcons).1 a' hpost) hR

/-- The preferred lock class first. If the search over the attempts of a request returns a result
for an attempt `a` with both lock classes, then the search within every attempt `a'` of the list
with the preferred lock class alone returns no result. -/
theorem search_result_preferredLocks {a a' : Attempt} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance}
    (h : (sc.search lists).outcome = .result a notes m b) (hboth : a.locks.both = true)
    (ha' : a' ∈ sc.attempts lists) (halone : a'.locks.both = false) :
    sc.attemptOutcome lists a' = .noResult := by
  refine search_noResult_of_not_rel h (sc.attempts_pairwise_both lists) ha' (fun heq => ?_)
    (fun hR => ?_)
  · rw [heq, hboth] at halone
    nomatch halone
  · rw [hR hboth] at halone
    nomatch halone

/-- The attempt of the kind `paymentPool` first within a group. If the search over the attempts of a
request returns a result for an attempt `a` of the kind `general`, then the search within the
attempt `a'` of the list of the kind `paymentPool` with the lock classes of `a` returns no
result. -/
theorem search_result_paymentPool {a a' : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : (sc.search lists).outcome = .result a notes m b)
    (hk : a.kind = .general) (ha' : a' ∈ sc.attempts lists) (hk' : a'.kind = .paymentPool)
    (hlocks : a'.locks = a.locks) : sc.attemptOutcome lists a' = .noResult := by
  refine search_noResult_of_not_rel h (sc.attempts_pairwise_paymentPool lists) ha'
    (fun heq => ?_) (fun hR => ?_)
  · rw [heq, hk] at hk'
    nomatch hk'
  · rw [hR hlocks.symm] at hk'
    nomatch hk'

/-- Fewer source value pools first within a group and one set of transparent outputs. If the search
over the attempts of a request returns a result for an attempt `a` of the kind `general`, then the
search within every attempt `a'` of the list of the kind `general` with the lock classes and the
outputs of `a` and fewer source value pools returns no result. -/
theorem search_result_fewerSources {a a' : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : (sc.search lists).outcome = .result a notes m b)
    (hk : a.kind = .general) (ha' : a' ∈ sc.attempts lists) (hlocks : a'.locks = a.locks)
    (houtputs : a'.outputs = a.outputs) (hcard : a'.sources.card < a.sources.card) :
    sc.attemptOutcome lists a' = .noResult := by
  refine search_noResult_of_not_rel h (sc.attempts_pairwise_card lists) ha' (fun heq => ?_)
    (fun hR => ?_)
  · rw [heq] at hcard
    exact Nat.lt_irrefl _ hcard
  · have hlt := hR hlocks.symm houtputs.symm hk
    omega

/-- Earlier sets of transparent outputs first within a group. If the search over the attempts of a
request returns a result for an attempt `a`, then the search within every attempt `a'` of the list
with the lock classes of `a` whose outputs are the first outputs of `a`, and not all of them,
returns no result. So the wallet spends a further transparent output only after every attempt with
the sets before it has failed. -/
theorem search_result_earlierOutputs {a a' : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : (sc.search lists).outcome = .result a notes m b)
    (ha' : a' ∈ sc.attempts lists) (hlocks : a'.locks = a.locks) {s : List SpendableOutput}
    (hs : s ≠ []) (houtputs : a.outputs = a'.outputs ++ s) :
    sc.attemptOutcome lists a' = .noResult := by
  refine search_noResult_of_not_rel h (sc.attempts_pairwise_outputs lists) ha' (fun heq => ?_)
    (fun hR => ?_)
  · rw [heq] at houtputs
    exact hs (List.append_right_eq_self.mp houtputs.symm)
  · obtain ⟨s', hs'⟩ := hR hlocks.symm
    rw [houtputs, List.append_assoc] at hs'
    exact hs (List.append_eq_nil_iff.mp (List.append_right_eq_self.mp hs'.symm)).1

end SearchContext

end InputSelection
