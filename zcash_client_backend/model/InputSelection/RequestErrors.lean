import InputSelection.RequestSound

/-!
# The errors of the function for a request

This module holds the theorems about an error of the function for a request
(`SearchContext.runRequest`), and about the calls of the wallet that end a search with an error.

* The input totals of a member of a family of an attempt of the list sum to at most `MAX_MONEY`,
  when the lists pass the test of the range
  (`SearchContext.sumClasses_memberNotes_le_of_mem_attempts`).
* An error: after the checks and the test of the range, the search over the attempts can end only
  with the error of the fee rule. The error comes from a call that the wallet made
  (`SearchContext.FeeErrorCall`): the evaluation of a candidate of the search within an attempt of
  the list, in a listed change mode within the limits, or a step of a search for a least count for a
  listed lower-bound mode in an attempt with two or more source value pools
  (`SearchContext.attemptSearch_error`, `SearchContext.runRequest_error`). Conversely, such a call
  ends the search within the attempt with that error
  (`SearchContext.FeeErrorCall.attemptSearch_outcome`, `SearchContext.feeErrorCall_iff`). The
  candidate of such a call has input totals within the range and a mode fee above it
  (`SearchContext.FeeErrorCall.exists_candidate`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}

/-! ## The errors of the search -/

/-- The input totals of a member of a family of an attempt of the list sum to at most `MAX_MONEY`,
for lists that agree with the view and pass the test of the range, and a source value pool `x` of
the attempt as the last value pool of the family. -/
theorem sumClasses_memberNotes_le_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {x : Pool} (hx : a.sources x = true) (n : NoteCounts) (o : FamilyOrder) (k : Nat) :
    sumClasses (Candidate.ofNotes
      (lists.memberNotes sc.params a.sources a.locks n x o k) a.outputs).totals ≤ MAX_MONEY := by
  cases o with
  | byAge => exact sumClasses_ageMember_le_of_mem_attempts hagree hpass ha hx k
  | byValue => exact sumClasses_valueMember_le_of_mem_attempts hagree hpass ha hx k

/-- A call of the wallet that returns the error of the fee rule, in the search within the attempt
`a`. The argument `sc` is the fixed context, `lists` is the note lists, and `a` is the attempt. The
proposition holds in two cases.

* An evaluation: the wallet evaluated the candidate of the notes `notes` in the search within `a`
  (`SearchContext.runEvaluated` of the candidates of the search). The wallet called the balance
  function for the change mode `m` in that evaluation (`SearchContext.calls`), which the change
  strategy lists for `a`; the candidate passes the limit test in `m`; and the call ends the search
  with `.feeUnavailable`.
* A step of a search for a least count. The attempt `a` has the last value pool `x` and an earlier
  value pool, so two or more source value pools. The pairs of `sc.familyPairs lists a x` are
  `ppre ++ (n, o) :: ppost`: for every pair of `ppre`, the searches for the least counts return
  results and no change mode passes for any member that the wallet evaluates for them. The change
  modes `sc.lowerBoundModes a` are `mpre ++ m :: mpost`, and the search for the least count of each
  change mode of `mpre` in the family of `(n, o)` returns no error. The counts at which the binary
  search without errors evaluates the predicate `LeastCount.okTrue` of the step in `m` are
  `kpre ++ k :: kpost`, and the step returns no error at the counts of `kpre`. The step of the
  wallet for the member with the count `k` in `m` returns `.error .feeUnavailable`.

In both cases the search within `a` ends with `.feeUnavailable`
(`SearchContext.FeeErrorCall.attemptSearch_outcome`). -/
inductive FeeErrorCall (sc : SearchContext) (lists : SearchLists) (a : Attempt) : Prop where
  /-- An evaluation of a candidate of the search within `a`. -/
  | evaluation {notes : Pool → List Note} {m : ChangeMode}
      (hmem : notes ∈ sc.runEvaluated a (sc.attemptCandidates lists a))
      (hcalled : m ∈ sc.calls a (Candidate.ofNotes notes a.outputs))
      (hm : m ∈ sc.listedModes a.kind a.sourceSummary)
      (hlim : sc.PassesLimitTest a (Candidate.ofNotes notes a.outputs) m)
      (hcall : sc.balanceCall a (Candidate.ofNotes notes a.outputs) m = .ends .feeUnavailable)
  /-- A step of a search for the least count of a family of the search within `a`. -/
  | leastCountStep {x : Pool} {n : NoteCounts} {o : FamilyOrder} {m : ChangeMode} {k : Nat}
      {ppre ppost : List (NoteCounts × FamilyOrder)} {mpre mpost : List ChangeMode}
      {kpre kpost : List Nat} (hlast : a.lastPool? = some x) (hearlier : a.earlierPools ≠ [])
      (hpairs : sc.familyPairs lists a x = ppre ++ (n, o) :: ppost)
      (hppre : ∀ p ∈ ppre, ∃ results, sc.familyLeastCounts lists a p.1 x p.2 = .ok results ∧
        ∀ notes ∈ sc.familyCandidates lists a p.1 x p.2 results,
          sc.candidateOutcome a notes = .noChangeMode)
      (hmodes : sc.lowerBoundModes a = mpre ++ m :: mpost)
      (hmpre : ∀ m' ∈ mpre,
        (lists.familyLeastCountErr sc.params a.sources a.locks a.outputs n x o sc.layout
        sc.feeRule (sc.attemptContext a) m').isOk = true)
      (hprobes : LeastCount.probes (fun j => LeastCount.okTrue
        ((Candidate.ofNotes (lists.memberNotes sc.params a.sources a.locks n x o j)
          a.outputs).searchStep
          sc.layout sc.feeRule (sc.attemptContext a) m)) 1
        (lists.familyList sc.params a.locks x o).length = kpre ++ k :: kpost)
      (hkpre : ∀ j ∈ kpre, ((Candidate.ofNotes
        (lists.memberNotes sc.params a.sources a.locks n x o j) a.outputs).searchStep
          sc.layout sc.feeRule
          (sc.attemptContext a) m).isOk = true)
      (hstep : (Candidate.ofNotes
        (lists.memberNotes sc.params a.sources a.locks n x o k) a.outputs).searchStep
          sc.layout sc.feeRule
          (sc.attemptContext a) m = .error .feeUnavailable)

/-- An evaluation that ends the search within an attempt of the list. Let the lists agree with the
view and pass the test of the range, and let `a` be an attempt of the list. Let the candidates of
the search within `a` be `pre ++ notes :: post`, let no change mode pass for any candidate of `pre`,
and let the evaluation of the candidate of `notes` end with `e`. Then `e` is `.feeUnavailable`, and
the wallet made a call that returned it. -/
theorem feeErrorCall_of_evaluation (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {pre post : List (Pool → List Note)} {notes : Pool → List Note} {e : SearchError}
    (hl : sc.attemptCandidates lists a = pre ++ notes :: post)
    (hpre : ∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode)
    (herr : sc.candidateOutcome a notes = .error e) :
    e = .feeUnavailable ∧ sc.FeeErrorCall lists a := by
  have hcand : notes ∈ sc.attemptCandidates lists a := by rw [hl]; exact List.mem_append_cons_self
  have hrun : notes ∈ sc.runEvaluated a (sc.attemptCandidates lists a) := by
    rw [hl, runEvaluated_append hpre, runEvaluated_cons_of_ne (fun h => nomatch herr.symm.trans h)]
    exact List.mem_append_right pre (List.mem_singleton.mpr rfl)
  obtain ⟨mpre, m, mpost, hmodes, _, hlim, hcall, hcalls, _⟩ := evaluate_error herr
  have hm : m ∈ sc.listedModes a.kind a.sourceSummary := by
    rw [hmodes]
    exact List.mem_append_cons_self
  have hcalled : m ∈ sc.calls a (Candidate.ofNotes notes a.outputs) := by
    rw [hcalls]
    exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
  obtain ⟨he, _⟩ := Candidate.eq_feeUnavailable_of_balanceCall_eq_ends
    (sumClasses_le_of_mem_attemptCandidates hagree hpass ha hcand) hcall
  rw [he] at hcall
  exact ⟨he, .evaluation hrun hcalled hm hlim hcall⟩

/-- A search for a least count that ends the search within an attempt of the list. Let the lists
agree with the view and pass the test of the range, and let `a` be an attempt of the list with the
last value pool `x` and an earlier value pool. Let the pairs of `sc.familyPairs lists a x` be
`ppre ++ (n, o) :: ppost`, let the searches for the least counts of every pair of `ppre` return
results with no member for which a change mode passes, and let the searches for the least counts of
`(n, o)` return the error `e`. Then `e` is `.feeUnavailable`, and the wallet made a call that
returned it. -/
theorem feeErrorCall_of_familyLeastCounts (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {x : Pool} (hlast : a.lastPool? = some x) (hearlier : a.earlierPools ≠ []) {n : NoteCounts}
    {o : FamilyOrder} {ppre ppost : List (NoteCounts × FamilyOrder)}
    (hpairs : sc.familyPairs lists a x = ppre ++ (n, o) :: ppost)
    (hppre : ∀ p ∈ ppre, ∃ results, sc.familyLeastCounts lists a p.1 x p.2 = .ok results ∧
      ∀ notes ∈ sc.familyCandidates lists a p.1 x p.2 results,
        sc.candidateOutcome a notes = .noChangeMode)
    {e : SearchError} (herr : sc.familyLeastCounts lists a n x o = .error e) :
    e = .feeUnavailable ∧ sc.FeeErrorCall lists a := by
  obtain ⟨_, _, _, hmodes, hmpre, _, _, k, _, hprobes, hkpre, hk⟩ :=
    exists_probe_of_familyLeastCounts_eq_error herr
  obtain ⟨he, _⟩ := Candidate.eq_feeUnavailable_of_balanceCall_eq_ends
    (sumClasses_memberNotes_le_of_mem_attempts hagree hpass ha (Attempt.source_of_lastPool? hlast)
      n o k)
    ((Candidate.searchStep_eq_error_iff ..).mp hk)
  rw [he] at hk
  exact ⟨he, .leastCountStep hlast hearlier hpairs hppre hmodes hmpre hprobes hkpre hk⟩

/-- An error of the search within an attempt of the list.

Hypotheses: the lists agree with the view and pass the test of the range; `a` is an attempt of the
list; and the search within `a` ends with the error `e`, for some records before it.

Conclusion: `e` is `.feeUnavailable`, and the wallet made a call that returned it
(`SearchContext.FeeErrorCall`). The two errors of the range, `.inputTotalOutOfRange` and
`.poolTotalOutOfRange`, do not occur. -/
theorem attemptSearch_error (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {records : Records SurplusRecord} {e : SearchError}
    (h : (sc.attemptSearch lists a records).outcome = .error e) :
    e = .feeUnavailable ∧ sc.FeeErrorCall lists a := by
  rcases sc.attemptSearch_cases lists a records with ⟨_, _, hsteps⟩ | ⟨x, _, _, hsteps⟩ |
    ⟨x, hlast, hearlier, hs, hsteps⟩
  · rcases (attemptSearch_outcome_eq_error_iff ..).mp h with
      ⟨pre, notes, post, hl, hpre, herr⟩ | ⟨_, hfe⟩
    · exact feeErrorCall_of_evaluation hagree hpass ha hl hpre herr
    · rw [hsteps, (AttemptStep.firstError?_eq_none_iff _).mpr fun s hs => by
        obtain ⟨n, _, hn⟩ := List.mem_map.mp hs
        exact ⟨[n], hn.symm⟩] at hfe
      nomatch hfe
  · rcases (attemptSearch_outcome_eq_error_iff ..).mp h with
      ⟨pre, notes, post, hl, hpre, herr⟩ | ⟨_, hfe⟩
    · exact feeErrorCall_of_evaluation hagree hpass ha hl hpre herr
    · rw [hsteps] at hfe
      nomatch hfe
  · rw [hs] at h
    rcases severalSourceSearch_error_cases h with ⟨pre, notes, post, hl, hpre, herr⟩ |
      ⟨_, _, _, _, hsplit, hppre, herr, _⟩
    · have hcand : sc.attemptCandidates lists a = sc.severalSourceCandidates lists a x := by
        rw [attemptCandidates, hsteps]
        rfl
      exact feeErrorCall_of_evaluation hagree hpass ha (hcand.trans hl) hpre herr
    · exact feeErrorCall_of_familyLeastCounts hagree hpass ha hlast hearlier hsplit hppre herr

/-- The converse: a call that returns the error of the fee rule ends the search within the attempt.
If `sc.FeeErrorCall lists a` holds, then the search within `a` ends with `.feeUnavailable`, whatever
the records before it. The theorem has no other hypothesis. -/
theorem FeeErrorCall.attemptSearch_outcome {a : Attempt} (h : sc.FeeErrorCall lists a)
    (records : Records SurplusRecord) :
    (sc.attemptSearch lists a records).outcome = .error .feeUnavailable := by
  cases h with
  | evaluation hmem hcalled _ _ hcall =>
    have hrun := runCandidates_outcome_of_mem_runEvaluated hmem
      (evaluate_outcome_of_mem_calls hcalled hcall) records
    rw [attemptSearch_eq, AttemptRun.andThen_of_ne (fun h => nomatch hrun.symm.trans h), hrun]
  | @leastCountStep x n o m k ppre ppost mpre mpost kpre kpost hlast hearlier hpairs hppre hmodes
      hmpre hprobes hkpre hstep =>
    have herr : sc.familyLeastCounts lists a n x o = .error .feeUnavailable := by
      rw [familyLeastCounts, hmodes]
      refine ListExcept.mapM_append_cons_of_error ?_ hmpre mpost
      rw [SearchLists.familyLeastCountErr_eq]
      exact (LeastCount.leastErr_eq_error_iff ..).mpr ⟨kpre, k, kpost, hprobes, hkpre, hstep⟩
    have hs : sc.attemptSearch lists a records = sc.severalSourceSearch lists a x records := by
      rcases sc.attemptSearch_cases lists a records with ⟨hnil, _, _⟩ | ⟨y, hsrc, _, _⟩ |
        ⟨y, hlast', _, hs, _⟩
      · rw [Attempt.lastPool?, hnil] at hlast
        nomatch hlast
      · rw [Attempt.earlierPools, hsrc, PoolSet.members_single] at hearlier
        exact absurd rfl hearlier
      · rw [hlast] at hlast'
        rw [hs, ← Option.some.inj hlast']
    have hsplit : sc.severalSourceSteps lists a x =
        ppre.map (fun p => sc.familyStep lists a p.1 x p.2) ++
          sc.familyStep lists a n x o ::
            (ppost.map (fun p => sc.familyStep lists a p.1 x p.2) ++
              [sc.allNotesStep lists a]) := by
      rw [severalSourceSteps_eq_familyPairs, hpairs, List.map_append, List.map_cons,
        List.append_assoc, List.cons_append]
    have hpre : (AttemptRun.seq ((ppre.map (fun p => sc.familyStep lists a p.1 x p.2)).map
        (sc.runStep a)) records).outcome = .noResult := by
      rw [seq_map_runStep_outcome_eq_noResult_iff, runCandidates_outcome_eq_noResult_iff]
      refine ⟨fun notes hnotes => ?_, (AttemptStep.firstError?_eq_none_iff _).mpr fun s hs => ?_⟩
      · obtain ⟨l, hl, hn⟩ := AttemptStep.exists_of_mem_candidatesOf hnotes
        obtain ⟨p, hp, hpl⟩ := List.mem_map.mp hl
        obtain ⟨results, hres, hall⟩ := hppre p hp
        have hpl' : sc.familyStep lists a p.1 x p.2 = .ok l := hpl
        rw [familyStep_of_ok hres] at hpl'
        rw [← Except.ok.inj hpl'] at hn
        exact hall notes hn
      · obtain ⟨p, hp, hps⟩ := List.mem_map.mp hs
        obtain ⟨results, hres, _⟩ := hppre p hp
        have hps' : sc.familyStep lists a p.1 x p.2 = s := hps
        rw [← hps', familyStep_of_ok hres]
        exact ⟨_, rfl⟩
    obtain ⟨hval, _⟩ := severalSourceSearch_of_familyError hsplit herr hpre
    rw [hs, hval]
    rfl

/-- The calls that return the error of the fee rule are exactly the errors of the search within an
attempt of the list. Let the lists agree with the view and pass the test of the range, and let `a`
be an attempt of the list. Then `sc.FeeErrorCall lists a` holds exactly when the search within `a`
ends with `.feeUnavailable`. -/
theorem feeErrorCall_iff (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists) :
    sc.FeeErrorCall lists a ↔ sc.attemptOutcome lists a = .error .feeUnavailable := by
  refine ⟨fun h => h.attemptSearch_outcome .empty, fun h => ?_⟩
  obtain ⟨_, hcall⟩ := attemptSearch_error hagree hpass ha h
  exact hcall

/-- The candidate of a call that returns the error of the fee rule. Let the lists agree with the
view and pass the test of the range, and let `a` be an attempt of the list with
`sc.FeeErrorCall lists a`. Then some notes `notes` of a selection of the eligible notes of `a`, and
some change mode `m` that the change strategy lists for `a`, have input totals that sum to at most
`MAX_MONEY` and a mode fee in `m` above `MAX_MONEY`. -/
theorem FeeErrorCall.exists_candidate (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    (h : sc.FeeErrorCall lists a) :
    ∃ (notes : Pool → List Note) (m : ChangeMode),
      (∃ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs),
        s.notes = notes) ∧
      m ∈ sc.listedModes a.kind a.sourceSummary ∧
      sumClasses (Candidate.ofNotes notes a.outputs).totals ≤ MAX_MONEY ∧
      MAX_MONEY < sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts := by
  cases h with
  | @evaluation notes m hmem _ hm _ hcall =>
    have hcand := mem_of_mem_runEvaluated hmem
    obtain ⟨s, hs, _⟩ := selection_of_mem_attemptCandidates hagree ha hcand
    obtain ⟨_, _, hgt⟩ := (Candidate.balanceCall_eq_ends_feeUnavailable_iff ..).mp hcall
    exact ⟨notes, m, ⟨s, hs⟩, hm, sumClasses_le_of_mem_attemptCandidates hagree hpass ha hcand, hgt⟩
  | @leastCountStep x n o m k _ _ mpre mpost _ _ hlast _ _ _ hmodes _ _ _ hstep =>
    have hx := Attempt.source_of_lastPool? hlast
    obtain ⟨s, hs⟩ := exists_selection_memberNotes hagree ha hx n o k
    have hm : m ∈ sc.lowerBoundModes a := by rw [hmodes]; exact List.mem_append_cons_self
    obtain ⟨hlisted, _⟩ := (mem_lowerBoundModes_iff ..).mp hm
    obtain ⟨_, _, hgt⟩ := (Candidate.balanceCall_eq_ends_feeUnavailable_iff ..).mp
      ((Candidate.searchStep_eq_error_iff ..).mp hstep)
    exact ⟨_, m, ⟨s, hs⟩, hlisted,
      sumClasses_memberNotes_le_of_mem_attempts hagree hpass ha hx n o k, hgt⟩

/-- An error of the function for a request.

Hypotheses: the lists agree with the view; the function for a request returns the value `r` of a
search; and the outcome of `r` is `.error e`.

Conclusion: `e` is `.feeUnavailable`. The list of the attempts is `pre ++ a :: post`; the search
within every attempt of `pre` returns no result; the search within `a` ends with `.feeUnavailable`;
the wallet searches the attempts of `pre` and `a`, and no attempt after `a`; and the wallet made a
call in the search within `a` that returned the error (`SearchContext.FeeErrorCall`). -/
theorem runRequest_error {r : SearchRun} {e : SearchError}
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (he : r.outcome = .error e) :
    e = .feeUnavailable ∧ ∃ pre a post, sc.attempts lists = pre ++ a :: post ∧
      (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
      sc.attemptOutcome lists a = .error .feeUnavailable ∧ sc.searched lists = pre ++ [a] ∧
      sc.FeeErrorCall lists a := by
  obtain ⟨_, hpass, hs⟩ := (runRequest_eq_ok_iff ..).mp h
  rw [← hs] at he
  obtain ⟨pre, a, post, hl, hpre, ho, hsearched⟩ := search_error he
  have ha : a ∈ sc.attempts lists := by rw [hl]; exact List.mem_append_cons_self
  obtain ⟨hfee, hcall⟩ := attemptSearch_error hagree hpass ha ho
  rw [hfee] at ho
  exact ⟨hfee, pre, a, post, hl, hpre, ho, hsearched, hcall⟩

end SearchContext

end InputSelection
