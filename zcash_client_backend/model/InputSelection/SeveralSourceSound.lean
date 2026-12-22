import InputSelection.SeveralSourceAttempt

/-!
# The candidates of an attempt with several source value pools, soundness, and the record

This module holds the facts about the candidates of the search within an attempt with several
source value pools (`SearchContext.severalSourceCandidates`) for note lists that agree with the
view, the soundness of the search within any attempt, the record after the search, and the end of
the search at an error of a search for a least count.

* The notes of every member of a family, and the notes of the all-notes candidate, are the notes of
  a selection of eligible notes of the attempt (`SearchContext.exists_selection_memberNotes`,
  `SearchContext.exists_selection_allMergedNotes`). With a note in each source value pool, their
  candidates have the source value pools of the attempt (`SearchContext.sources_memberNotes`,
  `SearchContext.sources_allMergedNotes`), and their notes have the facts of a candidate of the
  attempt (`SearchContext.selection_of_sources_eq`).
* So each candidate of the search is a selection of eligible notes of the attempt with a note in
  each source value pool; its spend counts and input totals agree, and its input totals sum to at
  most `MAX_MONEY` under the test of the range
  (`SearchContext.selection_of_mem_severalSourceCandidates`,
  `SearchContext.sumPools_le_of_mem_severalSourceCandidates`).
* Soundness: a result of the search within an attempt with several source value pools, and of the
  search within any attempt, is sound (`SearchContext.ResultSound`), and its notes hold a note in
  each source value pool of the attempt (`SearchContext.severalSourceSearch_result_sound`,
  `SearchContext.attemptSearch_result_sound`).
* The search within any attempt: its outcome does not depend on the record that it is given
  (`SearchContext.attemptSearch_outcome_eq`); the record after it is the record given to it when it
  holds one, and otherwise the first record that an evaluated candidate sets, in the order of the
  candidates (`SearchContext.severalSourceSearch_record`, `SearchContext.attemptSearch_record`);
  and it has a result, an error, or no result exactly in the cases of
  `SearchContext.attemptSearch_outcome_eq_result_iff`,
  `SearchContext.attemptSearch_outcome_eq_error_iff` and
  `SearchContext.attemptSearch_outcome_eq_noResult_iff`. A caller needs no unfolding of
  `SearchContext.attemptSearch`.
* A family whose searches for the least counts return an error ends the search with that error and
  the record before the family, when the wallet reaches the family; the candidates of the search are
  the candidates before the family (`SearchContext.severalSourceSearch_of_familyError`, a statement
  about the value of the search). An error of the search within an attempt with several source
  value pools comes from an evaluation, or from the family of a pair of a kept choice and a family
  order that the wallet reached after the families of the pairs before it had no result and no
  error (`SearchContext.severalSourceSearch_error_cases`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt} {x : Pool}

/-! ## The members and the all-notes candidate are selections -/

/-- The notes of a member of a family are the notes of a selection of the eligible notes of the
attempt. The hypotheses are that the lists agree with the view, that `a` is an attempt of the list,
and that `x` is a source value pool of `a`. -/
theorem exists_selection_memberNotes (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) (n : SpendCounts) (o : FamilyOrder)
    (k : Nat) :
    ∃ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks),
      s.notes = lists.memberNotes sc.params a.sources a.locks n x o k := by
  have hearlier : lists.earlierNotes sc.params a.sources a.locks n =
      (v.searchLists sc.params).earlierNotes sc.params a.sources a.locks n :=
    SearchLists.earlierNotes_congr hagree (sc.queried_of_mem_attempts ha)
      (LockedInputPolicy.classes_subset_largestLocks (sc.locks_mem_of_mem_attempts ha)) sc.params n
  cases o with
  | byAge =>
    refine ⟨(v.ageListFamily sc.params a.sources a.locks n x hx).member k, ?_⟩
    rw [SearchLists.memberNotes, SearchLists.familyList, hearlier, mergedByAge_eq_view hagree ha hx]
    rfl
  | byValue =>
    refine ⟨(v.valueListFamily sc.params a.sources a.locks n x hx).member k, ?_⟩
    rw [SearchLists.memberNotes, SearchLists.familyList, hearlier,
      mergedByValue_eq_view hagree ha hx]
    rfl

/-- The candidate of the notes of a member with a note in each source value pool has the source
value pools of the attempt. The hypotheses are those of
`SearchContext.exists_selection_memberNotes`, `1 ≤ n y` for every source value pool `y` other than
`x`, and `1 ≤ k`. -/
theorem sources_memberNotes (hagree : lists.AgreesWith v sc.params) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true) {n : SpendCounts} (hn : ∀ y, y ≠ x → a.sources y = true → 1 ≤ n y)
    {k : Nat} (hk : 1 ≤ k) (o : FamilyOrder) :
    (Candidate.ofNotes (lists.memberNotes sc.params a.sources a.locks n x o k)).sources =
      a.sources := by
  cases o with
  | byAge =>
    exact ageMember_sources_of_mem_attempts hagree ha hx hn hk
  | byValue =>
    exact valueMember_sources_of_mem_attempts hagree ha hx hn hk

/-- The notes of the all-notes candidate from the merged lists are the notes of a selection of the
eligible notes of the attempt. The hypotheses are that the lists agree with the view and that `a`
is an attempt of the list. -/
theorem exists_selection_allMergedNotes (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) :
    ∃ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks),
      s.notes = lists.allMergedNotes sc.params a.sources a.locks := by
  refine ⟨v.listEarlier sc.params a.sources a.locks
    (fun y => (lists.mergedByValue sc.params a.locks y).length), ?_⟩
  rw [WalletView.listEarlier_notes_eq, SearchLists.allMergedNotes,
    SearchLists.earlierNotes_congr hagree (sc.queried_of_mem_attempts ha)
      (LockedInputPolicy.classes_subset_largestLocks (sc.locks_mem_of_mem_attempts ha)) sc.params]

/-- The candidate of the notes of the all-notes candidate from the merged lists has the source
value pools of the attempt, under the hypotheses of `SearchContext.exists_selection_allMergedNotes`.
-/
theorem sources_allMergedNotes (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) :
    (Candidate.ofNotes (lists.allMergedNotes sc.params a.sources a.locks)).sources = a.sources := by
  funext y
  rw [Bool.eq_iff_iff, Candidate.sources_eq_true_iff, Candidate.ofNotes_counts]
  cases hy : a.sources y with
  | true =>
    rw [SearchLists.allMergedNotes_of_source hy]
    exact ⟨fun _ => rfl, fun _ =>
      List.length_pos_iff.mpr (mergedByValue_ne_nil_of_mem_attempts hagree ha hy)⟩
  | false =>
    rw [SearchLists.allMergedNotes, SearchLists.earlierNotes_of_not_source hy, List.length_nil]
    exact ⟨fun h => absurd h (Nat.lt_irrefl 0), fun h => nomatch h⟩

/-- The notes of a selection whose candidate has the source value pools of the attempt. Let the
selection `s` of the eligible notes `e` hold the notes `notes`, and let the candidate of `notes`
have the source value pools of `a`. Then a selection holds `notes`, `notes` holds a note in each
source value pool of `a`, the candidate of `notes` has the source value pools of `a`, and its spend
counts and input totals agree. -/
theorem selection_of_sources_eq {floor : Nat} {e : EligibleNotes floor}
    {notes : Pool → List Note} {s : Selection e} (hs : s.notes = notes)
    (hsrc : (Candidate.ofNotes notes).sources = a.sources) :
    ∃ s : Selection e, s.notes = notes ∧ (∀ y, a.sources y = true → notes y ≠ []) ∧
      (Candidate.ofNotes notes).sources = a.sources ∧ (Candidate.ofNotes notes).CountsAgree := by
  refine ⟨s, hs, fun y hy => ?_, hsrc, ?_⟩
  · rw [← hsrc, Candidate.sources_eq_true_iff, Candidate.ofNotes_counts] at hy
    exact List.ne_nil_of_length_pos hy
  · rw [← hs]
    exact s.countsAgree_candidate

/-! ## Every candidate of the search is a selection of the attempt -/

/-- Each candidate of the search within an attempt with several source value pools is a selection
of eligible notes of the attempt.

Hypotheses: the lists agree with the view, `a` is an attempt of the list with the last value pool
`x`, and `notes` is a candidate of `sc.severalSourceCandidates lists a x`.

Conclusion: a selection of the eligible notes of `a` holds the notes `notes`; `notes` holds a note
in each source value pool of `a`; its candidate has the source value pools of `a`, and its spend
counts and input totals agree. -/
theorem selection_of_mem_severalSourceCandidates (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hlast : a.lastPool? = some x) {notes : Pool → List Note}
    (hmem : notes ∈ sc.severalSourceCandidates lists a x) :
    ∃ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks),
      s.notes = notes ∧ (∀ y, a.sources y = true → notes y ≠ []) ∧
      (Candidate.ofNotes notes).sources = a.sources ∧ (Candidate.ofNotes notes).CountsAgree := by
  have hx := Attempt.source_of_lastPool? hlast
  obtain ⟨l, hl, hn⟩ := AttemptStep.exists_of_mem_candidatesOf hmem
  rw [severalSourceSteps, List.mem_append, List.mem_flatMap, List.mem_singleton] at hl
  rcases hl with ⟨n, hnk, hstep⟩ | hall
  · obtain ⟨o, _, ho⟩ := List.mem_map.mp hstep
    cases hfl : sc.familyLeastCounts lists a n x o with
    | error e =>
      rw [familyStep_of_error hfl] at ho
      nomatch ho
    | ok results =>
      rw [familyStep_of_ok hfl] at ho
      rw [← Except.ok.inj ho, familyCandidates, List.mem_map] at hn
      obtain ⟨k, hk, hnotes⟩ := hn
      obtain ⟨hk1, _, _⟩ := (LeastCount.mem_ascending_iff ..).mp hk
      obtain ⟨hchoice, _⟩ := (mem_keptChoices_iff ..).mp hnk
      obtain ⟨hin, _⟩ := (mem_earlierChoices_iff hagree ha hlast n).mp hchoice
      have hpos : ∀ y, y ≠ x → a.sources y = true → 1 ≤ n y := fun y hy hsy => by
        obtain ⟨h1, _⟩ := hin y hsy hy
        exact h1
      have hsrc := sources_memberNotes hagree ha hx hpos hk1 o
      obtain ⟨s, hs⟩ := exists_selection_memberNotes hagree ha hx n o k
      rw [hnotes] at hsrc hs
      exact selection_of_sources_eq hs hsrc
  · by_cases hfit : sc.AllNotesFit lists a
    · rw [allNotesStep_of_fit hfit] at hall
      rw [Except.ok.inj hall, List.mem_singleton] at hn
      have hsrc := sources_allMergedNotes hagree ha
      obtain ⟨s, hs⟩ := exists_selection_allMergedNotes hagree ha
      rw [← hn] at hsrc hs
      exact selection_of_sources_eq hs hsrc
    · rw [allNotesStep_of_not_fit hfit] at hall
      rw [Except.ok.inj hall] at hn
      exact absurd hn List.not_mem_nil

/-- The input totals of each candidate of the search within an attempt with several source value
pools sum to at most `MAX_MONEY`, for lists that agree with the view and pass the test of the range,
and an attempt of the list with the last value pool `x`. -/
theorem sumPools_le_of_mem_severalSourceCandidates (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) (ha : a ∈ sc.attempts lists)
    (hlast : a.lastPool? = some x) {notes : Pool → List Note}
    (hmem : notes ∈ sc.severalSourceCandidates lists a x) :
    sumPools (Candidate.ofNotes notes).totals ≤ MAX_MONEY := by
  obtain ⟨s, hs, _⟩ := selection_of_mem_severalSourceCandidates hagree ha hlast hmem
  rw [← hs]
  exact Selection.sumPools_totals_le_maxMoney (sc.totalValue_le_of_mem_attempts hagree hpass ha) s

/-! ## Soundness -/

/-- Soundness of the search within an attempt with several source value pools.

Hypotheses: the lists agree with the view, `a` is an attempt of the list with the last value pool
`x`, and the search within `a` returns `.result notes m b`.

Conclusion: the result is sound (`SearchContext.ResultSound`), and `notes` holds a note in each
source value pool of `a`. -/
theorem severalSourceSearch_result_sound {record : Option DustRecord} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hlast : a.lastPool? = some x)
    (h : (sc.severalSourceSearch lists a x record).outcome = .result notes m b) :
    sc.ResultSound v a notes m b ∧ ∀ y, a.sources y = true → notes y ≠ [] := by
  rw [severalSourceSearch_eq_seq, seq_map_runStep_outcome_eq_result_iff] at h
  obtain ⟨pre, post, hl, _, _, _⟩ := runCandidates_result h
  have hmem : notes ∈ sc.severalSourceCandidates lists a x := by
    rw [severalSourceCandidates, hl]
    exact List.mem_append_right pre List.mem_cons_self
  obtain ⟨_, _, hne, _, _⟩ := selection_of_mem_severalSourceCandidates hagree ha hlast hmem
  refine ⟨runCandidates_result_sound (fun n hn => ?_) h, hne⟩
  obtain ⟨s, hs, _, hsrc, _⟩ := selection_of_mem_severalSourceCandidates hagree ha hlast hn
  exact ⟨⟨s, hs⟩, hsrc⟩

/-- Soundness of the search within an attempt.

Hypotheses: the lists agree with the view, `a` is an attempt of the list, and the search within `a`
returns `.result notes m b`.

Conclusion: the result is sound (`SearchContext.ResultSound`), and `notes` holds a note in each
source value pool of `a`. -/
theorem attemptSearch_result_sound {record : Option DustRecord} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists)
    (h : (sc.attemptSearch lists a record).outcome = .result notes m b) :
    sc.ResultSound v a notes m b ∧ ∀ y, a.sources y = true → notes y ≠ [] := by
  rcases sc.attemptSearch_cases lists a record with ⟨_, hs, _⟩ | ⟨x, hsrc, hs, _⟩ |
    ⟨x, hlast, _, hs, _⟩
  · rw [hs] at h
    nomatch h
  · rw [hs] at h
    obtain ⟨hsound, hnex, _⟩ := oneSourceSearch_result_sound hagree ha hsrc h
    refine ⟨hsound, fun y hy => ?_⟩
    rw [hsrc, PoolSet.single_eq_true_iff] at hy
    rw [hy]
    exact hnex
  · rw [hs] at h
    exact severalSourceSearch_result_sound hagree ha hlast h

/-! ## The record and the errors of a family -/

/-- The record after the search within an attempt with several source value pools that starts with
`record` is `record` when `record` holds a record. Otherwise it is the record of the first candidate
that the wallet evaluates, in the order of `sc.severalSourceCandidates lists a x`, whose evaluation
sets one. -/
theorem severalSourceSearch_record (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (x : Pool) (record : Option DustRecord) :
    (sc.severalSourceSearch lists a x record).record =
      record.or ((sc.runEvaluated a (sc.severalSourceCandidates lists a x)).findSome?
        (sc.candidateRecord a)) := by
  rw [severalSourceSearch_eq_seq]
  exact seq_map_runStep_record sc a _ record

/-! ## The search within any attempt -/

/-- The outcome of the search within an attempt does not depend on the record that it is given: the
searches from `r` and from `r'` have the same outcome. -/
theorem attemptSearch_outcome_eq (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (r r' : Option DustRecord) :
    (sc.attemptSearch lists a r).outcome = (sc.attemptSearch lists a r').outcome := by
  rw [attemptSearch_eq_seq, attemptSearch_eq_seq]
  exact seq_map_runStep_outcome_eq sc a _ r r'

/-- The record after the search within an attempt that starts with `record` is `record` when
`record` holds a record. Otherwise it is the record of the first candidate that the wallet
evaluates, in the order of `sc.attemptCandidates lists a`, whose evaluation sets one. -/
theorem attemptSearch_record (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (record : Option DustRecord) :
    (sc.attemptSearch lists a record).record =
      record.or ((sc.runEvaluated a (sc.attemptCandidates lists a)).findSome?
        (sc.candidateRecord a)) := by
  rw [attemptSearch_eq_seq]
  exact seq_map_runStep_record sc a _ record

/-- A result of the search within an attempt. The search returns `.result notes m b` exactly when
the candidates of the search are `pre ++ notes :: post`, no change mode passes for any candidate of
`pre`, and the evaluation of `Candidate.ofNotes notes` passes in `m` with the balance `b`. -/
theorem attemptSearch_outcome_eq_result_iff (sc : SearchContext) (lists : SearchLists)
    (a : Attempt) (record : Option DustRecord) (notes : Pool → List Note) (m : ChangeMode)
    (b : TransactionBalance) :
    (sc.attemptSearch lists a record).outcome = .result notes m b ↔
      ∃ pre post, sc.attemptCandidates lists a = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .passes m b := by
  rw [attemptSearch_eq_seq, seq_map_runStep_outcome_eq_result_iff]
  exact runCandidates_outcome_eq_result_iff sc a _ record notes m b

/-- No result of the search within an attempt. The search returns `.noResult` exactly when no change
mode passes for any candidate of the search and no step of the search is an error. -/
theorem attemptSearch_outcome_eq_noResult_iff (sc : SearchContext) (lists : SearchLists)
    (a : Attempt) (record : Option DustRecord) :
    (sc.attemptSearch lists a record).outcome = .noResult ↔
      (∀ n ∈ sc.attemptCandidates lists a, sc.candidateOutcome a n = .noChangeMode) ∧
        AttemptStep.firstError? (sc.attemptSteps lists a) = none := by
  rw [attemptSearch_eq_seq, seq_map_runStep_outcome_eq_noResult_iff,
    runCandidates_outcome_eq_noResult_iff]
  rfl

/-- An error of the search within an attempt. The search returns `.error e` exactly when one of two
cases holds. In the first, the candidates of the search are `pre ++ notes :: post`, no change mode
passes for any candidate of `pre`, and the evaluation of `Candidate.ofNotes notes` ends with `e`. In
the second, no change mode passes for any candidate of the search, and the first error of the steps
of the search, the error of a search for a least count, is `e`. -/
theorem attemptSearch_outcome_eq_error_iff (sc : SearchContext) (lists : SearchLists)
    (a : Attempt) (record : Option DustRecord) (e : SearchError) :
    (sc.attemptSearch lists a record).outcome = .error e ↔
      (∃ pre notes post, sc.attemptCandidates lists a = pre ++ notes :: post ∧
        (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
        sc.candidateOutcome a notes = .error e) ∨
      ((∀ n ∈ sc.attemptCandidates lists a, sc.candidateOutcome a n = .noChangeMode) ∧
        AttemptStep.firstError? (sc.attemptSteps lists a) = some e) := by
  rw [attemptSearch_eq_seq, seq_map_runStep_outcome_eq_error_iff,
    runCandidates_outcome_eq_error_iff, runCandidates_outcome_eq_noResult_iff]
  rfl

/-- A family whose searches for the least counts return an error ends the search. The theorem is a
statement about the value that the search returns. The list of the steps does not distinguish equal
steps at two positions, so the hypothesis on the steps does not identify the family that the wallet
reached; `SearchContext.severalSourceSearch_error_cases` states which family returned the error.

Hypotheses: the steps of the search within `a` are `pre ++ sc.familyStep lists a n x o :: post`;
the searches for the least counts of that family return `.error e`; and the sequence of the runs of
the steps `pre` from `record` has no result, so the wallet reaches the family.

Conclusion: the search within `a` ends with `e`, and its record is the record after the steps
`pre`, which is the record when the wallet enters the family. The candidates of the search are the
candidates of `pre`: the wallet evaluates no member of the family and no candidate after it. -/
theorem severalSourceSearch_of_familyError {record : Option DustRecord} {n : SpendCounts}
    {o : FamilyOrder} {e : SearchError} {pre post : List AttemptStep}
    (hsplit : sc.severalSourceSteps lists a x = pre ++ sc.familyStep lists a n x o :: post)
    (herr : sc.familyLeastCounts lists a n x o = .error e)
    (hpre : (AttemptRun.seq (pre.map (sc.runStep a)) record).outcome = .noResult) :
    sc.severalSourceSearch lists a x record =
        AttemptRun.ofError e (AttemptRun.seq (pre.map (sc.runStep a)) record).record ∧
      sc.severalSourceCandidates lists a x = AttemptStep.candidatesOf pre := by
  obtain ⟨_, hnone⟩ := (seq_map_runStep_outcome_eq_noResult_iff sc a pre record).mp hpre
  refine ⟨?_, ?_⟩
  · rw [severalSourceSearch_eq_seq, hsplit, List.map_append, List.map_cons, AttemptRun.seq_append,
      AttemptRun.andThen_of_noResult hpre, AttemptRun.seq_cons, familyStep_of_error herr]
    exact AttemptRun.ofError_andThen e _ _
  · rw [severalSourceCandidates, hsplit, familyStep_of_error herr]
    exact AttemptStep.candidatesOf_append_error hnone e post

/-- The provenance of an error of the search within an attempt with several source value pools. If
the search within `a` with the last value pool `x` returns `.error e`, then one of two cases holds.

* An evaluation ends with `e`: the candidates of the search are `pre ++ notes :: post`, no change
  mode passes for any candidate of `pre`, and the evaluation of `Candidate.ofNotes notes` ends with
  `e`.
* A search for a least count returns `e`: the pairs of a kept choice and a family order are
  `pre ++ (n, o) :: post`; for every pair of `pre`, the searches for the least counts return results
  without an error and no change mode passes for any member that the wallet evaluates for them; and
  the searches for the least counts of the family `o` of the choice `n` return `.error e`. The
  candidates of the search are the members of the families of `pre`. Within that family, the first
  listed lower-bound mode whose search returns an error, and the count of its binary search at which
  the step returns `e`, are those of `SearchContext.exists_probe_of_familyLeastCounts_eq_error`. -/
theorem severalSourceSearch_error_cases {record : Option DustRecord} {e : SearchError}
    (h : (sc.severalSourceSearch lists a x record).outcome = .error e) :
    (∃ pre notes post, sc.severalSourceCandidates lists a x = pre ++ notes :: post ∧
      (∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode) ∧
      sc.candidateOutcome a notes = .error e) ∨
    ∃ pre n o post, sc.familyPairs lists a x = pre ++ (n, o) :: post ∧
      (∀ p ∈ pre, ∃ results, sc.familyLeastCounts lists a p.1 x p.2 = .ok results ∧
        ∀ notes ∈ sc.familyCandidates lists a p.1 x p.2 results,
          sc.candidateOutcome a notes = .noChangeMode) ∧
      sc.familyLeastCounts lists a n x o = .error e ∧
      sc.severalSourceCandidates lists a x =
        AttemptStep.candidatesOf (pre.map fun p => sc.familyStep lists a p.1 x p.2) := by
  rw [severalSourceSearch_eq_seq, seq_map_runStep_outcome_eq_error_iff] at h
  rcases h with hrun | ⟨hrun, hfe⟩
  · exact Or.inl ((runCandidates_outcome_eq_error_iff ..).mp hrun)
  · have hall := (runCandidates_outcome_eq_noResult_iff ..).mp hrun
    have hlast : AttemptStep.firstError? [sc.allNotesStep lists a] = none := by
      rw [allNotesStep]
      rfl
    rw [severalSourceSteps_eq_familyPairs, AttemptStep.firstError?_append, hlast,
      Option.or_none] at hfe
    obtain ⟨pre, ⟨n, o⟩, post, hsplit, hpre, hp⟩ :=
      AttemptStep.exists_of_firstError?_map_eq_some
        (fun p : SpendCounts × FamilyOrder => sc.familyStep lists a p.1 x p.2) hfe
    have herr : sc.familyLeastCounts lists a n x o = .error e := by
      cases hfl : sc.familyLeastCounts lists a n x o with
      | error e' =>
        rw [familyStep_of_error hfl] at hp
        rw [Except.error.inj hp]
      | ok results =>
        rw [familyStep_of_ok hfl] at hp
        nomatch hp
    have hsteps : sc.severalSourceSteps lists a x =
        pre.map (fun p => sc.familyStep lists a p.1 x p.2) ++
          .error e :: (post.map (fun p => sc.familyStep lists a p.1 x p.2) ++
            [sc.allNotesStep lists a]) := by
      rw [severalSourceSteps_eq_familyPairs, hsplit, List.map_append, List.map_cons, hp,
        List.append_assoc, List.cons_append]
    have hcand : sc.severalSourceCandidates lists a x =
        AttemptStep.candidatesOf (pre.map fun p => sc.familyStep lists a p.1 x p.2) := by
      rw [severalSourceCandidates, hsteps]
      exact AttemptStep.candidatesOf_append_error hpre e _
    refine Or.inr ⟨pre, n, o, post, hsplit, fun q hq => ?_, herr, hcand⟩
    have hq' : sc.familyStep lists a q.1 x q.2 ∈
        pre.map (fun p => sc.familyStep lists a p.1 x p.2) :=
      List.mem_map_of_mem (f := fun p => sc.familyStep lists a p.1 x p.2) hq
    cases hfl : sc.familyLeastCounts lists a q.1 x q.2 with
    | error e' =>
      obtain ⟨l, hl⟩ := (AttemptStep.firstError?_eq_none_iff _).mp hpre _ hq'
      rw [familyStep_of_error hfl] at hl
      nomatch hl
    | ok results =>
      rw [familyStep_of_ok hfl] at hq'
      refine ⟨results, rfl, fun notes hnotes => hall notes ?_⟩
      show notes ∈ sc.severalSourceCandidates lists a x
      rw [hcand]
      exact AttemptStep.mem_candidatesOf_of_none hpre hq' hnotes

end SearchContext

end InputSelection
