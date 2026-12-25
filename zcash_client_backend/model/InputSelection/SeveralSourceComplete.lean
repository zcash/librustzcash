import InputSelection.SeveralSourceSound
import InputSelection.OneSourceComplete

/-!
# Completeness of the search within an attempt with several source value pools, and no result

This module holds the theorems about the search within an attempt with several source value pools
(`SearchContext.severalSourceSearch`) and within any attempt (`SearchContext.attemptSearch`) on the
existence of a result.

* No result: if the search within an attempt with several source value pools has no result and no
  error, the wallet evaluates every candidate of the search, and no change mode passes for any of
  them. Every choice of earlier counts was left out, or each of its families had searches for the
  least counts without an error and no member that passes
  (`SearchContext.severalSourceSearch_noResult`).
  When every source value pool has at most as many eligible notes as its cap
  (`SearchContext.allNotesFit_iff`), the wallet evaluated the all-notes candidate, and no change
  mode passes for it (`SearchContext.ofNotes_allByValueNotes`,
  `SearchContext.severalSourceSearch_noResult_allNotes`).
* Completeness: let a selection of eligible notes of an attempt of the list, with a note in each
  source value pool, be sufficient in a change mode that is not a split that is a lower-bound mode
  for the attempt, and let its layout in that change mode be within the limits. Then the search
  within the attempt returns a result or an error
  (`SearchContext.severalSourceSearch_result_or_error`,
  `SearchContext.attemptSearch_result_or_error`). The witness of the proof
  (`SearchContext.severalSourceSearch_witness_of_sufficient`) is the choice of the earlier counts of
  the selection and the member of the family by value with the least count for that change mode.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt} {x : Pool}

/-! ## No result -/

/-- No result. If the search within an attempt with the last value pool `x` returns `.noResult`,
then:

* the wallet evaluates every candidate of `sc.severalSourceCandidates lists a x`;
* for every choice of earlier counts `n`, the wallet leaves out `n`, or for every family of `n`
  the searches for the least counts return results without an error, and every member that the
  wallet evaluates for them is a candidate of the search for which no change mode passes;
* when every source value pool has at most as many eligible notes as its cap, by the counts from the
  lists, the all-notes candidate from the note lists of the attempt is a candidate of the search,
  and no change mode passes for it. -/
theorem severalSourceSearch_noResult {records : Records SurplusRecord}
    (h : (sc.severalSourceSearch lists a x records).outcome = .noResult) :
    sc.runEvaluated a (sc.severalSourceCandidates lists a x) =
        sc.severalSourceCandidates lists a x ∧
      (∀ n ∈ sc.earlierChoices lists a, sc.ChoiceLeftOut a n x ∨
        ∀ o ∈ sc.familyOrders, ∃ results, sc.familyLeastCounts lists a n x o = .ok results ∧
          ∀ notes ∈ sc.familyCandidates lists a n x o results,
            notes ∈ sc.severalSourceCandidates lists a x ∧
              sc.candidateOutcome a notes = .noChangeMode) ∧
      (sc.AllNotesFit lists a →
        lists.allByValueNotes sc.params a.sources a.locks ∈ sc.severalSourceCandidates lists a x ∧
          sc.candidateOutcome a (lists.allByValueNotes sc.params a.sources a.locks) =
            .noChangeMode) := by
  rw [severalSourceSearch_eq_seq, seq_map_runStep_outcome_eq_noResult_iff] at h
  obtain ⟨hrun, hnone⟩ := h
  obtain ⟨hall, hevald⟩ := runCandidates_noResult hrun
  have hok := (AttemptStep.firstError?_eq_none_iff _).mp hnone
  refine ⟨hevald, fun n hn => ?_, fun hfit => ?_⟩
  · by_cases hleft : sc.ChoiceLeftOut a n x
    · exact Or.inl hleft
    · refine Or.inr fun o ho => ?_
      have hstep := familyStep_mem_severalSourceSteps
        ((mem_keptChoices_iff ..).mpr ⟨hn, hleft⟩) ho
      cases hfl : sc.familyLeastCounts lists a n x o with
      | error e =>
        rw [familyStep_of_error hfl] at hstep
        obtain ⟨l, hl⟩ := hok _ hstep
        nomatch hl
      | ok results =>
        rw [familyStep_of_ok hfl] at hstep
        refine ⟨results, rfl, fun notes hnotes => ?_⟩
        have hmem := AttemptStep.mem_candidatesOf_of_none hnone hstep hnotes
        exact ⟨hmem, hall notes hmem⟩
  · have hstep := allNotesStep_mem_severalSourceSteps sc lists a x
    rw [allNotesStep_of_fit hfit] at hstep
    have hmem := AttemptStep.mem_candidatesOf_of_none hnone hstep List.mem_cons_self
    exact ⟨hmem, hall _ hmem⟩

/-- For lists that agree with the view and an attempt of the list, every source value pool has at
most as many eligible notes as its cap by the counts from the lists exactly when it has at most as
many eligible notes of the attempt in the view as its cap. -/
theorem allNotesFit_iff (hagree : lists.AgreesWith v sc.params) (ha : a ∈ sc.attempts lists) :
    sc.AllNotesFit lists a ↔ ∀ y, a.sources y = true →
      ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes
        y).length ≤ sc.cap y := by
  have hcount : ∀ y, a.sources y = true → lists.eligibleCount a.locks y =
      ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes
        y).length := fun y hy =>
    WalletView.eligibleCount_of_agreeOn hagree (sc.queried_of_mem_attempts ha)
      (sc.locks_mem_of_mem_attempts ha) hy
  constructor
  · intro h y hy
    rw [← hcount y hy]
    exact h y hy
  · intro h y hy
    rw [hcount y hy]
    exact h y hy

/-- The candidate of the all-notes candidate from the note lists of the attempt is the all-notes
candidate of the attempt, for lists that agree with the view, an attempt of the list, and every
source value pool with at most as many eligible notes as its cap. -/
theorem ofNotes_allByValueNotes (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hfit : sc.AllNotesFit lists a) :
    Candidate.ofNotes (lists.allByValueNotes sc.params a.sources a.locks) a.outputs =
      (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate := by
  refine Candidate.ofNotes_eq_of_perm (fun y => ?_) _
  cases hy : a.sources y with
  | true =>
    rw [SearchLists.allByValueNotes_of_source hy]
    exact WalletView.eligibleByValue_perm_of_agreeOn hagree (sc.queried_of_mem_attempts ha)
      (sc.locks_mem_of_mem_attempts ha) hy (hfit y hy)
  | false =>
    rw [SearchLists.allByValueNotes, SearchLists.earlierNotes_of_not_source hy]
    show [].Perm ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes y)
    rw [(v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes_of_not_source y hy]

/-- The all-notes candidate after no result. Let the lists agree with the view, and let `a` be an
attempt of the list in which every source value pool has at most as many eligible notes of the
attempt as its cap. If the search within `a` with the last value pool `x` returns `.noResult`, then
the wallet evaluates a candidate whose candidate is the all-notes candidate of `a`, and no change
mode passes for it. -/
theorem severalSourceSearch_noResult_allNotes (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) {records : Records SurplusRecord}
    (h : (sc.severalSourceSearch lists a x records).outcome = .noResult)
    (hfit : ∀ y, a.sources y = true →
      ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes y).length ≤ sc.cap y) :
    ∃ notes ∈ sc.runEvaluated a (sc.severalSourceCandidates lists a x),
      Candidate.ofNotes notes a.outputs =
          (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate ∧
        sc.candidateOutcome a notes = .noChangeMode := by
  have hfit' := (allNotesFit_iff hagree ha).mpr hfit
  obtain ⟨hevald, _, hallNotes⟩ := severalSourceSearch_noResult h
  obtain ⟨hmem, hnc⟩ := hallNotes hfit'
  refine ⟨_, ?_, ofNotes_allByValueNotes hagree ha hfit', hnc⟩
  rw [hevald]
  exact hmem

/-! ## Completeness -/

/-- The witness of completeness. Let the hypotheses of
`SearchContext.severalSourceSearch_result_or_error` hold for the selection `s` and the change mode
`m`. Then the choice `n` of the earlier counts of `s` is a choice of earlier counts that the wallet
does not leave out, `m` is a change mode of `sc.lowerBoundModes a`, the search for the least count
of the family by value of `n` for `m` returns a count `c`, and the evaluation of the member by value
of `n` with the count `c` passes or ends with an error: its outcome is not `.noChangeMode`. -/
theorem severalSourceSearch_witness_of_sufficient
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (ha : a ∈ sc.attempts lists) (hvalid : sc.layout.ValidEstimate) (hlast : a.lastPool? = some x)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : ∀ y, a.sources y = true → s.notes y ≠ []) (hns : ¬ m.IsSplit)
    (hlb : sc.LowerBoundModeFor a m) (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts)) :
    ∃ n c, n ∈ sc.earlierChoices lists a ∧ ¬ sc.ChoiceLeftOut a n x ∧
      m ∈ sc.lowerBoundModes a ∧
      lists.familyLeastCountErr sc.params a.sources a.locks a.outputs n x .byValue
        sc.layout sc.feeRule
        (sc.attemptContext a) m = .ok (some c) ∧
      sc.candidateOutcome a (lists.memberNotes sc.params a.sources a.locks n x .byValue c) ≠
        .noChangeMode := by
  have hx := Attempt.source_of_lastPool? hlast
  have hsources : s.candidate.sources = a.sources := Selection.sources_candidate_eq_of_ne_nil hnote
  have hm : m ∈ sc.listedModes a.kind a.sourceSummary :=
    (ruleV3_attemptContext_iff_mem (Attempt.sourceSummary_ofNotes hsources) hns).mp
      hsuff.admissible.v3
  have hlbC : LowerBoundMode (sc.attemptContext a) s.candidate m :=
    (lowerBoundModeFor_iff sc hsources m).mp hlb
  have hpos : ∀ y, a.sources y = true → 1 ≤ s.candidate.counts (.notes y) :=
    fun y hy => List.length_pos_iff.mpr (hnote y hy)
  have hb := hpos x hx
  have hcounts : NoteCounts.ofNotes s.notes =
      Fun.update (Fun.update (NoteCounts.ofNotes s.notes) x 0) x
          (s.candidate.counts (.notes x)) :=
    ((Fun.update_update _ x _ _).trans (Fun.update_eq_self _ x)).symm
  have hearlier : ∀ y, y ≠ x → a.sources y = true →
      1 ≤ Fun.update (NoteCounts.ofNotes s.notes) x 0 y := fun y hy hsy => by
    rw [Fun.update_of_ne hy]
    exact hpos y hsy
  have hchoice : Fun.update (NoteCounts.ofNotes s.notes) x 0 ∈ sc.earlierChoices lists a := by
    refine (mem_earlierChoices_iff hagree ha hlast _).mpr ⟨fun y hy hne => ?_, fun y hy => ?_⟩
    · have hcap : s.candidate.counts (.notes y) ≤ sc.cap y :=
        Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos y) hwithin
      have hle := s.counts_le y
      rw [Fun.update_of_ne hne]
      exact ⟨hpos y hy, Nat.le_min.mpr ⟨hcap, hle⟩⟩
    · by_cases hyx : y = x
      · rw [hyx, Fun.update_self]
      · rw [Fun.update_of_ne hyx]
        exact s.counts_eq_zero_of_not_source (hy.resolve_right hyx)
  have hkept : ¬ sc.ChoiceLeftOut a (Fun.update (NoteCounts.ofNotes s.notes) x 0) x := fun hleft =>
    not_withinLimits_of_choiceLeftOut hvalid.monotone hleft
      (fun y hy => (Fun.update_of_ne hy (NoteCounts.ofNotes s.notes) 0).symm) hb
      (fun _ => Nat.le_refl _) hm hwithin
  obtain ⟨c, hcErr, _, hsuffc, hwithinc⟩ :=
    valueLeastCountErr_cap_of_mem_attempts hagree hpass ha hvalid hcounts hb hlbC hsuff hwithin
  obtain ⟨hc1, _, _⟩ := LeastCount.leastErr_sound hcErr
  have hsrcc := valueMember_sources_of_mem_attempts hagree ha hx hearlier hc1
  have hthreshold : (m.changeThreshold? sc.settings.dustPolicy).isSome :=
    changeThreshold?_isSome_of_sufficient hsuff
  refine ⟨_, c, hchoice, hkept, (mem_lowerBoundModes_iff ..).mpr ⟨hm, hlb, hthreshold⟩, hcErr,
    fun hnc => ?_⟩
  rcases evaluate_passes_or_error_of_sufficient (Attempt.sourceSummary_ofNotes hsrcc) hns .empty
    hwithinc hsuffc with
    ⟨m', b, hpassC⟩ | ⟨e, herr⟩
  · exact EvaluationOutcome.noConfusion (hnc.symm.trans hpassC)
  · exact EvaluationOutcome.noConfusion (hnc.symm.trans herr)

/-- Completeness of the search within an attempt with several source value pools.

Hypotheses: the lists agree with the view and pass the test of the range; `a` is an attempt of the
list with the last value pool `x`; the size estimate satisfies `LayoutContext.ValidEstimate`; the
selection `s` of the eligible notes of `a` has a note in each source value pool of `a`, is
sufficient in the change mode `m`, which is not a split, in the rule context of `a`, and its layout
in `m` is within the limits; and `m` is a lower-bound mode for `a`.

Conclusion: whatever the records before the search, the search within `a` returns a result or an
error. -/
theorem severalSourceSearch_result_or_error
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (ha : a ∈ sc.attempts lists) (hvalid : sc.layout.ValidEstimate) (hlast : a.lastPool? = some x)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : ∀ y, a.sources y = true → s.notes y ≠ []) (hns : ¬ m.IsSplit)
    (hlb : sc.LowerBoundModeFor a m) (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts))
    (records : Records SurplusRecord) :
    (∃ notes m' b, (sc.severalSourceSearch lists a x records).outcome = .result notes m' b) ∨
      ∃ e, (sc.severalSourceSearch lists a x records).outcome = .error e := by
  obtain ⟨n, c, hchoice, hkept, hmlb, hcErr, hne⟩ :=
    severalSourceSearch_witness_of_sufficient hagree hpass ha hvalid hlast hnote hns hlb hsuff
      hwithin
  cases hout : (sc.severalSourceSearch lists a x records).outcome with
  | result notes m' b => exact Or.inl ⟨notes, m', b, rfl⟩
  | error e => exact Or.inr ⟨e, rfl⟩
  | noResult =>
    obtain ⟨_, hchoices, _⟩ := severalSourceSearch_noResult hout
    obtain ⟨results, hfl, hall⟩ :=
      (hchoices n hchoice).resolve_left hkept .byValue (byValue_mem_familyOrders sc)
    have hasc := (mem_ascending_familyLeastCounts_iff hfl c).mpr ⟨m, hmlb, hcErr⟩
    obtain ⟨_, hnc⟩ := hall _ (List.mem_map.mpr ⟨c, hasc, rfl⟩)
    exact absurd hnc hne

/-- Completeness of the search within an attempt, with one or several source value pools.

Hypotheses: the fixed context has the guarantees; the lists agree with the view and pass the test of
the range; `a` is an attempt of the list; the size estimate satisfies `LayoutContext.ValidEstimate`;
the selection `s` of the eligible notes of `a` has a note in each source value pool of `a`, is
sufficient in the change mode `m`, which is not a split, in the rule context of `a`, and its layout
in `m` is within the limits; and, when `a` has at least two source value pools, `m` is a lower-bound
mode for `a`.

Conclusion: whatever the records before the search, the search within `a` returns a result or an
error. -/
theorem attemptSearch_result_or_error (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (ha : a ∈ sc.attempts lists) (hvalid : sc.layout.ValidEstimate)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : ∀ y, a.sources y = true → s.notes y ≠ []) (hns : ¬ m.IsSplit)
    (hlb : 2 ≤ a.sources.card → sc.LowerBoundModeFor a m)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts))
    (records : Records SurplusRecord) :
    (∃ notes m' b, (sc.attemptSearch lists a records).outcome = .result notes m' b) ∨
      ∃ e, (sc.attemptSearch lists a records).outcome = .error e := by
  rcases sc.attemptSearch_cases lists a records with ⟨hnil, hs, _⟩ | ⟨y, hsrc, hs, _⟩ |
    ⟨y, hlast, hne, hs, _⟩
  · have hcand : s.candidate = Candidate.ofNotes (fun _ => []) a.outputs := by
      rw [Selection.candidate, notes_eq_nil_of_no_source hnil s]
      rfl
    have hcands := candidatesWithoutNotes_of_mem_attempts ha hnil
    have hsource := (selection_of_mem_candidatesWithoutNotes v sc.params.floor hnil
      (hcands ▸ List.mem_cons_self : (fun _ => []) ∈ a.candidatesWithoutNotes)).2
    rw [hcand] at hsuff hwithin
    rw [hs, hcands]
    rcases evaluate_passes_or_error_of_sufficient
      (Attempt.sourceSummary_ofNotes hsource) hns records
      hwithin hsuff with ⟨m', b, hp⟩ | ⟨e, he⟩
    · exact .inl ⟨_, m', b, by rw [runCandidates_cons_of_passes hp]⟩
    · exact .inr ⟨e, by rw [runCandidates_cons_of_error he]⟩
  · rw [hs]
    have hy : a.sources y = true := by
      rw [hsrc]
      exact PoolSet.single_self y
    exact oneSourceSearch_result_or_error hg hagree hpass ha hvalid hsrc (hnote y hy) hns hsuff
      hwithin records
  · rw [hs]
    exact severalSourceSearch_result_or_error hagree hpass ha hvalid hlast hnote hns
      (hlb (Attempt.two_le_card_of_earlierPools_ne_nil hlast hne)) hsuff hwithin records

end SearchContext

end InputSelection
