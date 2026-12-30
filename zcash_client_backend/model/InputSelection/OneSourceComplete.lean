import InputSelection.OneSourceSound
import InputSelection.AttemptLowerBound

/-!
# Completeness of the search within an attempt with one source value pool

This module holds the theorems about the search within an attempt with one source value pool `x`
(`SearchContext.oneSourceSearch`) on the existence of a result.

* Completeness: let a selection of eligible notes of an attempt of the list, with a note in `x`, be
  sufficient in a change mode that is not a split, and let its layout in that change mode be within
  the limits. Then the search returns a result or an error
  (`SearchContext.oneSourceSearch_result_or_error`). If the checked mode fee is present for every
  call of the balance function that the run makes, the search returns a result
  (`SearchContext.oneSourceSearch_result_of_calls`). Both hold under both note selections. The
  witness of the proof is the candidate of the most valuable notes with the spend counts of the
  selection (`SearchContext.witness_of_sufficient`): it is in the sequence by value, it is
  sufficient in the change mode by the dominance of the most valuable notes, and it is within the
  limits. Under the guarantees, every change mode with a change output that the change strategy
  lists for the attempt is a lower-bound mode for the attempt
  (`SearchContext.lowerBoundModeFor_of_mem_of_single`). A change mode with a sufficient candidate
  has a change output (`Sufficient.hasChangeOutput`). So the theorems have no hypothesis on
  lower-bound modes.
* The fewest notes: under `preferFewest`, a result holds no more notes than any non-empty selection
  of eligible notes of the attempt that is sufficient and within the limits in a change mode that is
  not a split (`SearchContext.oneSourceSearch_fewest`).
* Let a candidate of the list, such as a candidate with the surplus 0, be within the limits and
  admissible in a listed change mode. Then the search returns a result or ends with an error
  (`SearchContext.oneSourceSearch_ne_noResult_of_mem`). The result need not be that candidate, and
  the error can come from its own evaluation, in a change mode listed before the one in which it is
  admissible.
* No result: the wallet evaluates every candidate of the list, and no change mode passes for any of
  them (`SearchContext.oneSourceSearch_noResult`). So the wallet evaluates every positive count up
  to the bound of the sequence by value and, under `accumulate`, every positive count up to the
  bound of the sequence by age (`SearchContext.oneSourceSearch_noResult_sizes`). The all-notes
  candidate is a candidate of the sequence by value exactly when the attempt has at most as many
  eligible notes in `x` as the cap of `x`, and no positive count below their number breaks the
  limits in every listed change mode (`SearchContext.exists_allNotes_mem_valueSequence_iff`). The
  wallet then evaluates it when the search has no result
  (`SearchContext.oneSourceSearch_noResult_allNotes`). When the all-notes candidate is within the
  limits in a listed change mode, the wallet evaluates it, and calls the balance function for it in
  every listed change mode in which it is within the limits
  (`SearchContext.oneSourceSearch_noResult_allNotes_of_withinLimits`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt} {x : Pool}

/-! ## Completeness -/

/-- The witness of completeness. Let the hypotheses of
`SearchContext.oneSourceSearch_result_or_error` hold for the selection `s` and the change mode `m`,
and let `k` be the number of notes of `s` in `x`. Then `1 ≤ k`, `k` is at most the bound of the
sequence by value, and the evaluation of the candidate with the first `k` notes of the list by value
passes or ends with an error: its outcome is not `.noChangeMode`. -/
theorem witness_of_sufficient (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hvalid : sc.layout.ValidEstimate) (hsrc : a.sources = PoolSet.single x)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : s.notes x ≠ []) (hns : ¬ m.IsSplit)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts)) :
    1 ≤ s.candidate.counts (.notes x) ∧ s.candidate.counts (.notes x) ≤ sc.valueBound lists a x ∧
      sc.candidateOutcome a
        (Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x
              (s.candidate.counts (.notes x))) ≠
          .noChangeMode := by
  have hx : a.sources x = true := (congrFun hsrc x).trans (PoolSet.single_self x)
  have hsrcE : (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).attemptSources =
      PoolSet.single x := hsrc
  have hsources : s.candidate.sources = a.sources := by
    refine Selection.sources_candidate_eq_of_ne_nil fun y hy => ?_
    rw [hsrcE, PoolSet.single_eq_true_iff] at hy
    rw [hy]
    exact hnote
  have hm : m ∈ sc.listedModes a.kind a.sourceSummary :=
    (ruleV3_attemptContext_iff_mem (Attempt.sourceSummary_ofNotes hsources) hns).mp
      hsuff.admissible.v3
  have hlb : LowerBoundMode (sc.attemptContext a) s.candidate m :=
    (lowerBoundModeFor_iff sc hsources m).mp
      (lowerBoundModeFor_of_mem_of_single hg hsrc hm hsuff.hasChangeOutput)
  have hcounts := s.counts_eq_update_of_single hsrcE
  have hk1 : 1 ≤ s.candidate.counts (.notes x) := by
    rw [Selection.candidate, Candidate.ofNotes_counts]
    exact List.length_pos_iff.mpr hnote
  have hlen := length_eligibleByValue_of_mem_attempts hagree ha hx
  have hcap : s.candidate.counts (.notes x) ≤ sc.cap x :=
    Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos x) hwithin
  have hcount := s.counts_le x
  have hkB : s.candidate.counts (.notes x) ≤ sc.valueBound lists a x := by
    apply Nat.le_of_not_lt
    intro hB
    exact not_withinLimits_of_sizeBound_lt hvalid hsrc (Nat.le_of_eq hlen.symm) hB hm hwithin
  have hklen : s.candidate.counts (.notes x) ≤ (lists.eligibleByValue sc.params a.locks x).length :=
      by
    rw [hlen]
    omega
  have hmemC := (prefixIn_mem_oneSourceCandidates_of_le sc lists a x hk1).1 hkB
  have hnotes := prefixIn_eligibleByValue_eq_mostValuable hagree ha hsrc hklen
  have hnc : NoteCounts.ofNotes s.notes =
      Fun.update (fun _ => 0) x (s.candidate.counts (.notes x)) :=
    funext fun y => congrFun hcounts (.notes y)
  rw [← hnc] at hnotes
  have hcand : Candidate.ofNotes
      (Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x
            (s.candidate.counts (.notes x))) a.outputs =
      ((v.attemptByValue sc.params.floor a.sources a.locks a.outputs).mostValuable
        (NoteCounts.ofNotes s.notes)).candidate := by
    rw [hnotes]
    rfl
  obtain ⟨hsuff', hiff⟩ := MostValuableArrangement.dominance
    (sc.totalValue_le_of_mem_attempts hagree hpass ha) hlb hsuff
    (v.attemptByValue sc.params.floor a.sources a.locks a.outputs) sc.limits sc.layout
  obtain ⟨_, _, _, _, hsrcC, _⟩ := selection_of_mem_oneSourceCandidates hagree ha hsrc hmemC
  rw [hcand] at hsrcC
  have hev := evaluate_passes_or_error_of_sufficient
    (c := ((v.attemptByValue sc.params.floor a.sources a.locks a.outputs).mostValuable
      (NoteCounts.ofNotes s.notes)).candidate) (Attempt.sourceSummary_ofNotes hsrcC)
    hns .empty (hiff.mpr hwithin) hsuff'
  rw [← hcand] at hev
  refine ⟨hk1, hkB, fun hnc => ?_⟩
  rcases hev with ⟨m', b, hpassC⟩ | ⟨e, herr⟩
  · exact EvaluationOutcome.noConfusion (hnc.symm.trans hpassC)
  · exact EvaluationOutcome.noConfusion (hnc.symm.trans herr)

/-- Completeness of the search within an attempt with one source value pool.

Hypotheses: the fixed context has the guarantees; the lists agree with the view and pass the test of
the range; `a` is an attempt of the list with the only source value pool `x`; the size estimate
satisfies `LayoutContext.ValidEstimate`; the selection `s` of the eligible notes of `a` has a note
in `x`, is sufficient in the change mode `m`, which is not a split, in the rule context of `a`, and
its layout in `m` is within the limits.

Conclusion: whatever the records before the search, the search within `a` returns a result or an
error. -/
theorem oneSourceSearch_result_or_error (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hvalid : sc.layout.ValidEstimate) (hsrc : a.sources = PoolSet.single x)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : s.notes x ≠ []) (hns : ¬ m.IsSplit)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts))
    (records : Records SurplusRecord) :
    (∃ notes m' b, (sc.oneSourceSearch lists a x records).outcome = .result notes m' b) ∨
      ∃ e, (sc.oneSourceSearch lists a x records).outcome = .error e := by
  obtain ⟨hk1, hkB, hne⟩ :=
    witness_of_sufficient hg hagree hpass ha hvalid hsrc hnote hns hsuff hwithin
  have hmemC := (prefixIn_mem_oneSourceCandidates_of_le sc lists a x hk1).1 hkB
  rw [oneSourceSearch]
  cases hout : (sc.runCandidates a (sc.oneSourceCandidates lists a x) records).outcome with
  | result notes m' b => exact Or.inl ⟨notes, m', b, rfl⟩
  | error e => exact Or.inr ⟨e, rfl⟩
  | noResult =>
    obtain ⟨hall, _⟩ := runCandidates_noResult hout
    exact absurd (hall _ hmemC) hne

/-- Completeness without an error. Under the hypotheses of
`SearchContext.oneSourceSearch_result_or_error`, let the checked mode fee be present for every
change mode of `sc.calls a (Candidate.ofNotes notes a.outputs)`, for every candidate `notes` that
the run evaluates. Then the search within `a` returns a result. -/
theorem oneSourceSearch_result_of_calls (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (ha : a ∈ sc.attempts lists) (hvalid : sc.layout.ValidEstimate)
    (hsrc : a.sources = PoolSet.single x)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : s.notes x ≠ []) (hns : ¬ m.IsSplit)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts))
    (records : Records SurplusRecord)
    (hfee : ∀ notes ∈ sc.runEvaluated a (sc.oneSourceCandidates lists a x),
      ∀ m' ∈ sc.calls a (Candidate.ofNotes notes a.outputs),
        (sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m'
          (Candidate.ofNotes notes a.outputs).counts).isSome) :
    ∃ notes m' b, (sc.oneSourceSearch lists a x records).outcome = .result notes m' b := by
  rcases oneSourceSearch_result_or_error hg hagree hpass ha hvalid hsrc hnote hns hsuff hwithin
    records with hres | ⟨e, herr⟩
  · exact hres
  · rw [oneSourceSearch] at herr
    obtain ⟨pre, notes, _, _, _, herrN, hevald⟩ := runCandidates_error herr
    have hmemE : notes ∈ sc.runEvaluated a (sc.oneSourceCandidates lists a x) := by
      rw [hevald]
      exact List.mem_append_right pre (List.mem_singleton.mpr rfl)
    have hsum := sumClasses_le_of_mem_oneSourceCandidates hagree hpass ha hsrc
      (mem_of_mem_runEvaluated hmemE)
    exact absurd herrN (evaluate_ne_error_of_calls .empty hsum (hfee notes hmemE) e)

/-- A candidate of the list that is within the limits and admissible in a listed change mode. Let
`notes` be a candidate of `sc.oneSourceCandidates lists a x`, and let
`Candidate.ofNotes notes a.outputs` pass the limit test and be admissible in a change mode `m` that
the change strategy lists for `a`. Then the search within `a` returns a result or ends with an
error: it does not return `.noResult`. The result need not be that candidate: an earlier candidate
can pass. The error can come from an earlier candidate, or from the evaluation of that candidate
itself, in a change mode that the change strategy lists before `m`. The candidate can have the
surplus 0. -/
theorem oneSourceSearch_ne_noResult_of_mem {notes : Pool → List Note}
    (hmem : notes ∈ sc.oneSourceCandidates lists a x) {m : ChangeMode}
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary)
    (hlim : sc.PassesLimitTest a (Candidate.ofNotes notes a.outputs) m)
    (hadm : Admissible (sc.attemptContext a) (Candidate.ofNotes notes a.outputs) m)
    (records : Records SurplusRecord) :
    (sc.oneSourceSearch lists a x records).outcome ≠ .noResult := by
  intro h
  rw [oneSourceSearch] at h
  obtain ⟨hall, _⟩ := runCandidates_noResult h
  obtain ⟨hfails, _⟩ := evaluate_noChangeMode (hall notes hmem)
  obtain ⟨_, hnot⟩ := hfails m hm
  exact hnot ⟨hlim, hadm⟩

/-! ## No result -/

/-- No result. If the search within an attempt with the only source value pool `x` returns
`.noResult`, then the wallet evaluates every candidate of `sc.oneSourceCandidates lists a x`, and no
change mode passes for any of them. -/
theorem oneSourceSearch_noResult {records : Records SurplusRecord}
    (h : (sc.oneSourceSearch lists a x records).outcome = .noResult) :
    sc.runEvaluated a (sc.oneSourceCandidates lists a x) = sc.oneSourceCandidates lists a x ∧
      ∀ notes ∈ sc.oneSourceCandidates lists a x, sc.candidateOutcome a notes = .noChangeMode := by
  rw [oneSourceSearch] at h
  obtain ⟨hall, hevald⟩ := runCandidates_noResult h
  exact ⟨hevald, hall⟩

/-- Every size is evaluated. If the search within an attempt with the only source value pool `x`
returns `.noResult`, then for every count `k` from 1 to the bound of the sequence by value, the
wallet evaluates the candidate with the first `k` notes of the list by value, and no change
mode passes for it. Under `accumulate`, the same holds for every count from 1 to the bound of the
sequence by age and the list by age. -/
theorem oneSourceSearch_noResult_sizes {records : Records SurplusRecord}
    (h : (sc.oneSourceSearch lists a x records).outcome = .noResult)
    {k : Nat} (hk1 : 1 ≤ k) :
    (k ≤ sc.valueBound lists a x →
      Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x k ∈
          sc.runEvaluated a (sc.oneSourceCandidates lists a x) ∧
        sc.candidateOutcome a (Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x k) =
          .noChangeMode) ∧
    (sc.noteSelection = .accumulate → k ≤ sc.ageBound lists a x →
      Note.prefixIn (lists.eligibleByAge a.locks x) x k ∈
          sc.runEvaluated a (sc.oneSourceCandidates lists a x) ∧
        sc.candidateOutcome a (Note.prefixIn (lists.eligibleByAge a.locks x) x k) =
          .noChangeMode) := by
  obtain ⟨hevald, hall⟩ := oneSourceSearch_noResult h
  obtain ⟨hvalue, hage⟩ := prefixIn_mem_oneSourceCandidates_of_le sc lists a x hk1
  rw [hevald]
  exact ⟨fun hk => ⟨hvalue hk, hall _ (hvalue hk)⟩,
    fun hacc hk => ⟨hage hacc hk, hall _ (hage hacc hk)⟩⟩

/-- The all-notes candidate is a candidate of the sequence by value exactly when two conditions
hold. First, the attempt has at most as many eligible notes in `x` as the cap of `x`. Second, no
count from 1 to below the number of these notes breaks the limits in every listed change mode. The
hypotheses are that the lists agree with the view and that `a` is an attempt of the list with the
only source value pool `x`. -/
theorem exists_allNotes_mem_valueSequence_iff (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hsrc : a.sources = PoolSet.single x) :
    (∃ notes ∈ sc.valueSequence lists a x, Candidate.ofNotes notes a.outputs =
        (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate) ↔
      ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length ≤ sc.cap x ∧
        ∀ k, 1 ≤ k → k <
          ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length →
          ¬ sc.BreaksAll a x k := by
  have hx : a.sources x = true := (congrFun hsrc x).trans (PoolSet.single_self x)
  have hlen := length_eligibleByValue_of_mem_attempts hagree ha hx
  have hB := sc.sizeBound_le a x (lists.eligibleByValue sc.params a.locks x).length
  constructor
  · intro ⟨notes, hmem, hcand⟩
    obtain ⟨k, hk1, hkB, rfl⟩ := (Note.mem_prefixesIn_iff ..).mp hmem
    have hcx : (Candidate.ofNotes
        (Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x k)
          a.outputs).counts (.notes x) =
        ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length := by
      rw [hcand]
      rfl
    change NoteCounts.ofNotes (Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x k) x =
      _ at hcx
    rw [Note.counts_ofNotes_prefixIn, Fun.update_self] at hcx
    have hkB' : k ≤ sc.valueBound lists a x := hkB
    unfold valueBound at hkB'
    refine ⟨by omega, fun j hj1 hj =>
      not_breaksAll_of_lt_sizeBound (len := (lists.eligibleByValue sc.params a.locks x).length)
        hj1 ?_⟩
    omega
  · intro ⟨hcap, hnone⟩
    have hlenEq : (lists.eligibleByValue sc.params a.locks x).length =
        ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length := by
      rw [hlen]
      omega
    have hBeq : sc.valueBound lists a x =
        ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length := by
      unfold valueBound
      rw [hlenEq]
      exact (sc.sizeBound_eq_self_iff a x _).mpr hnone
    have hpos := List.length_pos_iff.mpr (sc.attemptNotes_ne_nil_of_mem_attempts hagree ha hx)
    exact ⟨_, (Note.mem_prefixesIn_iff ..).mpr ⟨_, hpos, Nat.le_of_eq hBeq.symm, rfl⟩,
      (ofNotes_prefixIn_lists_eq_allNotes hagree ha hsrc hcap).2⟩

/-- The exact total of all eligible notes. If the search within an attempt of the list with the only
source value pool `x` returns `.noResult`, and the bound of the sequence by value is the number of
eligible notes of the attempt in `x`, then the wallet evaluates the all-notes candidate, and no
change mode passes for it. The hypotheses are those of
`SearchContext.exists_allNotes_mem_valueSequence_iff`. -/
theorem oneSourceSearch_noResult_allNotes (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hsrc : a.sources = PoolSet.single x)
    {records : Records SurplusRecord}
    (h : (sc.oneSourceSearch lists a x records).outcome = .noResult)
    (hB : sc.valueBound lists a x =
      ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length) :
    ∃ notes ∈ sc.runEvaluated a (sc.oneSourceCandidates lists a x),
      Candidate.ofNotes notes a.outputs =
          (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate ∧
        sc.candidateOutcome a notes = .noChangeMode := by
  have hx : a.sources x = true := (congrFun hsrc x).trans (PoolSet.single_self x)
  have hlen := length_eligibleByValue_of_mem_attempts hagree ha hx
  have hle := sc.sizeBound_le a x (lists.eligibleByValue sc.params a.locks x).length
  have hle' : sc.valueBound lists a x ≤ (lists.eligibleByValue sc.params a.locks x).length := hle
  have hcap :
      ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes
        x).length ≤ sc.cap x := by
    omega
  have hnone : ∀ k, 1 ≤ k →
      k < ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length →
        ¬ sc.BreaksAll a x k :=
    fun k hk1 hk => not_breaksAll_of_lt_sizeBound hk1 (by show k < sc.valueBound lists a x; omega)
  obtain ⟨notes, hmem, hcand⟩ :=
    (exists_allNotes_mem_valueSequence_iff hagree ha hsrc).mpr ⟨hcap, hnone⟩
  have hmemC : notes ∈ sc.oneSourceCandidates lists a x :=
    (mem_oneSourceCandidates_iff ..).mpr (Or.inr hmem)
  obtain ⟨hevald, hall⟩ := oneSourceSearch_noResult h
  refine ⟨notes, ?_, hcand, hall notes hmemC⟩
  rw [hevald]
  exact hmemC

/-- The all-notes candidate within the limits. Let the lists agree with the view, let `a` be an
attempt of the list with the only source value pool `x`, and let the size estimate satisfy
`LayoutContext.ValidEstimate`. Let the all-notes candidate of `a` be within the limits in a change
mode `m` that the change strategy lists for `a`. If the search within `a` returns `.noResult`, then
the wallet evaluates the all-notes candidate, no change mode passes for it, and the wallet calls the
balance function for it in every listed change mode in which it is within the limits. -/
theorem oneSourceSearch_noResult_allNotes_of_withinLimits (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hvalid : sc.layout.ValidEstimate)
    (hsrc : a.sources = PoolSet.single x) {records : Records SurplusRecord}
    (h : (sc.oneSourceSearch lists a x records).outcome = .noResult) {m : ChangeMode}
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary)
    (hwithin : sc.limits.WithinLimits sc.layout (sc.layout.layout (sc.attemptContext a) m
      (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate.counts)) :
    ∃ notes ∈ sc.runEvaluated a (sc.oneSourceCandidates lists a x),
      Candidate.ofNotes notes a.outputs =
          (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate ∧
        sc.candidateOutcome a notes = .noChangeMode ∧
        sc.calls a (Candidate.ofNotes notes a.outputs) =
          (sc.listedModes a.kind a.sourceSummary).filter
          (fun m' => decide (sc.PassesLimitTest a (Candidate.ofNotes notes a.outputs) m')) := by
  have hx : a.sources x = true := (congrFun hsrc x).trans (PoolSet.single_self x)
  have hlen := length_eligibleByValue_of_mem_attempts hagree ha hx
  have hcap : (v.attemptEligible sc.params.floor a.sources
      a.locks a.outputs).allNotes.candidate.counts (.notes x) ≤
      sc.cap x :=
    Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos x) hwithin
  have hcount : (v.attemptEligible sc.params.floor a.sources
      a.locks a.outputs).allNotes.candidate.counts (.notes x) =
      ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length := rfl
  have hle := sc.sizeBound_le a x (lists.eligibleByValue sc.params a.locks x).length
  have hle' : sc.valueBound lists a x ≤ (lists.eligibleByValue sc.params a.locks x).length := hle
  have hge :
    (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate.counts
      (.notes x) ≤
      sc.valueBound lists a x := by
    apply Nat.le_of_not_lt
    intro hB
    exact not_withinLimits_of_sizeBound_lt hvalid hsrc (Nat.le_of_eq hlen.symm) hB hm hwithin
  have hB : sc.valueBound lists a x =
      ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length := by
    omega
  obtain ⟨notes, hmem, hcand, hnc⟩ := oneSourceSearch_noResult_allNotes hagree ha hsrc h hB
  exact ⟨notes, hmem, hcand, hnc, (evaluate_noChangeMode hnc).2⟩

/-! ## The fewest notes under `preferFewest` -/

/-- The fewest notes under `preferFewest`. Let the hypotheses of
`SearchContext.oneSourceSearch_result_or_error` hold for the selection `s` and the change mode `m`:
`s` is a non-empty selection of eligible notes of the attempt, sufficient and within the limits in
`m`, which is not a split. Let the note selection be `preferFewest`. If the search within `a`
returns `.result notes m' b`, then `notes` holds at most as many notes in `x` as `s`. The comparison
is with every such selection. -/
theorem oneSourceSearch_fewest (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hvalid : sc.layout.ValidEstimate) (hsrc : a.sources = PoolSet.single x)
    (hsel : sc.noteSelection = .preferFewest) {records : Records SurplusRecord}
    {notes : Pool → List Note} {m' : ChangeMode} {b : TransactionBalance}
    (h : (sc.oneSourceSearch lists a x records).outcome = .result notes m' b)
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {m : ChangeMode}
    (hnote : s.notes x ≠ []) (hns : ¬ m.IsSplit)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts)) :
    (notes x).length ≤ s.candidate.counts (.notes x) := by
  obtain ⟨hk1, hkB, hne⟩ :=
    witness_of_sufficient hg hagree hpass ha hvalid hsrc hnote hns hsuff hwithin
  rw [oneSourceSearch, oneSourceCandidates_of_preferFewest hsel] at h
  obtain ⟨pre, post, hl, hpre, _, _⟩ := runCandidates_result h
  have hBlen := sc.sizeBound_le a x (lists.eligibleByValue sc.params a.locks x).length
  have hord : (sc.valueSequence lists a x).Pairwise fun n n' => (n x).length < (n' x).length :=
    Note.prefixesIn_pairwise_length hBlen x
  have hmemW : Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x
      (s.candidate.counts (.notes x)) ∈
      sc.valueSequence lists a x :=
    (Note.mem_prefixesIn_iff ..).mpr ⟨_, hk1, hkB, rfl⟩
  have hkB' : s.candidate.counts (.notes x) ≤ sc.valueBound lists a x := hkB
  unfold valueBound at hkB'
  have hlenW : (Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x
      (s.candidate.counts (.notes x)) x).length = s.candidate.counts (.notes x) := by
    rw [Note.prefixIn_self, List.length_take]
    omega
  rw [hl] at hord hmemW
  obtain ⟨_, hcons, _⟩ := List.pairwise_append.mp hord
  apply Nat.le_of_not_lt
  intro hlt
  cases List.mem_append.mp hmemW with
  | inl hinpre => exact hne (hpre _ hinpre)
  | inr hinrest =>
    cases List.mem_cons.mp hinrest with
    | inl heq =>
      rw [heq] at hlenW
      omega
    | inr hinpost =>
      have hafter := List.rel_of_pairwise_cons hcons hinpost
      omega

end SearchContext

end InputSelection
