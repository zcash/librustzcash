import InputSelection.OneSourceAttempt
import InputSelection.RunResults
import InputSelection.ListLeastCountErr

/-!
# The candidates of an attempt with one source value pool, and soundness

This module holds the facts about the candidates of an attempt with one source value pool `x`
(`SearchContext.oneSourceCandidates`) for note lists that agree with the view, and the soundness of
the search within such an attempt (`SearchContext.oneSourceSearch`).

* Each candidate of the list is a selection of eligible notes of the attempt, with a note in `x` and
  none elsewhere; it has the source value pools of the attempt, its spend counts and input totals
  agree, and its input totals sum to at most `MAX_MONEY` under the test of the range
  (`SearchContext.selection_of_mem_oneSourceCandidates`,
  `SearchContext.sumClasses_le_of_mem_oneSourceCandidates`).
* The candidates of the sequence by value hold the most valuable notes, and those of the sequence by
  age the first notes of the order by age (`SearchContext.prefixIn_eligibleByValue_eq_mostValuable`,
  `SearchContext.prefixIn_eligibleByAge_eq_byAge`). The two sequences can hold candidates with the
  same notes. When the attempt has at most as many eligible notes as the cap, the first notes of
  either list, as many as the eligible notes, are the notes of the all-notes candidate
  (`SearchContext.ofNotes_prefixIn_lists_eq_allNotes`).
* No selection of eligible notes of the attempt with more notes than the bound is within the limits
  in a listed change mode (`SearchContext.not_withinLimits_of_sizeBound_lt`).
* Soundness: a result is sound (`SearchContext.ResultSound`), and its notes lie in `x` with a note
  there (`SearchContext.oneSourceSearch_result_sound`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt} {x : Pool}

/-! ## The candidates are selections of eligible notes of the attempt -/

/-- For lists that agree with the view and an attempt of the list, the list by value of a
source value pool is the list by value of the view. -/
theorem eligibleByValue_eq_view (hagree : lists.AgreesWith v sc.params) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true) :
    lists.eligibleByValue sc.params a.locks x =
      (v.searchLists sc.params).eligibleByValue sc.params a.locks x :=
  SearchLists.eligibleByValue_congr hagree.notes (sc.queried_of_mem_attempts ha x hx)
    (sc.locks_mem_of_mem_attempts ha) sc.params

/-- For lists that agree with the view and an attempt of the list, the list by age of a
source value pool is the list by age of the view. -/
theorem eligibleByAge_eq_view (hagree : lists.AgreesWith v sc.params) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true) :
    lists.eligibleByAge a.locks x =
      (v.searchLists sc.params).eligibleByAge a.locks x :=
  SearchLists.eligibleByAge_congr hagree.notes (sc.queried_of_mem_attempts ha x hx)
    (sc.locks_mem_of_mem_attempts ha)

/-- The facts of the candidate with the first `k` notes of a list of distinct eligible notes of the
only source value pool `x` of the attempt. The list `l` is not empty and `1 ≤ k`. The notes are
those of a selection of the eligible notes `e`, with a note in `x` and none elsewhere; the candidate
has the source value pools of the attempt, and its spend counts and input totals agree. -/
theorem selection_of_prefixIn {floor : Nat} {e : EligibleNotes floor} {l : List Note} {k : Nat}
    (hsrc : e.attemptSources = PoolSet.single x) (hd : Note.DistinctPositions l)
    (hmem : ∀ note ∈ l, note ∈ e.notes x) (hne : l ≠ []) (hk : 1 ≤ k) :
    ∃ s : Selection e, s.notes = Note.prefixIn l x k ∧ Note.prefixIn l x k x ≠ [] ∧
      (∀ y, y ≠ x → Note.prefixIn l x k y = []) ∧
      (Candidate.ofNotes (Note.prefixIn l x k) e.outputs).sources = e.attemptSources ∧
      (Candidate.ofNotes (Note.prefixIn l x k) e.outputs).CountsAgree := by
  obtain ⟨s, hs⟩ := Note.exists_selection_prefixIn hd hmem k
  have hnex : Note.prefixIn l x k x ≠ [] := by
    rw [Note.prefixIn_self]
    intro hnil
    rw [List.take_eq_nil_iff] at hnil
    cases hnil with
    | inl h0 => omega
    | inr hl => exact hne hl
  have hsome : ∀ y, e.attemptSources y = true → s.notes y ≠ [] := by
    intro y hy
    rw [hsrc, PoolSet.single_eq_true_iff] at hy
    rw [hs, hy]
    exact hnex
  refine ⟨s, hs, hnex, fun y hy => Note.prefixIn_of_ne hy l k, ?_, ?_⟩
  · rw [← hs]
    exact Selection.sources_candidate_eq_of_ne_nil hsome
  · rw [← hs]
    exact s.countsAgree_candidate

/-- Each candidate of the list is a selection of eligible notes of the attempt.

Hypotheses: the lists agree with the view, `a` is an attempt of the list with the only source value
pool `x`, and `notes` is a candidate of `sc.oneSourceCandidates lists a x`.

Conclusion: a selection of the eligible notes of `a` holds the notes `notes`; `notes` holds a note
in `x` and none in any other value pool; its candidate has the source value pools of `a`, and its
spend counts and input totals agree. -/
theorem selection_of_mem_oneSourceCandidates {notes : Pool → List Note}
    (hagree : lists.AgreesWith v sc.params) (ha : a ∈ sc.attempts lists)
    (hsrc : a.sources = PoolSet.single x) (hmem : notes ∈ sc.oneSourceCandidates lists a x) :
    ∃ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs),
      s.notes = notes ∧ notes x ≠ [] ∧ (∀ y, y ≠ x → notes y = []) ∧
      (Candidate.ofNotes notes a.outputs).sources = a.sources ∧
        (Candidate.ofNotes notes a.outputs).CountsAgree := by
  have hx : a.sources x = true := (congrFun hsrc x).trans (PoolSet.single_self x)
  have hsrc' : (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).attemptSources =
      PoolSet.single x := hsrc
  rcases (mem_oneSourceCandidates_iff ..).mp hmem with ⟨_, hage⟩ | hvalue
  · obtain ⟨k, hk1, _, rfl⟩ := (Note.mem_prefixesIn_iff ..).mp hage
    rw [eligibleByAge_eq_view hagree ha hx]
    exact selection_of_prefixIn hsrc' (WalletView.distinctPositions_eligibleByAge hx v sc.params _)
      (fun _ h => WalletView.mem_attemptEligible_of_mem_eligibleByAge hx h)
      (by
        rw [← eligibleByAge_eq_view hagree ha hx]
        exact eligibleByAge_ne_nil_of_mem_attempts hagree ha hx)
      hk1
  · obtain ⟨k, hk1, _, rfl⟩ := (Note.mem_prefixesIn_iff ..).mp hvalue
    rw [eligibleByValue_eq_view hagree ha hx]
    exact selection_of_prefixIn hsrc'
      (WalletView.distinctPositions_eligibleByValue hx v sc.params _)
      (fun _ h => WalletView.mem_attemptEligible_of_mem_eligibleByValue hx h)
      (by
        rw [← eligibleByValue_eq_view hagree ha hx]
        exact eligibleByValue_ne_nil_of_mem_attempts hagree ha hx)
      hk1

/-- The input totals of each candidate of the list sum to at most `MAX_MONEY`, for lists that agree
with the view and pass the test of the range, and an attempt of the list with the only source value
pool `x`. -/
theorem sumClasses_le_of_mem_oneSourceCandidates {notes : Pool → List Note}
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (ha : a ∈ sc.attempts lists) (hsrc : a.sources = PoolSet.single x)
    (hmem : notes ∈ sc.oneSourceCandidates lists a x) :
    sumClasses (Candidate.ofNotes notes a.outputs).totals ≤ MAX_MONEY := by
  obtain ⟨s, hs, _⟩ := selection_of_mem_oneSourceCandidates hagree ha hsrc hmem
  rw [← hs]
  exact Selection.sumClasses_totals_le_maxMoney (sc.totalValue_le_of_mem_attempts hagree hpass ha) s

/-- For lists that agree with the view and an attempt of the list, the list by value of a
source value pool `x` has the lesser of the cap of `x` and the number of eligible notes of the
attempt in `x` as its length. -/
theorem length_eligibleByValue_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) :
    (lists.eligibleByValue sc.params a.locks x).length =
      min (sc.cap x)
        ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length := by
  rw [eligibleByValue_eq_view hagree ha hx]
  exact WalletView.length_eligibleByValue_searchLists hx v sc.params a.locks

/-- For lists that agree with the view and an attempt of the list, the list by age of a
source value pool `x` has the lesser of the cap of `x` and the number of eligible notes of the
attempt in `x` as its length. -/
theorem length_eligibleByAge_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) :
    (lists.eligibleByAge a.locks x).length =
      min (sc.cap x)
        ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length := by
  rw [eligibleByAge_eq_view hagree ha hx]
  exact WalletView.length_eligibleByAge_searchLists hx v sc.params a.locks

/-- The candidates by value are the most valuable notes. For lists that agree with the view, an
attempt of the list with the only source value pool `x`, and a count `k` at most the length of the
list by value, the candidate of the sequence by value with `k` notes holds the most valuable
notes for the spend counts `Fun.update (fun _ => 0) x k`, in the arrangement of the eligible notes
of the attempt by value (`WalletView.attemptByValue`): by value, among notes of equal value the
notes of the preferred lock class first, and within one lock class by position. -/
theorem prefixIn_eligibleByValue_eq_mostValuable (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hsrc : a.sources = PoolSet.single x) {k : Nat}
    (hk : k ≤ (lists.eligibleByValue sc.params a.locks x).length) :
    Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x k =
      ((v.attemptByValue sc.params.floor a.sources a.locks a.outputs).mostValuable
        (Fun.update (fun _ => 0) x k)).notes := by
  have hx : a.sources x = true := (congrFun hsrc x).trans (PoolSet.single_self x)
  have hlist := WalletView.eligibleByValue_of_agreeOn hagree (sc.queried_of_mem_attempts ha)
    (sc.locks_mem_of_mem_attempts ha) hx
  funext y
  rw [MostValuableArrangement.mostValuable_notes]
  by_cases hy : y = x
  · rw [hy, Note.prefixIn_self, Fun.update_self, hlist]
    rw [hlist, List.length_take] at hk
    exact ListTake.take_take_of_min_length_le (by omega)
  · rw [Note.prefixIn_of_ne hy, Fun.update_of_ne hy, List.take_zero]

/-- The candidates by age are the first notes by age. For lists that agree with the view, an attempt
of the list with the only source value pool `x`, and a count `k` at most the length of the list
by age, the candidate of the sequence by age with `k` notes holds the first `k` notes of the
order by age of the eligible notes of the attempt in `x` (`WalletView.attemptByAge`). -/
theorem prefixIn_eligibleByAge_eq_byAge (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hsrc : a.sources = PoolSet.single x) {k : Nat}
    (hk : k ≤ (lists.eligibleByAge a.locks x).length) :
    Note.prefixIn (lists.eligibleByAge a.locks x) x k =
      Note.prefixIn (v.attemptByAge sc.params.floor a.sources a.locks x) x k := by
  have hx : a.sources x = true := (congrFun hsrc x).trans (PoolSet.single_self x)
  have hlist := WalletView.eligibleByAge_of_agreeOn hagree (sc.queried_of_mem_attempts ha)
    (sc.locks_mem_of_mem_attempts ha) hx
  rw [hlist] at hk ⊢
  rw [List.length_take] at hk
  unfold Note.prefixIn
  rw [ListTake.take_take_of_min_length_le (by omega)]

/-- The all-notes candidate from each of the two lists. For lists that agree with the view and an
attempt of the list with the only source value pool `x`, let the attempt have at most as many
eligible notes in `x` as the cap of `x`. Then the candidate with all of them as the first notes of
the list by age, and the candidate with all of them as the first notes of the list by
value, are both the all-notes candidate of the attempt. -/
theorem ofNotes_prefixIn_lists_eq_allNotes (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hsrc : a.sources = PoolSet.single x)
    (hcap : ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes
      x).length ≤ sc.cap x) :
    Candidate.ofNotes (Note.prefixIn (lists.eligibleByAge a.locks x) x
        ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes
          x).length) a.outputs =
        (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate ∧
      Candidate.ofNotes (Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x
        ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes
          x).length) a.outputs =
        (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate := by
  have hx : a.sources x = true := (congrFun hsrc x).trans (PoolSet.single_self x)
  have hageLen := length_eligibleByAge_of_mem_attempts hagree ha hx
  have hvalueLen := length_eligibleByValue_of_mem_attempts hagree ha hx
  have hcountAge :
    ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length =
      (lists.eligibleByAge a.locks x).length := by
    rw [hageLen]
    omega
  have hcountValue :
    ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x).length =
      (lists.eligibleByValue sc.params a.locks x).length := by
    rw [hvalueLen]
    omega
  constructor
  · rw [hcountAge]
    refine Note.ofNotes_prefixIn_length_eq_allNotes
      (e := v.attemptEligible sc.params.floor a.sources a.locks a.outputs) hsrc ?_
    rw [eligibleByAge_eq_view hagree ha hx]
    exact WalletView.eligibleByAge_perm_of_length_le hx hcap
  · rw [hcountValue]
    refine Note.ofNotes_prefixIn_length_eq_allNotes
      (e := v.attemptEligible sc.params.floor a.sources a.locks a.outputs) hsrc ?_
    rw [eligibleByValue_eq_view hagree ha hx]
    exact WalletView.eligibleByValue_perm_of_length_le hx hcap

/-! ## No selection above the bound is within the limits -/

/-- No selection of eligible notes of the attempt with more notes than the bound is within the
limits in a listed change mode.

Hypotheses: the size estimate satisfies `LayoutContext.ValidEstimate`; `a` has the only source value
pool `x`; `len` is at least the lesser of the cap of `x` and the number of eligible notes `e` of `a`
in `x`; the selection `s` of `e` has more notes in `x` than `sc.sizeBound a x len`; and `m` is a
change mode that the change strategy lists for `a`.

Conclusion: the layout of `m` with the spend counts of `s` is not within the limits. -/
theorem not_withinLimits_of_sizeBound_lt (hvalid : sc.layout.ValidEstimate)
    (hsrc : a.sources = PoolSet.single x) {floor : Nat} {len : Nat}
    {s : Selection (v.attemptEligible floor a.sources a.locks a.outputs)}
    (hlen : min (sc.cap x)
      ((v.attemptEligible floor a.sources a.locks a.outputs).notes x).length ≤ len)
    (hB : sc.sizeBound a x len < s.candidate.counts (.notes x)) {m : ChangeMode}
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary) :
    ¬ sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts) := by
  have hcounts : s.candidate.counts =
      InputClass.ofParts (Fun.update (fun _ => 0) x (s.candidate.counts (.notes x)))
        (SpendableOutput.countIn a.outputs) :=
    s.counts_eq_update_of_single hsrc
  intro hwithin
  have hcap := Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos x) hwithin
  have hcount := s.counts_le x
  have hcap' : s.candidate.counts (.notes x) ≤ sc.cap x := hcap
  have hk : s.candidate.counts (.notes x) ≤ len := by omega
  have hbreak := breaksAll_of_sizeBound_lt hvalid.monotone hB hk m hm
  rw [← hcounts] at hbreak
  exact hbreak hwithin

/-! ## Soundness -/

/-- Soundness of the search within an attempt with one source value pool.

Hypotheses: the lists agree with the view, `a` is an attempt of the list with the only source value
pool `x`, and the search within `a` returns `.result notes m b`.

Conclusion: the result is sound (`SearchContext.ResultSound`), and `notes` holds a note in `x` and
none in any other value pool. -/
theorem oneSourceSearch_result_sound {records : Records SurplusRecord} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hsrc : a.sources = PoolSet.single x)
    (h : (sc.oneSourceSearch lists a x records).outcome = .result notes m b) :
    sc.ResultSound v a notes m b ∧ notes x ≠ [] ∧ ∀ y, y ≠ x → notes y = [] := by
  rw [oneSourceSearch] at h
  obtain ⟨pre, post, hl, _, _, _⟩ := runCandidates_result h
  have hmem : notes ∈ sc.oneSourceCandidates lists a x := by
    rw [hl]
    exact List.mem_append_right pre List.mem_cons_self
  obtain ⟨_, _, hnex, hother, _, _⟩ := selection_of_mem_oneSourceCandidates hagree ha hsrc hmem
  refine ⟨runCandidates_result_sound (fun n hn => ?_) h, hnex, hother⟩
  obtain ⟨s, hs, _, _, hsources, _⟩ := selection_of_mem_oneSourceCandidates hagree ha hsrc hn
  exact ⟨⟨s, hs⟩, hsources⟩

end SearchContext

end InputSelection
