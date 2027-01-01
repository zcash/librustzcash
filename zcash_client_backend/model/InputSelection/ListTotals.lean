import InputSelection.AttemptListNotes

/-!
# Counts, totals and the all-notes candidate from the note lists of a search

This module covers several value pools. From the oldest-first list of a search for the lock classes
of an attempt and its remainder, the wallet computes the number and the checked total value of the
eligible notes of the attempt in a value pool (`SearchLists.eligibleCount`,
`SearchLists.eligibleTotal?`), and from these the spend counts and the input totals of the all-notes
candidate of an attempt (`SearchLists.allNotesCandidate?`). In these computations, the wallet reads
no note beyond the lists. The test of the range is in the module `RangeTest`.

The module holds these theorems:

* the result of each function depends only on the oldest-first lists of the value pools and the
  lock classes that it covers, and on no most-valuable list
  (`SearchLists.eligibleCount_congr_oldestFirst`, `SearchLists.eligibleTotal?_congr_oldestFirst`,
  `SearchLists.allNotesCandidate?_congr_oldestFirst`, and the forms
  `SearchLists.eligibleCount_congr` and the others for `SearchLists.AgreeOn`);
* for each value pool and the lock classes of an attempt, the number of eligible notes is the
  length of the oldest-first list plus the count of its remainder, and their total value is its
  checked total when present (`WalletView.eq_of_qualifyingTotal?_searchLists`); for an attempt in
  a source value pool, these are the number and the total value of the eligible notes of the
  attempt there (`WalletView.eligibleCount_searchLists`,
  `WalletView.eq_of_eligibleTotal?_searchLists`); a checked total is absent exactly when the total
  value of the remainder is absent (`SearchLists.eligibleTotal?_eq_none_iff`), and then the
  eligible notes of those lock classes are worth more than `MAX_MONEY`
  (`WalletView.lt_valueSum_of_totalValue_searchLists_eq_none`);
* when the count is at most the cap, each note list of the attempt is a permutation of all eligible
  notes of the attempt in the value pool (`WalletView.eligibleByValue_perm_of_eligibleCount_le`,
  `WalletView.eligibleByAge_perm_of_eligibleCount_le`);
* a candidate that `SearchLists.allNotesCandidate?` returns has the transparent outputs of its
  argument as its transparent inputs
  (`SearchLists.counts_transparent_of_allNotesCandidate?_eq_some`);
* a candidate that `SearchLists.allNotesCandidate?` returns is the all-notes candidate of the
  attempt (`WalletView.allNotesCandidate?_searchLists_eq_some`), and the function returns it
  whenever the eligible notes and the transparent outputs that every candidate of the attempt spends
  are worth at most `MAX_MONEY` in all
  (`WalletView.allNotesCandidate?_searchLists_of_totalValue_le`).

In each definition and theorem of this module, `outputs` is the transparent outputs that every
candidate of the attempt spends. In a theorem, it is implicit: the terms of the statement determine
it.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Counts and totals from the oldest-first lists -/

namespace SearchLists

/-- The number of eligible notes of an attempt in a value pool, from the oldest-first list. The
argument `lists` is the note lists of the search, `L` is the lock classes of the attempt, and `x`
is the value pool. The result is the length of `lists.oldestFirst x L` plus the count of its
remainder. -/
def eligibleCount (lists : SearchLists) (L : AttemptLocks) (x : Pool) : Nat :=
  (lists.oldestFirst x L).notes.length + (lists.oldestFirst x L).remainder.count

/-- The checked total value of the eligible notes of an attempt in a value pool, from the
oldest-first list. The argument `lists` is the note lists of the search, `L` is the lock classes
of the attempt, and `x` is the value pool. The result is the checked total
`(lists.oldestFirst x L).qualifyingTotal?`, which is absent when the total value of its remainder
is absent. The value is a natural number, and can exceed `MAX_MONEY`. -/
def eligibleTotal? (lists : SearchLists) (L : AttemptLocks) (x : Pool) : Option Nat :=
  (lists.oldestFirst x L).qualifyingTotal?

/-- The spend counts and the input totals of the all-notes candidate of an attempt, from the
oldest-first lists. The argument `lists` is the note lists of the search, `U` is the source value
pools of the attempt, `L` is its lock classes, and `outputs` is the transparent outputs that every
candidate of the attempt spends. The default of `outputs` is the empty list: no transparent output.
When `lists.eligibleTotal? L x` is present for every value pool `x` of `U`, the result is a
candidate. Its spend count and its input total are `lists.eligibleCount L x` and
`lists.eligibleTotal? L x` in each value pool `x` of `U`, and 0 in every other value pool. In each
transparent input class, they are the number and the total value of the outputs of `outputs` in the
class. Otherwise the result is `none`. -/
def allNotesCandidate? (lists : SearchLists) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput := []) :
    Option Candidate :=
  if Pool.all.all (fun x => !U x || (lists.eligibleTotal? L x).isSome) then
    some
      { counts := InputClass.ofParts (fun x => if U x then lists.eligibleCount L x else 0)
          (SpendableOutput.countIn outputs)
        totals := InputClass.ofParts
          (fun x => if U x then (lists.eligibleTotal? L x).getD 0 else 0)
          (SpendableOutput.valueIn outputs) }
  else none

/-- The checked total of the eligible notes of an attempt in a value pool is absent exactly when
the total value of the remainder of the oldest-first list of the lock classes of the attempt is
absent. -/
theorem eligibleTotal?_eq_none_iff (lists : SearchLists) (L : AttemptLocks) (x : Pool) :
    lists.eligibleTotal? L x = none ↔ (lists.oldestFirst x L).remainder.totalValue = none :=
  NoteList.qualifyingTotal?_eq_none_iff _

/-- A candidate that `lists.allNotesCandidate? U L outputs` returns has, in each transparent input
class `t`, as many spends as `outputs` has outputs of the class `t`. -/
theorem counts_transparent_of_allNotesCandidate?_eq_some {lists : SearchLists} {U : PoolSet}
    {L : AttemptLocks} {outputs : List SpendableOutput} {c : Candidate}
    (h : lists.allNotesCandidate? U L outputs = some c) (t : TransparentClass) :
    c.counts (.transparent t) = SpendableOutput.countIn outputs t := by
  unfold allNotesCandidate? at h
  split at h
  · rw [← Option.some.inj h]
    rfl
  · nomatch h

/-- `lists.allNotesCandidate? U L outputs` is `none` exactly when the checked total
`lists.eligibleTotal? L x` of some value pool `x` of `U` is absent. -/
theorem allNotesCandidate?_eq_none_iff (lists : SearchLists) (U : PoolSet) (L : AttemptLocks)
    {outputs : List SpendableOutput} :
    lists.allNotesCandidate? U L outputs = none ↔
      ∃ x, U x = true ∧ lists.eligibleTotal? L x = none := by
  unfold allNotesCandidate?
  by_cases hall : (Pool.all.all fun x => !U x || (lists.eligibleTotal? L x).isSome) = true
  · rw [ite_eq_left hall]
    have hsome := List.all_eq_true.mp hall
    constructor
    · intro h
      nomatch h
    · intro ⟨x, hx, hnone⟩
      have h := hsome x (Pool.mem_all x)
      rw [hx, hnone] at h
      nomatch h
  · rw [ite_eq_right hall]
    refine ⟨fun _ => ?_, fun _ => rfl⟩
    rw [Bool.not_eq_true, List.all_eq_false] at hall
    obtain ⟨x, _, hx⟩ := hall
    cases hU : U x with
    | false =>
      rw [hU] at hx
      nomatch hx
    | true =>
      rw [hU, Bool.not_true, Bool.false_or] at hx
      exact ⟨x, hU, Option.not_isSome_iff_eq_none.mp hx⟩

/-! ### The counts and the totals depend only on the oldest-first lists that they cover -/

/-- The count of an attempt in a value pool depends only on the oldest-first list of the value pool
and the lock classes of the attempt. -/
theorem eligibleCount_congr_oldestFirst {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.eligibleCount L x = lists'.eligibleCount L x := by
  rw [eligibleCount, eligibleCount, h x hx L hL]

/-- The checked total of an attempt in a value pool depends only on the oldest-first list of the
value pool and the lock classes of the attempt. -/
theorem eligibleTotal?_congr_oldestFirst {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.eligibleTotal? L x = lists'.eligibleTotal? L x := by
  rw [eligibleTotal?, eligibleTotal?, h x hx L hL]

/-- `allNotesCandidate?` depends only on the oldest-first lists of the source value pools and of the
lock classes of the attempt. Let `lists` and `lists'` agree on their oldest-first lists on
`queried` and `locks`, let every value pool of `U` be in `queried`, and let `L` be in `locks`. -/
theorem allNotesCandidate?_congr_oldestFirst {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn queried locks lists') {U : PoolSet}
    (hU : ∀ x, U x = true → queried x = true) {L : AttemptLocks} {outputs : List SpendableOutput}
    (hL : L ∈ locks) :
    lists.allNotesCandidate? U L outputs = lists'.allNotesCandidate? U L outputs := by
  have hcount : ∀ x, (if U x then lists.eligibleCount L x else 0) =
      (if U x then lists'.eligibleCount L x else 0) := by
    intro x
    cases hx : U x with
    | false => rfl
    | true => rw [eligibleCount_congr_oldestFirst h (hU x hx) hL]
  have htotal : ∀ x, U x = true → lists.eligibleTotal? L x = lists'.eligibleTotal? L x :=
    fun x hx => eligibleTotal?_congr_oldestFirst h (hU x hx) hL
  have htotals : ∀ x, (if U x then (lists.eligibleTotal? L x).getD 0 else 0) =
      (if U x then (lists'.eligibleTotal? L x).getD 0 else 0) := by
    intro x
    cases hx : U x with
    | false => rfl
    | true => rw [ite_eq_left rfl, ite_eq_left rfl, htotal x hx]
  have hall : (fun x => !U x || (lists.eligibleTotal? L x).isSome) =
      (fun x => !U x || (lists'.eligibleTotal? L x).isSome) := by
    funext x
    cases hx : U x with
    | false => rfl
    | true => rw [htotal x hx]
  unfold allNotesCandidate?
  rw [hall, funext hcount, funext htotals]

/-- `eligibleCount_congr_oldestFirst` for note lists that agree on `queried` and `locks`. -/
theorem eligibleCount_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.eligibleCount L x = lists'.eligibleCount L x :=
  eligibleCount_congr_oldestFirst h.oldestFirstAgreeOn hx hL

/-- `eligibleTotal?_congr_oldestFirst` for note lists that agree on `queried` and `locks`. -/
theorem eligibleTotal?_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.eligibleTotal? L x = lists'.eligibleTotal? L x :=
  eligibleTotal?_congr_oldestFirst h.oldestFirstAgreeOn hx hL

/-- `allNotesCandidate?_congr_oldestFirst` for note lists that agree on `queried` and
`locks`. -/
theorem allNotesCandidate?_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {U : PoolSet}
    (hU : ∀ x, U x = true → queried x = true) {L : AttemptLocks} {outputs : List SpendableOutput}
    (hL : L ∈ locks) :
    lists.allNotesCandidate? U L outputs = lists'.allNotesCandidate? U L outputs :=
  allNotesCandidate?_congr_oldestFirst h.oldestFirstAgreeOn hU hL

end SearchLists

/-! ## The counts and the totals of the eligible notes, from the view -/

namespace WalletView

/-- A checked total of the oldest-first list of a value pool and the lock classes of an attempt
that is present is the total value of the eligible notes of those lock classes. -/
theorem eq_of_qualifyingTotal?_searchLists {v : WalletView} {params : SearchParams} {x : Pool}
    {L : AttemptLocks} {t : Nat}
    (h : ((v.searchLists params).oldestFirst x L).qualifyingTotal? = some t) :
    t = Note.valueSum ((v x).eligibleFor L params.floor) :=
  SpendableNotes.eq_of_qualifyingTotal?_answer_oldestFirstQuery h

/-- A remainder of an oldest-first list without a total value. If the total value of the
remainder of the oldest-first list of the value pool `x` and the lock classes `L` is absent, then
the eligible notes of `L` in `x` are worth more than `MAX_MONEY`. -/
theorem lt_valueSum_of_totalValue_searchLists_eq_none {v : WalletView} {params : SearchParams}
    {x : Pool} {L : AttemptLocks}
    (h : ((v.searchLists params).oldestFirst x L).remainder.totalValue = none) :
    MAX_MONEY < Note.valueSum ((v x).eligibleFor L params.floor) := by
  have hlt := ((v x).totalValue_eq_none_iff _).mp h
  have hsum := (v x).valueSum_answer_add_valueSum_remainderNotes_oldestFirstQuery L params.floor
    (params.cap x)
  omega

/-- The number of eligible notes of an attempt in a source value pool `x` is
`(v.searchLists params).eligibleCount L x`. -/
theorem eligibleCount_searchLists {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) :
    (v.searchLists params).eligibleCount L x =
      ((v.attemptEligible params.floor U L).notes x).length := by
  rw [attemptEligible_notes, attemptNotes_of_source hx]
  exact (v x).length_answer_add_count_oldestFirstQuery L params.floor (params.cap x)

/-- A checked total `t` of the eligible notes of an attempt in a source value pool `x` is the
total value of the eligible notes of the attempt in `x`. -/
theorem eq_of_eligibleTotal?_searchLists {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} {t : Nat} (hx : U x = true)
    (h : (v.searchLists params).eligibleTotal? L x = some t) :
    t = Note.valueSum ((v.attemptEligible params.floor U L).notes x) := by
  rw [attemptEligible_notes, attemptNotes_of_source hx]
  exact eq_of_qualifyingTotal?_searchLists h

/-- The list by value holds every eligible note when the count from the lists is at most
the cap: then it is a permutation of the eligible notes of the attempt in the source value pool
`x`. -/
theorem eligibleByValue_perm_of_eligibleCount_le {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} (hx : U x = true)
    (h : (v.searchLists params).eligibleCount L x ≤ params.cap x) :
    ((v.searchLists params).eligibleByValue params L x).Perm
      ((v.attemptEligible params.floor U L).notes x) := by
  rw [eligibleCount_searchLists hx] at h
  exact eligibleByValue_perm_of_length_le hx h

/-- The list by age holds every eligible note when the count from the lists is at most the
cap: then it is a permutation of the eligible notes of the attempt in the source value pool
`x`. -/
theorem eligibleByAge_perm_of_eligibleCount_le {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} (hx : U x = true)
    (h : (v.searchLists params).eligibleCount L x ≤ params.cap x) :
    ((v.searchLists params).eligibleByAge L x).Perm
      ((v.attemptEligible params.floor U L).notes x) := by
  rw [eligibleCount_searchLists hx] at h
  exact eligibleByAge_perm_of_length_le hx h

/-! ## The all-notes candidate -/

/-- A candidate that `allNotesCandidate?` returns is the all-notes candidate. If
`(v.searchLists params).allNotesCandidate? U L outputs` returns the candidate `c`, then `c` has the
spend counts and the input totals of the all-notes candidate of the attempt with the source value
pools `U` and the lock classes `L`. -/
theorem allNotesCandidate?_searchLists_eq_some {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {outputs : List SpendableOutput} {c : Candidate}
    (h : (v.searchLists params).allNotesCandidate? U L outputs = some c) :
    c = (v.attemptEligible params.floor U L outputs).allNotes.candidate := by
  unfold SearchLists.allNotesCandidate? at h
  by_cases hall : (Pool.all.all fun x =>
      !U x || ((v.searchLists params).eligibleTotal? L x).isSome) = true
  · rw [ite_eq_left hall, Option.some.injEq] at h
    have hsome := List.all_eq_true.mp hall
    rw [← h, EligibleNotes.allNotes_candidate]
    have hcounts : (fun x => if U x then (v.searchLists params).eligibleCount L x else 0) =
        fun x => ((v.attemptEligible params.floor U L outputs).notes x).length := by
      funext x
      cases hx : U x with
      | false =>
        rw [attemptEligible_notes, attemptNotes_of_not_source hx]
        rfl
      | true =>
        rw [ite_eq_left rfl, eligibleCount_searchLists hx]
        rfl
    have htotals : (fun x =>
        if U x then ((v.searchLists params).eligibleTotal? L x).getD 0 else 0) =
        fun x => Note.valueSum ((v.attemptEligible params.floor U L outputs).notes x) := by
      funext x
      cases hx : U x with
      | false =>
        rw [attemptEligible_notes, attemptNotes_of_not_source hx]
        rfl
      | true =>
        have hx' := hsome x (Pool.mem_all x)
        rw [hx, Bool.not_true, Bool.false_or] at hx'
        obtain ⟨t, ht⟩ := Option.isSome_iff_exists.mp hx'
        rw [ite_eq_left rfl, ht, Option.getD_some, eq_of_eligibleTotal?_searchLists hx ht]
        rfl
    rw [hcounts, htotals]
    rfl
  · rw [ite_eq_right hall] at h
    nomatch h

/-- The function `allNotesCandidate?` returns the all-notes candidate when the eligible notes and
the transparent outputs that every candidate of the attempt spends are worth at most `MAX_MONEY` in
all. -/
theorem allNotesCandidate?_searchLists_of_totalValue_le {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {outputs : List SpendableOutput}
    (h : (v.attemptEligible params.floor U L outputs).totalValue ≤ MAX_MONEY) :
    (v.searchLists params).allNotesCandidate? U L outputs =
      some (v.attemptEligible params.floor U L outputs).allNotes.candidate := by
  cases hc : (v.searchLists params).allNotesCandidate? U L outputs with
  | some c => rw [allNotesCandidate?_searchLists_eq_some hc]
  | none =>
    obtain ⟨x, hx, hnone⟩ := (SearchLists.allNotesCandidate?_eq_none_iff _ U L).mp hc
    have hlt := lt_valueSum_of_totalValue_searchLists_eq_none
      ((SearchLists.eligibleTotal?_eq_none_iff _ L x).mp hnone)
    have hpool := le_sumPools
      (fun y => Note.valueSum ((v.attemptEligible params.floor U L outputs).notes y)) x
    have hnotes : Note.valueSum ((v.attemptEligible params.floor U L outputs).notes x) =
        Note.valueSum ((v x).eligibleFor L params.floor) := by
      rw [attemptEligible_notes, attemptNotes_of_source hx]
    have htotal : (v.attemptEligible params.floor U L outputs).totalValue =
        (sumPools fun y => Note.valueSum ((v.attemptEligible params.floor U L outputs).notes y)) +
          SpendableOutput.valueSum outputs := rfl
    omega

end WalletView

end InputSelection
