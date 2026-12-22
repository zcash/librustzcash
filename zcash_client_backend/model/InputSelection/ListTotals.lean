import InputSelection.MergedListNotes

/-!
# Counts, totals and the all-notes candidate from the note lists of a search

This module covers several value pools. From the oldest-first lists of a search and their
remainders, the wallet computes the number of eligible notes of a value pool and a lock class
(`SearchLists.classCount`), the number and the checked total value of the eligible notes of an
attempt in a value pool (`SearchLists.eligibleCount`, `SearchLists.eligibleTotal?`), the spend
counts and the input totals of the all-notes candidate of an attempt
(`SearchLists.allNotesCandidate?`). In these computations, the wallet reads no note beyond the
lists. The test of the range is in the module `RangeTest`.

The module holds these theorems:

* the result of each function depends only on the oldest-first lists of the value pools and the
  lock classes that it covers, and on no most-valuable list
  (`SearchLists.classCount_congr_oldestFirst`, `SearchLists.eligibleCount_congr_oldestFirst`,
  `SearchLists.eligibleTotal?_congr_oldestFirst`,
  `SearchLists.allNotesCandidate?_congr_oldestFirst`, and the forms `SearchLists.classCount_congr`
  and the others for `SearchLists.AgreeOn`);
* for each value pool and lock class, the number of eligible notes is the length of the
  oldest-first list plus the count of its remainder (`WalletView.classCount_searchLists`), and
  their total value is its checked total when present
  (`WalletView.eq_of_qualifyingTotal?_searchLists`); for an attempt in a source value pool, the
  same holds for the eligible notes of the attempt there (`WalletView.eligibleCount_searchLists`,
  `WalletView.eq_of_eligibleTotal?_searchLists`); a checked total is absent exactly when the total
  value of a remainder is absent (`SearchLists.eligibleTotal?_eq_none_iff`), and then the eligible
  notes of that lock class are worth more than `MAX_MONEY`
  (`WalletView.lt_valueSum_of_totalValue_searchLists_eq_none`);
* when the count is at most the cap, each merged list is a permutation of all eligible notes of
  the attempt in the value pool (`WalletView.mergedByValue_perm_of_eligibleCount_le`,
  `WalletView.mergedByAge_perm_of_eligibleCount_le`);
* a candidate that `SearchLists.allNotesCandidate?` returns is the all-notes candidate of the
  attempt (`WalletView.allNotesCandidate?_searchLists_eq_some`), and the function returns it
  whenever the eligible notes of the attempt are worth at most `MAX_MONEY` in all
  (`WalletView.allNotesCandidate?_searchLists_of_totalValue_le`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Counts and totals from the oldest-first lists -/

namespace SearchLists

/-- The number of eligible notes of a value pool and a lock class, from the oldest-first list.
The argument `lists` is the note lists of the search, `x` is the value pool, and `c` is the lock
class. The result is the length of `lists.oldestFirst x c` plus the count of its remainder. -/
def classCount (lists : SearchLists) (x : Pool) (c : LockClass) : Nat :=
  (lists.oldestFirst x c).notes.length + (lists.oldestFirst x c).remainder.count

/-- The number of eligible notes of an attempt in a value pool, from the oldest-first lists. The
argument `lists` is the note lists of the search, `L` is the lock classes of the attempt, and `x`
is the value pool. The result is the sum of `lists.classCount x c` over the lock classes `c` of
`L`. -/
def eligibleCount (lists : SearchLists) (L : AttemptLocks) (x : Pool) : Nat :=
  if L.both then lists.classCount x L.preferred + lists.classCount x L.preferred.other
  else lists.classCount x L.preferred

/-- The checked total value of the eligible notes of an attempt in a value pool, from the
oldest-first lists. The argument `lists` is the note lists of the search, `L` is the lock classes
of the attempt, and `x` is the value pool. The result is the sum of the checked totals
`(lists.oldestFirst x c).qualifyingTotal?` over the lock classes `c` of `L`, and `none` when one
of them is absent. The sum is a natural number, and can exceed `MAX_MONEY`. -/
def eligibleTotal? (lists : SearchLists) (L : AttemptLocks) (x : Pool) : Option Nat :=
  if L.both then
    (lists.oldestFirst x L.preferred).qualifyingTotal?.bind fun a =>
      (lists.oldestFirst x L.preferred.other).qualifyingTotal?.map fun b => a + b
  else (lists.oldestFirst x L.preferred).qualifyingTotal?

/-- The spend counts and the input totals of the all-notes candidate of an attempt, from the
oldest-first lists. The argument `lists` is the note lists of the search, `U` is the source value
pools of the attempt, and `L` is its lock classes. When `lists.eligibleTotal? L x` is present for
every value pool `x` of `U`, the result is the candidate with the spend count
`lists.eligibleCount L x` and the input total `lists.eligibleTotal? L x` in each value pool `x`
of `U`, and the spend count 0 and the input total 0 elsewhere. Otherwise the result is
`none`. -/
def allNotesCandidate? (lists : SearchLists) (U : PoolSet) (L : AttemptLocks) :
    Option Candidate :=
  if Pool.all.all (fun x => !U x || (lists.eligibleTotal? L x).isSome) then
    some
      { counts := fun x => if U x then lists.eligibleCount L x else 0
        totals := fun x => if U x then (lists.eligibleTotal? L x).getD 0 else 0 }
  else none

/-- `eligibleCount` with both lock classes. -/
theorem eligibleCount_of_both {L : AttemptLocks} (h : L.both = true) (lists : SearchLists)
    (x : Pool) :
    lists.eligibleCount L x =
      lists.classCount x L.preferred + lists.classCount x L.preferred.other :=
  ite_eq_left h

/-- `eligibleCount` with one lock class. -/
theorem eligibleCount_of_not_both {L : AttemptLocks} (h : L.both = false) (lists : SearchLists)
    (x : Pool) : lists.eligibleCount L x = lists.classCount x L.preferred :=
  ite_eq_right (by rw [h]; exact Bool.false_ne_true)

/-- `eligibleTotal?` with both lock classes. -/
theorem eligibleTotal?_of_both {L : AttemptLocks} (h : L.both = true) (lists : SearchLists)
    (x : Pool) :
    lists.eligibleTotal? L x =
      (lists.oldestFirst x L.preferred).qualifyingTotal?.bind fun a =>
        (lists.oldestFirst x L.preferred.other).qualifyingTotal?.map fun b => a + b :=
  ite_eq_left h

/-- `eligibleTotal?` with one lock class. -/
theorem eligibleTotal?_of_not_both {L : AttemptLocks} (h : L.both = false) (lists : SearchLists)
    (x : Pool) : lists.eligibleTotal? L x = (lists.oldestFirst x L.preferred).qualifyingTotal? :=
  ite_eq_right (by rw [h]; exact Bool.false_ne_true)

/-- The checked total of the eligible notes of an attempt in a value pool is absent exactly when
the total value of the remainder of the oldest-first list of a lock class of the attempt is
absent. -/
theorem eligibleTotal?_eq_none_iff (lists : SearchLists) (L : AttemptLocks) (x : Pool) :
    lists.eligibleTotal? L x = none ↔
      ∃ c, c ∈ L.classes ∧ (lists.oldestFirst x c).remainder.totalValue = none := by
  cases hb : L.both with
  | false =>
    rw [eligibleTotal?_of_not_both hb, AttemptLocks.classes_of_not_both hb,
      NoteList.qualifyingTotal?_eq_none_iff]
    constructor
    · intro h
      exact ⟨L.preferred, List.mem_singleton_self _, h⟩
    · intro ⟨c, hc, h⟩
      rw [← List.mem_singleton.mp hc]
      exact h
  | true =>
    rw [eligibleTotal?_of_both hb, AttemptLocks.classes_of_both hb]
    have hp := NoteList.qualifyingTotal?_eq_none_iff (lists.oldestFirst x L.preferred)
    have ho := NoteList.qualifyingTotal?_eq_none_iff (lists.oldestFirst x L.preferred.other)
    cases h1 : (lists.oldestFirst x L.preferred).qualifyingTotal? with
    | none =>
      rw [h1] at hp
      exact ⟨fun _ => ⟨L.preferred, List.mem_cons_self, hp.mp rfl⟩, fun _ => rfl⟩
    | some a =>
      rw [h1] at hp
      cases h2 : (lists.oldestFirst x L.preferred.other).qualifyingTotal? with
      | none =>
        rw [h2] at ho
        exact ⟨fun _ => ⟨L.preferred.other, List.mem_cons_of_mem _ List.mem_cons_self, ho.mp rfl⟩,
          fun _ => rfl⟩
      | some b =>
        rw [h2] at ho
        constructor
        · intro h
          nomatch h
        · intro ⟨c, hc, h⟩
          cases List.mem_cons.mp hc with
          | inl hc' =>
            rw [hc'] at h
            nomatch hp.mpr h
          | inr hc' =>
            rw [List.mem_singleton.mp hc'] at h
            nomatch ho.mpr h

/-- `lists.allNotesCandidate? U L` is `none` exactly when the checked total
`lists.eligibleTotal? L x` of some value pool `x` of `U` is absent. -/
theorem allNotesCandidate?_eq_none_iff (lists : SearchLists) (U : PoolSet) (L : AttemptLocks) :
    lists.allNotesCandidate? U L = none ↔ ∃ x, U x = true ∧ lists.eligibleTotal? L x = none := by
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

/-- The count of a value pool and a lock class depends only on the oldest-first list of them. -/
theorem classCount_congr_oldestFirst {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {c : LockClass} (hc : c ∈ classes) :
    lists.classCount x c = lists'.classCount x c := by
  rw [classCount, classCount, h x hx c hc]

/-- The count of an attempt in a value pool depends only on the oldest-first lists of the value pool
and the lock classes of the attempt. -/
theorem eligibleCount_congr_oldestFirst {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes) :
    lists.eligibleCount L x = lists'.eligibleCount L x := by
  have hp := classCount_congr_oldestFirst h hx (hL L.preferred_mem_classes)
  cases hb : L.both with
  | false => rw [eligibleCount_of_not_both hb, eligibleCount_of_not_both hb, hp]
  | true =>
    rw [eligibleCount_of_both hb, eligibleCount_of_both hb, hp,
      classCount_congr_oldestFirst h hx (hL (AttemptLocks.other_mem_classes hb))]

/-- The checked total of an attempt in a value pool depends only on the oldest-first lists of the
value pool and the lock classes of the attempt. -/
theorem eligibleTotal?_congr_oldestFirst {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes) :
    lists.eligibleTotal? L x = lists'.eligibleTotal? L x := by
  have hp := h x hx _ (hL L.preferred_mem_classes)
  cases hb : L.both with
  | false => rw [eligibleTotal?_of_not_both hb, eligibleTotal?_of_not_both hb, hp]
  | true =>
    rw [eligibleTotal?_of_both hb, eligibleTotal?_of_both hb, hp,
      h x hx _ (hL (AttemptLocks.other_mem_classes hb))]

/-- `allNotesCandidate?` depends only on the oldest-first lists of the source value pools and of the
lock classes of the attempt. Let `lists` and `lists'` agree on their oldest-first lists on
`queried` and `classes`, let every value pool of `U` be in `queried`, and let every lock class of
`L` be in `classes`. -/
theorem allNotesCandidate?_congr_oldestFirst {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn queried classes lists')
    {U : PoolSet} (hU : ∀ x, U x = true → queried x = true) {L : AttemptLocks}
    (hL : L.classes ⊆ classes) :
    lists.allNotesCandidate? U L = lists'.allNotesCandidate? U L := by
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

/-- `classCount_congr_oldestFirst` for note lists that agree on `queried` and `classes`. -/
theorem classCount_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {c : LockClass} (hc : c ∈ classes) :
    lists.classCount x c = lists'.classCount x c :=
  classCount_congr_oldestFirst h.oldestFirstAgreeOn hx hc

/-- `eligibleCount_congr_oldestFirst` for note lists that agree on `queried` and `classes`. -/
theorem eligibleCount_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes) :
    lists.eligibleCount L x = lists'.eligibleCount L x :=
  eligibleCount_congr_oldestFirst h.oldestFirstAgreeOn hx hL

/-- `eligibleTotal?_congr_oldestFirst` for note lists that agree on `queried` and `classes`. -/
theorem eligibleTotal?_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes) :
    lists.eligibleTotal? L x = lists'.eligibleTotal? L x :=
  eligibleTotal?_congr_oldestFirst h.oldestFirstAgreeOn hx hL

/-- `allNotesCandidate?_congr_oldestFirst` for note lists that agree on `queried` and
`classes`. -/
theorem allNotesCandidate?_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {U : PoolSet}
    (hU : ∀ x, U x = true → queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes) :
    lists.allNotesCandidate? U L = lists'.allNotesCandidate? U L :=
  allNotesCandidate?_congr_oldestFirst h.oldestFirstAgreeOn hU hL

end SearchLists

/-! ## The counts and the totals of the eligible notes, from the view -/

namespace WalletView

/-- The number of eligible notes of a value pool and a lock class is the length of the
oldest-first list plus the count of its remainder. -/
theorem classCount_searchLists (v : WalletView) (params : SearchParams) (x : Pool)
    (c : LockClass) :
    (v.searchLists params).classCount x c = ((v x).eligible c params.floor).length :=
  (v x).length_answer_add_count_oldestFirstQuery c params.floor (params.cap x)

/-- A checked total of the oldest-first list of a value pool and a lock class that is present is
the total value of the eligible notes of that lock class. -/
theorem eq_of_qualifyingTotal?_searchLists {v : WalletView} {params : SearchParams} {x : Pool}
    {c : LockClass} {t : Nat}
    (h : ((v.searchLists params).oldestFirst x c).qualifyingTotal? = some t) :
    t = Note.valueSum ((v x).eligible c params.floor) :=
  SpendableNotes.eq_of_qualifyingTotal?_answer_oldestFirstQuery h

/-- A remainder of an oldest-first list without a total value. If the total value of the
remainder of the oldest-first list of the value pool `x` and the lock class `c` is absent, then
the eligible notes of `c` in `x` are worth more than `MAX_MONEY`. -/
theorem lt_valueSum_of_totalValue_searchLists_eq_none {v : WalletView} {params : SearchParams}
    {x : Pool} {c : LockClass}
    (h : ((v.searchLists params).oldestFirst x c).remainder.totalValue = none) :
    MAX_MONEY < Note.valueSum ((v x).eligible c params.floor) := by
  have hlt := ((v x).totalValue_eq_none_iff _).mp h
  have hsum := (v x).valueSum_answer_add_valueSum_remainderNotes_oldestFirstQuery c params.floor
    (params.cap x)
  omega

/-- The number of eligible notes of an attempt in a source value pool `x` is
`(v.searchLists params).eligibleCount L x`. -/
theorem eligibleCount_searchLists {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) :
    (v.searchLists params).eligibleCount L x =
      ((v.attemptEligible params.floor U L).notes x).length := by
  rw [attemptEligible_notes, attemptNotes_of_source hx]
  cases h : L.both with
  | false =>
    rw [SearchLists.eligibleCount_of_not_both h, SpendableNotes.eligibleFor_of_not_both h,
      classCount_searchLists]
  | true =>
    rw [SearchLists.eligibleCount_of_both h, SpendableNotes.eligibleFor_of_both h,
      List.length_append, classCount_searchLists, classCount_searchLists]

/-- A checked total `t` of the eligible notes of an attempt in a source value pool `x` is the
total value of the eligible notes of the attempt in `x`. -/
theorem eq_of_eligibleTotal?_searchLists {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} {t : Nat} (hx : U x = true)
    (h : (v.searchLists params).eligibleTotal? L x = some t) :
    t = Note.valueSum ((v.attemptEligible params.floor U L).notes x) := by
  rw [attemptEligible_notes, attemptNotes_of_source hx]
  cases hb : L.both with
  | false =>
    rw [SearchLists.eligibleTotal?_of_not_both hb] at h
    rw [SpendableNotes.eligibleFor_of_not_both hb]
    exact eq_of_qualifyingTotal?_searchLists h
  | true =>
    rw [SearchLists.eligibleTotal?_of_both hb] at h
    rw [SpendableNotes.eligibleFor_of_both hb, Note.valueSum_append]
    cases h1 : ((v.searchLists params).oldestFirst x L.preferred).qualifyingTotal? with
    | none =>
      rw [h1] at h
      nomatch h
    | some a =>
      cases h2 : ((v.searchLists params).oldestFirst x L.preferred.other).qualifyingTotal? with
      | none =>
        rw [h1, h2] at h
        nomatch h
      | some b =>
        rw [h1, h2] at h
        have hab : a + b = t := Option.some.inj h
        rw [← hab, eq_of_qualifyingTotal?_searchLists h1, eq_of_qualifyingTotal?_searchLists h2]

/-- The merged list by value holds every eligible note when the count from the lists is at most
the cap: then it is a permutation of the eligible notes of the attempt in the source value pool
`x`. -/
theorem mergedByValue_perm_of_eligibleCount_le {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} (hx : U x = true)
    (h : (v.searchLists params).eligibleCount L x ≤ params.cap x) :
    ((v.searchLists params).mergedByValue params L x).Perm
      ((v.attemptEligible params.floor U L).notes x) := by
  rw [eligibleCount_searchLists hx] at h
  exact mergedByValue_perm_of_length_le hx h

/-- The merged list by age holds every eligible note when the count from the lists is at most the
cap: then it is a permutation of the eligible notes of the attempt in the source value pool
`x`. -/
theorem mergedByAge_perm_of_eligibleCount_le {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} (hx : U x = true)
    (h : (v.searchLists params).eligibleCount L x ≤ params.cap x) :
    ((v.searchLists params).mergedByAge params L x).Perm
      ((v.attemptEligible params.floor U L).notes x) := by
  rw [eligibleCount_searchLists hx] at h
  exact mergedByAge_perm_of_length_le hx h

/-! ## The all-notes candidate -/

/-- A candidate that `allNotesCandidate?` returns is the all-notes candidate. If
`(v.searchLists params).allNotesCandidate? U L` returns the candidate `c`, then `c` has the spend
counts and the input totals of the all-notes candidate of the attempt with the source value pools
`U` and the lock classes `L`. -/
theorem allNotesCandidate?_searchLists_eq_some {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {c : Candidate}
    (h : (v.searchLists params).allNotesCandidate? U L = some c) :
    c = (v.attemptEligible params.floor U L).allNotes.candidate := by
  unfold SearchLists.allNotesCandidate? at h
  by_cases hall : (Pool.all.all fun x =>
      !U x || ((v.searchLists params).eligibleTotal? L x).isSome) = true
  · rw [ite_eq_left hall, Option.some.injEq] at h
    have hsome := List.all_eq_true.mp hall
    rw [← h, EligibleNotes.allNotes_candidate]
    have hcounts : (fun x => if U x then (v.searchLists params).eligibleCount L x else 0) =
        fun x => ((v.attemptEligible params.floor U L).notes x).length := by
      funext x
      cases hx : U x with
      | false =>
        rw [attemptEligible_notes, attemptNotes_of_not_source hx]
        rfl
      | true => rw [ite_eq_left rfl, eligibleCount_searchLists hx]
    have htotals : (fun x =>
        if U x then ((v.searchLists params).eligibleTotal? L x).getD 0 else 0) =
        fun x => Note.valueSum ((v.attemptEligible params.floor U L).notes x) := by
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
    rw [hcounts, htotals]
  · rw [ite_eq_right hall] at h
    nomatch h

/-- The function `allNotesCandidate?` returns the all-notes candidate when the eligible notes of
the attempt are worth at most `MAX_MONEY` in all. -/
theorem allNotesCandidate?_searchLists_of_totalValue_le {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks}
    (h : (v.attemptEligible params.floor U L).totalValue ≤ MAX_MONEY) :
    (v.searchLists params).allNotesCandidate? U L =
      some (v.attemptEligible params.floor U L).allNotes.candidate := by
  cases hc : (v.searchLists params).allNotesCandidate? U L with
  | some c => rw [allNotesCandidate?_searchLists_eq_some hc]
  | none =>
    obtain ⟨x, hx, hnone⟩ := (SearchLists.allNotesCandidate?_eq_none_iff _ U L).mp hc
    obtain ⟨c, hcl, htv⟩ := (SearchLists.eligibleTotal?_eq_none_iff _ L x).mp hnone
    have hlt := lt_valueSum_of_totalValue_searchLists_eq_none htv
    have hle := SpendableNotes.valueSum_eligible_le_eligibleFor hcl (v x) params.floor
    have hpool := le_sumPools
      (fun y => Note.valueSum ((v.attemptEligible params.floor U L).notes y)) x
    have hnotes : Note.valueSum ((v.attemptEligible params.floor U L).notes x) =
        Note.valueSum ((v x).eligibleFor L params.floor) := by
      rw [attemptEligible_notes, attemptNotes_of_source hx]
    have htotal : (v.attemptEligible params.floor U L).totalValue =
        sumPools fun y => Note.valueSum ((v.attemptEligible params.floor U L).notes y) := rfl
    omega

end WalletView

end InputSelection
