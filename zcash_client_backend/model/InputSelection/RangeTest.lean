import InputSelection.ListTotals

/-!
# The test of the range

This module covers several value pools. It defines the test of the range that the wallet runs on
the note lists of a search (`SearchLists.rangeTotal?`, `SearchLists.passesRange`): the sum of the
checked totals of the oldest-first lists of the value pools for which the wallet makes queries,
in the lock classes of its policy, also when the search has no attempt. The test passes when every
checked total is present and the sum is at most `MAX_MONEY`.

The module holds these theorems:

* the sum of the test is absent exactly when a remainder has no total value
  (`SearchLists.rangeTotal?_eq_none_iff`), and present when the eligible notes of each list are
  worth at most `MAX_MONEY` (`WalletView.rangeTotal?_searchLists_of_valueSum_le`); a present sum
  is the total value of the eligible notes that the test covers
  (`WalletView.eq_of_rangeTotal?_searchLists`);
* the result of the test depends only on the oldest-first lists of the value pools with queries
  in the lock classes of the policy, and on no most-valuable list
  (`SearchLists.rangeTotal?_congr_oldestFirst`, `SearchLists.passesRange_congr_oldestFirst`, and
  the forms `SearchLists.rangeTotal?_congr`, `SearchLists.passesRange_congr` for
  `SearchLists.AgreeOn`);
* for lists that pass the test, `SearchLists.allNotesCandidate?` returns a candidate for every
  attempt of the policy whose source value pools have queries
  (`SearchLists.allNotesCandidate?_isSome_of_passesRange`);
* the test passes exactly when the eligible notes of the value pools with queries, in the lock
  classes of the policy, are worth at most `MAX_MONEY` in all (`WalletView.passesRange_iff`,
  `WalletView.passesRange_eq_false_iff`); a remainder without a total value is a case of a failed
  test (`WalletView.passesRange_eq_false_of_totalValue_eq_none`);
* when the test passes, the eligible notes of every attempt of the policy whose source value pools
  have queries are worth at most `MAX_MONEY` in all (`WalletView.totalValue_le_of_passesRange`),
  and `SearchLists.allNotesCandidate?` returns the all-notes candidate of that attempt
  (`WalletView.allNotesCandidate?_searchLists_of_passesRange`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchLists

/-- The sum of the test of the range. The argument `lists` is the note lists of the search,
`params` is its parameters, and `L` is the lock classes of an attempt. The result is the sum, over
the value pools of `params.queried` and the lock classes of `L`, of the checked totals of the
oldest-first lists: the sum of the input totals of `lists.allNotesCandidate? params.queried L`.
The result is `none` when one of the checked totals is absent. -/
def rangeTotal? (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) : Option Nat :=
  (lists.allNotesCandidate? params.queried L).map fun c => sumPools c.totals

/-- The test of the range. The argument `lists` is the note lists of the search, and `params` is
its parameters. The test passes when the sum
`lists.rangeTotal? params params.policy.largestLocks` is present and at most `MAX_MONEY`: the sum
over the value pools for which the wallet makes queries and the lock classes of its policy, also
when the search has no attempt. The test depends on no most-valuable list: the wallet reads only the
oldest-first lists and their remainders in the test (`SearchLists.passesRange_congr_oldestFirst`).
-/
def passesRange (lists : SearchLists) (params : SearchParams) : Bool :=
  match lists.rangeTotal? params params.policy.largestLocks with
  | some t => decide (t ≤ MAX_MONEY)
  | none => false

/-- The sum of the test of the range is absent exactly when the total value of the remainder of
the oldest-first list of a value pool of `params.queried` and a lock class of `L` is absent. -/
theorem rangeTotal?_eq_none_iff (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) :
    lists.rangeTotal? params L = none ↔
      ∃ x, params.queried x = true ∧
        ∃ c, c ∈ L.classes ∧ (lists.oldestFirst x c).remainder.totalValue = none := by
  unfold rangeTotal?
  rw [Option.map_eq_none_iff, allNotesCandidate?_eq_none_iff]
  constructor
  · intro ⟨x, hx, h⟩
    exact ⟨x, hx, (lists.eligibleTotal?_eq_none_iff L x).mp h⟩
  · intro ⟨x, hx, h⟩
    exact ⟨x, hx, (lists.eligibleTotal?_eq_none_iff L x).mpr h⟩

/-- The sum of the test of the range depends only on the oldest-first lists of the value pools of
`params.queried` and the lock classes of `L`, and on no most-valuable list. -/
theorem rangeTotal?_congr_oldestFirst {params : SearchParams} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn params.queried classes lists')
    {L : AttemptLocks} (hL : L.classes ⊆ classes) :
    lists.rangeTotal? params L = lists'.rangeTotal? params L := by
  unfold rangeTotal?
  rw [allNotesCandidate?_congr_oldestFirst h (fun _ hx => hx) hL]

/-- The test of the range depends only on the oldest-first lists of the value pools for which the
wallet makes queries and of the lock classes of its policy. It depends on no most-valuable list,
on no list of a value pool without queries, and on no list of a lock class outside the policy. -/
theorem passesRange_congr_oldestFirst {params : SearchParams} {lists lists' : SearchLists}
    (h : lists.OldestFirstAgreeOn params.queried params.policy.largestLocks.classes lists') :
    lists.passesRange params = lists'.passesRange params := by
  unfold passesRange
  rw [rangeTotal?_congr_oldestFirst h (List.Subset.refl _)]

/-- `rangeTotal?_congr_oldestFirst` for note lists that agree on `params.queried` and
`classes`. -/
theorem rangeTotal?_congr {params : SearchParams} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn params.queried classes lists')
    {L : AttemptLocks} (hL : L.classes ⊆ classes) :
    lists.rangeTotal? params L = lists'.rangeTotal? params L :=
  rangeTotal?_congr_oldestFirst h.oldestFirstAgreeOn hL

/-- `passesRange_congr_oldestFirst` for note lists that agree on the value pools for which the
wallet makes queries and the lock classes of its policy. -/
theorem passesRange_congr {params : SearchParams} {lists lists' : SearchLists}
    (h : lists.AgreeOn params.queried params.policy.largestLocks.classes lists') :
    lists.passesRange params = lists'.passesRange params :=
  passesRange_congr_oldestFirst h.oldestFirstAgreeOn

/-- The numbers of the all-notes candidate for lists that pass the test of the range. Let the lists
pass the test of the range, let every value pool of `U` have queries, and let `L` be the lock
classes of an attempt of the policy. Then `lists.allNotesCandidate? U L` returns a candidate. -/
theorem allNotesCandidate?_isSome_of_passesRange {lists : SearchLists} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} (h : lists.passesRange params = true)
    (hU : ∀ x, U x = true → params.queried x = true) (hL : L ∈ params.policy.attemptLocks) :
    (lists.allNotesCandidate? U L).isSome = true := by
  cases hc : lists.allNotesCandidate? U L with
  | some c => rfl
  | none =>
    obtain ⟨x, hx, hnone⟩ := (allNotesCandidate?_eq_none_iff lists U L).mp hc
    obtain ⟨c, hcl, htv⟩ := (eligibleTotal?_eq_none_iff lists L x).mp hnone
    have hr : lists.rangeTotal? params params.policy.largestLocks = none :=
      (rangeTotal?_eq_none_iff lists params _).mpr
        ⟨x, hU x hx, c, LockedInputPolicy.classes_subset_largestLocks hL hcl, htv⟩
    unfold passesRange at h
    rw [hr] at h
    nomatch h

end SearchLists

namespace WalletView

/-- A present sum of the test of the range is the total value of the eligible notes of the value
pools of `params.queried` in the lock classes `L`: the eligible notes of the attempt with every
value pool of `params.queried` as a source and the lock classes `L`. -/
theorem eq_of_rangeTotal?_searchLists {v : WalletView} {params : SearchParams}
    {L : AttemptLocks} {t : Nat} (h : (v.searchLists params).rangeTotal? params L = some t) :
    t = (v.attemptEligible params.floor params.queried L).totalValue := by
  unfold SearchLists.rangeTotal? at h
  cases hc : (v.searchLists params).allNotesCandidate? params.queried L with
  | none =>
    rw [hc] at h
    nomatch h
  | some c =>
    rw [hc, Option.map_some, Option.some.injEq] at h
    rw [← h, allNotesCandidate?_searchLists_eq_some hc, EligibleNotes.sumPools_allNotes_totals]

/-- The sum of the test of the range is present when the eligible notes of each value pool of
`params.queried` in each lock class of `L` are worth at most `MAX_MONEY`. The sum is then the
total value of the eligible notes of those value pools in those lock classes, which can exceed
`MAX_MONEY`. -/
theorem rangeTotal?_searchLists_of_valueSum_le {v : WalletView} {params : SearchParams}
    {L : AttemptLocks}
    (h : ∀ x, params.queried x = true → ∀ c, c ∈ L.classes →
      Note.valueSum ((v x).eligible c params.floor) ≤ MAX_MONEY) :
    (v.searchLists params).rangeTotal? params L =
      some (v.attemptEligible params.floor params.queried L).totalValue := by
  cases hr : (v.searchLists params).rangeTotal? params L with
  | some t => rw [eq_of_rangeTotal?_searchLists hr]
  | none =>
    obtain ⟨x, hx, c, hc, hnone⟩ := (SearchLists.rangeTotal?_eq_none_iff _ params L).mp hr
    have hlt := lt_valueSum_of_totalValue_searchLists_eq_none hnone
    have hle := h x hx c hc
    omega

/-- The test of the range is exact. It passes exactly when the eligible notes of the value pools
of `params.queried`, in the lock classes of the policy, are worth at most `MAX_MONEY` in all. The
statement holds also when no attempt of the search has these value pools as its sources. -/
theorem passesRange_iff (v : WalletView) (params : SearchParams) :
    (v.searchLists params).passesRange params = true ↔
      (v.attemptEligible params.floor params.queried params.policy.largestLocks).totalValue ≤
        MAX_MONEY := by
  unfold SearchLists.passesRange
  constructor
  · intro h
    cases ht : (v.searchLists params).rangeTotal? params params.policy.largestLocks with
    | none =>
      rw [ht] at h
      nomatch h
    | some t =>
      rw [ht] at h
      rw [← eq_of_rangeTotal?_searchLists ht]
      exact of_decide_eq_true h
  · intro h
    have ht : (v.searchLists params).rangeTotal? params params.policy.largestLocks =
        some (v.attemptEligible params.floor params.queried
          params.policy.largestLocks).totalValue := by
      unfold SearchLists.rangeTotal?
      rw [allNotesCandidate?_searchLists_of_totalValue_le h, Option.map_some,
        EligibleNotes.sumPools_allNotes_totals]
    rw [ht]
    exact decide_eq_true h

/-- The test of the range fails exactly when the eligible notes of the value pools of
`params.queried`, in the lock classes of the policy, are worth more than `MAX_MONEY`. -/
theorem passesRange_eq_false_iff (v : WalletView) (params : SearchParams) :
    (v.searchLists params).passesRange params = false ↔
      MAX_MONEY <
        (v.attemptEligible params.floor params.queried params.policy.largestLocks).totalValue := by
  rw [← Bool.not_eq_true, passesRange_iff]
  omega

/-- A remainder without a total value fails the test of the range. If the total value of the
remainder of the oldest-first list of a value pool with queries and a lock class of the policy is
absent, then the test of the range fails. -/
theorem passesRange_eq_false_of_totalValue_eq_none {v : WalletView} {params : SearchParams}
    {x : Pool} {c : LockClass} (hx : params.queried x = true)
    (hc : c ∈ params.policy.largestLocks.classes)
    (h : ((v.searchLists params).oldestFirst x c).remainder.totalValue = none) :
    (v.searchLists params).passesRange params = false := by
  have hnone : (v.searchLists params).rangeTotal? params params.policy.largestLocks = none :=
    (SearchLists.rangeTotal?_eq_none_iff _ _ _).mpr ⟨x, hx, c, hc, h⟩
  unfold SearchLists.passesRange
  rw [hnone]

/-- The bound `e.totalValue ≤ MAX_MONEY` from the test of the range. This bound is the hypothesis
`hrange` of `Family.keptUpward_probe` and of `MostValuableArrangement.leastCount_family_cap`. Let
the test of the range pass, let every source value pool in `U` have queries, and let `L` be the
lock classes of an attempt under the policy. Then the eligible notes of the attempt with the
source value pools `U` and the lock classes `L` are worth at most `MAX_MONEY` in all. -/
theorem totalValue_le_of_passesRange {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} (h : (v.searchLists params).passesRange params = true)
    (hU : ∀ x, U x = true → params.queried x = true) (hL : L ∈ params.policy.attemptLocks) :
    (v.attemptEligible params.floor U L).totalValue ≤ MAX_MONEY := by
  have hmax := (passesRange_iff v params).mp h
  obtain ⟨hp, hb⟩ := (params.policy.mem_attemptLocks_iff L).mp hL
  have hle : (v.attemptEligible params.floor U L).totalValue ≤
      (v.attemptEligible params.floor params.queried params.policy.largestLocks).totalValue := by
    apply sumPools_le_sumPools
    intro x
    rw [attemptEligible_notes, attemptEligible_notes]
    cases hx : U x with
    | false =>
      rw [attemptNotes_of_not_source hx]
      exact Nat.zero_le _
    | true =>
      rw [attemptNotes_of_source hx, attemptNotes_of_source (hU x hx)]
      exact SpendableNotes.valueSum_eligibleFor_le hp hb (v x) params.floor
  omega

/-- The all-notes candidate under the test of the range. Let the test of the range pass, let every
source value pool in `U` have queries, and let `L` be the lock classes of an attempt under the
policy. Then `allNotesCandidate?` returns the all-notes candidate of the attempt. -/
theorem allNotesCandidate?_searchLists_of_passesRange {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} (h : (v.searchLists params).passesRange params = true)
    (hU : ∀ x, U x = true → params.queried x = true) (hL : L ∈ params.policy.attemptLocks) :
    (v.searchLists params).allNotesCandidate? U L =
      some (v.attemptEligible params.floor U L).allNotes.candidate :=
  allNotesCandidate?_searchLists_of_totalValue_le (totalValue_le_of_passesRange h hU hL)

end WalletView

end InputSelection
