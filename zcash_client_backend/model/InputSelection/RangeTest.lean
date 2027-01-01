import InputSelection.ListTotals

/-!
# The test of the range

This module covers several value pools. It defines the test of the range that the wallet runs on the
note lists of a search (`SearchLists.rangeTotal?`, `SearchLists.rangeWithin`,
`SearchLists.passesRange`): for each set of lock classes of the attempts of its policy, the sum of
the checked totals of the oldest-first lists of the value pools for which the wallet makes queries,
one list for each value pool. For an attempt, the wallet computes the numbers of the notes of the
all-notes candidate from the oldest-first lists and their remainders for the set of lock classes of
the attempt. So the wallet makes the test for each set of lock classes of the attempts of its
policy, each test independent of the other tests: the preferred lock class alone, and both lock
classes unless the policy for locked notes is `LockedInputPolicy.exclude`. The wallet makes the test
also when the search has no attempt. The test of a set passes when every checked total is present
and the sum is at most `MAX_MONEY`.

The module holds these theorems:

* the sum of the test is absent exactly when a remainder has no total value
  (`SearchLists.rangeTotal?_eq_none_iff`), and present when the eligible notes of each list are
  worth at most `MAX_MONEY` (`WalletView.rangeTotal?_searchLists_of_valueSum_le`); a present sum
  is the total value of the eligible notes that the test covers
  (`WalletView.eq_of_rangeTotal?_searchLists`);
* the test passes exactly when the test for each set of lock classes of the attempts passes, and
  the test for one set passes exactly when its sum is present and at most `MAX_MONEY`
  (`SearchLists.passesRange_eq_true_iff`, `SearchLists.rangeWithin_eq_true_iff`);
* the result of the test depends only on the oldest-first lists of the value pools with queries
  for the lock classes of the attempts of the policy, and on no most-valuable list
  (`SearchLists.rangeTotal?_congr_oldestFirst`, `SearchLists.rangeWithin_congr_oldestFirst`,
  `SearchLists.passesRange_congr_oldestFirst`, and the forms `SearchLists.rangeTotal?_congr`,
  `SearchLists.passesRange_congr` for `SearchLists.AgreeOn`);
* for lists that pass the test, `SearchLists.allNotesCandidate?` returns a candidate for every
  attempt of the policy whose source value pools have queries
  (`SearchLists.allNotesCandidate?_isSome_of_passesRange`), also for lists that are not the lists
  of one view;
* for the lists of a view, the test for one set of lock classes passes exactly when the eligible
  notes of the value pools with queries in those lock classes are worth at most `MAX_MONEY`
  (`WalletView.rangeWithin_iff`); the eligible notes of every attempt of the policy are worth at
  most those in the lock classes of the policy (`WalletView.totalValue_le_largestLocks`), so the
  test of the range passes exactly when the test for the lock classes of the policy passes
  (`WalletView.passesRange_eq_rangeWithin_largestLocks`);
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
the value pools of `params.queried`, of the checked totals of the oldest-first lists for the lock
classes `L`: the sum of the input totals of `lists.allNotesCandidate? params.queried L`.
The result is `none` when one of the checked totals is absent. -/
def rangeTotal? (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) : Option Nat :=
  (lists.allNotesCandidate? params.queried L).map fun c => sumClasses c.totals

/-- The test of the range for one set of lock classes. The argument `lists` is the note lists of
the search, `params` is its parameters, and `L` is the lock classes of an attempt. The result is
`true` when the sum `lists.rangeTotal? params L` is present and at most `MAX_MONEY`, and `false`
otherwise: the sum over the value pools for which the wallet makes queries, of one oldest-first
list each, for the lock classes `L`. -/
def rangeWithin (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) : Bool :=
  match lists.rangeTotal? params L with
  | some t => decide (t ≤ MAX_MONEY)
  | none => false

/-- The test of the range. The argument `lists` is the note lists of the search, and `params` is its
parameters. The test passes when `lists.rangeWithin params L` holds for every set of lock classes
`L` of `params.policy.attemptLocks`: the preferred lock class alone, and both lock classes unless
the policy for locked notes is `LockedInputPolicy.exclude`. For an attempt, the wallet computes the
numbers of the notes of the all-notes candidate from the oldest-first lists and their remainders for
the set of lock classes of the attempt. The wallet makes the test for each set of lock classes of
the attempts of its policy, each test independent of the other tests. So the tests cover every
oldest-first list and remainder from which the wallet computes the numbers of the notes of an
all-notes candidate, also when the lists are not the lists of one view
(`SearchLists.allNotesCandidate?_isSome_of_passesRange`). For the lists of a view, the test of the
range passes exactly when the test for the lock classes of the policy passes
(`WalletView.passesRange_eq_rangeWithin_largestLocks`). The wallet makes the test also when the
search has no attempt. In the test, the wallet reads only the oldest-first lists and their
remainders, and no most-valuable list (`SearchLists.passesRange_congr_oldestFirst`). So the test
does not bound the notes of a most-valuable list that is not the list of a view. -/
def passesRange (lists : SearchLists) (params : SearchParams) : Bool :=
  params.policy.attemptLocks.all (lists.rangeWithin params)

/-- The test of the range for one set of lock classes passes exactly when the sum of the test is
present and at most `MAX_MONEY`. -/
theorem rangeWithin_eq_true_iff (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) :
    lists.rangeWithin params L = true ↔
      ∃ t, lists.rangeTotal? params L = some t ∧ t ≤ MAX_MONEY := by
  unfold rangeWithin
  cases lists.rangeTotal? params L with
  | none => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  | some t =>
    constructor
    · intro h
      exact ⟨t, rfl, of_decide_eq_true h⟩
    · intro ⟨t', h, hle⟩
      cases h
      exact decide_eq_true hle

/-- The test of the range passes exactly when the test for each set of lock classes of the
attempts of the policy passes. -/
theorem passesRange_eq_true_iff (lists : SearchLists) (params : SearchParams) :
    lists.passesRange params = true ↔
      ∀ L, L ∈ params.policy.attemptLocks → lists.rangeWithin params L = true :=
  List.all_eq_true

/-- The sum of the test of the range is absent exactly when the total value of the remainder of
the oldest-first list of a value pool of `params.queried` for the lock classes `L` is absent. -/
theorem rangeTotal?_eq_none_iff (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) :
    lists.rangeTotal? params L = none ↔
      ∃ x, params.queried x = true ∧ (lists.oldestFirst x L).remainder.totalValue = none := by
  unfold rangeTotal?
  rw [Option.map_eq_none_iff, allNotesCandidate?_eq_none_iff]
  constructor
  · intro ⟨x, hx, h⟩
    exact ⟨x, hx, (lists.eligibleTotal?_eq_none_iff L x).mp h⟩
  · intro ⟨x, hx, h⟩
    exact ⟨x, hx, (lists.eligibleTotal?_eq_none_iff L x).mpr h⟩

/-- The sum of the test of the range depends only on the oldest-first lists of the value pools of
`params.queried` for the lock classes `L`, and on no most-valuable list. -/
theorem rangeTotal?_congr_oldestFirst {params : SearchParams} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn params.queried locks lists')
    {L : AttemptLocks} (hL : L ∈ locks) :
    lists.rangeTotal? params L = lists'.rangeTotal? params L := by
  unfold rangeTotal?
  rw [allNotesCandidate?_congr_oldestFirst h (fun _ hx => hx) hL]

/-- The test of the range for the lock classes `L` depends only on the oldest-first lists of the
value pools of `params.queried` for `L`, and on no most-valuable list. -/
theorem rangeWithin_congr_oldestFirst {params : SearchParams} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.OldestFirstAgreeOn params.queried locks lists')
    {L : AttemptLocks} (hL : L ∈ locks) :
    lists.rangeWithin params L = lists'.rangeWithin params L := by
  unfold rangeWithin
  rw [rangeTotal?_congr_oldestFirst h hL]

/-- The test of the range depends only on the oldest-first lists of the value pools for which the
wallet makes queries and of the lock classes of the attempts of its policy. It depends on no
most-valuable list, on no list of a value pool without queries, and on no list of other lock
classes. -/
theorem passesRange_congr_oldestFirst {params : SearchParams} {lists lists' : SearchLists}
    (h : lists.OldestFirstAgreeOn params.queried params.policy.attemptLocks lists') :
    lists.passesRange params = lists'.passesRange params := by
  rw [Bool.eq_iff_iff, passesRange_eq_true_iff, passesRange_eq_true_iff]
  constructor
  · intro hall L hL
    rw [← rangeWithin_congr_oldestFirst h hL]
    exact hall L hL
  · intro hall L hL
    rw [rangeWithin_congr_oldestFirst h hL]
    exact hall L hL

/-- `rangeTotal?_congr_oldestFirst` for note lists that agree on `params.queried` and
`locks`. -/
theorem rangeTotal?_congr {params : SearchParams} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn params.queried locks lists')
    {L : AttemptLocks} (hL : L ∈ locks) :
    lists.rangeTotal? params L = lists'.rangeTotal? params L :=
  rangeTotal?_congr_oldestFirst h.oldestFirstAgreeOn hL

/-- `passesRange_congr_oldestFirst` for note lists that agree on the value pools for which the
wallet makes queries and the lock classes of the attempts of its policy. -/
theorem passesRange_congr {params : SearchParams} {lists lists' : SearchLists}
    (h : lists.AgreeOn params.queried params.policy.attemptLocks lists') :
    lists.passesRange params = lists'.passesRange params :=
  passesRange_congr_oldestFirst h.oldestFirstAgreeOn

/-- The numbers of the all-notes candidate for lists that pass the test of the range. Let the lists
pass the test of the range, let every value pool of `U` have queries, and let `L` be the lock
classes of an attempt of the policy. Then `lists.allNotesCandidate? U L outputs` returns a
candidate, for every list `outputs` of transparent outputs. -/
theorem allNotesCandidate?_isSome_of_passesRange {lists : SearchLists} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {outputs : List SpendableOutput}
    (h : lists.passesRange params = true)
    (hU : ∀ x, U x = true → params.queried x = true) (hL : L ∈ params.policy.attemptLocks) :
    (lists.allNotesCandidate? U L outputs).isSome = true := by
  obtain ⟨t, ht, _⟩ := (lists.rangeWithin_eq_true_iff params L).mp
    ((lists.passesRange_eq_true_iff params).mp h L hL)
  cases hc : lists.allNotesCandidate? U L outputs with
  | some c => rfl
  | none =>
    obtain ⟨x, hx, hnone⟩ := (allNotesCandidate?_eq_none_iff lists U L).mp hc
    have hr : lists.rangeTotal? params L = none :=
      (rangeTotal?_eq_none_iff lists params L).mpr
        ⟨x, hU x hx, (eligibleTotal?_eq_none_iff lists L x).mp hnone⟩
    rw [hr] at ht
    nomatch ht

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
    rw [← h, allNotesCandidate?_searchLists_eq_some hc, EligibleNotes.sumClasses_allNotes_totals]

/-- The sum of the test of the range is present when the eligible notes of each value pool of
`params.queried` in the lock classes of `L` are worth at most `MAX_MONEY`. The sum is then the
total value of the eligible notes of those value pools in those lock classes, which can exceed
`MAX_MONEY`. -/
theorem rangeTotal?_searchLists_of_valueSum_le {v : WalletView} {params : SearchParams}
    {L : AttemptLocks}
    (h : ∀ x, params.queried x = true →
      Note.valueSum ((v x).eligibleFor L params.floor) ≤ MAX_MONEY) :
    (v.searchLists params).rangeTotal? params L =
      some (v.attemptEligible params.floor params.queried L).totalValue := by
  cases hr : (v.searchLists params).rangeTotal? params L with
  | some t => rw [eq_of_rangeTotal?_searchLists hr]
  | none =>
    obtain ⟨x, hx, hnone⟩ := (SearchLists.rangeTotal?_eq_none_iff _ params L).mp hr
    have hlt := lt_valueSum_of_totalValue_searchLists_eq_none hnone
    have hle := h x hx
    omega

/-- The eligible notes of an attempt of the policy whose source value pools have queries are worth
at most the eligible notes of the value pools with queries in the lock classes of the policy. -/
theorem totalValue_le_largestLocks (v : WalletView) {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} (hU : ∀ x, U x = true → params.queried x = true)
    (hL : L ∈ params.policy.attemptLocks) :
    (v.attemptEligible params.floor U L).totalValue ≤
      (v.attemptEligible params.floor params.queried params.policy.largestLocks).totalValue := by
  obtain ⟨hp, hb⟩ := (params.policy.mem_attemptLocks_iff L).mp hL
  refine Nat.add_le_add_right (sumPools_le_sumPools ?_) _
  intro x
  rw [attemptEligible_notes, attemptEligible_notes]
  cases hx : U x with
  | false =>
    rw [attemptNotes_of_not_source hx]
    exact Nat.zero_le _
  | true =>
    rw [attemptNotes_of_source hx, attemptNotes_of_source (hU x hx)]
    exact SpendableNotes.valueSum_eligibleFor_le hp hb (v x) params.floor

/-- The test of the range for one set of lock classes is exact. For the lists of a view, it passes
for the lock classes `L` exactly when the eligible notes of the value pools of `params.queried` in
the lock classes `L` are worth at most `MAX_MONEY` in all. -/
theorem rangeWithin_iff (v : WalletView) (params : SearchParams) (L : AttemptLocks) :
    (v.searchLists params).rangeWithin params L = true ↔
      (v.attemptEligible params.floor params.queried L).totalValue ≤ MAX_MONEY := by
  rw [SearchLists.rangeWithin_eq_true_iff]
  constructor
  · intro ⟨t, ht, hle⟩
    rw [← eq_of_rangeTotal?_searchLists ht]
    exact hle
  · intro h
    refine ⟨_, ?_, h⟩
    unfold SearchLists.rangeTotal?
    rw [allNotesCandidate?_searchLists_of_totalValue_le h, Option.map_some,
      EligibleNotes.sumClasses_allNotes_totals]

/-- The test of the range is exact. It passes exactly when the eligible notes of the value pools
of `params.queried`, in the lock classes of the policy, are worth at most `MAX_MONEY` in all. The
statement holds also when no attempt of the search has these value pools as its sources. -/
theorem passesRange_iff (v : WalletView) (params : SearchParams) :
    (v.searchLists params).passesRange params = true ↔
      (v.attemptEligible params.floor params.queried params.policy.largestLocks).totalValue ≤
        MAX_MONEY := by
  rw [SearchLists.passesRange_eq_true_iff]
  constructor
  · intro h
    exact (rangeWithin_iff v params _).mp (h _ params.policy.largestLocks_mem_attemptLocks)
  · intro h L hL
    exact (rangeWithin_iff v params L).mpr
      (Nat.le_trans (v.totalValue_le_largestLocks (fun _ hx => hx) hL) h)

/-- For the lists of a view, the test of the range passes exactly when the test for the lock
classes of the policy passes: the tests for the other sets of lock classes of the attempts pass
whenever that test passes. -/
theorem passesRange_eq_rangeWithin_largestLocks (v : WalletView) (params : SearchParams) :
    (v.searchLists params).passesRange params =
      (v.searchLists params).rangeWithin params params.policy.largestLocks := by
  rw [Bool.eq_iff_iff, passesRange_iff, rangeWithin_iff]

/-- The test of the range fails exactly when the eligible notes of the value pools of
`params.queried`, in the lock classes of the policy, are worth more than `MAX_MONEY`. -/
theorem passesRange_eq_false_iff (v : WalletView) (params : SearchParams) :
    (v.searchLists params).passesRange params = false ↔
      MAX_MONEY <
        (v.attemptEligible params.floor params.queried params.policy.largestLocks).totalValue := by
  rw [← Bool.not_eq_true, passesRange_iff]
  omega

/-- A remainder without a total value fails the test of the range. If the total value of the
remainder of the oldest-first list of a value pool with queries for the lock classes of the policy
is absent, then the test of the range fails. -/
theorem passesRange_eq_false_of_totalValue_eq_none {v : WalletView} {params : SearchParams}
    {x : Pool} (hx : params.queried x = true)
    (h : ((v.searchLists params).oldestFirst x params.policy.largestLocks).remainder.totalValue =
      none) :
    (v.searchLists params).passesRange params = false := by
  have hnone : (v.searchLists params).rangeTotal? params params.policy.largestLocks = none :=
    (SearchLists.rangeTotal?_eq_none_iff _ _ _).mpr ⟨x, hx, h⟩
  have hfalse : (v.searchLists params).rangeWithin params params.policy.largestLocks = false := by
    unfold SearchLists.rangeWithin
    rw [hnone]
  rw [passesRange_eq_rangeWithin_largestLocks, hfalse]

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
  have hle := v.totalValue_le_largestLocks hU hL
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
