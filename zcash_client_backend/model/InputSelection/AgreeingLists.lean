import InputSelection.RangeTest
import InputSelection.ListFamilies

/-!
# The theorems of the note lists for lists that agree with the view where the wallet made queries

The wallet holds the results of the queries of a search: the lists of the value pools for which
it makes queries, in the lock classes of its policy. A value of `SearchLists` holds a list for
every value pool and every lock class, and its other entries can hold anything. This module
restates the main theorems of the note lists of a search for every value `lists` that agrees with
`v.searchLists params` on the value pools of `params.queried` and the lock classes of
`params.policy.largestLocks` (`SearchLists.AgreesWith`, an instance of `SearchLists.AgreeOn`). Each
theorem follows from the theorem for `v.searchLists params` and from the congruence theorems of the
function that it covers.

The common hypotheses of an attempt are that every source value pool in `U` has queries
(`∀ y, U y = true → params.queried y = true`), and that `L` is the lock classes of an attempt of
the policy (`L ∈ params.policy.attemptLocks`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The lists `lists` agree with the lists of the view `v` for the parameters `params` on the value
pools with queries and the lock classes of the policy. The argument `lists` is the note lists, `v`
is the view, and `params` is the parameters of the search. The proposition is
`lists.AgreeOn params.queried params.policy.largestLocks.classes (v.searchLists params)`. -/
abbrev SearchLists.AgreesWith (lists : SearchLists) (v : WalletView) (params : SearchParams) :
    Prop :=
  lists.AgreeOn params.queried params.policy.largestLocks.classes (v.searchLists params)

namespace WalletView

variable {v : WalletView} {params : SearchParams} {lists : SearchLists}

/-- The merged list by value, for lists that agree with the view. In a source value pool `x` of
an attempt of the policy whose source value pools have queries, the merged list by value of
`lists` is the first `params.cap x` eligible notes of the attempt in `x`, by value and then by
position. -/
theorem mergedByValue_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) :
    lists.mergedByValue params L x =
      ((v.attemptEligible params.floor U L).byValue.notes x).take (params.cap x) := by
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.mergedByValue_congr hagree (hU x hx) hLc,
    mergedByValue_searchLists hx]

/-- The merged list by age, for lists that agree with the view, under the hypotheses of
`WalletView.mergedByValue_of_agreeOn`: the first `params.cap x` notes of the order by age of the
eligible notes of the attempt in `x`. -/
theorem mergedByAge_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) :
    lists.mergedByAge params L x = (v.attemptByAge params.floor U L x).take (params.cap x) := by
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.mergedByAge_congr hagree (hU x hx) hLc,
    mergedByAge_searchLists hx]

/-- The count from lists that agree with the view, under the hypotheses of
`WalletView.mergedByValue_of_agreeOn`: the number of eligible notes of the attempt in `x`. -/
theorem eligibleCount_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) :
    lists.eligibleCount L x = ((v.attemptEligible params.floor U L).notes x).length := by
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.eligibleCount_congr hagree (hU x hx) hLc,
    eligibleCount_searchLists hx]

/-- A checked total from lists that agree with the view, under the hypotheses of
`WalletView.mergedByValue_of_agreeOn`: a present total is the total value of the eligible notes of
the attempt in `x`. -/
theorem eq_of_eligibleTotal?_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool} {t : Nat}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (h : lists.eligibleTotal? L x = some t) :
    t = Note.valueSum ((v.attemptEligible params.floor U L).notes x) := by
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.eligibleTotal?_congr hagree (hU x hx) hLc]
    at h
  exact eq_of_eligibleTotal?_searchLists hx h

/-- The test of the range of lists that agree with the view is exact: it passes exactly when the
eligible notes of the value pools of `params.queried`, in the lock classes of the policy, are
worth at most `MAX_MONEY` in all. -/
theorem passesRange_iff_of_agreeOn
    (hagree : lists.AgreesWith v params) :
    lists.passesRange params = true ↔
      (v.attemptEligible params.floor params.queried params.policy.largestLocks).totalValue ≤
        MAX_MONEY := by
  rw [SearchLists.passesRange_congr hagree]
  exact passesRange_iff v params

/-- The bound `e.totalValue ≤ MAX_MONEY` from the test of the range of lists that agree with the
view, for every attempt of the policy whose source value pools have queries. -/
theorem totalValue_le_of_agreeOn {U : PoolSet} {L : AttemptLocks}
    (hagree : lists.AgreesWith v params)
    (hpass : lists.passesRange params = true) (hU : ∀ y, U y = true → params.queried y = true)
    (hL : L ∈ params.policy.attemptLocks) :
    (v.attemptEligible params.floor U L).totalValue ≤ MAX_MONEY :=
  totalValue_le_of_passesRange (by rw [← SearchLists.passesRange_congr hagree]; exact hpass) hU hL

/-- The all-notes candidate from lists that agree with the view. When the test of the range of
`lists` passes, `lists.allNotesCandidate? U L` returns the all-notes candidate of every attempt of
the policy whose source value pools have queries. -/
theorem allNotesCandidate?_of_agreeOn {U : PoolSet} {L : AttemptLocks}
    (hagree : lists.AgreesWith v params)
    (hpass : lists.passesRange params = true) (hU : ∀ y, U y = true → params.queried y = true)
    (hL : L ∈ params.policy.attemptLocks) :
    lists.allNotesCandidate? U L =
      some (v.attemptEligible params.floor U L).allNotes.candidate := by
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.allNotesCandidate?_congr hagree hU hLc]
  exact allNotesCandidate?_searchLists_of_totalValue_le
    (totalValue_le_of_agreeOn hagree hpass hU hL)

/-- The merged list by value of lists that agree with the view holds every eligible note when the
count from the lists is at most the cap. Under the hypotheses of
`WalletView.mergedByValue_of_agreeOn`, if `lists.eligibleCount L x ≤ params.cap x`, then the merged
list by value of `x` in `lists` is a permutation of the eligible notes of the attempt in `x`. -/
theorem mergedByValue_perm_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (h : lists.eligibleCount L x ≤ params.cap x) :
    (lists.mergedByValue params L x).Perm ((v.attemptEligible params.floor U L).notes x) := by
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.eligibleCount_congr hagree (hU x hx) hLc] at h
  rw [SearchLists.mergedByValue_congr hagree (hU x hx) hLc]
  exact mergedByValue_perm_of_eligibleCount_le hx h

/-- The merged list by age of lists that agree with the view holds every eligible note when the
count from the lists is at most the cap, under the hypotheses of
`WalletView.mergedByValue_perm_of_agreeOn`. -/
theorem mergedByAge_perm_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (h : lists.eligibleCount L x ≤ params.cap x) :
    (lists.mergedByAge params L x).Perm ((v.attemptEligible params.floor U L).notes x) := by
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.eligibleCount_congr hagree (hU x hx) hLc] at h
  rw [SearchLists.mergedByAge_congr hagree (hU x hx) hLc]
  exact mergedByAge_perm_of_eligibleCount_le hx h

/-- The least count by value of lists that agree with the view is the least sufficient count of
the family of all eligible notes by value, over the counts from 1 to the lesser of the cap of `x`
and the number of eligible notes of the attempt in `x`. The hypotheses are those of
`WalletView.mergedByValue_of_agreeOn`, and every earlier count at most the cap of its value
pool. -/
theorem valueLeastCount_of_agreeOn {U : PoolSet} {L : AttemptLocks} {n : SpendCounts} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lists.valueLeastCount params U L n x lctx rule ctx m =
      ((v.attemptEligible params.floor U L).byValue.family n x).leastCount lctx rule ctx m
        (min (params.cap x) ((v.attemptEligible params.floor U L).notes x).length) := by
  rw [SearchLists.valueLeastCount_congr hagree hU (hU x hx)
    (LockedInputPolicy.classes_subset_largestLocks hL)]
  exact valueLeastCount_searchLists hx hn v L lctx rule ctx m

/-- The least count by age of lists that agree with the view is the least sufficient count of the
family of all eligible notes by age, over the counts from 1 to the lesser of the cap of `x` and
the number of eligible notes of the attempt in `x`, under the hypotheses of
`WalletView.valueLeastCount_of_agreeOn`. -/
theorem ageLeastCount_of_agreeOn {U : PoolSet} {L : AttemptLocks} {n : SpendCounts} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lists.ageLeastCount params U L n x lctx rule ctx m =
      (v.ageFamily params.floor U L n x).leastCount lctx rule ctx m
        (min (params.cap x) ((v.attemptEligible params.floor U L).notes x).length) := by
  rw [SearchLists.ageLeastCount_congr hagree hU (hU x hx)
    (LockedInputPolicy.classes_subset_largestLocks hL)]
  exact ageLeastCount_searchLists hx hn v L lctx rule ctx m

/-- The least count that the wallet computes from lists that agree with the view is within the
limits.

Hypotheses: those of `WalletView.valueLeastCount_searchLists_cap`; the lists `lists` agree with
`v.searchLists params` on the value pools with queries and the lock classes of the policy; every
source value pool in `U` has queries; and `L` is the lock classes of an attempt of the policy.

Conclusion: `lists.valueLeastCount`, the binary search over the counts from 1 to the length of the
merged list by value of `x` in `lists`, returns a count `a` with `a ≤ b`. The list-only member of
`lists` with the count `a` is sufficient in `m`, and its layout in `m` is within the limits. -/
theorem valueLeastCount_cap_of_agreeOn {U : PoolSet} {L : AttemptLocks} {ctx : RuleContext}
    {lctx : LayoutContext} {rule : FeeRule} {limits : Limits} {m : ChangeMode}
    {s : Selection (v.attemptEligible params.floor U L)} {n : SpendCounts} {x : Pool} {b : Nat}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hfloor : params.floor = rule.floor) (hcap : params.cap = limits.cap lctx ctx.closures)
    (hfee : ctx.HasModeFee lctx rule)
    (hrange : (v.attemptEligible params.floor U L).totalValue ≤ MAX_MONEY)
    (hvalid : lctx.ValidEstimate) (hcounts : s.candidate.counts = Pool.update n x b)
    (hb : 1 ≤ b) (hlb : LowerBoundMode ctx s.candidate m) (hsuff : Sufficient ctx s.candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts)) :
    ∃ a, lists.valueLeastCount params U L n x lctx rule ctx m = some a ∧ a ≤ b ∧
      Sufficient ctx (lists.valueMember params U L n x a) m ∧
      limits.WithinLimits lctx (lctx.layout ctx m (lists.valueMember params U L n x a).counts) := by
  have hx : U x = true := by
    cases hUx : U x with
    | true => rfl
    | false =>
      have hle := s.counts_le x
      rw [hcounts, Pool.update_self, attemptEligible_notes, attemptNotes_of_not_source hUx,
        List.length_nil] at hle
      omega
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.valueLeastCount_congr hagree hU (hU x hx) hLc,
    SearchLists.valueMember_congr hagree hU (hU x hx) hLc]
  exact valueLeastCount_searchLists_cap hfloor hcap hfee hrange hvalid hcounts hb hlb hsuff hwithin

/-- A member within the limits of the family of all eligible notes by value is the list-only
member of lists that agree with the view. Under the hypotheses of
`WalletView.valueMember_of_withinLimits`, with `lists` that agree with the view, every source
value pool in `U` with queries, and `L` the lock classes of an attempt of the policy, the
list-only member of `lists` with the count `a` is the member with the count `a` of the family of
all eligible notes by value. -/
theorem valueMember_of_agreeOn_of_withinLimits {U : PoolSet} {L : AttemptLocks}
    {ctx : RuleContext} {lctx : LayoutContext} {limits : Limits} {m : ChangeMode}
    {n : SpendCounts} {x : Pool} {a : Nat}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx (lctx.layout ctx m
      (((v.attemptEligible params.floor U L).byValue.family n x).member a).candidate.counts)) :
    lists.valueMember params U L n x a =
      (((v.attemptEligible params.floor U L).byValue.family n x).member a).candidate := by
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.valueMember_congr hagree hU (hU x hx) hLc]
  exact valueMember_of_withinLimits hx hcover hpos hcap h

/-- A member within the limits of the family of all eligible notes by age is the list-only member
of lists that agree with the view, under the hypotheses of
`WalletView.valueMember_of_agreeOn_of_withinLimits` with the family `v.ageFamily`. -/
theorem ageMember_of_agreeOn_of_withinLimits {U : PoolSet} {L : AttemptLocks}
    {ctx : RuleContext} {lctx : LayoutContext} {limits : Limits} {m : ChangeMode}
    {n : SpendCounts} {x : Pool} {a : Nat}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx
      (lctx.layout ctx m ((v.ageFamily params.floor U L n x).member a).candidate.counts)) :
    lists.ageMember params U L n x a = ((v.ageFamily params.floor U L n x).member a).candidate := by
  have hLc := LockedInputPolicy.classes_subset_largestLocks hL
  rw [SearchLists.ageMember_congr hagree hU (hU x hx) hLc]
  exact ageMember_of_withinLimits hx hcover hpos hcap h

end WalletView

end InputSelection
