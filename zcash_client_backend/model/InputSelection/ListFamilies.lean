import InputSelection.ListMembers
import InputSelection.MergedListNotes
import InputSelection.Family

/-!
# The families of candidates that the wallet builds from the note lists of a search

This module covers an attempt and its families of candidates. From the note lists of a search and
its parameters alone (module `ListMembers`), the wallet takes the most valuable notes of the
earlier value pools (`SearchLists.earlierNotes`) and builds the member with a count of the family
from the merged list by value (`SearchLists.valueMember`) and of the family from the merged list
by age (`SearchLists.ageMember`), their probes (`SearchLists.valueProbe`,
`SearchLists.ageProbe`), and their least sufficient counts by the binary search
(`SearchLists.valueLeastCount`, `SearchLists.ageLeastCount`). The same members as families of the
eligible notes of the attempt are `WalletView.valueListFamily` and `WalletView.ageListFamily`;
their notes of the earlier value pools are `WalletView.listEarlier`. The family of all eligible
notes by value is `MostValuableArrangement.family` for the arrangement `EligibleNotes.byValue`.
The family of all eligible notes by age is `WalletView.ageFamily`: its list is the order by age of
every eligible note of the last value pool.

The module holds these theorems:

* the list-only members, probes and least counts are those of the families built with the view
  (`WalletView.valueListFamily_member_candidate`, `WalletView.valueListFamily_probe`,
  `WalletView.valueListFamily_leastCount`, and the same by age);
* for an earlier count at most the cap, the most valuable notes of an earlier value pool are the
  first notes of its merged list by value (`WalletView.listEarlier_notes`);
* for every count up to the cap of the last value pool, the family from the merged list by value
  has the member of the family of all eligible notes by value, when every earlier count is at most
  the cap of its value pool (`WalletView.member_valueListFamily`,
  `WalletView.valueMember_searchLists`); so the two families have the same probe there, and on a
  range `1 … hi` with `hi` at most that cap, the same least sufficient count and the same
  evaluations (`WalletView.leastCount_valueListFamily`, `WalletView.probes_valueListFamily`,
  `WalletView.valueLeastCount_searchLists`); the same holds for the family from the merged list
  by age and the family of all eligible notes by age;
* the last value pool of a selection with a positive count there is a source value pool of the
  attempt (`WalletView.source_of_counts_eq_update`);
* the least sufficient count that the wallet computes from the lists, over the range of the length
  of the merged list by value, is within the limits whenever a selection of eligible notes of the
  attempt with the same earlier counts is sufficient and within the limits
  (`WalletView.valueLeastCount_searchLists_cap`);
* a member of a family of all eligible notes that is within the limits holds no note beyond the
  lists: it is the member of the family from the merged list with the same count, whatever the
  earlier counts (`WalletView.member_valueListFamily_of_withinLimits`,
  `WalletView.member_ageListFamily_of_withinLimits`, `WalletView.valueMember_of_withinLimits`,
  `WalletView.ageMember_of_withinLimits`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The families from the lists, as families of the eligible notes of the attempt -/

namespace WalletView

/-- The notes of the earlier value pools from the lists, as a selection. The argument `v` is the
view, `params` is the parameters of the search, `U` is the source value pools of the attempt, `L`
is its lock classes, and `n` is the spend counts of the earlier value pools. The selection holds
`(v.searchLists params).earlierNotes params U L n`. -/
def listEarlier (v : WalletView) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : SpendCounts) : Selection (v.attemptEligible params.floor U L) :=
  { notes := (v.searchLists params).earlierNotes params U L n
    distinctPositions := fun y => by
      cases hy : U y with
      | false =>
        rw [SearchLists.earlierNotes_of_not_source hy]
        exact List.nodup_nil
      | true =>
        rw [SearchLists.earlierNotes_of_source hy]
        exact Note.DistinctPositions.sublist (List.take_sublist _ _)
          (distinctPositions_mergedByValue hy v params L)
    mem_eligible := fun y note h => by
      cases hy : U y with
      | false =>
        rw [SearchLists.earlierNotes_of_not_source hy] at h
        exact absurd h List.not_mem_nil
      | true =>
        rw [SearchLists.earlierNotes_of_source hy] at h
        exact mem_attemptEligible_of_mem_mergedByValue hy (List.mem_of_mem_take h) }

/-- The notes of `v.listEarlier params U L n` are
`(v.searchLists params).earlierNotes params U L n`. -/
theorem listEarlier_notes_eq (v : WalletView) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) (n : SpendCounts) :
    (v.listEarlier params U L n).notes = (v.searchLists params).earlierNotes params U L n :=
  rfl

/-- The earlier notes from the lists in a value pool `y` are the most valuable notes for `n` in
`y`, when the lesser of `n y` and the number of eligible notes of the attempt in `y` is at most
the cap of `y`. -/
theorem listEarlier_notes_of_min_le {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {n : SpendCounts} {y : Pool}
    (h : min (n y) ((v.attemptEligible params.floor U L).notes y).length ≤ params.cap y) :
    (v.listEarlier params U L n).notes y =
      ((v.attemptEligible params.floor U L).byValue.mostValuable n).notes y := by
  rw [listEarlier_notes_eq, MostValuableArrangement.mostValuable_notes]
  cases hy : U y with
  | false =>
    rw [SearchLists.earlierNotes_of_not_source hy, EligibleNotes.byValue_notes,
      attemptEligible_notes, attemptNotes_of_not_source hy, List.mergeSort_nil, List.take_nil]
  | true =>
    rw [SearchLists.earlierNotes_of_source hy, mergedByValue_searchLists hy]
    exact ListTake.take_take_of_min_length_le
      (by rw [(v.attemptEligible params.floor U L).byValue.length_notes y]; exact h)

/-- The most valuable notes of an earlier value pool are the first notes of its merged list by
value. If `n y` is at most the cap of the value pool `y`, then the earlier notes from the lists in
`y` are the most valuable notes for `n` in `y`. -/
theorem listEarlier_notes {params : SearchParams} {n : SpendCounts} {y : Pool}
    (h : n y ≤ params.cap y) (v : WalletView) (U : PoolSet) (L : AttemptLocks) :
    (v.listEarlier params U L n).notes y =
      ((v.attemptEligible params.floor U L).byValue.mostValuable n).notes y :=
  listEarlier_notes_of_min_le (Nat.le_trans (Nat.min_le_left _ _) h)

/-- In a value pool that is not a source value pool of the attempt, the earlier notes from the
lists are the most valuable notes for `n`: both are empty. -/
theorem listEarlier_notes_of_not_source {U : PoolSet} {y : Pool} (hy : U y = false)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) (n : SpendCounts) :
    (v.listEarlier params U L n).notes y =
      ((v.attemptEligible params.floor U L).byValue.mostValuable n).notes y := by
  apply listEarlier_notes_of_min_le
  rw [attemptEligible_notes, attemptNotes_of_not_source hy, List.length_nil, Nat.min_zero]
  exact Nat.zero_le _

/-- The family from the merged list by value. The argument `v` is the view, `params` is the
parameters of the search, `U` is the source value pools of the attempt, `L` is its lock classes,
`n` is the spend counts of the earlier value pools, `x` is the last value pool, and `hx` is a
proof that `x` is in `U`. The family holds `v.listEarlier params U L n` as the notes of the
earlier value pools, and `(v.searchLists params).mergedByValue params L x` as its list. -/
def valueListFamily (v : WalletView) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : SpendCounts) (x : Pool) (hx : U x = true) :
    Family (v.attemptEligible params.floor U L) :=
  { earlier := v.listEarlier params U L n
    last := x
    order := (v.searchLists params).mergedByValue params L x
    distinctPositions := distinctPositions_mergedByValue hx v params L
    mem_eligible := fun _ h => mem_attemptEligible_of_mem_mergedByValue hx h }

/-- The family from the merged list by age. The arguments are those of
`WalletView.valueListFamily`. The family holds `v.listEarlier params U L n` as the notes of the
earlier value pools, and `(v.searchLists params).mergedByAge params L x` as its list. -/
def ageListFamily (v : WalletView) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : SpendCounts) (x : Pool) (hx : U x = true) :
    Family (v.attemptEligible params.floor U L) :=
  { earlier := v.listEarlier params U L n
    last := x
    order := (v.searchLists params).mergedByAge params L x
    distinctPositions := distinctPositions_mergedByAge hx v params L
    mem_eligible := fun _ h => mem_attemptEligible_of_mem_mergedByAge hx h }

/-- The family of all eligible notes by age. The argument `v` is the view, `floor` is the floor,
`U` is the source value pools of the attempt, `L` is its lock classes, `n` is the spend counts of
the earlier value pools, and `x` is the last value pool. The family holds the most valuable notes
for `n` in the arrangement `EligibleNotes.byValue` as the notes of the earlier value pools, and
the order by age of every eligible note of `x` (`WalletView.attemptByAge`) as its list: by
position within each lock class, the eligible notes of the preferred lock class first. -/
def ageFamily (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks) (n : SpendCounts)
    (x : Pool) : Family (v.attemptEligible floor U L) :=
  { earlier := (v.attemptEligible floor U L).byValue.mostValuable n
    last := x
    order := v.attemptByAge floor U L x
    distinctPositions := Note.DistinctPositions.perm (v.attemptByAge_perm floor U L x).symm
      ((v.attemptEligible floor U L).distinctPositions x)
    mem_eligible := fun _ h => (v.attemptByAge_perm floor U L x).mem_iff.mp h }

/-- The candidate of the member with the count `a` of the family from the merged list by value is
the list-only member `(v.searchLists params).valueMember params U L n x a`. -/
theorem valueListFamily_member_candidate {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) (n : SpendCounts) (a : Nat) :
    ((v.valueListFamily params U L n x hx).member a).candidate =
      (v.searchLists params).valueMember params U L n x a :=
  rfl

/-- The candidate of the member with the count `a` of the family from the merged list by age is
the list-only member `(v.searchLists params).ageMember params U L n x a`. -/
theorem ageListFamily_member_candidate {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) (n : SpendCounts) (a : Nat) :
    ((v.ageListFamily params U L n x hx).member a).candidate =
      (v.searchLists params).ageMember params U L n x a :=
  rfl

/-- The probe of the family from the merged list by value is the list-only probe. -/
theorem valueListFamily_probe {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) (n : SpendCounts) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.valueListFamily params U L n x hx).probe lctx rule ctx m =
      (v.searchLists params).valueProbe params U L n x lctx rule ctx m :=
  rfl

/-- The probe of the family from the merged list by age is the list-only probe. -/
theorem ageListFamily_probe {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) (n : SpendCounts) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.ageListFamily params U L n x hx).probe lctx rule ctx m =
      (v.searchLists params).ageProbe params U L n x lctx rule ctx m :=
  rfl

/-- The least sufficient count of the family from the merged list by value, over the counts from
1 to the length of the merged list by value of `x`, is the list-only least count. -/
theorem valueListFamily_leastCount {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) (n : SpendCounts) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.valueListFamily params U L n x hx).leastCount lctx rule ctx m
        ((v.searchLists params).mergedByValue params L x).length =
      (v.searchLists params).valueLeastCount params U L n x lctx rule ctx m :=
  rfl

/-- The least sufficient count of the family from the merged list by age, over the counts from 1
to the length of the merged list by age of `x`, is the list-only least count. -/
theorem ageListFamily_leastCount {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) (n : SpendCounts) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.ageListFamily params U L n x hx).leastCount lctx rule ctx m
        ((v.searchLists params).mergedByAge params L x).length =
      (v.searchLists params).ageLeastCount params U L n x lctx rule ctx m :=
  rfl

/-! ## The families from the lists and the families of all eligible notes -/

/-- The family from the merged list by value has the members of the family of all eligible notes
by value. Let `x` be in `U`, let `n y` be at most the cap of `y` for every source value pool `y`
other than `x`, and let `a` be at most the cap of `x`. Then the member with the count `a` of
`v.valueListFamily params U L n x hx` is the member with the count `a` of
`e.byValue.family n x`, for the eligible notes `e` of the attempt. -/
theorem member_valueListFamily {params : SearchParams} {U : PoolSet} {n : SpendCounts} {x : Pool}
    {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) :
    (v.valueListFamily params U L n x hx).member a =
      ((v.attemptEligible params.floor U L).byValue.family n x).member a :=
  Family.member_eq_of_order_eq_take (G := v.valueListFamily params U L n x hx)
    (F := (v.attemptEligible params.floor U L).byValue.family n x) rfl
    (fun y hy => by
      cases hU : U y with
      | false => exact listEarlier_notes_of_not_source hU v params L n
      | true => exact listEarlier_notes (hn y hy hU) v U L)
    (mergedByValue_searchLists hx v params L) ha

/-- The family from the merged list by age has the members of the family of all eligible notes
by age. Under the hypotheses of `WalletView.member_valueListFamily`, the member with the count `a`
of `v.ageListFamily params U L n x hx` is the member with the count `a` of
`v.ageFamily params.floor U L n x`. -/
theorem member_ageListFamily {params : SearchParams} {U : PoolSet} {n : SpendCounts} {x : Pool}
    {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) :
    (v.ageListFamily params U L n x hx).member a = (v.ageFamily params.floor U L n x).member a :=
  Family.member_eq_of_order_eq_take (G := v.ageListFamily params U L n x hx)
    (F := v.ageFamily params.floor U L n x) rfl
    (fun y hy => by
      cases hU : U y with
      | false => exact listEarlier_notes_of_not_source hU v params L n
      | true => exact listEarlier_notes (hn y hy hU) v U L)
    (mergedByAge_searchLists hx v params L) ha

/-- The list-only member by value is the member of the family of all eligible notes by value,
under the hypotheses of `WalletView.member_valueListFamily`. -/
theorem valueMember_searchLists {params : SearchParams} {U : PoolSet} {n : SpendCounts}
    {x : Pool} {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) :
    (v.searchLists params).valueMember params U L n x a =
      (((v.attemptEligible params.floor U L).byValue.family n x).member a).candidate :=
  congrArg Selection.candidate (member_valueListFamily hx hn ha v L)

/-- The list-only member by age is the member of the family of all eligible notes by age, under
the hypotheses of `WalletView.member_valueListFamily`. -/
theorem ageMember_searchLists {params : SearchParams} {U : PoolSet} {n : SpendCounts}
    {x : Pool} {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) :
    (v.searchLists params).ageMember params U L n x a =
      ((v.ageFamily params.floor U L n x).member a).candidate :=
  congrArg Selection.candidate (member_ageListFamily hx hn ha v L)

/-- The family from the merged list by value has the probe of the family of all eligible notes
by value at every count up to the cap of the last value pool, under the hypotheses of
`WalletView.member_valueListFamily`. -/
theorem probe_valueListFamily {params : SearchParams} {U : PoolSet} {n : SpendCounts} {x : Pool}
    {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.valueListFamily params U L n x hx).probe lctx rule ctx m a =
      ((v.attemptEligible params.floor U L).byValue.family n x).probe lctx rule ctx m a :=
  Family.probe_eq_of_member_eq (member_valueListFamily hx hn ha v L) lctx rule ctx m

/-- The family from the merged list by value has the least sufficient count of the family of all
eligible notes by value, on every range `1 … hi` with `hi` at most the cap of the last value
pool, under the hypotheses of `WalletView.member_valueListFamily` on the earlier counts. -/
theorem leastCount_valueListFamily {params : SearchParams} {U : PoolSet} {n : SpendCounts}
    {x : Pool} {hi : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (hhi : hi ≤ params.cap x) (v : WalletView) (L : AttemptLocks)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.valueListFamily params U L n x hx).leastCount lctx rule ctx m hi =
      ((v.attemptEligible params.floor U L).byValue.family n x).leastCount lctx rule ctx m hi :=
  Family.leastCount_eq_of_member_eq
    (fun _ _ hahi => member_valueListFamily hx hn (Nat.le_trans hahi hhi) v L) lctx rule ctx m

/-- The list-only least count by value is the least sufficient count of the family of all
eligible notes by value over the counts from 1 to the lesser of the cap of `x` and the number of
eligible notes of the attempt in `x`, when `x` is in `U` and every earlier count is at most the
cap of its value pool. -/
theorem valueLeastCount_searchLists {params : SearchParams} {U : PoolSet} {n : SpendCounts}
    {x : Pool} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (v : WalletView) (L : AttemptLocks)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.searchLists params).valueLeastCount params U L n x lctx rule ctx m =
      ((v.attemptEligible params.floor U L).byValue.family n x).leastCount lctx rule ctx m
        (min (params.cap x) ((v.attemptEligible params.floor U L).notes x).length) := by
  rw [← valueListFamily_leastCount hx v params L n lctx rule ctx m,
    length_mergedByValue_searchLists hx]
  exact leastCount_valueListFamily hx hn (Nat.min_le_left _ _) v L lctx rule ctx m

/-- The family from the merged list by value has the evaluations of the family of all eligible
notes by value: the binary searches on `1 … hi` evaluate the probe at the same counts, under the
hypotheses of `WalletView.leastCount_valueListFamily`. -/
theorem probes_valueListFamily {params : SearchParams} {U : PoolSet} {n : SpendCounts}
    {x : Pool} {hi : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (hhi : hi ≤ params.cap x) (v : WalletView) (L : AttemptLocks)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    LeastCount.probes ((v.valueListFamily params U L n x hx).probe lctx rule ctx m) 1 hi =
      LeastCount.probes
        (((v.attemptEligible params.floor U L).byValue.family n x).probe lctx rule ctx m) 1 hi :=
  Family.probes_eq_of_member_eq
    (fun _ _ hahi => member_valueListFamily hx hn (Nat.le_trans hahi hhi) v L) lctx rule ctx m

/-- The family from the merged list by age has the probe of the family of all eligible notes by
age at every count up to the cap of the last value pool, under the hypotheses of
`WalletView.member_ageListFamily`. -/
theorem probe_ageListFamily {params : SearchParams} {U : PoolSet} {n : SpendCounts} {x : Pool}
    {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.ageListFamily params U L n x hx).probe lctx rule ctx m a =
      (v.ageFamily params.floor U L n x).probe lctx rule ctx m a :=
  Family.probe_eq_of_member_eq (member_ageListFamily hx hn ha v L) lctx rule ctx m

/-- The family from the merged list by age has the least sufficient count of the family of all
eligible notes by age, on every range `1 … hi` with `hi` at most the cap of the last value pool,
under the hypotheses of `WalletView.member_ageListFamily` on the earlier counts. -/
theorem leastCount_ageListFamily {params : SearchParams} {U : PoolSet} {n : SpendCounts}
    {x : Pool} {hi : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (hhi : hi ≤ params.cap x) (v : WalletView) (L : AttemptLocks)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.ageListFamily params U L n x hx).leastCount lctx rule ctx m hi =
      (v.ageFamily params.floor U L n x).leastCount lctx rule ctx m hi :=
  Family.leastCount_eq_of_member_eq
    (fun _ _ hahi => member_ageListFamily hx hn (Nat.le_trans hahi hhi) v L) lctx rule ctx m

/-- The list-only least count by age is the least sufficient count of the family of all eligible
notes by age over the counts from 1 to the lesser of the cap of `x` and the number of eligible
notes of the attempt in `x`, under the hypotheses of `WalletView.valueLeastCount_searchLists`. -/
theorem ageLeastCount_searchLists {params : SearchParams} {U : PoolSet} {n : SpendCounts}
    {x : Pool} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (v : WalletView) (L : AttemptLocks)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.searchLists params).ageLeastCount params U L n x lctx rule ctx m =
      (v.ageFamily params.floor U L n x).leastCount lctx rule ctx m
        (min (params.cap x) ((v.attemptEligible params.floor U L).notes x).length) := by
  rw [← ageListFamily_leastCount hx v params L n lctx rule ctx m,
    length_mergedByAge_searchLists hx]
  exact leastCount_ageListFamily hx hn (Nat.min_le_left _ _) v L lctx rule ctx m

/-- The family from the merged list by age has the evaluations of the family of all eligible notes
by age: the binary searches on `1 … hi` evaluate the probe at the same counts, under the
hypotheses of `WalletView.leastCount_ageListFamily`. -/
theorem probes_ageListFamily {params : SearchParams} {U : PoolSet} {n : SpendCounts}
    {x : Pool} {hi : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (hhi : hi ≤ params.cap x) (v : WalletView) (L : AttemptLocks)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    LeastCount.probes ((v.ageListFamily params U L n x hx).probe lctx rule ctx m) 1 hi =
      LeastCount.probes ((v.ageFamily params.floor U L n x).probe lctx rule ctx m) 1 hi :=
  Family.probes_eq_of_member_eq
    (fun _ _ hahi => member_ageListFamily hx hn (Nat.le_trans hahi hhi) v L) lctx rule ctx m

/-! ## The least sufficient count that the wallet computes from the lists -/

/-- The last value pool of a selection is a source value pool of the attempt. Let the selection `s`
of the eligible notes of an attempt with the source value pools `U` have the spend counts
`Pool.update n x b`, with `1 ≤ b`. Then `x` is in `U`. -/
theorem source_of_counts_eq_update {v : WalletView} {floor : Nat} {U : PoolSet}
    {L : AttemptLocks} {s : Selection (v.attemptEligible floor U L)} {n : SpendCounts} {x : Pool}
    {b : Nat} (hcounts : s.candidate.counts = Pool.update n x b) (hb : 1 ≤ b) : U x = true := by
  cases hU : U x with
  | true => rfl
  | false =>
    have hle := s.counts_le x
    rw [hcounts, Pool.update_self, attemptEligible_notes, attemptNotes_of_not_source hU,
      List.length_nil] at hle
    omega

/-- The least count that the wallet computes from the lists is within the limits.

Hypotheses: those of `MostValuableArrangement.leastCount_family_cap` for the eligible notes of the
attempt with the source value pools `U` and the lock classes `L`. The floor of the search is the
floor of `rule`, and the cap of the search is the cap of the limits.

Conclusion: `(v.searchLists params).valueLeastCount`, the binary search over the counts from 1 to
the length of the merged list by value of `x`, returns a count `a` with `a ≤ b`. The list-only
member with the count `a` is sufficient in `m`, and its layout in `m` is within the limits. -/
theorem valueLeastCount_searchLists_cap {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {limits : Limits} {m : ChangeMode} {s : Selection (v.attemptEligible params.floor U L)}
    {n : SpendCounts} {x : Pool} {b : Nat} (hfloor : params.floor = rule.floor)
    (hcap : params.cap = limits.cap lctx ctx.closures) (hfee : ctx.HasModeFee lctx rule)
    (hrange : (v.attemptEligible params.floor U L).totalValue ≤ MAX_MONEY)
    (hvalid : lctx.ValidEstimate) (hcounts : s.candidate.counts = Pool.update n x b)
    (hb : 1 ≤ b) (hlb : LowerBoundMode ctx s.candidate m) (hsuff : Sufficient ctx s.candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts)) :
    ∃ a, (v.searchLists params).valueLeastCount params U L n x lctx rule ctx m = some a ∧ a ≤ b ∧
      Sufficient ctx ((v.searchLists params).valueMember params U L n x a) m ∧
      limits.WithinLimits lctx
        (lctx.layout ctx m ((v.searchLists params).valueMember params U L n x a).counts) := by
  have hx : U x = true := source_of_counts_eq_update hcounts hb
  obtain ⟨floor, cap, queried, policy⟩ := params
  dsimp only at hfloor hcap
  subst hfloor hcap
  let p : SearchParams :=
    { floor := rule.floor, cap := limits.cap lctx ctx.closures, queried := queried,
      policy := policy }
  have hn : ∀ y, y ≠ x → U y = true → n y ≤ p.cap y := by
    intro y hy _
    have hle := Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos y) hwithin
    rw [hcounts, Pool.update_of_ne hy] at hle
    exact hle
  obtain ⟨a, ha, hab, hsuffa, hwithina⟩ :=
    MostValuableArrangement.leastCount_family_cap
      (A := (v.attemptEligible rule.floor U L).byValue) hfee hrange hvalid hcounts hb hlb hsuff
      hwithin
  obtain ⟨_, hahi, _⟩ := Family.leastCount_sound hfee ha
  have hmem := valueMember_searchLists hx hn (Nat.le_trans hahi (Nat.min_le_left _ _)) v L
  rw [valueLeastCount_searchLists hx hn]
  refine ⟨a, ha, hab, ?_, ?_⟩
  · rw [hmem]
    exact hsuffa
  · rw [hmem]
    exact hwithina

/-! ## A member within the limits holds no note beyond the lists -/

/-- A member of the family of all eligible notes by value that is within the limits holds no note
beyond the lists. Let the size estimate of `lctx` have at least `lctx.spendSize y` bytes for each
spend from each value pool `y`, let each `lctx.spendSize y` be positive, and let the cap of the
search be the cap of the limits. If the layout of the member with the count `a` of
`e.byValue.family n x` in the change mode `m` is within the limits, then that member is the
member with the count `a` of the family from the merged list by value. -/
theorem member_valueListFamily_of_withinLimits {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {ctx : RuleContext} {lctx : LayoutContext}
    {limits : Limits} {m : ChangeMode} {n : SpendCounts} {x : Pool} {a : Nat} (hx : U x = true)
    (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx (lctx.layout ctx m
      (((v.attemptEligible params.floor U L).byValue.family n x).member a).candidate.counts)) :
    (v.valueListFamily params U L n x hx).member a =
      ((v.attemptEligible params.floor U L).byValue.family n x).member a := by
  refine Family.member_eq_of_take_eq (G := v.valueListFamily params U L n x hx)
    (F := (v.attemptEligible params.floor U L).byValue.family n x) rfl ?_ ?_
  · intro y hy
    have hle := Limits.counts_le_cap hcover (hpos y) h
    rw [Family.counts_member_of_ne _ _ hy] at hle
    apply listEarlier_notes_of_min_le
    rw [hcap, ← (v.attemptEligible params.floor U L).byValue.length_notes y, ← List.length_take]
    exact hle
  · have hle := Limits.counts_le_cap hcover (hpos x) h
    have hc : (((v.attemptEligible params.floor U L).byValue.family n x).member a).candidate.counts
        x = min a ((v.attemptEligible params.floor U L).byValue.notes x).length :=
      Family.counts_member_last _ a
    have hmin : min a ((v.attemptEligible params.floor U L).byValue.notes x).length ≤
        params.cap x := by
      rw [hcap, ← hc]
      exact hle
    show ((v.searchLists params).mergedByValue params L x).take a =
      ((v.attemptEligible params.floor U L).byValue.notes x).take a
    rw [mergedByValue_searchLists hx]
    exact ListTake.take_take_of_min_length_le hmin

/-- A member of the family of all eligible notes by age that is within the limits holds no note
beyond the lists. Under the hypotheses of `WalletView.member_valueListFamily_of_withinLimits`, if
the layout of the member with the count `a` of `v.ageFamily params.floor U L n x` in the change
mode `m` is within the limits, then that member is the member with the count `a` of the family
from the merged list by age. -/
theorem member_ageListFamily_of_withinLimits {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {ctx : RuleContext} {lctx : LayoutContext}
    {limits : Limits} {m : ChangeMode} {n : SpendCounts} {x : Pool} {a : Nat} (hx : U x = true)
    (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx
      (lctx.layout ctx m ((v.ageFamily params.floor U L n x).member a).candidate.counts)) :
    (v.ageListFamily params U L n x hx).member a = (v.ageFamily params.floor U L n x).member a := by
  refine Family.member_eq_of_take_eq (G := v.ageListFamily params U L n x hx)
    (F := v.ageFamily params.floor U L n x) rfl ?_ ?_
  · intro y hy
    have hle := Limits.counts_le_cap hcover (hpos y) h
    rw [Family.counts_member_of_ne _ _ hy] at hle
    apply listEarlier_notes_of_min_le
    rw [hcap, ← (v.attemptEligible params.floor U L).byValue.length_notes y, ← List.length_take]
    exact hle
  · have hle := Limits.counts_le_cap hcover (hpos x) h
    have hc : ((v.ageFamily params.floor U L n x).member a).candidate.counts x =
        min a (v.attemptByAge params.floor U L x).length :=
      Family.counts_member_last _ a
    have hmin : min a (v.attemptByAge params.floor U L x).length ≤ params.cap x := by
      rw [hcap, ← hc]
      exact hle
    show ((v.searchLists params).mergedByAge params L x).take a =
      (v.attemptByAge params.floor U L x).take a
    rw [mergedByAge_searchLists hx]
    exact ListTake.take_take_of_min_length_le hmin

/-- The list-only member by value of a member within the limits. Under the hypotheses of
`WalletView.member_valueListFamily_of_withinLimits`, the list-only member with the count `a` is
the member with the count `a` of the family of all eligible notes by value. -/
theorem valueMember_of_withinLimits {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {ctx : RuleContext} {lctx : LayoutContext}
    {limits : Limits} {m : ChangeMode} {n : SpendCounts} {x : Pool} {a : Nat} (hx : U x = true)
    (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx (lctx.layout ctx m
      (((v.attemptEligible params.floor U L).byValue.family n x).member a).candidate.counts)) :
    (v.searchLists params).valueMember params U L n x a =
      (((v.attemptEligible params.floor U L).byValue.family n x).member a).candidate :=
  congrArg Selection.candidate (member_valueListFamily_of_withinLimits hx hcover hpos hcap h)

/-- The list-only member by age of a member within the limits. Under the hypotheses of
`WalletView.member_ageListFamily_of_withinLimits`, the list-only member with the count `a` is the
member with the count `a` of the family of all eligible notes by age. -/
theorem ageMember_of_withinLimits {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {ctx : RuleContext} {lctx : LayoutContext}
    {limits : Limits} {m : ChangeMode} {n : SpendCounts} {x : Pool} {a : Nat} (hx : U x = true)
    (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx
      (lctx.layout ctx m ((v.ageFamily params.floor U L n x).member a).candidate.counts)) :
    (v.searchLists params).ageMember params U L n x a =
      ((v.ageFamily params.floor U L n x).member a).candidate :=
  congrArg Selection.candidate (member_ageListFamily_of_withinLimits hx hcover hpos hcap h)

end WalletView

end InputSelection
