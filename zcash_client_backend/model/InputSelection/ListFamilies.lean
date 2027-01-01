import InputSelection.ListMembers
import InputSelection.AttemptListNotes
import InputSelection.FamilyLeastCount

/-!
# The families of candidates that the wallet builds from the note lists of a search

This module covers an attempt and its families of candidates. From the note lists of a search, its
parameters and the transparent outputs that every candidate of the attempt spends (module
`ListMembers`), the wallet takes the most valuable notes of the earlier value pools
(`SearchLists.earlierNotes`) and builds the member with a count of the family from the list by value
(`SearchLists.valueMember`) and of the family from the list by age (`SearchLists.ageMember`), their
probes (`SearchLists.valueProbe`, `SearchLists.ageProbe`), and their least sufficient counts by the
binary search (`SearchLists.valueLeastCount`, `SearchLists.ageLeastCount`). The same members as
families of the eligible notes of the attempt are `WalletView.valueListFamily` and
`WalletView.ageListFamily`; their notes of the earlier value pools are `WalletView.listEarlier`. The
family of all eligible notes by value is `MostValuableArrangement.family` for the arrangement
`WalletView.attemptByValue`. The family of all eligible notes by age is `WalletView.ageFamily`: its
list is the order by age of every eligible note of the last value pool.

The module holds these theorems:

* the list-only members, probes and least counts are those of the families built with the view
  (`WalletView.valueListFamily_member_candidate`, `WalletView.valueListFamily_probe`,
  `WalletView.valueListFamily_leastCount`, and the same by age);
* for an earlier count at most the cap, the most valuable notes of an earlier value pool are the
  first notes of its list by value (`WalletView.listEarlier_notes`);
* for every count up to the cap of the last value pool, the family from the list by value has the
  member of the family of all eligible notes by value, when every earlier count is at most the cap
  of its value pool (`WalletView.member_valueListFamily`, `WalletView.valueMember_searchLists`); so
  the two families have the same probe there, and on a range `1 … hi` with `hi` at most that cap,
  the same least sufficient count and the same evaluations (`WalletView.leastCount_valueListFamily`,
  `WalletView.probes_valueListFamily`, `WalletView.valueLeastCount_searchLists`); the same holds for
  the family from the list by age and the family of all eligible notes by age.

In each definition and theorem of this module, `outputs` is the transparent outputs that every
candidate of the attempt spends. In a theorem, it is implicit: the terms of the statement determine
it.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The families from the lists, as families of the eligible notes of the attempt -/

namespace WalletView

/-- The notes of the earlier value pools from the lists, as a selection. The argument `v` is the
view, `params` is the parameters of the search, `U` is the source value pools of the attempt, `L`
is its lock classes, `outputs` is the transparent outputs that every candidate of the attempt
spends, and `n` is the note counts of the earlier value pools. The selection holds the notes
`(v.searchLists params).earlierNotes params U L n`. -/
def listEarlier (v : WalletView) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) :
    Selection (v.attemptEligible params.floor U L outputs) :=
  { notes := (v.searchLists params).earlierNotes params U L n
    distinctPositions := fun y => by
      cases hy : U y with
      | false =>
        rw [SearchLists.earlierNotes_of_not_source hy]
        exact List.nodup_nil
      | true =>
        rw [SearchLists.earlierNotes_of_source hy]
        exact Note.DistinctPositions.sublist (List.take_sublist _ _)
          (distinctPositions_eligibleByValue hy v params L)
    mem_eligible := fun y note h => by
      cases hy : U y with
      | false =>
        rw [SearchLists.earlierNotes_of_not_source hy] at h
        exact absurd h List.not_mem_nil
      | true =>
        rw [SearchLists.earlierNotes_of_source hy] at h
        exact mem_attemptEligible_of_mem_eligibleByValue hy (List.mem_of_mem_take h) }

/-- The notes of `v.listEarlier params U L outputs n` are
`(v.searchLists params).earlierNotes params U L n`. -/
theorem listEarlier_notes_eq (v : WalletView) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts) :
    (v.listEarlier params U L outputs n).notes = (v.searchLists params).earlierNotes params U L n :=
  rfl

/-- The earlier notes from the lists in a value pool `y` are the most valuable notes for `n` in
`y`, when the lesser of `n y` and the number of eligible notes of the attempt in `y` is at most
the cap of `y`. -/
theorem listEarlier_notes_of_min_le {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {outputs : List SpendableOutput} {n : NoteCounts} {y : Pool}
    (h : min (n y) ((v.attemptEligible params.floor U L outputs).notes y).length ≤ params.cap y) :
    (v.listEarlier params U L outputs n).notes y =
      ((v.attemptByValue params.floor U L outputs).mostValuable n).notes y := by
  rw [listEarlier_notes_eq, MostValuableArrangement.mostValuable_notes]
  cases hy : U y with
  | false =>
    rw [SearchLists.earlierNotes_of_not_source hy, attemptByValue_notes,
      attemptOrder_of_not_source hy, List.take_nil]
  | true =>
    rw [SearchLists.earlierNotes_of_source hy, eligibleByValue_searchLists hy]
    exact ListTake.take_take_of_min_length_le
      (by
        show min (n y) ((v.attemptByValue params.floor U L outputs).notes y).length ≤ params.cap y
        rw [(v.attemptByValue params.floor U L outputs).length_notes y]
        exact h)

/-- The most valuable notes of an earlier value pool are the first notes of its list by
value. If `n y` is at most the cap of the value pool `y`, then the earlier notes from the lists in
`y` are the most valuable notes for `n` in `y`. -/
theorem listEarlier_notes {params : SearchParams} {n : NoteCounts} {y : Pool}
    (h : n y ≤ params.cap y) (v : WalletView) (U : PoolSet) (L : AttemptLocks)
    {outputs : List SpendableOutput} :
    (v.listEarlier params U L outputs n).notes y =
      ((v.attemptByValue params.floor U L outputs).mostValuable n).notes y :=
  listEarlier_notes_of_min_le (Nat.le_trans (Nat.min_le_left _ _) h)

/-- In a value pool that is not a source value pool of the attempt, the earlier notes from the
lists are the most valuable notes for `n`: both are empty. -/
theorem listEarlier_notes_of_not_source {U : PoolSet} {y : Pool} (hy : U y = false) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts) :
    (v.listEarlier params U L outputs n).notes y =
      ((v.attemptByValue params.floor U L outputs).mostValuable n).notes y := by
  apply listEarlier_notes_of_min_le
  rw [attemptEligible_notes, attemptNotes_of_not_source hy, List.length_nil, Nat.min_zero]
  exact Nat.zero_le _

/-- The family from the list by value. The argument `v` is the view, `params` is the
parameters of the search, `U` is the source value pools of the attempt, `L` is its lock classes,
`outputs` is the transparent outputs that every candidate of the attempt spends, `n` is the note
counts of the earlier value pools, `x` is the last value pool, and `hx` is a proof that `x` is in
`U`. The family holds `v.listEarlier params U L outputs n` as the notes of the earlier value pools,
and `(v.searchLists params).eligibleByValue params L x` as its list. -/
def valueListFamily (v : WalletView) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (hx : U x = true) :
    Family (v.attemptEligible params.floor U L outputs) :=
  { earlier := v.listEarlier params U L outputs n
    last := x
    order := (v.searchLists params).eligibleByValue params L x
    distinctPositions := distinctPositions_eligibleByValue hx v params L
    mem_eligible := fun _ h => mem_attemptEligible_of_mem_eligibleByValue hx h }

/-- The family from the list by age. The arguments are those of `WalletView.valueListFamily`. The
family holds `v.listEarlier params U L outputs n` as the notes of the earlier value pools, and
`(v.searchLists params).eligibleByAge L x` as its list. -/
def ageListFamily (v : WalletView) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (hx : U x = true) :
    Family (v.attemptEligible params.floor U L outputs) :=
  { earlier := v.listEarlier params U L outputs n
    last := x
    order := (v.searchLists params).eligibleByAge L x
    distinctPositions := distinctPositions_eligibleByAge hx v params L
    mem_eligible := fun _ h => mem_attemptEligible_of_mem_eligibleByAge hx h }

/-- The family of all eligible notes by age. The argument `v` is the view, `floor` is the floor,
`U` is the source value pools of the attempt, `L` is its lock classes, `outputs` is the
transparent outputs that every candidate of the attempt spends, `n` is the note counts of
the earlier value pools, and `x` is the last value pool. The family holds the most valuable notes
for `n` in the arrangement `WalletView.attemptByValue` as the notes of the earlier value pools, and
the order by age of every eligible note of `x` (`WalletView.attemptByAge`) as its list: by
position within each lock class, the eligible notes of the preferred lock class first. -/
def ageFamily (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) :
    Family (v.attemptEligible floor U L outputs) :=
  { earlier := (v.attemptByValue floor U L outputs).mostValuable n
    last := x
    order := v.attemptByAge floor U L x
    distinctPositions := Note.DistinctPositions.perm (v.attemptByAge_perm floor U L x).symm
      ((v.attemptEligible floor U L outputs).distinctPositions x)
    mem_eligible := fun _ h => (v.attemptByAge_perm floor U L x).mem_iff.mp h }

/-- The candidate of the member with the count `a` of the family from the list by value is
the list-only member `(v.searchLists params).valueMember params U L outputs n x a`. -/
theorem valueListFamily_member_candidate {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts)
    (a : Nat) :
    ((v.valueListFamily params U L outputs n x hx).member a).candidate =
      (v.searchLists params).valueMember params U L outputs n x a :=
  rfl

/-- The candidate of the member with the count `a` of the family from the list by age is
the list-only member `(v.searchLists params).ageMember params U L outputs n x a`. -/
theorem ageListFamily_member_candidate {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts)
    (a : Nat) :
    ((v.ageListFamily params U L outputs n x hx).member a).candidate =
      (v.searchLists params).ageMember params U L outputs n x a :=
  rfl

/-- The probe of the family from the list by value is the list-only probe. -/
theorem valueListFamily_probe {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.valueListFamily params U L outputs n x hx).probe lctx rule ctx m =
      (v.searchLists params).valueProbe params U L outputs n x lctx rule ctx m :=
  rfl

/-- The probe of the family from the list by age is the list-only probe. -/
theorem ageListFamily_probe {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.ageListFamily params U L outputs n x hx).probe lctx rule ctx m =
      (v.searchLists params).ageProbe params U L outputs n x lctx rule ctx m :=
  rfl

/-- The least sufficient count of the family from the list by value, over the counts from
1 to the length of the list by value of `x`, is the list-only least count. -/
theorem valueListFamily_leastCount {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.valueListFamily params U L outputs n x hx).leastCount lctx rule ctx m
        ((v.searchLists params).eligibleByValue params L x).length =
      (v.searchLists params).valueLeastCount params U L outputs n x lctx rule ctx m :=
  rfl

/-- The least sufficient count of the family from the list by age, over the counts from 1
to the length of the list by age of `x`, is the list-only least count. -/
theorem ageListFamily_leastCount {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.ageListFamily params U L outputs n x hx).leastCount lctx rule ctx m
        ((v.searchLists params).eligibleByAge L x).length =
      (v.searchLists params).ageLeastCount params U L outputs n x lctx rule ctx m :=
  rfl

/-! ## The families from the lists and the families of all eligible notes -/

/-- The family from the list by value has the members of the family of all eligible notes
by value. Let `x` be in `U`, let `n y` be at most the cap of `y` for every source value pool `y`
other than `x`, and let `a` be at most the cap of `x`. Then the member with the count `a` of
`v.valueListFamily params U L outputs n x hx` is the member with the count `a` of
`(v.attemptByValue params.floor U L outputs).family n x`. -/
theorem member_valueListFamily {params : SearchParams} {U : PoolSet} {n : NoteCounts} {x : Pool}
    {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput} :
    (v.valueListFamily params U L outputs n x hx).member a =
      ((v.attemptByValue params.floor U L outputs).family n x).member a :=
  Family.member_eq_of_order_eq_take (G := v.valueListFamily params U L outputs n x hx)
    (F := (v.attemptByValue params.floor U L outputs).family n x) rfl
    (fun y hy => by
      cases hU : U y with
      | false => exact listEarlier_notes_of_not_source hU v params L n
      | true => exact listEarlier_notes (hn y hy hU) v U L)
    (eligibleByValue_searchLists hx v params L) ha

/-- The family from the list by age has the members of the family of all eligible notes
by age. Under the hypotheses of `WalletView.member_valueListFamily`, the member with the count `a`
of `v.ageListFamily params U L outputs n x hx` is the member with the count `a` of
`v.ageFamily params.floor U L outputs n x`. -/
theorem member_ageListFamily {params : SearchParams} {U : PoolSet} {n : NoteCounts} {x : Pool}
    {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput} :
    (v.ageListFamily params U L outputs n x hx).member a =
      (v.ageFamily params.floor U L outputs n x).member a :=
  Family.member_eq_of_order_eq_take (G := v.ageListFamily params U L outputs n x hx)
    (F := v.ageFamily params.floor U L outputs n x) rfl
    (fun y hy => by
      cases hU : U y with
      | false => exact listEarlier_notes_of_not_source hU v params L n
      | true => exact listEarlier_notes (hn y hy hU) v U L)
    (eligibleByAge_searchLists hx v params L) ha

/-- The list-only member by value is the member of the family of all eligible notes by value,
under the hypotheses of `WalletView.member_valueListFamily`. -/
theorem valueMember_searchLists {params : SearchParams} {U : PoolSet} {n : NoteCounts}
    {x : Pool} {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput} :
    (v.searchLists params).valueMember params U L outputs n x a =
      (((v.attemptByValue params.floor U L outputs).family n x).member a).candidate :=
  congrArg Selection.candidate (member_valueListFamily hx hn ha v L)

/-- The list-only member by age is the member of the family of all eligible notes by age, under
the hypotheses of `WalletView.member_valueListFamily`. -/
theorem ageMember_searchLists {params : SearchParams} {U : PoolSet} {n : NoteCounts}
    {x : Pool} {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput} :
    (v.searchLists params).ageMember params U L outputs n x a =
      ((v.ageFamily params.floor U L outputs n x).member a).candidate :=
  congrArg Selection.candidate (member_ageListFamily hx hn ha v L)

/-- The family from the list by value has the probe of the family of all eligible notes
by value at every count up to the cap of the last value pool, under the hypotheses of
`WalletView.member_valueListFamily`. -/
theorem probe_valueListFamily {params : SearchParams} {U : PoolSet} {n : NoteCounts} {x : Pool}
    {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput}
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.valueListFamily params U L outputs n x hx).probe lctx rule ctx m a =
      ((v.attemptByValue params.floor U L outputs).family n x).probe lctx rule ctx m a :=
  Family.probe_eq_of_member_eq (member_valueListFamily hx hn ha v L) lctx rule ctx m

/-- The family from the list by value has the least sufficient count of the family of all
eligible notes by value, on every range `1 … hi` with `hi` at most the cap of the last value
pool, under the hypotheses of `WalletView.member_valueListFamily` on the earlier counts. -/
theorem leastCount_valueListFamily {params : SearchParams} {U : PoolSet} {n : NoteCounts}
    {x : Pool} {hi : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (hhi : hi ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput}
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.valueListFamily params U L outputs n x hx).leastCount lctx rule ctx m hi =
      ((v.attemptByValue params.floor U L outputs).family n x).leastCount lctx rule ctx m hi :=
  Family.leastCount_eq_of_member_eq
    (fun _ _ hahi => member_valueListFamily hx hn (Nat.le_trans hahi hhi) v L) lctx rule ctx m

/-- The list-only least count by value is the least sufficient count of the family of all
eligible notes by value over the counts from 1 to the lesser of the cap of `x` and the number of
eligible notes of the attempt in `x`, when `x` is in `U` and every earlier count is at most the
cap of its value pool. -/
theorem valueLeastCount_searchLists {params : SearchParams} {U : PoolSet} {n : NoteCounts}
    {x : Pool} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput}
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.searchLists params).valueLeastCount params U L outputs n x lctx rule ctx m =
      ((v.attemptByValue params.floor U L outputs).family n x).leastCount lctx rule ctx m
        (min (params.cap x) ((v.attemptEligible params.floor U L outputs).notes x).length) := by
  rw [← valueListFamily_leastCount hx v params L n lctx rule ctx m,
    length_eligibleByValue_searchLists hx]
  exact leastCount_valueListFamily hx hn (Nat.min_le_left _ _) v L lctx rule ctx m

/-- The family from the list by value has the evaluations of the family of all eligible
notes by value: the binary searches on `1 … hi` evaluate the probe at the same counts, under the
hypotheses of `WalletView.leastCount_valueListFamily`. -/
theorem probes_valueListFamily {params : SearchParams} {U : PoolSet} {n : NoteCounts}
    {x : Pool} {hi : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (hhi : hi ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput}
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    LeastCount.probes ((v.valueListFamily params U L outputs n x hx).probe lctx rule ctx m) 1 hi =
      LeastCount.probes
        (((v.attemptByValue params.floor U L outputs).family n x).probe lctx rule ctx m) 1 hi :=
  Family.probes_eq_of_member_eq
    (fun _ _ hahi => member_valueListFamily hx hn (Nat.le_trans hahi hhi) v L) lctx rule ctx m

/-- The family from the list by age has the probe of the family of all eligible notes by
age at every count up to the cap of the last value pool, under the hypotheses of
`WalletView.member_ageListFamily`. -/
theorem probe_ageListFamily {params : SearchParams} {U : PoolSet} {n : NoteCounts} {x : Pool}
    {a : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (ha : a ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput}
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.ageListFamily params U L outputs n x hx).probe lctx rule ctx m a =
      (v.ageFamily params.floor U L outputs n x).probe lctx rule ctx m a :=
  Family.probe_eq_of_member_eq (member_ageListFamily hx hn ha v L) lctx rule ctx m

/-- The family from the list by age has the least sufficient count of the family of all
eligible notes by age, on every range `1 … hi` with `hi` at most the cap of the last value pool,
under the hypotheses of `WalletView.member_ageListFamily` on the earlier counts. -/
theorem leastCount_ageListFamily {params : SearchParams} {U : PoolSet} {n : NoteCounts}
    {x : Pool} {hi : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (hhi : hi ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput}
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.ageListFamily params U L outputs n x hx).leastCount lctx rule ctx m hi =
      (v.ageFamily params.floor U L outputs n x).leastCount lctx rule ctx m hi :=
  Family.leastCount_eq_of_member_eq
    (fun _ _ hahi => member_ageListFamily hx hn (Nat.le_trans hahi hhi) v L) lctx rule ctx m

/-- The list-only least count by age is the least sufficient count of the family of all eligible
notes by age over the counts from 1 to the lesser of the cap of `x` and the number of eligible
notes of the attempt in `x`, under the hypotheses of `WalletView.valueLeastCount_searchLists`. -/
theorem ageLeastCount_searchLists {params : SearchParams} {U : PoolSet} {n : NoteCounts}
    {x : Pool} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput}
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    (v.searchLists params).ageLeastCount params U L outputs n x lctx rule ctx m =
      (v.ageFamily params.floor U L outputs n x).leastCount lctx rule ctx m
        (min (params.cap x) ((v.attemptEligible params.floor U L outputs).notes x).length) := by
  rw [← ageListFamily_leastCount hx v params L n lctx rule ctx m,
    length_eligibleByAge_searchLists hx]
  exact leastCount_ageListFamily hx hn (Nat.min_le_left _ _) v L lctx rule ctx m

/-- The family from the list by age has the evaluations of the family of all eligible notes
by age: the binary searches on `1 … hi` evaluate the probe at the same counts, under the
hypotheses of `WalletView.leastCount_ageListFamily`. -/
theorem probes_ageListFamily {params : SearchParams} {U : PoolSet} {n : NoteCounts}
    {x : Pool} {hi : Nat} (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y)
    (hhi : hi ≤ params.cap x) (v : WalletView) (L : AttemptLocks) {outputs : List SpendableOutput}
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    LeastCount.probes ((v.ageListFamily params U L outputs n x hx).probe lctx rule ctx m) 1 hi =
      LeastCount.probes ((v.ageFamily params.floor U L outputs n x).probe lctx rule ctx m) 1 hi :=
  Family.probes_eq_of_member_eq
    (fun _ _ hahi => member_ageListFamily hx hn (Nat.le_trans hahi hhi) v L) lctx rule ctx m

end WalletView

end InputSelection
