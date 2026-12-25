import InputSelection.RangeTest
import InputSelection.ListFamilyFacts

/-!
# The theorems of the note lists for lists that agree with the view where the wallet made queries

The wallet holds the results of the queries of a search: the lists of the value pools and of the
transparent input classes for which it makes queries, for the lock classes of the attempts of its
policy. A value of `SearchLists` holds a list for every value pool and all lock classes of attempts,
and its other entries can hold anything. This module restates the main theorems of the note lists of
a search for every value `lists` that agrees with `v.searchLists params` on the value pools of
`params.queried` and the lock classes of `params.policy.attemptLocks` (`SearchLists.AgreesWith`,
with an instance of `SearchLists.AgreeOn` for the note lists). The output lists of `lists`, and the
totals and the numbers of its eligible outputs, are those of `v.searchLists params` for the source
classes. The proposition `SearchLists.AgreesFor` is the same agreement for any list of sets of lock
classes. The lists of the view agree with the view (`WalletView.searchLists_agreesFor`,
`WalletView.searchLists_agreesWith`). Each theorem after them follows from the theorem for
`v.searchLists params` and from the congruence theorems of the function that it covers.

The common hypotheses of an attempt are that every source value pool in `U` has queries
(`∀ y, U y = true → params.queried y = true`), and that `L` is the lock classes of an attempt of
the policy (`L ∈ params.policy.attemptLocks`).

In each definition and theorem of this module, `outputs` is the transparent outputs that every
candidate of the attempt spends. In a theorem, it is implicit: the terms of the statement determine
it.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The lists `lists` agree with the lists of the view `v` for the parameters `params` and some sets
of lock classes. The argument `lists` is the note lists and the output lists, `v` is the view,
`params` is the parameters of the search, and `locks` is the list of the sets of lock classes. The
structure holds the agreement of the note lists (`notes`), of the output lists (`outputs`), and of
the total values and the numbers of the eligible outputs (`totals`, `counts`). The proposition says
nothing of the entries of `lists` for other lock classes. The total values and the numbers do not
depend on `locks`: they cover all lock classes of the policy of `params`. -/
structure SearchLists.AgreesFor (lists : SearchLists) (v : WalletView) (params : SearchParams)
    (locks : List AttemptLocks) : Prop where
  /-- The note lists agree on the value pools with queries and the lock classes of `locks`. -/
  notes : lists.AgreeOn params.queried locks (v.searchLists params)
  /-- The output lists are equal for the source classes and the lock classes of `locks`. -/
  outputs : ∀ L ∈ locks, ∀ t, params.sourceClasses t = true →
    lists.outputs L t = (v.searchLists params).outputs L t
  /-- The total values of the eligible outputs are equal for the source classes. -/
  totals : ∀ t, params.sourceClasses t = true →
    lists.outputTotal? t = (v.searchLists params).outputTotal? t
  /-- The numbers of the eligible outputs are equal for the source classes. -/
  counts : ∀ t, params.sourceClasses t = true →
    lists.outputCount t = (v.searchLists params).outputCount t

/-- The lists `lists` agree with the lists of the view `v` for the parameters `params` where the
wallet made queries for a search. The argument `lists` is the note lists and the output lists, `v`
is the view, and `params` is the parameters of the search. The proposition is
`SearchLists.AgreesFor` for the lock classes of the attempts of the policy,
`params.policy.attemptLocks`. -/
abbrev SearchLists.AgreesWith (lists : SearchLists) (v : WalletView) (params : SearchParams) :
    Prop :=
  lists.AgreesFor v params params.policy.attemptLocks

/-- The lists of a view agree with the view for every list of sets of lock classes. -/
theorem WalletView.searchLists_agreesFor (v : WalletView) (params : SearchParams)
    (locks : List AttemptLocks) : (v.searchLists params).AgreesFor v params locks where
  notes := fun _ _ _ _ => ⟨rfl, rfl⟩
  outputs := fun _ _ _ _ => rfl
  totals := fun _ _ => rfl
  counts := fun _ _ => rfl

/-- The lists of a view agree with the view for the lock classes of the attempts of the policy. -/
theorem WalletView.searchLists_agreesWith (v : WalletView) (params : SearchParams) :
    (v.searchLists params).AgreesWith v params :=
  v.searchLists_agreesFor params _

namespace WalletView

variable {v : WalletView} {params : SearchParams} {lists : SearchLists}

/-- The list by value, for lists that agree with the view. In a source value pool `x` of an
attempt of the policy whose source value pools have queries, the list by value of `lists` is
the first `params.cap x` notes of the arrangement `v.attemptByValue` of the eligible notes of the
attempt in `x`: by value, among notes of equal value the notes of the preferred lock class first,
and within one lock class by position. -/
theorem eligibleByValue_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) :
    lists.eligibleByValue params L x =
      ((v.attemptByValue params.floor U L).notes x).take (params.cap x) := by
  rw [SearchLists.eligibleByValue_congr hagree.notes (hU x hx) hL,
    eligibleByValue_searchLists hx]

/-- The list by age, for lists that agree with the view, under the hypotheses of
`WalletView.eligibleByValue_of_agreeOn`: the first `params.cap x` notes of the order by age of the
eligible notes of the attempt in `x`. -/
theorem eligibleByAge_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) :
    lists.eligibleByAge L x = (v.attemptByAge params.floor U L x).take (params.cap x) := by
  rw [SearchLists.eligibleByAge_congr hagree.notes (hU x hx) hL,
    eligibleByAge_searchLists hx]

/-- The count from lists that agree with the view, under the hypotheses of
`WalletView.eligibleByValue_of_agreeOn`: the number of eligible notes of the attempt in `x`. -/
theorem eligibleCount_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) :
    lists.eligibleCount L x = ((v.attemptEligible params.floor U L).notes x).length := by
  rw [SearchLists.eligibleCount_congr hagree.notes (hU x hx) hL,
    eligibleCount_searchLists hx]

/-- A checked total from lists that agree with the view, under the hypotheses of
`WalletView.eligibleByValue_of_agreeOn`: a present total is the total value of the eligible notes of
the attempt in `x`. -/
theorem eq_of_eligibleTotal?_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool} {t : Nat}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (h : lists.eligibleTotal? L x = some t) :
    t = Note.valueSum ((v.attemptEligible params.floor U L).notes x) := by
  rw [SearchLists.eligibleTotal?_congr hagree.notes (hU x hx) hL]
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
  rw [SearchLists.passesRange_congr hagree.notes]
  exact passesRange_iff v params

/-- The all-notes candidate from lists that agree with the view. When the test of the range of
`lists` for the notes passes, `lists.allNotesCandidate? U L outputs` returns the all-notes candidate
of every attempt of the policy whose source value pools have queries, for every list `outputs` of
transparent outputs that every candidate of the attempt spends. -/
theorem allNotesCandidate?_of_agreeOn {U : PoolSet} {L : AttemptLocks}
    {outputs : List SpendableOutput}
    (hagree : lists.AgreesWith v params)
    (hpass : lists.passesRange params = true) (hU : ∀ y, U y = true → params.queried y = true)
    (hL : L ∈ params.policy.attemptLocks) :
    lists.allNotesCandidate? U L outputs =
      some (v.attemptEligible params.floor U L outputs).allNotes.candidate := by
  obtain ⟨c, hc⟩ := Option.isSome_iff_exists.mp
    (SearchLists.allNotesCandidate?_isSome_of_passesRange (outputs := outputs) hpass hU hL)
  rw [hc]
  rw [SearchLists.allNotesCandidate?_congr hagree.notes hU hL] at hc
  rw [allNotesCandidate?_searchLists_eq_some hc]

/-- The list by value of lists that agree with the view holds every eligible note when the
count from the lists is at most the cap. Under the hypotheses of
`WalletView.eligibleByValue_of_agreeOn`, if `lists.eligibleCount L x ≤ params.cap x`, then the list
by value of `x` in `lists` is a permutation of the eligible notes of the attempt in `x`. -/
theorem eligibleByValue_perm_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (h : lists.eligibleCount L x ≤ params.cap x) :
    (lists.eligibleByValue params L x).Perm ((v.attemptEligible params.floor U L).notes x) := by
  rw [SearchLists.eligibleCount_congr hagree.notes (hU x hx) hL] at h
  rw [SearchLists.eligibleByValue_congr hagree.notes (hU x hx) hL]
  exact eligibleByValue_perm_of_eligibleCount_le hx h

/-- The list by age of lists that agree with the view holds every eligible note when the
count from the lists is at most the cap, under the hypotheses of
`WalletView.eligibleByValue_perm_of_agreeOn`. -/
theorem eligibleByAge_perm_of_agreeOn {U : PoolSet} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (h : lists.eligibleCount L x ≤ params.cap x) :
    (lists.eligibleByAge L x).Perm ((v.attemptEligible params.floor U L).notes x) := by
  rw [SearchLists.eligibleCount_congr hagree.notes (hU x hx) hL] at h
  rw [SearchLists.eligibleByAge_congr hagree.notes (hU x hx) hL]
  exact eligibleByAge_perm_of_eligibleCount_le hx h

/-- The least count by value of lists that agree with the view is the least sufficient count of
the family of all eligible notes by value, over the counts from 1 to the lesser of the cap of `x`
and the number of eligible notes of the attempt in `x`. The hypotheses are those of
`WalletView.eligibleByValue_of_agreeOn`, and every earlier count at most the cap of its value
pool. -/
theorem valueLeastCount_of_agreeOn {U : PoolSet} {L : AttemptLocks} {outputs : List SpendableOutput}
    {n : NoteCounts} {x : Pool} (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lists.valueLeastCount params U L outputs n x lctx rule ctx m =
      ((v.attemptByValue params.floor U L outputs).family n x).leastCount lctx rule ctx m
        (min (params.cap x) ((v.attemptEligible params.floor U L outputs).notes x).length) := by
  rw [SearchLists.valueLeastCount_congr hagree.notes hU (hU x hx)
    hL]
  exact valueLeastCount_searchLists hx hn v L lctx rule ctx m

/-- The least count by age of lists that agree with the view is the least sufficient count of the
family of all eligible notes by age, over the counts from 1 to the lesser of the cap of `x` and
the number of eligible notes of the attempt in `x`, under the hypotheses of
`WalletView.valueLeastCount_of_agreeOn`. -/
theorem ageLeastCount_of_agreeOn {U : PoolSet} {L : AttemptLocks} {outputs : List SpendableOutput}
    {n : NoteCounts} {x : Pool} (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → n y ≤ params.cap y) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lists.ageLeastCount params U L outputs n x lctx rule ctx m =
      (v.ageFamily params.floor U L outputs n x).leastCount lctx rule ctx m
        (min (params.cap x) ((v.attemptEligible params.floor U L outputs).notes x).length) := by
  rw [SearchLists.ageLeastCount_congr hagree.notes hU (hU x hx)
    hL]
  exact ageLeastCount_searchLists hx hn v L lctx rule ctx m

/-- The least count that the wallet computes from lists that agree with the view is within the
limits.

Hypotheses: those of `WalletView.valueLeastCount_searchLists_cap`; the lists `lists` agree with
`v.searchLists params` on the value pools with queries and the lock classes of the attempts of the
policy; every
source value pool in `U` has queries; and `L` is the lock classes of an attempt of the policy.

Conclusion: `lists.valueLeastCount`, the binary search over the counts from 1 to the length of the
list by value of `x` in `lists`, returns a count `a` with `a ≤ b`. The list-only member of
`lists` with the count `a` is sufficient in `m`, and its layout in `m` is within the limits. -/
theorem valueLeastCount_cap_of_agreeOn {U : PoolSet} {L : AttemptLocks}
    {outputs : List SpendableOutput} {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {limits : Limits} {m : ChangeMode} {s : Selection (v.attemptEligible params.floor U L outputs)}
    {n : NoteCounts} {x : Pool} {b : Nat} (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hfloor : params.floor = rule.floor) (hcap : params.cap = limits.cap lctx ctx.closures)
    (hfee : ctx.HasModeFee lctx rule)
    (hrange : (v.attemptEligible params.floor U L outputs).totalValue ≤ MAX_MONEY)
    (hvalid : lctx.ValidEstimate) (hcounts : NoteCounts.ofNotes s.notes = Fun.update n x b)
    (hb : 1 ≤ b) (hlb : LowerBoundMode ctx s.candidate m) (hsuff : Sufficient ctx s.candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts)) :
    ∃ a, lists.valueLeastCount params U L outputs n x lctx rule ctx m = some a ∧ a ≤ b ∧
      Sufficient ctx (lists.valueMember params U L outputs n x a) m ∧
      limits.WithinLimits lctx
        (lctx.layout ctx m (lists.valueMember params U L outputs n x a).counts) := by
  have hx : U x = true := source_of_counts_eq_update hcounts hb
  rw [SearchLists.valueLeastCount_congr hagree.notes hU (hU x hx) hL,
    SearchLists.valueMember_congr hagree.notes hU (hU x hx) hL]
  exact valueLeastCount_searchLists_cap hfloor hcap hfee hrange hvalid hcounts hb hlb hsuff hwithin

/-- A member within the limits of the family of all eligible notes by value is the list-only
member of lists that agree with the view. Under the hypotheses of
`WalletView.valueMember_of_withinLimits`, with `lists` that agree with the view, every source
value pool in `U` with queries, and `L` the lock classes of an attempt of the policy, the
list-only member of `lists` with the count `a` is the member with the count `a` of the family of
all eligible notes by value. -/
theorem valueMember_of_agreeOn_of_withinLimits {U : PoolSet} {L : AttemptLocks}
    {outputs : List SpendableOutput} {ctx : RuleContext} {lctx : LayoutContext} {limits : Limits}
    {m : ChangeMode} {n : NoteCounts} {x : Pool} {a : Nat} (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx (lctx.layout ctx m
      (((v.attemptByValue params.floor U L outputs).family n x).member a).candidate.counts)) :
    lists.valueMember params U L outputs n x a =
      (((v.attemptByValue params.floor U L outputs).family n x).member a).candidate := by
  rw [SearchLists.valueMember_congr hagree.notes hU (hU x hx) hL]
  exact valueMember_of_withinLimits hx hcover hpos hcap h

/-- A member within the limits of the family of all eligible notes by age is the list-only member
of lists that agree with the view, under the hypotheses of
`WalletView.valueMember_of_agreeOn_of_withinLimits` with the family `v.ageFamily`. -/
theorem ageMember_of_agreeOn_of_withinLimits {U : PoolSet} {L : AttemptLocks}
    {outputs : List SpendableOutput} {ctx : RuleContext} {lctx : LayoutContext} {limits : Limits}
    {m : ChangeMode} {n : NoteCounts} {x : Pool} {a : Nat} (hagree : lists.AgreesWith v params)
    (hU : ∀ y, U y = true → params.queried y = true) (hL : L ∈ params.policy.attemptLocks)
    (hx : U x = true) (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx
      (lctx.layout ctx m ((v.ageFamily params.floor U L outputs n x).member a).candidate.counts)) :
    lists.ageMember params U L outputs n x a =
      ((v.ageFamily params.floor U L outputs n x).member a).candidate := by
  rw [SearchLists.ageMember_congr hagree.notes hU (hU x hx) hL]
  exact ageMember_of_withinLimits hx hcover hpos hcap h

end WalletView

end InputSelection
