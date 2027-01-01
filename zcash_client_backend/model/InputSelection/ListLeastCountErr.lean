import InputSelection.SearchStep
import InputSelection.AttemptFacts

/-!
# The least counts of the families from the note lists, with the errors that end a search

This module defines the steps of the binary searches of the wallet for the families from the note
lists of the attempt (`SearchLists.valueStep`, `SearchLists.ageStep`), and their least counts with
the errors that end a search (`SearchLists.valueLeastCountErr`, `SearchLists.ageLeastCountErr`).
Each is the generic search `LeastCount.leastErr` over the step of the wallet
(`Candidate.searchStep`) for the members of the family, over the counts from 1 to the length of the
note list of the attempt. The arguments of the definitions are the note lists, the parameters of the
search, the layout context, the fee rule, the rule context and the change mode; no argument is the
view.

The module holds these theorems:

* for a change mode with a change output, the value `true` of a step is the probe of the family
  (`SearchLists.okTrue_valueStep`, `SearchLists.okTrue_ageStep`), so a search in which no step
  returns an error returns `.ok` of the least count without errors
  (`SearchLists.valueLeastCountErr_eq_ok`, `SearchLists.ageLeastCountErr_eq_ok`);
* for lists that agree with the view and an attempt of the list, the members of the families from
  the lists are the members of the families of the view
  (`SearchContext.valueMember_eq_valueListFamily`, `SearchContext.ageMember_eq_ageListFamily`); the
  note lists of the attempt of the source value pools hold a note
  (`SearchContext.eligibleByValue_ne_nil_of_mem_attempts`,
  `SearchContext.eligibleByAge_ne_nil_of_mem_attempts`); a member with a positive count in each
  source value pool has the source value pools of the attempt
  (`SearchContext.valueMember_sources_of_mem_attempts`,
  `SearchContext.ageMember_sources_of_mem_attempts`); the spend counts and the input totals of a
  member agree (`SearchContext.valueMember_countsAgree_of_mem_attempts`,
  `SearchContext.ageMember_countsAgree_of_mem_attempts`); and, when the lists pass the test of the
  range, the input totals of a member sum to at most `MAX_MONEY`
  (`SearchContext.sumClasses_valueMember_le_of_mem_attempts`,
  `SearchContext.sumClasses_ageMember_le_of_mem_attempts`);
* for lists that agree with the view and pass the test of the range, an attempt of the list, and a
  family with a sufficient member in a change mode that is a lower-bound mode for the members, no
  step of the search for that change mode returns an error
  (`SearchContext.valueStep_isOk_of_mem_attempts`, `SearchContext.ageStep_isOk_of_mem_attempts`);
  the search with errors then returns `.ok` of the least count
  (`SearchContext.valueLeastCountErr_eq_ok_of_mem_attempts`,
  `SearchContext.ageLeastCountErr_eq_ok_of_mem_attempts`), and under the hypotheses of
  `SearchContext.valueLeastCount_cap_of_mem_attempts` its count is sufficient and within the limits
  (`SearchContext.valueLeastCountErr_cap_of_mem_attempts`). Each statement is about one change mode.
  A search for another change mode of the same family can still end with an error.

In each definition of this module, and in each theorem about these definitions alone, `outputs` is
the transparent outputs that every candidate of the attempt spends. In a theorem, it is implicit:
the terms of the statement determine it.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchLists

/-- The step of the binary search for the family from the list by value. The argument
`lists` is the note lists of the search, `params` is its parameters, `U` is the source value pools
of the attempt, `L` is its lock classes, `n` is the note counts of the earlier value pools, `x` is
the last value pool, `lctx` is the layout context, `rule` is the fee rule, `ctx` is the context of
the rules, and `m` is the change mode. For the count `a`, the result is
`(lists.valueMember params U L outputs n x a).searchStep lctx rule ctx m`. -/
def valueStep (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) : Nat → Except SearchError Bool :=
  fun a => (lists.valueMember params U L outputs n x a).searchStep lctx rule ctx m

/-- The step of the binary search for the family from the list by age. The arguments are
those of `SearchLists.valueStep`. For the count `a`, the result is
`(lists.ageMember params U L outputs n x a).searchStep lctx rule ctx m`. -/
def ageStep (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) : Nat → Except SearchError Bool :=
  fun a => (lists.ageMember params U L outputs n x a).searchStep lctx rule ctx m

/-- The binary search for a count of the family from the list by value, with the errors that end a
search. The arguments are those of `SearchLists.valueStep`. The result is the binary search
`LeastCount.leastErr` over the step `lists.valueStep params U L outputs n x lctx rule ctx m`, for a
count from 1 to the length of `lists.eligibleByValue params L x`.

A count `k` that the function returns (`.ok (some k)`) is one at which the step returns `.ok true`.
For a change mode with a change output, the member with that count is sufficient. For a change mode
without one, the member covers the payouts and the mode fee (`Candidate.covers`). The count is the
least such count when the counts with that property are closed upward. That is so for a lower-bound
mode and for a change mode without a change output, for a family of eligible notes. -/
def valueLeastCountErr (lists : SearchLists) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    Except SearchError (Option Nat) :=
  LeastCount.leastErr (lists.valueStep params U L outputs n x lctx rule ctx m) 1
    (lists.eligibleByValue params L x).length

/-- The binary search for a count of the family from the list by age, with the errors that end a
search. The arguments are those of `SearchLists.valueStep`. The result is the binary search
`LeastCount.leastErr` over the step `lists.ageStep params U L outputs n x lctx rule ctx m`, for a
count from 1 to the length of `lists.eligibleByAge L x`.

A count `k` that the function returns (`.ok (some k)`) is one at which the step returns `.ok true`.
For a change mode with a change output, the member with that count is sufficient. For a change mode
without one, the member covers the payouts and the mode fee (`Candidate.covers`). The count is the
least such count when the counts with that property are closed upward. That is so for a lower-bound
mode and for a change mode without a change output, for a family of eligible notes. -/
def ageLeastCountErr (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) : Except SearchError (Option Nat) :=
  LeastCount.leastErr (lists.ageStep params U L outputs n x lctx rule ctx m) 1
    (lists.eligibleByAge L x).length

variable {lists : SearchLists} {params : SearchParams} {U : PoolSet} {L : AttemptLocks}
  {outputs : List SpendableOutput} {n : NoteCounts} {x : Pool} {lctx : LayoutContext}
  {rule : FeeRule} {ctx : RuleContext} {m : ChangeMode}

/-- For a change mode with a change output, the value `true` of the step by value is the probe by
value. -/
theorem okTrue_valueStep (lists : SearchLists) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts) (x : Pool)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) {m : ChangeMode}
    (hchange : m.HasChangeOutput) :
    (fun a => LeastCount.okTrue (lists.valueStep params U L outputs n x lctx rule ctx m a)) =
      lists.valueProbe params U L outputs n x lctx rule ctx m :=
  funext fun a => Candidate.okTrue_searchStep
    (lists.valueMember params U L outputs n x a) lctx rule ctx hchange

/-- For a change mode with a change output, the value `true` of the step by age is the probe by
age. -/
theorem okTrue_ageStep (lists : SearchLists) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts) (x : Pool)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) {m : ChangeMode}
    (hchange : m.HasChangeOutput) :
    (fun a => LeastCount.okTrue (lists.ageStep params U L outputs n x lctx rule ctx m a)) =
      lists.ageProbe params U L outputs n x lctx rule ctx m :=
  funext fun a => Candidate.okTrue_searchStep
    (lists.ageMember params U L outputs n x a) lctx rule ctx hchange

/-- No error, for a change mode with a change output. If the step by value returns no error at every
count of the range, then the least count by value with errors is `.ok` of the least count by value
without errors. -/
theorem valueLeastCountErr_eq_ok (hchange : m.HasChangeOutput)
    (h : ∀ k, 1 ≤ k → k ≤ (lists.eligibleByValue params L x).length →
      (lists.valueStep params U L outputs n x lctx rule ctx m k).isOk = true) :
    lists.valueLeastCountErr params U L outputs n x lctx rule ctx m =
      .ok (lists.valueLeastCount params U L outputs n x lctx rule ctx m) := by
  unfold valueLeastCountErr valueLeastCount
  rw [LeastCount.leastErr_eq_ok_of_forall_isOk h, okTrue_valueStep _ _ _ _ _ _ _ _ _ hchange]

/-- No error, for a change mode with a change output. If the step by age returns no error at every
count of the range, then the least count by age with errors is `.ok` of the least count by age
without errors. -/
theorem ageLeastCountErr_eq_ok (hchange : m.HasChangeOutput)
    (h : ∀ k, 1 ≤ k → k ≤ (lists.eligibleByAge L x).length →
      (lists.ageStep params U L outputs n x lctx rule ctx m k).isOk = true) :
    lists.ageLeastCountErr params U L outputs n x lctx rule ctx m =
      .ok (lists.ageLeastCount params U L outputs n x lctx rule ctx m) := by
  unfold ageLeastCountErr ageLeastCount
  rw [LeastCount.leastErr_eq_ok_of_forall_isOk h, okTrue_ageStep _ _ _ _ _ _ _ _ _ hchange]

end SearchLists

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt}
  {n : NoteCounts} {x : Pool} {m : ChangeMode} {b : Nat}

/-! ### The members from the lists of an attempt -/

/-- The members by value from lists that agree with the view are the members of the family of the
view. Let the lists agree with the view, let `a` be an attempt of the list, and let `x` be one of
its source value pools. Then the member by value with the count `c` is the candidate of the member
with the count `c` of `v.valueListFamily sc.params a.sources a.locks a.outputs n x hx`. -/
theorem valueMember_eq_valueListFamily (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) (c : Nat) :
    lists.valueMember sc.params a.sources a.locks a.outputs n x c =
      ((v.valueListFamily sc.params a.sources a.locks a.outputs n x hx).member c).candidate := by
  rw [SearchLists.valueMember_congr hagree.notes (sc.queried_of_mem_attempts ha)
    (sc.queried_of_mem_attempts ha x hx)
    (sc.locks_mem_of_mem_attempts ha) sc.params n]
  rfl

/-- The members by age from lists that agree with the view are the members of the family of the
view, under the hypotheses of `SearchContext.valueMember_eq_valueListFamily`. -/
theorem ageMember_eq_ageListFamily (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) (c : Nat) :
    lists.ageMember sc.params a.sources a.locks a.outputs n x c =
      ((v.ageListFamily sc.params a.sources a.locks a.outputs n x hx).member c).candidate := by
  rw [SearchLists.ageMember_congr hagree.notes (sc.queried_of_mem_attempts ha)
    (sc.queried_of_mem_attempts ha x hx)
    (sc.locks_mem_of_mem_attempts ha) sc.params n]
  rfl

/-- For lists that agree with the view, the list by value of each source value pool `y` of an
attempt of the list holds a note. -/
theorem eligibleByValue_ne_nil_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) {y : Pool} (hy : a.sources y = true) :
    lists.eligibleByValue sc.params a.locks y ≠ [] := by
  rw [WalletView.eligibleByValue_of_agreeOn hagree (sc.queried_of_mem_attempts ha)
    (sc.locks_mem_of_mem_attempts ha) hy]
  apply List.length_pos_iff.mp
  rw [List.length_take, MostValuableArrangement.length_notes]
  have hne : 0 < ((v.attemptEligible sc.params.floor a.sources a.locks).notes y).length :=
    List.length_pos_iff.mpr (sc.attemptNotes_ne_nil_of_mem_attempts hagree ha hy)
  obtain ⟨_, _, hcap⟩ := (sc.queried_eq_true_iff y).mp (sc.queried_of_mem_attempts ha y hy)
  have hcap' : 1 ≤ sc.params.cap y := hcap
  omega

/-- For lists that agree with the view, the list by age of each source value pool `y` of an
attempt of the list holds a note. -/
theorem eligibleByAge_ne_nil_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) {y : Pool} (hy : a.sources y = true) :
    lists.eligibleByAge a.locks y ≠ [] := by
  rw [WalletView.eligibleByAge_of_agreeOn hagree (sc.queried_of_mem_attempts ha)
    (sc.locks_mem_of_mem_attempts ha) hy]
  apply List.length_pos_iff.mp
  rw [List.length_take,
    (v.attemptByAge_perm sc.params.floor a.sources a.locks y).length_eq]
  have hne : 0 < ((v.attemptEligible sc.params.floor a.sources a.locks).notes y).length :=
    List.length_pos_iff.mpr (sc.attemptNotes_ne_nil_of_mem_attempts hagree ha hy)
  obtain ⟨_, _, hcap⟩ := (sc.queried_eq_true_iff y).mp (sc.queried_of_mem_attempts ha y hy)
  have hcap' : 1 ≤ sc.params.cap y := hcap
  omega

/-- The source value pools of a member by value. Let the lists agree with the view, let `a` be an
attempt of the list, let `x` be one of its source value pools, let `1 ≤ n y` for every other source
value pool `y`, and let `1 ≤ c`. Then the member by value with the count `c` has the source value
pools of `a`. -/
theorem valueMember_sources_of_mem_attempts {c : Nat} (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true)
    (hn : ∀ y, y ≠ x → a.sources y = true → 1 ≤ n y) (hc : 1 ≤ c) :
    (lists.valueMember sc.params a.sources a.locks a.outputs n x c).sources = a.sources :=
  SearchLists.valueMember_sources_eq hx hn hc
    fun _ hy => eligibleByValue_ne_nil_of_mem_attempts hagree ha hy

/-- The source value pools of a member by age, under the hypotheses of
`SearchContext.valueMember_sources_of_mem_attempts`: the member by age with the count `c` has the
source value pools of `a`. -/
theorem ageMember_sources_of_mem_attempts {c : Nat} (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true)
    (hn : ∀ y, y ≠ x → a.sources y = true → 1 ≤ n y) (hc : 1 ≤ c) :
    (lists.ageMember sc.params a.sources a.locks a.outputs n x c).sources = a.sources :=
  SearchLists.ageMember_sources_eq hx hn hc
    (fun _ hy => eligibleByValue_ne_nil_of_mem_attempts hagree ha hy)
    (eligibleByAge_ne_nil_of_mem_attempts hagree ha hx)

/-- The spend counts and the input totals of a member by value agree, for lists that agree with the
view, an attempt `a` of the list, and a source value pool `x` of `a`. -/
theorem valueMember_countsAgree_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) (c : Nat) :
    (lists.valueMember sc.params a.sources a.locks a.outputs n x c).CountsAgree := by
  rw [valueMember_eq_valueListFamily hagree ha hx]
  exact Family.countsAgree_member _ c

/-- The spend counts and the input totals of a member by age agree, under the hypotheses of
`SearchContext.valueMember_countsAgree_of_mem_attempts`. -/
theorem ageMember_countsAgree_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) (c : Nat) :
    (lists.ageMember sc.params a.sources a.locks a.outputs n x c).CountsAgree := by
  rw [ageMember_eq_ageListFamily hagree ha hx]
  exact Family.countsAgree_member _ c

/-- The input totals of a member by value sum to at most `MAX_MONEY`, for lists that agree with the
view and pass the test of the range, an attempt `a` of the list, and a source value pool `x` of
`a`. -/
theorem sumClasses_valueMember_le_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true) (c : Nat) :
    sumClasses
      (lists.valueMember sc.params a.sources a.locks a.outputs n x c).totals ≤ MAX_MONEY := by
  rw [valueMember_eq_valueListFamily hagree ha hx]
  exact Family.sumClasses_totals_member_le_maxMoney _
    (sc.totalValue_le_of_mem_attempts hagree hpass ha) c

/-- The input totals of a member by age sum to at most `MAX_MONEY`, under the hypotheses of
`SearchContext.sumClasses_valueMember_le_of_mem_attempts`. -/
theorem sumClasses_ageMember_le_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true) (c : Nat) :
    sumClasses
      (lists.ageMember sc.params a.sources a.locks a.outputs n x c).totals ≤ MAX_MONEY := by
  rw [ageMember_eq_ageListFamily hagree ha hx]
  exact Family.sumClasses_totals_member_le_maxMoney _
    (sc.totalValue_le_of_mem_attempts hagree hpass ha) c

/-! ### No error along a family with a sufficient member -/

/-- No step of a family with a sufficient member returns an error, by value. The statement is about
one change mode `m`. A search for another change mode of the same family can still end with an
error.

Hypotheses: the lists `lists` agree with the view and pass the test of the range; `a` is an attempt
of the list, and `x` is one of its source value pools; in the rule context of `a`, the member by
value with a count `b` with `1 ≤ b` is sufficient in `m`, and `m` is a lower-bound mode for the
member by value with the count `b`.

Conclusion: for every count `k`, the step by value for `m` returns no error. -/
theorem valueStep_isOk_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true)
    (hb : 1 ≤ b)
    (hlb : LowerBoundMode (sc.attemptContext a)
      (lists.valueMember sc.params a.sources a.locks a.outputs n x b) m)
    (hsuff : Sufficient (sc.attemptContext a)
      (lists.valueMember sc.params a.sources a.locks a.outputs n x b) m) (k : Nat) :
    (lists.valueStep sc.params a.sources a.locks a.outputs n x sc.layout sc.feeRule
      (sc.attemptContext a) m
      k).isOk = true := by
  have hmem := valueMember_eq_valueListFamily (n := n) hagree ha hx
  let F := v.valueListFamily sc.params a.sources a.locks a.outputs n x hx
  have hrange := sc.totalValue_le_of_mem_attempts hagree hpass ha
  rw [hmem] at hlb hsuff
  have hlb1 := (F.lowerBoundMode_member_iff (Nat.le_refl 1) hb (sc.attemptContext a) m).mpr hlb
  have hsome := Family.modeFeeUnder?_isSome_member (F := F) (sc.ruleContext_hasModeFee a.kind)
    hrange hlb1 hb hsuff k
  rw [LayoutContext.modeFeeUnder?_isSome_iff] at hsome
  unfold SearchLists.valueStep
  rw [hmem]
  exact Candidate.searchStep_isOk_of_le (Family.sumClasses_totals_member_le_maxMoney F hrange k)
    hsome

/-- No step of a family with a sufficient member returns an error, by age. The statement is about
one change mode `m`. A search for another change mode of the same family can still end with an
error. The hypotheses are those of `SearchContext.valueStep_isOk_of_mem_attempts`, for the members
by age. -/
theorem ageStep_isOk_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true)
    (hb : 1 ≤ b)
    (hlb : LowerBoundMode (sc.attemptContext a)
      (lists.ageMember sc.params a.sources a.locks a.outputs n x b) m)
    (hsuff : Sufficient (sc.attemptContext a)
      (lists.ageMember sc.params a.sources a.locks a.outputs n x b) m) (k : Nat) :
    (lists.ageStep sc.params a.sources a.locks a.outputs n x sc.layout sc.feeRule
      (sc.attemptContext a) m
      k).isOk = true := by
  have hmem := ageMember_eq_ageListFamily (n := n) hagree ha hx
  let F := v.ageListFamily sc.params a.sources a.locks a.outputs n x hx
  have hrange := sc.totalValue_le_of_mem_attempts hagree hpass ha
  rw [hmem] at hlb hsuff
  have hlb1 := (F.lowerBoundMode_member_iff (Nat.le_refl 1) hb (sc.attemptContext a) m).mpr hlb
  have hsome := Family.modeFeeUnder?_isSome_member (F := F) (sc.ruleContext_hasModeFee a.kind)
    hrange hlb1 hb hsuff k
  rw [LayoutContext.modeFeeUnder?_isSome_iff] at hsome
  unfold SearchLists.ageStep
  rw [hmem]
  exact Candidate.searchStep_isOk_of_le (Family.sumClasses_totals_member_le_maxMoney F hrange k)
    hsome

/-- The least count by value with errors of a family with a sufficient member. Under the hypotheses
of `SearchContext.valueStep_isOk_of_mem_attempts`, the search with errors for `m` returns `.ok` of
the least count by value without errors. The statement is about one change mode `m`. -/
theorem valueLeastCountErr_eq_ok_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true)
    (hb : 1 ≤ b)
    (hlb : LowerBoundMode (sc.attemptContext a)
      (lists.valueMember sc.params a.sources a.locks a.outputs n x b) m)
    (hsuff : Sufficient (sc.attemptContext a)
      (lists.valueMember sc.params a.sources a.locks a.outputs n x b) m) :
    lists.valueLeastCountErr sc.params a.sources a.locks a.outputs n x sc.layout sc.feeRule
        (sc.attemptContext a) m =
      .ok (lists.valueLeastCount sc.params a.sources a.locks a.outputs n x sc.layout sc.feeRule
        (sc.attemptContext a) m) :=
  SearchLists.valueLeastCountErr_eq_ok hlb.1 fun k _ _ =>
    valueStep_isOk_of_mem_attempts hagree hpass ha hx hb hlb hsuff k

/-- The least count by age with errors of a family with a sufficient member. Under the hypotheses
of `SearchContext.ageStep_isOk_of_mem_attempts`, the search with errors for `m` returns `.ok` of the
least count by age without errors. The statement is about one change mode `m`. -/
theorem ageLeastCountErr_eq_ok_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true)
    (hb : 1 ≤ b)
    (hlb : LowerBoundMode (sc.attemptContext a)
      (lists.ageMember sc.params a.sources a.locks a.outputs n x b) m)
    (hsuff : Sufficient (sc.attemptContext a)
      (lists.ageMember sc.params a.sources a.locks a.outputs n x b) m) :
    lists.ageLeastCountErr sc.params a.sources a.locks a.outputs n x sc.layout sc.feeRule
        (sc.attemptContext a) m =
      .ok (lists.ageLeastCount sc.params a.sources a.locks a.outputs n x sc.layout sc.feeRule
        (sc.attemptContext a) m) :=
  SearchLists.ageLeastCountErr_eq_ok hlb.1 fun k _ _ =>
    ageStep_isOk_of_mem_attempts hagree hpass ha hx hb hlb hsuff k

/-- The least count by value with errors is within the limits. The statement is about one change
mode `m`. A search for another change mode of the same family can still end with an error.

Hypotheses: those of `SearchContext.valueLeastCount_cap_of_mem_attempts`. The lists `lists` agree
with the view and pass the test of the range; `a` is an attempt of the list; the size estimate of
the layout context of the fixed context satisfies `LayoutContext.ValidEstimate`; and the selection
`s` of the eligible notes of `a`, with the note counts `Fun.update n x b` and `1 ≤ b`, is
sufficient and within the limits in `m`, a lower-bound mode for its candidate, in the rule context
of `a`.

Conclusion: the search with errors by value for `m` returns `.ok (some c)` with `c ≤ b`. The member
by value with the count `c` is sufficient in `m`, and its layout in `m` is within the limits. -/
theorem valueLeastCountErr_cap_of_mem_attempts
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)}
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (ha : a ∈ sc.attempts lists) (hvalid : sc.layout.ValidEstimate)
    (hcounts : NoteCounts.ofNotes s.notes = Fun.update n x b) (hb : 1 ≤ b)
    (hlb : LowerBoundMode (sc.attemptContext a) s.candidate m)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts)) :
    ∃ c, lists.valueLeastCountErr sc.params a.sources a.locks a.outputs n x sc.layout sc.feeRule
        (sc.attemptContext a) m = .ok (some c) ∧ c ≤ b ∧
      Sufficient (sc.attemptContext a)
        (lists.valueMember sc.params a.sources a.locks a.outputs n x c) m ∧
      sc.limits.WithinLimits sc.layout (sc.layout.layout (sc.attemptContext a) m
        (lists.valueMember sc.params a.sources a.locks a.outputs n x c).counts) := by
  obtain ⟨c, hc, hcb, hsuffc, hwithinc⟩ :=
    valueLeastCount_cap_of_mem_attempts hagree hpass ha hvalid hcounts hb hlb hsuff hwithin
  obtain ⟨hc1, _, _⟩ := LeastCount.least_sound hc
  have hx : a.sources x = true := WalletView.source_of_counts_eq_update hcounts hb
  have hlbc : LowerBoundMode (sc.attemptContext a)
      (lists.valueMember sc.params a.sources a.locks a.outputs n x c) m := by
    refine hlb.of_counts_le (Candidate.ofNotes_counts_le (fun y => ?_) _)
    have hle := SearchLists.valueMember_counts_le lists sc.params a.sources
      a.locks a.outputs n x c y
    show (lists.valueMember sc.params a.sources a.locks a.outputs n x c).counts (.notes y) ≤
      NoteCounts.ofNotes s.notes y
    rw [hcounts]
    by_cases hy : y = x
    · rw [hy, Fun.update_self] at hle ⊢
      omega
    · rw [Fun.update_of_ne hy] at hle ⊢
      exact hle
  rw [valueLeastCountErr_eq_ok_of_mem_attempts hagree hpass ha hx hc1 hlbc hsuffc, hc]
  exact ⟨c, rfl, hcb, hsuffc, hwithinc⟩

end SearchContext

end InputSelection
