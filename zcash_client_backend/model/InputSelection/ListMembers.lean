import InputSelection.AttemptLists
import InputSelection.ModeFeeBalance
import InputSelection.LeastCount

/-!
# The members, probes and least counts that the wallet computes from the note lists of a search

This module covers an attempt and its families of candidates, from the note lists of a search and
its parameters alone. The wallet takes the most valuable notes of the earlier value pools from
their merged lists by value (`SearchLists.earlierNotes`), and builds the member with a count of
the family from the merged list by value (`SearchLists.valueMember`) and of the family from the
merged list by age (`SearchLists.ageMember`) as candidates. Their probes are the probes of these
candidates (`SearchLists.valueProbe`, `SearchLists.ageProbe`), and their least sufficient counts are
the binary searches with these probes over the counts from 1 to the length of the merged list
(`SearchLists.valueLeastCount`, `SearchLists.ageLeastCount`). The definitions of these functions do
not use the view.

The module holds the theorems that these functions depend only on the lists of the source value
pools, of the last value pool and of the lock classes of the attempt
(`SearchLists.earlierNotes_congr`, `SearchLists.valueMember_congr`, `SearchLists.ageMember_congr`,
`SearchLists.valueProbe_congr`, `SearchLists.ageProbe_congr`, `SearchLists.valueLeastCount_congr`,
`SearchLists.ageLeastCount_congr`). The theorems that relate them to the families of the eligible
notes of the attempt are in the module `ListFamilies`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchLists

/-- The notes of the earlier value pools of a family, from the merged lists by value. The
argument `lists` is the note lists of the search, `params` is its parameters, `U` is the source
value pools of the attempt, `L` is its lock classes, and `n` is the spend counts of the earlier
value pools. The result holds, in each value pool `y` of `U`, the first `n y` notes of
`lists.mergedByValue params L y`, and the empty list in every other value pool. -/
def earlierNotes (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : SpendCounts) : Pool → List Note :=
  fun y => if U y then (lists.mergedByValue params L y).take (n y) else []

/-- The member of the family from the merged list by value, as a candidate. The arguments are
those of `SearchLists.earlierNotes`, the last value pool `x`, and the count `a`. The candidate has
the notes `lists.earlierNotes params U L n` in every value pool other than `x`, and the first `a`
notes of `lists.mergedByValue params L x` in `x`. -/
def valueMember (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : SpendCounts) (x : Pool) (a : Nat) : Candidate :=
  Candidate.ofNotes
    (Pool.update (lists.earlierNotes params U L n) x ((lists.mergedByValue params L x).take a))

/-- The member of the family from the merged list by age, as a candidate. The arguments are those
of `SearchLists.valueMember`. The candidate has the notes `lists.earlierNotes params U L n` in
every value pool other than `x`, and the first `a` notes of `lists.mergedByAge params L x` in
`x`. -/
def ageMember (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : SpendCounts) (x : Pool) (a : Nat) : Candidate :=
  Candidate.ofNotes
    (Pool.update (lists.earlierNotes params U L n) x ((lists.mergedByAge params L x).take a))

/-- The probe of the family from the merged list by value. The arguments are those of
`SearchLists.valueMember` without the count, the layout context `lctx`, the fee rule `rule`, the
context of the rules `ctx`, and the change mode `m`. For the count `a`, the result is
`(lists.valueMember params U L n x a).probe lctx rule ctx m`. -/
def valueProbe (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : SpendCounts) (x : Pool) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) : Nat → Bool :=
  fun a => (lists.valueMember params U L n x a).probe lctx rule ctx m

/-- The probe of the family from the merged list by age. The arguments are those of
`SearchLists.valueProbe`. For the count `a`, the result is
`(lists.ageMember params U L n x a).probe lctx rule ctx m`. -/
def ageProbe (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : SpendCounts) (x : Pool) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) : Nat → Bool :=
  fun a => (lists.ageMember params U L n x a).probe lctx rule ctx m

/-- The least sufficient count of the family from the merged list by value. The arguments are
those of `SearchLists.valueProbe`. The result is the binary search `LeastCount.least` for a count
from 1 to the length of `lists.mergedByValue params L x` that passes the probe
`lists.valueProbe params U L n x lctx rule ctx m`. -/
def valueLeastCount (lists : SearchLists) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) (n : SpendCounts) (x : Pool) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) : Option Nat :=
  LeastCount.least (lists.valueProbe params U L n x lctx rule ctx m) 1
    (lists.mergedByValue params L x).length

/-- The least sufficient count of the family from the merged list by age. The arguments are those
of `SearchLists.valueProbe`. The result is the binary search `LeastCount.least` for a count from
1 to the length of `lists.mergedByAge params L x` that passes the probe
`lists.ageProbe params U L n x lctx rule ctx m`. -/
def ageLeastCount (lists : SearchLists) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) (n : SpendCounts) (x : Pool) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) : Option Nat :=
  LeastCount.least (lists.ageProbe params U L n x lctx rule ctx m) 1
    (lists.mergedByAge params L x).length

/-- In a value pool `y` of `U`, the earlier notes are the first `n y` notes of the merged list by
value of `y`. -/
theorem earlierNotes_of_source {U : PoolSet} {y : Pool} (hy : U y = true) (lists : SearchLists)
    (params : SearchParams) (L : AttemptLocks) (n : SpendCounts) :
    lists.earlierNotes params U L n y = (lists.mergedByValue params L y).take (n y) :=
  ite_eq_left hy

/-- Outside `U`, the earlier notes are the empty list. -/
theorem earlierNotes_of_not_source {U : PoolSet} {y : Pool} (hy : U y = false)
    (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) (n : SpendCounts) :
    lists.earlierNotes params U L n y = [] :=
  ite_eq_right (by rw [hy]; exact Bool.false_ne_true)

/-! ### The functions of the families depend only on the lists of the attempt -/

/-- The earlier notes depend only on the most-valuable lists of the source value pools and of the
lock classes of the attempt. Let `lists` and `lists'` agree on `queried` and `classes`, let every
value pool of `U` be in `queried`, and let every lock class of `L` be in `classes`. -/
theorem earlierNotes_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {L : AttemptLocks}
    (hL : L.classes ⊆ classes) (params : SearchParams) (n : SpendCounts) :
    lists.earlierNotes params U L n = lists'.earlierNotes params U L n := by
  funext y
  cases hy : U y with
  | false => rw [earlierNotes_of_not_source hy, earlierNotes_of_not_source hy]
  | true =>
    rw [earlierNotes_of_source hy, earlierNotes_of_source hy,
      mergedByValue_congr h (hU y hy) hL]

/-- The members of the family from the merged list by value depend only on the most-valuable lists
of the source value pools, of the last value pool `x` and of the lock classes of the attempt, under
the hypotheses of `SearchLists.earlierNotes_congr` and with `x` in `queried`. -/
theorem valueMember_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} (hL : L.classes ⊆ classes) (params : SearchParams)
    (n : SpendCounts) :
    lists.valueMember params U L n x = lists'.valueMember params U L n x := by
  funext a
  unfold valueMember
  rw [earlierNotes_congr h hU hL, mergedByValue_congr h hx hL]

/-- The members of the family from the merged list by age depend only on the lists of the source
value pools, of the last value pool and of the lock classes of the attempt, under the hypotheses of
`SearchLists.valueMember_congr`. -/
theorem ageMember_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} (hL : L.classes ⊆ classes) (params : SearchParams)
    (n : SpendCounts) :
    lists.ageMember params U L n x = lists'.ageMember params U L n x := by
  funext a
  unfold ageMember
  rw [earlierNotes_congr h hU hL, mergedByAge_congr h hx hL]

/-- The probe of the family from the merged list by value depends only on the lists of the attempt,
under the hypotheses of `SearchLists.valueMember_congr`. -/
theorem valueProbe_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} (hL : L.classes ⊆ classes) (params : SearchParams)
    (n : SpendCounts) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) :
    lists.valueProbe params U L n x lctx rule ctx m =
      lists'.valueProbe params U L n x lctx rule ctx m := by
  unfold valueProbe
  rw [valueMember_congr h hU hx hL]

/-- The probe of the family from the merged list by age depends only on the lists of the attempt,
under the hypotheses of `SearchLists.valueMember_congr`. -/
theorem ageProbe_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} (hL : L.classes ⊆ classes) (params : SearchParams)
    (n : SpendCounts) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) :
    lists.ageProbe params U L n x lctx rule ctx m =
      lists'.ageProbe params U L n x lctx rule ctx m := by
  unfold ageProbe
  rw [ageMember_congr h hU hx hL]

/-- The least sufficient count of the family from the merged list by value depends only on the lists
of the attempt, under the hypotheses of `SearchLists.valueMember_congr`. -/
theorem valueLeastCount_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} (hL : L.classes ⊆ classes) (params : SearchParams)
    (n : SpendCounts) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) :
    lists.valueLeastCount params U L n x lctx rule ctx m =
      lists'.valueLeastCount params U L n x lctx rule ctx m := by
  unfold valueLeastCount
  rw [valueProbe_congr h hU hx hL, mergedByValue_congr h hx hL]

/-- The least sufficient count of the family from the merged list by age depends only on the lists
of the attempt, under the hypotheses of `SearchLists.valueMember_congr`. -/
theorem ageLeastCount_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} (hL : L.classes ⊆ classes) (params : SearchParams)
    (n : SpendCounts) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) :
    lists.ageLeastCount params U L n x lctx rule ctx m =
      lists'.ageLeastCount params U L n x lctx rule ctx m := by
  unfold ageLeastCount
  rw [ageProbe_congr h hU hx hL, mergedByAge_congr h hx hL]

end SearchLists

end InputSelection
