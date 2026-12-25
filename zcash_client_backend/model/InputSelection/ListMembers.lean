import InputSelection.AttemptLists
import InputSelection.ModeFeeBalance
import InputSelection.LeastCount

/-!
# The members, probes and least counts that the wallet computes from the note lists of a search

This module covers an attempt and its families of candidates, from the note lists of a search, its
parameters and the transparent outputs that every candidate of the attempt spends. The wallet takes
the most valuable notes of the earlier value pools from their lists by value
(`SearchLists.earlierNotes`). The notes of the member with a count of a family are these notes and
the first notes of the list of the last value pool in the order of the family (`FamilyOrder`,
`SearchLists.familyList`, `SearchLists.memberNotes`). The wallet builds the member of the family
from the list by value (`SearchLists.valueMember`) and of the family from the list by age
(`SearchLists.ageMember`) as the candidates of these notes and of the transparent outputs that every
candidate of the attempt spends. Their probes are the probes of these candidates
(`SearchLists.valueProbe`, `SearchLists.ageProbe`), and their least sufficient counts are the binary
searches with these probes over the counts from 1 to the length of the note list of the attempt
(`SearchLists.valueLeastCount`, `SearchLists.ageLeastCount`). The definitions of these functions do
not use the view.

The module holds the theorems that these functions depend only on the lists of the source value
pools, of the last value pool and of the lock classes of the attempt
(`SearchLists.earlierNotes_congr`, `SearchLists.valueMember_congr`, `SearchLists.ageMember_congr`,
`SearchLists.valueProbe_congr`, `SearchLists.ageProbe_congr`, `SearchLists.valueLeastCount_congr`,
`SearchLists.ageLeastCount_congr`), the bound on the spend counts of a member by value
(`SearchLists.valueMember_counts_le`), and the source value pools of a member with a note in each
source value pool of the attempt (`SearchLists.valueMember_sources_eq`,
`SearchLists.ageMember_sources_eq`). The theorems that relate them to the families of the
eligible notes of the attempt are in the modules `ListFamilies` and `ListFamilyFacts`.

In each definition and theorem of this module, `outputs` is the transparent outputs that every
candidate of the attempt spends. In a theorem, it is implicit (except in
`SearchLists.valueMember_counts_le`): the terms of the statement determine it.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchLists

/-- The notes of the earlier value pools of a family, from the lists by value. The
argument `lists` is the note lists of the search, `params` is its parameters, `U` is the source
value pools of the attempt, `L` is its lock classes, and `n` is the note counts of the earlier
value pools. The result holds, in each value pool `y` of `U`, the first `n y` notes of
`lists.eligibleByValue params L y`, and the empty list in every other value pool. -/
def earlierNotes (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : NoteCounts) : Pool → List Note :=
  fun y => if U y then (lists.eligibleByValue params L y).take (n y) else []

end SearchLists

/-- The order of the notes of the last value pool in a family from the lists. The notes of the
earlier value pools are the first notes of their lists by value in both families. -/
inductive FamilyOrder where
  /-- The family by age: the first notes of the list by age of the last value pool. -/
  | byAge
  /-- The family by value: the first notes of the list by value of the last value pool. -/
  | byValue
  deriving DecidableEq, Repr

namespace SearchLists

/-- The list of the last value pool of a family. The argument `lists` is the note lists of the
search, `params` is its parameters, `L` is the lock classes of the attempt, `x` is the last value
pool, and `o` is the order of the family. The result is `lists.eligibleByAge L x` for the
family by age, and `lists.eligibleByValue params L x` for the family by value. -/
def familyList (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) (x : Pool) :
    FamilyOrder → List Note
  | .byAge => lists.eligibleByAge L x
  | .byValue => lists.eligibleByValue params L x

/-- The notes of a member of a family from the lists. The argument `lists` is the note lists of the
search, `params` is its parameters, `U` is the source value pools of the attempt, `L` is its lock
classes, `n` is the note counts of the earlier value pools, `x` is the last value pool, `o` is the
order of the family, and `k` is the count. The result holds the notes
`lists.earlierNotes params U L n` in every value pool other than `x`, and the first `k` notes of
`lists.familyList params L x o` in `x`. -/
def memberNotes (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (n : NoteCounts) (x : Pool) (o : FamilyOrder) (k : Nat) : Pool → List Note :=
  Pool.update (lists.earlierNotes params U L n) x ((lists.familyList params L x o).take k)

/-- The member of the family from the list by value, as a candidate. The arguments are
those of `SearchLists.earlierNotes`, the transparent outputs `outputs` that every candidate of the
attempt spends, the last value pool `x`, and the count `a`. The candidate is
`Candidate.ofNotes (lists.memberNotes params U L n x .byValue a) outputs`: it has the notes
`lists.earlierNotes params U L n` in every value pool other than `x`, the first `a` notes of
`lists.eligibleByValue params L x` in `x`, and the outputs `outputs`. -/
def valueMember (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (a : Nat) : Candidate :=
  Candidate.ofNotes (lists.memberNotes params U L n x .byValue a) outputs

/-- The member of the family from the list by age, as a candidate. The arguments are those
of `SearchLists.valueMember`. The candidate is
`Candidate.ofNotes (lists.memberNotes params U L n x .byAge a) outputs`: it has the notes
`lists.earlierNotes params U L n` in every value pool other than `x`, the first `a` notes of
`lists.eligibleByAge L x` in `x`, and the outputs `outputs`. -/
def ageMember (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (a : Nat) : Candidate :=
  Candidate.ofNotes (lists.memberNotes params U L n x .byAge a) outputs

/-- The probe of the family from the list by value. The arguments are those of
`SearchLists.valueMember` without the count, the layout context `lctx`, the fee rule `rule`, the
context of the rules `ctx`, and the change mode `m`. For the count `a`, the result is
`(lists.valueMember params U L outputs n x a).probe lctx rule ctx m`. -/
def valueProbe (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) : Nat → Bool :=
  fun a => (lists.valueMember params U L outputs n x a).probe lctx rule ctx m

/-- The probe of the family from the list by age. The arguments are those of
`SearchLists.valueProbe`. For the count `a`, the result is
`(lists.ageMember params U L outputs n x a).probe lctx rule ctx m`. -/
def ageProbe (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) : Nat → Bool :=
  fun a => (lists.ageMember params U L outputs n x a).probe lctx rule ctx m

/-- The least sufficient count of the family from the list by value. The arguments are
those of `SearchLists.valueProbe`. The result is the binary search `LeastCount.least` for a count
from 1 to the length of `lists.eligibleByValue params L x` that passes the probe
`lists.valueProbe params U L outputs n x lctx rule ctx m`. -/
def valueLeastCount (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) : Option Nat :=
  LeastCount.least (lists.valueProbe params U L outputs n x lctx rule ctx m) 1
    (lists.eligibleByValue params L x).length

/-- The least sufficient count of the family from the list by age. The arguments are those
of `SearchLists.valueProbe`. The result is the binary search `LeastCount.least` for a count from
1 to the length of `lists.eligibleByAge L x` that passes the probe
`lists.ageProbe params U L outputs n x lctx rule ctx m`. -/
def ageLeastCount (lists : SearchLists) (params : SearchParams) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) : Option Nat :=
  LeastCount.least (lists.ageProbe params U L outputs n x lctx rule ctx m) 1
    (lists.eligibleByAge L x).length

/-- In a value pool `y` of `U`, the earlier notes are the first `n y` notes of the list by
value of `y`. -/
theorem earlierNotes_of_source {U : PoolSet} {y : Pool} (hy : U y = true) (lists : SearchLists)
    (params : SearchParams) (L : AttemptLocks) (n : NoteCounts) :
    lists.earlierNotes params U L n y = (lists.eligibleByValue params L y).take (n y) :=
  ite_eq_left hy

/-- Outside `U`, the earlier notes are the empty list. -/
theorem earlierNotes_of_not_source {U : PoolSet} {y : Pool} (hy : U y = false)
    (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) (n : NoteCounts) :
    lists.earlierNotes params U L n y = [] :=
  ite_eq_right (by rw [hy]; exact Bool.false_ne_true)

/-- The spend counts of the member by value are at most `Pool.update n x a`: the member spends at
most `n y` notes of each value pool `y` other than `x`, and at most `a` notes of `x`. -/
theorem valueMember_counts_le (lists : SearchLists) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool) (a : Nat)
    (y : Pool) :
    (lists.valueMember params U L outputs n x a).counts (.notes y) ≤ Pool.update n x a y := by
  unfold valueMember memberNotes
  rw [familyList]
  rw [Candidate.ofNotes_counts]
  by_cases hy : y = x
  · rw [hy, Pool.update_self, Pool.update_self]
    exact List.length_take_le a _
  · rw [Pool.update_of_ne hy, Pool.update_of_ne hy]
    cases hU : U y with
    | false =>
      rw [earlierNotes_of_not_source hU]
      exact Nat.zero_le _
    | true =>
      rw [earlierNotes_of_source hU]
      exact List.length_take_le _ _

/-- The source value pools of the member by value are the source value pools of the attempt `U`,
when the member has a note in each of them. Let `x` be in `U`, let `1 ≤ n y` for every value pool
`y` of `U` other than `x`, let `1 ≤ a`, and let the list by value of every value pool of
`U` hold a note. Then `(lists.valueMember params U L outputs n x a).sources = U`. -/
theorem valueMember_sources_eq {lists : SearchLists} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {outputs : List SpendableOutput} {n : NoteCounts} {x : Pool} {a : Nat}
    (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → 1 ≤ n y) (ha : 1 ≤ a)
    (hne : ∀ y, U y = true → lists.eligibleByValue params L y ≠ []) :
    (lists.valueMember params U L outputs n x a).sources = U := by
  funext y
  rw [Bool.eq_iff_iff, Candidate.sources_eq_true_iff]
  unfold valueMember memberNotes
  rw [familyList]
  rw [Candidate.ofNotes_counts]
  by_cases hy : y = x
  · rw [hy, Pool.update_self, List.length_take, hx]
    have hpos := List.length_pos_iff.mpr (hne x hx)
    exact ⟨fun _ => rfl, fun _ => by omega⟩
  · rw [Pool.update_of_ne hy]
    cases hU : U y with
    | false =>
      rw [earlierNotes_of_not_source hU, List.length_nil]
      exact ⟨fun h => absurd h (Nat.lt_irrefl 0), fun h => (nomatch h)⟩
    | true =>
      rw [earlierNotes_of_source hU, List.length_take]
      have hny := hn y hy hU
      have hpos := List.length_pos_iff.mpr (hne y hU)
      exact ⟨fun _ => rfl, fun _ => by omega⟩

/-- The source value pools of the member by age are the source value pools of the attempt `U`,
when the member has a note in each of them. Let `x` be in `U`, let `1 ≤ n y` for every value pool
`y` of `U` other than `x`, let `1 ≤ a`, let the list by value of every value pool of `U` hold
a note, and let the list by age of `x` hold a note. Then
`(lists.ageMember params U L outputs n x a).sources = U`. -/
theorem ageMember_sources_eq {lists : SearchLists} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {outputs : List SpendableOutput} {n : NoteCounts} {x : Pool} {a : Nat}
    (hx : U x = true) (hn : ∀ y, y ≠ x → U y = true → 1 ≤ n y) (ha : 1 ≤ a)
    (hne : ∀ y, U y = true → lists.eligibleByValue params L y ≠ [])
    (hneAge : lists.eligibleByAge L x ≠ []) :
    (lists.ageMember params U L outputs n x a).sources = U := by
  funext y
  rw [Bool.eq_iff_iff, Candidate.sources_eq_true_iff]
  unfold ageMember memberNotes
  rw [familyList]
  rw [Candidate.ofNotes_counts]
  by_cases hy : y = x
  · rw [hy, Pool.update_self, List.length_take, hx]
    have hpos := List.length_pos_iff.mpr hneAge
    exact ⟨fun _ => rfl, fun _ => by omega⟩
  · rw [Pool.update_of_ne hy]
    cases hU : U y with
    | false =>
      rw [earlierNotes_of_not_source hU, List.length_nil]
      exact ⟨fun h => absurd h (Nat.lt_irrefl 0), fun h => (nomatch h)⟩
    | true =>
      rw [earlierNotes_of_source hU, List.length_take]
      have hny := hn y hy hU
      have hpos := List.length_pos_iff.mpr (hne y hU)
      exact ⟨fun _ => rfl, fun _ => by omega⟩

/-! ### The functions of the families depend only on the lists of the attempt -/

/-- The earlier notes depend only on the most-valuable lists of the source value pools for the lock
classes of the attempt. Let `lists` and `lists'` agree on `queried` and `locks`, let every
value pool of `U` be in `queried`, and let `L` be in `locks`. -/
theorem earlierNotes_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {L : AttemptLocks}
    (hL : L ∈ locks) (params : SearchParams) (n : NoteCounts) :
    lists.earlierNotes params U L n = lists'.earlierNotes params U L n := by
  funext y
  cases hy : U y with
  | false => rw [earlierNotes_of_not_source hy, earlierNotes_of_not_source hy]
  | true =>
    rw [earlierNotes_of_source hy, earlierNotes_of_source hy,
      eligibleByValue_congr h (hU y hy) hL]

/-- The members of the family from the list by value depend only on the most-valuable lists
of the source value pools, of the last value pool `x` and of the lock classes of the attempt, under
the hypotheses of `SearchLists.earlierNotes_congr` and with `x` in `queried`. -/
theorem valueMember_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} {outputs : List SpendableOutput} (hL : L ∈ locks) (params : SearchParams)
    (n : NoteCounts) :
    lists.valueMember params U L outputs n x = lists'.valueMember params U L outputs n x := by
  funext a
  unfold valueMember memberNotes
  rw [familyList, familyList, earlierNotes_congr h hU hL, eligibleByValue_congr h hx hL]

/-- The members of the family from the list by age depend only on the lists of the source
value pools, of the last value pool and of the lock classes of the attempt, under the hypotheses of
`SearchLists.valueMember_congr`. -/
theorem ageMember_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} {outputs : List SpendableOutput} (hL : L ∈ locks) (params : SearchParams)
    (n : NoteCounts) :
    lists.ageMember params U L outputs n x = lists'.ageMember params U L outputs n x := by
  funext a
  unfold ageMember memberNotes
  rw [familyList, familyList, earlierNotes_congr h hU hL, eligibleByAge_congr h hx hL]

/-- The probe of the family from the list by value depends only on the lists of the attempt,
under the hypotheses of `SearchLists.valueMember_congr`. -/
theorem valueProbe_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} {outputs : List SpendableOutput} (hL : L ∈ locks) (params : SearchParams)
    (n : NoteCounts) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) :
    lists.valueProbe params U L outputs n x lctx rule ctx m =
      lists'.valueProbe params U L outputs n x lctx rule ctx m := by
  unfold valueProbe
  rw [valueMember_congr h hU hx hL]

/-- The probe of the family from the list by age depends only on the lists of the attempt,
under the hypotheses of `SearchLists.valueMember_congr`. -/
theorem ageProbe_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} {outputs : List SpendableOutput} (hL : L ∈ locks) (params : SearchParams)
    (n : NoteCounts) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) :
    lists.ageProbe params U L outputs n x lctx rule ctx m =
      lists'.ageProbe params U L outputs n x lctx rule ctx m := by
  unfold ageProbe
  rw [ageMember_congr h hU hx hL]

/-- The least sufficient count of the family from the list by value depends only on the lists
of the attempt, under the hypotheses of `SearchLists.valueMember_congr`. -/
theorem valueLeastCount_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} {outputs : List SpendableOutput} (hL : L ∈ locks) (params : SearchParams)
    (n : NoteCounts) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) :
    lists.valueLeastCount params U L outputs n x lctx rule ctx m =
      lists'.valueLeastCount params U L outputs n x lctx rule ctx m := by
  unfold valueLeastCount
  rw [valueProbe_congr h hU hx hL, eligibleByValue_congr h hx hL]

/-- The least sufficient count of the family from the list by age depends only on the lists
of the attempt, under the hypotheses of `SearchLists.valueMember_congr`. -/
theorem ageLeastCount_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {U : PoolSet}
    (hU : ∀ y, U y = true → queried y = true) {x : Pool} (hx : queried x = true)
    {L : AttemptLocks} {outputs : List SpendableOutput} (hL : L ∈ locks) (params : SearchParams)
    (n : NoteCounts) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) :
    lists.ageLeastCount params U L outputs n x lctx rule ctx m =
      lists'.ageLeastCount params U L outputs n x lctx rule ctx m := by
  unfold ageLeastCount
  rw [ageProbe_congr h hU hx hL, eligibleByAge_congr h hx hL]

end SearchLists

end InputSelection
