import InputSelection.FamilyLeastCount
import InputSelection.Examples.Fixtures

/-!
# Examples for the binary search and for families of candidates

The binary search `LeastCount.least` on small ranges: for predicates kept upward with the first
count that satisfies the predicate at each position, for a predicate that no count satisfies,
for an empty range, and for two predicates that are not kept upward, with a result that is not
the least count and with no result. Two predicates that agree on the range have the same
search. The number of evaluations on a range of 300 counts.

Eligible notes with one Sapling note and four Ironwood notes in the order of their positions
(`ageNotes`), the family in that order and the family of the most valuable notes over them,
the member with the count 0 and a member with a count above the length of the list, and their
least sufficient counts for a transparent payment of 50,000 and a fixed fee of 10,000. Under a
limit of 5 on the sum of the ZIP 218 numbers, and under a size bound of 18,000 bytes, a
selection is sufficient and within the limits, and the member with the least sufficient count
of the family of the most valuable notes is within the limits. The member with the least
sufficient count of the family in the order of the positions is not, and no member of that
family is both sufficient and within the limits. With the range `1 … 1`, the search of the
family of the most valuable notes returns `none`, although the selection with two Ironwood notes
is sufficient and within the limits.

A family under the standard ZIP 317 rule with the marginal fee 5,000, in which one more note raises
the mode fee. A family whose checked mode fee is absent at its only count. A family in a change mode
that is not a lower-bound mode: a sufficient member, a member with a greater count that is not
sufficient, and a binary search that returns no count. Its context `crossingContext` does not have
the guarantees (`RuleContext.Guarantees`): it lists change in Orchard, in the first stage of
closure, also beside another source class. No change strategy of the model has such a list.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.FamilyCases

open InputSelection
open InputSelection.LeastCount (KeptUpward least probes)
open InputSelection.Examples.Fixtures
  (nu8Context orchardSourceContext fee5000Context nu8Layout stylesFromNU6_3 fromNU6_3
    partialContext_validEstimate ironwoodOne orchardOne noteCountsOf note thirdRule fixedRule
    defaultLimits)

/-! ## The binary search on small ranges -/

/-- For the predicate `t ≤ k`, which is kept upward, the search on the range `1 … 5` returns
the least count of the range from `t`, for each `t` from 0 to 7, and `none` when `5 < t`. -/
example :
    (List.range 8).all (fun t =>
      least (fun k => decide (t ≤ k)) 1 5 == if t ≤ 5 then some (max t 1) else none) =
      true := by
  decide

/-- The predicate `3 ≤ k` is kept upward on `1 … 5`. The search evaluates it at 3 and then at
2, and returns 3. -/
example :
    KeptUpward (fun k => decide (3 ≤ k)) 1 5 ∧
      probes (fun k => decide (3 ≤ k)) 1 5 = [3, 2] ∧
      least (fun k => decide (3 ≤ k)) 1 5 = some 3 := by
  decide

/-- A predicate that no count satisfies is kept upward. On `1 … 5`, the search evaluates it at
3 and at 5, and returns `none`. -/
example :
    KeptUpward (fun _ => false) 1 5 ∧ least (fun _ => false) 1 5 = none ∧
      probes (fun _ => false) 1 5 = [3, 5] := by
  decide

/-- On an empty range, the search returns `none` and evaluates the predicate at no count. -/
example : least (fun _ => true) 1 0 = none ∧ probes (fun _ => true) 1 0 = [] := by
  decide

/-- A predicate that is not kept upward: it holds at 1 and at 3 and nowhere else on `1 … 5`.
The search evaluates it at 3 and at 2, and returns 3, which is not the least count. -/
example :
    ¬ KeptUpward (fun k => decide (k = 1 ∨ k = 3)) 1 5 ∧
      least (fun k => decide (k = 1 ∨ k = 3)) 1 5 = some 3 := by
  decide

/-- A predicate that is not kept upward: it holds only at 1 on `1 … 5`. The search evaluates it
at 3 and at 5, and returns `none`. -/
example :
    ¬ KeptUpward (fun k => decide (k = 1)) 1 5 ∧
      probes (fun k => decide (k = 1)) 1 5 = [3, 5] ∧
      least (fun k => decide (k = 1)) 1 5 = none := by
  decide

/-- The predicates `3 ≤ k` and `3 ≤ k ∧ k ≤ 5` agree on `1 … 5`, so the two searches have the
same result and the same evaluations, by `LeastCount.least_congr` and
`LeastCount.probes_congr`. -/
example :
    least (fun k => decide (3 ≤ k ∧ k ≤ 5)) 1 5 = least (fun k => decide (3 ≤ k)) 1 5 ∧
      probes (fun k => decide (3 ≤ k ∧ k ≤ 5)) 1 5 = probes (fun k => decide (3 ≤ k)) 1 5 := by
  have h : ∀ k, 1 ≤ k → k ≤ 5 →
      decide (3 ≤ k ∧ k ≤ 5) = decide (3 ≤ k) := by
    intro k _ hk
    by_cases h3 : 3 ≤ k
    · rw [decide_eq_true ⟨h3, hk⟩, decide_eq_true h3]
    · rw [decide_eq_false (fun h => h3 h.1), decide_eq_false h3]
  exact ⟨LeastCount.least_congr h, LeastCount.probes_congr h⟩

/-! ## The number of evaluations on a range of 300 counts -/

/-- On the range `1 … 300`, the search evaluates a predicate that every count satisfies 9 times,
and a predicate that no count satisfies 8 times. For the predicate `150 ≤ k`, the search
returns 150. -/
example :
    (probes (fun _ => true) 1 300).length = 9 ∧
      (probes (fun _ => false) 1 300).length = 8 ∧
      least (fun k => decide (150 ≤ k)) 1 300 = some 150 := by
  decide

/-- On the range `1 … 300`, the search evaluates every predicate at most 9 times, by
`LeastCount.length_probes_le_nine`. -/
example (p : Nat → Bool) : (probes p 1 300).length ≤ 9 :=
  LeastCount.length_probes_le_nine (by decide)

/-! ## Two families over the same eligible notes -/

/-- Eligible notes over the floor 0 of `fixedRule`, of an attempt with the source value pools
Sapling and Ironwood. Sapling has the note 6,000 at the position 0. Ironwood has the notes
10,000 at the position 0, 20,000 at 1, 30,000 at 2 and 30,000 at 3. Orchard has no eligible
note. Each list is in the order of the positions. -/
def ageNotes : EligibleNotes fixedRule.floor :=
  { attemptSources := PoolSet.ofBools true false true
    notes := fun
      | .sapling => [note 6_000 0]
      | .orchard => []
      | .ironwood => [note 10_000 0, note 20_000 1, note 30_000 2, note 30_000 3]
    distinctPositions := by decide
    floor_lt_value := by decide
    notes_of_not_source := by decide }

/-- The eligible notes `ageNotes` ordered most valuable first, notes of equal value by
position. -/
def ageByValue : MostValuableArrangement ageNotes :=
  { notes := fun
      | .sapling => [note 6_000 0]
      | .orchard => []
      | .ironwood => [note 30_000 2, note 30_000 3, note 20_000 1, note 10_000 0]
    perm := by decide
    mostValuableFirst := by decide }

/-- The note counts of the earlier value pools: one note in Sapling. -/
def earlierCounts : NoteCounts := noteCountsOf 1 0 0

/-- The family with the most valuable Sapling note as the notes of the earlier value pools,
Ironwood as the last value pool, and the Ironwood notes in the order of their positions. -/
def positionFamily : Family ageNotes :=
  { earlier := ageByValue.mostValuable earlierCounts
    last := .ironwood
    order := ageNotes.notes .ironwood
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The family of the most valuable notes with the same notes of the earlier value pools. -/
def valuableFamily : Family ageNotes := ageByValue.family earlierCounts .ironwood

/-- Payouts: a transparent payment of 50,000, and no payment in a value pool. -/
def transparentPayment : Payouts :=
  { payments := fun _ => [], transparentPayments := [{ value := 50_000, size := p2pkhOutputSize }],
    ephemeralOutput := none, zip233Amount := 0 }

/-- The size estimate of `nu8Layout` does not fall when the numbers of a layout grow, by
`partialContext_validEstimate`. -/
theorem nu8Layout_monotone : nu8Layout.EstimateMonotone :=
  (partialContext_validEstimate stylesFromNU6_3).monotone

/-- The context `nu8Context` with the payouts `transparentPayment`, the dust action
`allowDustChange`, and the mode fee under `fixedRule`. The change strategy lists one change
output in Ironwood, an open value pool. -/
def transparentContext : RuleContext :=
  ({ nu8Context with payouts := transparentPayment }.withDustAction .allowDustChange).withModeFee
    nu8Layout fixedRule

/-- `transparentContext` has the mode fee under `fixedRule`. -/
theorem transparentContext_hasModeFee : transparentContext.HasModeFee nu8Layout fixedRule :=
  RuleContext.withModeFee_hasModeFee _ _ _

/-- The member with the count 0 holds the Sapling note and no Ironwood note. The member with the
count 6, above the length 4 of the list, holds every Ironwood note, as the member with the count
4 does. -/
example :
    (positionFamily.member 0).notes .ironwood = [] ∧
      (positionFamily.member 0).notes .sapling = [note 6_000 0] ∧
      (positionFamily.member 0).candidate.sources .ironwood = false ∧
      (positionFamily.member 6).notes .ironwood = (positionFamily.member 4).notes .ironwood ∧
      (positionFamily.member 6).candidate.counts (.notes .ironwood) = 4 := by
  decide

/-- In the order of the positions, the members with the counts 1, 2, 3 and 4 hold 16,000,
36,000, 66,000 and 96,000. The payment and the fee are worth 60,000 in all, so the least
sufficient count of the family is 3. In the order most valuable first, the members hold 36,000,
66,000, 86,000 and 96,000, and the least sufficient count is 2. The member with the count 2 of
the family of the most valuable notes holds the Sapling note and the two Ironwood notes
30,000. -/
example :
    (List.range 5).map (fun a => sumClasses (positionFamily.member a).candidate.totals) =
      [6_000, 16_000, 36_000, 66_000, 96_000] ∧
      (List.range 5).map (fun a => sumClasses (valuableFamily.member a).candidate.totals) =
      [6_000, 36_000, 66_000, 86_000, 96_000] ∧
      positionFamily.leastCount nu8Layout fixedRule transparentContext ironwoodOne 4 = some 3 ∧
      valuableFamily.leastCount nu8Layout fixedRule transparentContext ironwoodOne 4 = some 2 ∧
      (valuableFamily.member 2).notes .ironwood = [note 30_000 2, note 30_000 3] := by
  decide

/-- A family whose list is the first 2 notes of the list of `valuableFamily`. -/
def valuablePrefix : Family ageNotes :=
  { valuableFamily with
    order := valuableFamily.order.take 2
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The family `valuablePrefix` has the members of `valuableFamily` for the counts up to 2, by
`Family.member_eq_of_order_eq_take`, and so the same probe there. -/
example (a : Nat) (ha : a ≤ 2) :
    valuablePrefix.probe nu8Layout fixedRule transparentContext ironwoodOne a =
      valuableFamily.probe nu8Layout fixedRule transparentContext ironwoodOne a :=
  Family.probe_eq_of_member_eq
    (Family.member_eq_of_order_eq_take (F := valuableFamily) (G := valuablePrefix) rfl
      (fun _ _ => rfl) rfl ha) _ _ _ _

/-! ## The least sufficient count and the limits -/

/-- Limits with the limit 5 on the sum of the ZIP 218 numbers. The limit on each bundle is 330,
and the size bound and the byte budget are those of `defaultLimits`: 320,000 and 200,000 bytes. -/
def sumFiveLimits : Limits :=
  { defaultLimits with bundleLimit := fun _ => 330, globalLimit := 5 }

/-- Limits with the size bound 18,000 bytes. The limit on each bundle and the limit on the sum
of the ZIP 218 numbers are 330, and the byte budget is that of `defaultLimits`, 200,000 bytes, above
the size bound. The examples with these limits have no transparent input, so the byte budget plays
no part in them. -/
def sizeLimits : Limits :=
  { defaultLimits with bundleLimit := fun _ => 330, globalLimit := 330, sizeBound := 18_000 }

/-- The numbers of the members with the counts 0 to 4. The Sapling bundle with one spend has two
dummy outputs and the ZIP 218 number 3. The Ironwood bundle with the change output and `a`
spends has the ZIP 218 number 2 for `a` up to 2, and `a` from there. The sums are 5 for the
counts 0, 1 and 2, 6 for 3 and 7 for 4. The partial size estimates are 10,620, 13,776, 16,932,
20,088 and 23,244 bytes. Under each of the two limits, only the members with the counts up to 2
are within the limits. The member with the count 3 breaks the limit on the sum under
`sumFiveLimits`, and the size bound under `sizeLimits`. -/
example :
    (List.range 5).map (fun a => (nu8Layout.layout transparentContext ironwoodOne
        (positionFamily.member a).candidate.counts).zip218Total) = [5, 5, 5, 6, 7] ∧
      (List.range 5).map (fun a => nu8Layout.sizeEstimate (nu8Layout.layout transparentContext
        ironwoodOne (positionFamily.member a).candidate.counts)) =
        [10_620, 13_776, 16_932, 20_088, 23_244] ∧
      (List.range 5).map (fun a => decide (sumFiveLimits.WithinLimits nu8Layout
        (nu8Layout.layout transparentContext ironwoodOne
          (positionFamily.member a).candidate.counts))) = [true, true, true, false, false] ∧
      (List.range 5).map (fun a => decide (sizeLimits.WithinLimits nu8Layout
        (nu8Layout.layout transparentContext ironwoodOne
          (positionFamily.member a).candidate.counts))) = [true, true, true, false, false] ∧
      sumFiveLimits.firstBreak? nu8Layout (nu8Layout.layout transparentContext ironwoodOne
        (positionFamily.member 3).candidate.counts) = some .global ∧
      sizeLimits.firstBreak? nu8Layout (nu8Layout.layout transparentContext ironwoodOne
        (positionFamily.member 3).candidate.counts) = some .size := by
  decide

/-- The selection of the Sapling note and the two Ironwood notes 30,000. -/
def twoValuable : Selection ageNotes :=
  { notes := fun
      | .sapling => [note 6_000 0]
      | .orchard => []
      | .ironwood => [note 30_000 3, note 30_000 2]
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The selection `twoValuable` has the earlier counts of the two families, the count 2 in
Ironwood, and the count 0 in Orchard. -/
theorem twoValuable_counts :
    NoteCounts.ofNotes twoValuable.notes = Fun.update earlierCounts .ironwood 2 := by
  funext p
  cases p <;> rfl

/-- The selection `twoValuable` is sufficient in one change output in Ironwood, a lower-bound
mode for it, and its layout is within the limits `sumFiveLimits` and within the limits
`sizeLimits`. -/
example :
    Sufficient transparentContext twoValuable.candidate ironwoodOne ∧
      LowerBoundMode transparentContext twoValuable.candidate ironwoodOne ∧
      sumFiveLimits.WithinLimits nu8Layout
        (nu8Layout.layout transparentContext ironwoodOne twoValuable.candidate.counts) ∧
      sizeLimits.WithinLimits nu8Layout
        (nu8Layout.layout transparentContext ironwoodOne twoValuable.candidate.counts) := by
  decide

/-- The family of the most valuable notes has a least sufficient count of at most 2 whose member
is within the size bound, by `MostValuableArrangement.leastCount_family`, with the witness
`twoValuable`. -/
example :
    ∃ a, valuableFamily.leastCount nu8Layout fixedRule transparentContext ironwoodOne 4 = some a ∧
      a ≤ 2 ∧ Sufficient transparentContext (valuableFamily.member a).candidate ironwoodOne ∧
      sizeLimits.WithinLimits nu8Layout
        (nu8Layout.layout transparentContext ironwoodOne
          (valuableFamily.member a).candidate.counts) :=
  MostValuableArrangement.leastCount_family transparentContext_hasModeFee (by decide)
    nu8Layout_monotone twoValuable_counts (by decide) (by decide) (by decide) (by decide)
    (by decide)

/-- The family in the order of the positions has no such count. The selection `twoValuable` is
sufficient and within the limits `sumFiveLimits`, with the earlier counts of the family and the
count 2 in Ironwood. No count that the search for the family returns has a member that is
sufficient and within those limits. -/
example :
    ¬ ∃ a, positionFamily.leastCount nu8Layout fixedRule transparentContext ironwoodOne 4 =
        some a ∧
      Sufficient transparentContext (positionFamily.member a).candidate ironwoodOne ∧
      sumFiveLimits.WithinLimits nu8Layout
        (nu8Layout.layout transparentContext ironwoodOne
          (positionFamily.member a).candidate.counts) := by
  intro ⟨a, ha, _, hwithin⟩
  have h3 :
      positionFamily.leastCount nu8Layout fixedRule transparentContext ironwoodOne 4 = some 3 := by
    decide
  rw [h3, Option.some.injEq] at ha
  rw [← ha] at hwithin
  exact absurd hwithin (by decide)

/-- No member of the family in the order of the positions is sufficient and within the size
bound, by `Family.not_withinLimits_of_leastCount`: the member with the least sufficient count 3
is not within the size bound. -/
example (b : Nat) (hb : 1 ≤ b)
    (hsuff : Sufficient transparentContext (positionFamily.member b).candidate ironwoodOne) :
    ¬ sizeLimits.WithinLimits nu8Layout
      (nu8Layout.layout transparentContext ironwoodOne
        (positionFamily.member b).candidate.counts) :=
  Family.not_withinLimits_of_leastCount (hi := 4) (a := 3) transparentContext_hasModeFee
    (by decide) nu8Layout_monotone (by decide) (by decide) (by decide) b hb hsuff

/-- The bound on the witness. With the range `1 … 1`, the search for the family of the most
valuable notes returns `none`: the member with the count 1 holds 36,000 and is not sufficient.
The selection `twoValuable` is sufficient and within the limits, with the earlier counts of the
family, but its count 2 in Ironwood is outside the range, so it is no witness for that
range. -/
example :
    valuableFamily.leastCount nu8Layout fixedRule transparentContext ironwoodOne 1 = none ∧
      Sufficient transparentContext twoValuable.candidate ironwoodOne ∧
      twoValuable.candidate.counts (.notes .ironwood) = 2 := by
  decide

/-! ## A family under the standard ZIP 317 rule -/

/-- Eligible notes over the floor 5,000 of the standard ZIP 317 rule with the marginal fee
5,000, of an attempt with the source value pool Ironwood: the notes 10,000 at the position 0,
20,000 at 1, 30,000 at 2 and 6,000 at 3. -/
def zip317Notes : EligibleNotes (FeeRule.standard 5_000 .standardBeforeNU8).floor :=
  { attemptSources := PoolSet.ofBools false false true
    notes := fun
      | .ironwood => [note 10_000 0, note 20_000 1, note 30_000 2, note 6_000 3]
      | _ => []
    distinctPositions := by decide
    floor_lt_value := by decide
    notes_of_not_source := by decide }

/-- The selection with no note. -/
def noNotes : Selection zip317Notes :=
  { notes := fun _ => []
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The family with no note in the earlier value pools, Ironwood as the last value pool, and the
Ironwood notes in the order of their positions. -/
def zip317Family : Family zip317Notes :=
  { earlier := noNotes
    last := .ironwood
    order := zip317Notes.notes .ironwood
    distinctPositions := by decide
    mem_eligible := by decide }

/-- In `fee5000Context`, with the payment of 40,000 in Ironwood and one change output in
Ironwood under `reject` with the policy dust threshold 5,000, the mode fees of the members with
the counts 1 to 4 are 10,000, 10,000, 15,000 and 20,000: the step from 2 to 3 and the step from
3 to 4 each raise the mode fee by the floor 5,000. The members with the counts 1 and 2 are not
sufficient. The member with the count 3 holds 60,000 and has the surplus 5,000. The member with
the count 4 adds the note 6,000 and has the surplus 6,000. The least sufficient count is 3. -/
example :
    (List.range 5).map (fun a => fee5000Context.modeFee ironwoodOne
        (zip317Family.member a).candidate.counts) = [10_000, 10_000, 10_000, 15_000, 20_000] ∧
      ¬ Sufficient fee5000Context (zip317Family.member 2).candidate ironwoodOne ∧
      fee5000Context.surplus (zip317Family.member 3).candidate ironwoodOne = 5_000 ∧
      fee5000Context.surplus (zip317Family.member 4).candidate ironwoodOne = 6_000 ∧
      zip317Family.leastCount nu8Layout (.standard 5_000 .standardBeforeNU8) fee5000Context
          ironwoodOne 4 =
        some 3 := by
  decide

/-- The member with the count 4 is sufficient, by `Family.sufficient_member_of_le` from the
member with the count 3. -/
example : Sufficient fee5000Context (zip317Family.member 4).candidate ironwoodOne :=
  Family.sufficient_member_of_le (a := 3)
    (nu8Context.withModeFee_hasModeFee nu8Layout (.standard 5_000 .standardBeforeNU8)) (by decide)
        (by decide)
    (by decide) (by decide) (by decide)

/-- Every member has a checked mode fee, by `Family.modeFeeUnder?_isSome_member`: the member with
the count 3 is sufficient. -/
example (a : Nat) :
    (nu8Layout.modeFeeUnder? (.standard 5_000 .standardBeforeNU8) fee5000Context ironwoodOne
      (zip317Family.member a).candidate.counts).isSome :=
  Family.modeFeeUnder?_isSome_member (b := 3)
    (nu8Context.withModeFee_hasModeFee nu8Layout (.standard 5_000 .standardBeforeNU8)) (by decide)
        (by decide)
    (by decide) (by decide) a

/-! ## A checked mode fee that is absent -/

/-- Eligible notes over the floor of `thirdRule`, of an attempt with the source value pools
Sapling and Ironwood: one note worth `MAX_MONEY / 3 + 1` in each, at the position 0. The
eligible notes are worth at most `MAX_MONEY` in all. -/
def thirdNotes : EligibleNotes thirdRule.floor :=
  { attemptSources := PoolSet.ofBools true false true
    notes := fun
      | .sapling => [note (MAX_MONEY / 3 + 1) 0]
      | .orchard => []
      | .ironwood => [note (MAX_MONEY / 3 + 1) 0]
    distinctPositions := by decide
    floor_lt_value := by decide
    notes_of_not_source := by decide }

/-- The selection of the Sapling note. -/
def thirdSapling : Selection thirdNotes :=
  { notes := fun
      | .sapling => [note (MAX_MONEY / 3 + 1) 0]
      | _ => []
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The family with the Sapling note as the notes of the earlier value pools, and the Ironwood
note as its list. -/
def thirdFamily : Family thirdNotes :=
  { earlier := thirdSapling
    last := .ironwood
    order := thirdNotes.notes .ironwood
    distinctPositions := by decide
    mem_eligible := by decide }

/-- Payouts: a payment of 1,000 in Sapling. -/
def saplingPayment : Payouts :=
  { payments := fun
      | .sapling => [1_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- The context `nu8Context` with the closure states from NU6.3 (Sapling and Ironwood open), the
payouts `saplingPayment`, and the mode fee under `thirdRule`. -/
def thirdContext : RuleContext :=
  { nu8Context with closures := fromNU6_3, payouts := saplingPayment }.withModeFee nu8Layout
    thirdRule

/-- At the only count 1, the transaction has 2 logical actions in Sapling and 2 in Ironwood.
The mode fee is 2,800,000,000,000,000, more than `MAX_MONEY`, so the checked mode fee is absent,
and the evaluation of the member (`Family.evaluate`) returns the error of an unavailable fee.
The probe has the value `false`, and the search over `1 … 1` returns `none`. The wallet ends its
search with the error of the fee rule in this case; `Family.leastCount` has no error. -/
example :
    thirdNotes.totalValue ≤ MAX_MONEY ∧
      thirdContext.modeFee ironwoodOne (thirdFamily.member 1).candidate.counts =
        2_800_000_000_000_000 ∧
      (nu8Layout.modeFeeUnder? thirdRule thirdContext ironwoodOne
        (thirdFamily.member 1).candidate.counts).isSome = false ∧
      thirdFamily.evaluate nu8Layout thirdRule thirdContext ironwoodOne 1 =
        some (.error .feeUnavailable) ∧
      thirdFamily.probe nu8Layout thirdRule thirdContext ironwoodOne 1 = false ∧
      thirdFamily.leastCount nu8Layout thirdRule thirdContext ironwoodOne 1 = none := by
  decide

/-! ## A change mode that is not a lower-bound mode -/

/-- The fixed rule with the fee 5,000. Its floor is 0. -/
def fixed5000Rule : FeeRule := .fixed 5_000

/-- Eligible notes over the floor 0 of `fixed5000Rule`, of an attempt with the source value
pools Orchard and Ironwood. Orchard has the note 50,000 at the position 0. Ironwood has the
notes 5,000 at the position 0, 60,000 at 1 and 7,000 at 2. -/
def crossingNotes : EligibleNotes fixed5000Rule.floor :=
  { attemptSources := PoolSet.ofBools false true true
    notes := fun
      | .sapling => []
      | .orchard => [note 50_000 0]
      | .ironwood => [note 5_000 0, note 60_000 1, note 7_000 2]
    distinctPositions := by decide
    floor_lt_value := by decide
    notes_of_not_source := by decide }

/-- The selection of the Orchard note. -/
def orchardNote : Selection crossingNotes :=
  { notes := fun
      | .orchard => [note 50_000 0]
      | _ => []
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The family with the Orchard note as the notes of the earlier value pools, Ironwood as the
last value pool, and the Ironwood notes in the order of their positions. -/
def crossingFamily : Family crossingNotes :=
  { earlier := orchardNote
    last := .ironwood
    order := crossingNotes.notes .ironwood
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The context `orchardSourceContext` with the mode fee under `fixed5000Rule`. The account can
receive change only in Orchard, which is in the first stage of closure, and the change strategy
lists change there also beside another source class. -/
def crossingContext : RuleContext := orchardSourceContext.withModeFee nu8Layout fixed5000Rule

/-- One change output in Orchard is not a lower-bound mode for the members, because Ironwood is
another source value pool. The member with the count 1 holds the Orchard note and the Ironwood
note 5,000, has the surplus 10,000 and is sufficient. The members with the counts 2 and 3 hold
65,000 and 72,000 in Ironwood, at least the 45,000 that leave the transaction apart from the
payments in Orchard, so rule V2 fails for Orchard. The binary search on `1 … 3` evaluates the
probe at 2 and at 3, and returns `none`, although the member with the count 1 is sufficient. -/
example :
    ¬ LowerBoundMode crossingContext (crossingFamily.member 1).candidate orchardOne ∧
      crossingContext.surplus (crossingFamily.member 1).candidate orchardOne = 10_000 ∧
      Sufficient crossingContext (crossingFamily.member 1).candidate orchardOne ∧
      ¬ Sufficient crossingContext (crossingFamily.member 2).candidate orchardOne ∧
      ¬ Sufficient crossingContext (crossingFamily.member 3).candidate orchardOne ∧
      probes (crossingFamily.probe nu8Layout fixed5000Rule crossingContext orchardOne) 1 3 =
        [2, 3] ∧
      crossingFamily.leastCount nu8Layout fixed5000Rule crossingContext orchardOne 3 = none := by
  decide

/-- The restriction to lower-bound modes is needed. Without the hypothesis that the change mode
is a lower-bound mode for the member, the statement of `Family.sufficient_member_of_le` is
false. -/
example :
    ¬ ∀ (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule)
      (e : EligibleNotes rule.floor) (F : Family e) (m : ChangeMode) (a b : Nat),
      ctx.HasModeFee lctx rule → e.totalValue ≤ MAX_MONEY → 1 ≤ a → a ≤ b →
        Sufficient ctx (F.member a).candidate m → Sufficient ctx (F.member b).candidate m := by
  intro h
  have hsuff := h crossingContext nu8Layout fixed5000Rule crossingNotes crossingFamily
    orchardOne 1 2 (RuleContext.withModeFee_hasModeFee _ _ _) (by decide) (by decide)
    (by decide) (by decide)
  exact absurd hsuff (by decide)

end InputSelection.Examples.FamilyCases
