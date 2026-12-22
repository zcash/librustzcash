import InputSelection.Mode
import InputSelection.RuleV2
import InputSelection.ChangeThreshold

/-!
# Rules V3 and V0, admissible and sufficient candidates

This module defines rule V3, rule V0 and the surplus of a candidate in a change mode. It
defines the surplus for a given fee, and the first value pool in the pool order at which
rule V2 fails. It defines when a candidate is admissible in a change mode, and when a
candidate is sufficient in a change mode.

* Rule V3: the change strategy of the wallet lists, for the source value pools of the
  candidate, a change mode with the change target of the change mode. Rule V3 depends on
  the change target alone, not on the number of change outputs or their least values.
* Rule V0: the payouts plus the mode fee are worth at most the sum of the input totals.
* A candidate is admissible in a change mode when rule V3 holds, the sum of the input
  totals is at most `MAX_MONEY`, and rules V0, V2 and V1 hold, with rule V2 and rule V1
  at the surplus.
* A candidate is sufficient in a change mode when the candidate is admissible in the
  change mode and the surplus is at least the change threshold of the change mode.

The wallet applies the rules in the order V3, V0, V2, V1, and reports the first rule that
fails. After rule V3 and before rule V0, the wallet computes the mode fee and tests that
the sum of the input totals is at most `MAX_MONEY`. Only the reported failure depends on
the order. A candidate is admissible when all the conditions hold, in every order.

The wallet applies the rules only to candidates with two properties. First, the caller
permits the wallet to spend from each source value pool, and each source value pool is
usable. Second, the spend counts and the input totals agree. Neither property is part of
any of the rules. The theorems that need them take them as hypotheses.

The surplus `ctx.surplus c m` is a natural number. When rule V0 holds, the surplus
satisfies the balance equation `sumPools c.totals = po.total + fee + r` of the module
`InputSelection.Payouts`, with `po` the payouts and `fee` the mode fee. The checked
surplus `ctx.surplus? c m` is `none` exactly when rule V0 fails.
-/

namespace InputSelection

/-! ## Rule V3 -/

/-- Rule V3. The argument `ctx` is the context, `c` is the candidate, and `m` is the change
mode. The proposition is that some element `m'` of `ctx.changeModes c.sources` has the
change target of `m`: `m'.target = m.target`. The change strategy of the wallet lists `m'`
for the source value pools of `c`. The numbers of change outputs and the least values of
`m` and `m'` do not enter rule V3. -/
def RuleV3 (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  ∃ m' ∈ ctx.changeModes c.sources, m'.target = m.target

/-- Rule V3 is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Decidable (RuleV3 ctx c m) :=
  inferInstanceAs (Decidable (∃ m' ∈ ctx.changeModes c.sources, m'.target = m.target))

/-- If the change strategy of the wallet lists the change mode `m` for the source value
pools of `c`, then rule V3 holds for `m`. -/
theorem ruleV3_of_mem {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hmem : m ∈ ctx.changeModes c.sources) : RuleV3 ctx c m :=
  ⟨m, hmem, rfl⟩

/-- Let rule V3 hold, and let the change of `m` go to the value pool `x`. Then the change
strategy of the wallet lists, for the source value pools of `c`, a change mode whose
change goes to `x`. -/
theorem ruleV3_listed {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {x : Pool}
    (hv3 : RuleV3 ctx c m) (hdest : changePool m.destination = some x) :
    ∃ m' ∈ ctx.changeModes c.sources, changePool m'.destination = some x := by
  obtain ⟨m', hmem, htarget⟩ := hv3
  exact ⟨m', hmem, (ChangeMode.changePool_destination_eq_of_target_eq htarget).trans hdest⟩

/-! ## Rule V0 and the surplus -/

/-- Rule V0. The argument `ctx` is the context, `c` is the candidate, and `m` is the change
mode. The proposition is `ctx.payouts.total + ctx.modeFee m c.counts ≤ sumPools c.totals`:
the payouts with the ZIP 233 amount, plus the mode fee, are worth at most the sum of the
input totals. -/
def RuleV0 (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  ctx.payouts.total + ctx.modeFee m c.counts ≤ sumPools c.totals

/-- Rule V0 is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Decidable (RuleV0 ctx c m) :=
  inferInstanceAs (Decidable (ctx.payouts.total + ctx.modeFee m c.counts ≤ sumPools c.totals))

namespace RuleContext

/-- The surplus of a candidate in a change mode. The argument `ctx` is the context, `c` is
the candidate, and `m` is the change mode. The result is the sum of the input totals,
minus `ctx.payouts.total`, minus the mode fee `ctx.modeFee m c.counts`. For natural
numbers, `a - b` is 0 when `a < b`, so the result is the surplus only when rule V0
holds. -/
def surplus (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Nat :=
  sumPools c.totals - (ctx.payouts.total + ctx.modeFee m c.counts)

/-- The checked surplus of a candidate in a change mode. The argument `ctx` is the
context, `c` is the candidate, and `m` is the change mode. The result is
`some (ctx.surplus c m)` when rule V0 holds, and `none` otherwise. -/
def surplus? (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Option Nat :=
  if RuleV0 ctx c m then some (ctx.surplus c m) else none

/-- If the balance equation
`sumPools c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r` holds, then the
surplus `ctx.surplus c m` is `r`. -/
theorem surplus_eq_of_balance {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {r : Nat}
    (hbalance : sumPools c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r) :
    ctx.surplus c m = r := by
  unfold surplus
  omega

/-- If rule V0 fails, then the surplus `ctx.surplus c m` is 0. -/
theorem surplus_eq_zero_of_not_ruleV0 {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hv0 : ¬ RuleV0 ctx c m) : ctx.surplus c m = 0 := by
  unfold RuleV0 at hv0
  unfold surplus
  omega

/-- The checked surplus is `some r` exactly when the balance equation
`sumPools c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r` holds. -/
theorem surplus?_eq_some_iff {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    {r : Nat} :
    ctx.surplus? c m = some r ↔
      sumPools c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r := by
  unfold surplus?
  by_cases hv0 : RuleV0 ctx c m
  · rw [ite_eq_left hv0, Option.some.injEq]
    unfold RuleV0 at hv0
    unfold surplus
    omega
  · rw [ite_eq_right hv0]
    unfold RuleV0 at hv0
    constructor
    · intro h
      cases h
    · intro h
      omega

/-- The checked surplus is `none` exactly when rule V0 fails. -/
theorem surplus?_eq_none_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    ctx.surplus? c m = none ↔ ¬ RuleV0 ctx c m := by
  unfold surplus?
  by_cases hv0 : RuleV0 ctx c m
  · rw [ite_eq_left hv0]
    exact ⟨fun h _ => (nomatch h), fun h => absurd hv0 h⟩
  · rw [ite_eq_right hv0]
    exact ⟨fun _ => hv0, fun _ => rfl⟩

/-- Under rule V0, the checked surplus is `some (ctx.surplus c m)`. -/
theorem surplus?_of_ruleV0 {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hv0 : RuleV0 ctx c m) : ctx.surplus? c m = some (ctx.surplus c m) := by
  unfold surplus?
  rw [ite_eq_left hv0]

/-- The checked surplus is `some r` exactly when rule V0 holds and the surplus
`ctx.surplus c m` is `r`. -/
theorem surplus?_eq_some_iff_ruleV0 {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    {r : Nat} : ctx.surplus? c m = some r ↔ (RuleV0 ctx c m ∧ ctx.surplus c m = r) := by
  unfold surplus?
  by_cases hv0 : RuleV0 ctx c m
  · rw [ite_eq_left hv0, Option.some.injEq]
    exact ⟨fun h => ⟨hv0, h⟩, fun ⟨_, h⟩ => h⟩
  · rw [ite_eq_right hv0]
    exact ⟨fun h => (nomatch h), fun ⟨h, _⟩ => absurd h hv0⟩

/-- The surplus of a candidate for a given fee. The argument `ctx` is the context, `c` is
the candidate, and `fee` is the fee. The result is `sumPools c.totals`, minus
`ctx.payouts.total`, minus `fee`, and 0 when this difference is negative. -/
def surplusWith (ctx : RuleContext) (c : Candidate) (fee : Nat) : Nat :=
  sumPools c.totals - (ctx.payouts.total + fee)

/-- The surplus for the mode fee is the surplus of the candidate:
`ctx.surplusWith c (ctx.modeFee m c.counts) = ctx.surplus c m`. -/
theorem surplusWith_modeFee (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    ctx.surplusWith c (ctx.modeFee m c.counts) = ctx.surplus c m :=
  rfl

/-- The surplus for a fee is at most the sum of the input totals. -/
theorem surplusWith_le_sumPools (ctx : RuleContext) (c : Candidate) (fee : Nat) :
    ctx.surplusWith c fee ≤ sumPools c.totals :=
  Nat.sub_le _ _

/-- Range lemma for a fee plus the surplus for that fee. If the sum of the input totals is
at most `MAX_MONEY`, and `ctx.payouts.total + fee` is at most that sum, then
`fee + ctx.surplusWith c fee` is at most `MAX_MONEY`. -/
theorem fee_add_surplusWith_le_maxMoney {ctx : RuleContext} {c : Candidate} {fee : Nat}
    (hmax : sumPools c.totals ≤ MAX_MONEY) (hv0 : ctx.payouts.total + fee ≤ sumPools c.totals) :
    fee + ctx.surplusWith c fee ≤ MAX_MONEY := by
  unfold surplusWith
  omega

end RuleContext

/-- Under rule V0, the surplus satisfies the balance equation:
`sumPools c.totals = ctx.payouts.total + ctx.modeFee m c.counts + ctx.surplus c m`. -/
theorem ruleV0_balance {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hv0 : RuleV0 ctx c m) :
    sumPools c.totals = ctx.payouts.total + ctx.modeFee m c.counts + ctx.surplus c m := by
  unfold RuleV0 at hv0
  unfold RuleContext.surplus
  omega

/-- If the balance equation
`sumPools c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r` holds for some `r`,
then rule V0 holds. -/
theorem ruleV0_of_balance {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {r : Nat}
    (hbalance : sumPools c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r) :
    RuleV0 ctx c m := by
  unfold RuleV0
  omega

/-- Range lemma for the mode fee plus the surplus. If the sum of the input totals is at
most `MAX_MONEY` and rule V0 holds, then `ctx.modeFee m c.counts + ctx.surplus c m` is at
most `MAX_MONEY`. The range lemmas of rule V1 have this bound as their hypothesis. -/
theorem ruleV0_modeFee_add_surplus_le_maxMoney {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (hmax : sumPools c.totals ≤ MAX_MONEY) (hv0 : RuleV0 ctx c m) :
    ctx.modeFee m c.counts + ctx.surplus c m ≤ MAX_MONEY :=
  Payouts.fee_add_surplus_le_maxMoney hmax (ruleV0_balance hv0)

/-- Larger input totals with the same spend counts do not lower the surplus. Let `c` and
`c'` have the same spend counts, and let `c.totals x ≤ c'.totals x` for every value pool
`x`. Then the surplus of `c` is at most the surplus of `c'`, in every context and every
change mode. -/
theorem RuleContext.surplus_le_of_totals_le {c c' : Candidate} (hc : c.counts = c'.counts)
    (ht : ∀ x, c.totals x ≤ c'.totals x) (ctx : RuleContext) (m : ChangeMode) :
    ctx.surplus c m ≤ ctx.surplus c' m := by
  have hsum := sumPools_le_sumPools ht
  unfold RuleContext.surplus
  rw [hc]
  omega

/-- Larger input totals with the same spend counts keep rule V0. Let `c` and `c'` have the
same spend counts, and let `c.totals x ≤ c'.totals x` for every value pool `x`. If rule V0
holds for `c` in the change mode `m`, then rule V0 holds for `c'` in `m`. -/
theorem ruleV0_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hc : c.counts = c'.counts) (ht : ∀ x, c.totals x ≤ c'.totals x) (hv0 : RuleV0 ctx c m) :
    RuleV0 ctx c' m := by
  have hsum := sumPools_le_sumPools ht
  unfold RuleV0 at hv0 ⊢
  rw [← hc]
  omega

/-! ## Rule V2 at the surplus -/

/-- Rule V2 at the surplus, for a candidate in a change mode. The argument `ctx` is the
context, `c` is the candidate, and `m` is the change mode. The proposition is rule V2
under the closure states `ctx.closures`, for the spend counts `c.counts`, the input totals
`c.totals`, the payouts `ctx.payouts`, the change destination `m.destination` and the
surplus `ctx.surplus c m`. -/
def RuleContext.RuleV2Holds (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  RuleV2 ctx.closures c.counts c.totals ctx.payouts m.destination (ctx.surplus c m)

/-- Rule V2 at the surplus is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Decidable (ctx.RuleV2Holds c m) :=
  inferInstanceAs (Decidable
    (RuleV2 ctx.closures c.counts c.totals ctx.payouts m.destination (ctx.surplus c m)))

/-- The first value pool in the pool order at which rule V2 fails. The argument `ctx` is
the context, `c` is the candidate, `m` is the change mode, and `r` is the surplus. The
result is `some x` for the first value pool `x` of `Pool.all` for which
`RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r x` does not hold, and
`none` when rule V2 holds at every value pool. -/
def RuleContext.firstRuleV2Failure? (ctx : RuleContext) (c : Candidate) (m : ChangeMode)
    (r : Nat) : Option Pool :=
  Pool.first? fun x =>
    !decide (RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r x)

/-- `ctx.firstRuleV2Failure? c m r` is `none` exactly when rule V2 holds for the surplus
`r`. -/
theorem RuleContext.firstRuleV2Failure?_eq_none_iff (ctx : RuleContext) (c : Candidate)
    (m : ChangeMode) (r : Nat) :
    ctx.firstRuleV2Failure? c m r = none ↔
      RuleV2 ctx.closures c.counts c.totals ctx.payouts m.destination r := by
  unfold firstRuleV2Failure? RuleV2
  rw [Pool.first?_eq_none_iff]
  simp only [Bool.not_eq_eq_eq_not, Bool.not_false, decide_eq_true_eq]

/-- `ctx.firstRuleV2Failure? c m r` is `some x` exactly when rule V2 for the surplus `r`
fails at `x` and holds at every value pool before `x` in the pool order. -/
theorem RuleContext.firstRuleV2Failure?_eq_some_iff (ctx : RuleContext) (c : Candidate)
    (m : ChangeMode) (r : Nat) (x : Pool) :
    ctx.firstRuleV2Failure? c m r = some x ↔
      (¬ RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r x ∧
        ∀ y, y.index < x.index →
          RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r y) := by
  unfold firstRuleV2Failure?
  rw [Pool.first?_eq_some_iff]
  simp only [Bool.not_eq_eq_eq_not, Bool.not_true, Bool.not_false, decide_eq_false_iff_not,
    decide_eq_true_eq]

/-! ## Admissible and sufficient candidates -/

/-- A candidate is admissible in a change mode. The argument `ctx` is the context, `c` is
the candidate, and `m` is the change mode. The proposition is that five conditions hold.
They are listed in the order in which the wallet tests them:

* rule V3: `RuleV3 ctx c m`;
* the sum of the input totals is at most `MAX_MONEY`: `sumPools c.totals ≤ MAX_MONEY`;
* rule V0: `RuleV0 ctx c m`;
* rule V2 at the surplus: `ctx.RuleV2Holds c m`;
* rule V1 at the surplus: `m.RuleV1Admits ctx.settings.dustPolicy (ctx.surplus c m)`. -/
structure Admissible (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop where
  /-- Rule V3 holds. -/
  v3 : RuleV3 ctx c m
  /-- The sum of the input totals is at most `MAX_MONEY`. -/
  inRange : sumPools c.totals ≤ MAX_MONEY
  /-- Rule V0 holds. -/
  v0 : RuleV0 ctx c m
  /-- Rule V2 holds at the surplus. -/
  v2 : ctx.RuleV2Holds c m
  /-- Rule V1 holds at the surplus. -/
  v1 : m.RuleV1Admits ctx.settings.dustPolicy (ctx.surplus c m)

/-- A candidate is admissible exactly when rule V3 holds, the sum of the input totals is
at most `MAX_MONEY`, and rules V0, V2 and V1 hold. -/
theorem admissible_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Admissible ctx c m ↔
      (RuleV3 ctx c m ∧ sumPools c.totals ≤ MAX_MONEY ∧ RuleV0 ctx c m ∧
        ctx.RuleV2Holds c m ∧ m.RuleV1Admits ctx.settings.dustPolicy (ctx.surplus c m)) := by
  constructor
  · intro h
    exact ⟨h.v3, h.inRange, h.v0, h.v2, h.v1⟩
  · intro ⟨h3, hmax, h0, h2, h1⟩
    exact ⟨h3, hmax, h0, h2, h1⟩

/-- Admissibility is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Decidable (Admissible ctx c m) :=
  decidable_of_iff _ (admissible_iff ctx c m).symm

/-- Range lemma for an admissible candidate. If `c` is admissible in `m`, then
`ctx.modeFee m c.counts + ctx.surplus c m` is at most `MAX_MONEY`. -/
theorem admissible_modeFee_add_surplus_le_maxMoney {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) :
    ctx.modeFee m c.counts + ctx.surplus c m ≤ MAX_MONEY :=
  ruleV0_modeFee_add_surplus_le_maxMoney h.inRange h.v0

/-- Range lemma for the mode fee of an admissible candidate. If `c` is admissible in `m`,
then `ctx.modeFee m c.counts` is at most `MAX_MONEY`. -/
theorem admissible_modeFee_le_maxMoney {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) : ctx.modeFee m c.counts ≤ MAX_MONEY := by
  have hle := admissible_modeFee_add_surplus_le_maxMoney h
  omega

/-- A candidate is sufficient in a change mode. The argument `ctx` is the context, `c` is
the candidate, and `m` is the change mode. The proposition is that `c` is admissible in
`m`, and the surplus `ctx.surplus c m` is at least the change threshold
`m.changeThreshold ctx.settings.dustPolicy`. -/
structure Sufficient (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop where
  /-- The candidate is admissible in the change mode. -/
  admissible : Admissible ctx c m
  /-- The surplus is at least the change threshold. -/
  changeThreshold_le : m.changeThreshold ctx.settings.dustPolicy ≤ ctx.surplus c m

/-- A candidate is sufficient exactly when the candidate is admissible and the surplus is
at least the change threshold. -/
theorem sufficient_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Sufficient ctx c m ↔
      (Admissible ctx c m ∧ m.changeThreshold ctx.settings.dustPolicy ≤ ctx.surplus c m) := by
  constructor
  · intro h
    exact ⟨h.admissible, h.changeThreshold_le⟩
  · intro ⟨ha, hle⟩
    exact ⟨ha, hle⟩

/-- Sufficiency is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Decidable (Sufficient ctx c m) :=
  decidable_of_iff _ (sufficient_iff ctx c m).symm

/-! ## Rule V2 by the forms -/

/-- Second stage of closure. Let the facts `NoSecondStagePayment`, `ReceiveChangeUsable`
and `ListedCanReceiveChange` hold for the context `ctx`, and let rule V3 hold. Then, for
every value pool `x` in the second stage of closure, `ctx.payouts.paymentCount x = 0`, and
the change of `m` does not go to `x`. -/
theorem ruleV3_secondStage {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hnopay : ctx.NoSecondStagePayment) (hrecv : ctx.ReceiveChangeUsable)
    (hlisted : ctx.ListedCanReceiveChange) (hv3 : RuleV3 ctx c m) :
    ∀ x, ctx.closures x = .secondStage →
      ctx.payouts.paymentCount x = 0 ∧ changePool m.destination ≠ some x := by
  intro x hx
  refine ⟨hnopay x hx, ?_⟩
  intro hdest
  obtain ⟨m', hmem, hdest'⟩ := ruleV3_listed hv3 hdest
  obtain ⟨_, hnotSecond⟩ := hrecv x (hlisted c.sources m' hmem x hdest')
  exact hnotSecond hx

/-- The state "not active". Let the facts `UsableActive`, `PaymentsUsable`,
`ReceiveChangeUsable` and `ListedCanReceiveChange` hold for the context `ctx`. Let every
source value pool of `c` be usable, and let rule V3 hold. Then, for every value pool `x`
that is not active, `c.counts x = 0`, `ctx.payouts.paymentCount x = 0`, and the change of
`m` does not go to `x`. -/
theorem ruleV3_notActive {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hactive : ctx.UsableActive) (hpay : ctx.PaymentsUsable)
    (hrecv : ctx.ReceiveChangeUsable) (hlisted : ctx.ListedCanReceiveChange)
    (husable : ctx.SourcesUsable c) (hv3 : RuleV3 ctx c m) :
    ∀ x, ctx.closures x = .notActive →
      c.counts x = 0 ∧ ctx.payouts.paymentCount x = 0 ∧
        changePool m.destination ≠ some x := by
  intro x hx
  have hnotUsable : ctx.usable x ≠ true := fun hu => hactive x hu hx
  refine ⟨?_, ?_, ?_⟩
  · by_cases hpos : 0 < c.counts x
    · exact absurd (husable x hpos) hnotUsable
    · omega
  · by_cases hpos : 0 < ctx.payouts.paymentCount x
    · exact absurd (hpay x hpos) hnotUsable
    · omega
  · intro hdest
    obtain ⟨m', hmem, hdest'⟩ := ruleV3_listed hv3 hdest
    obtain ⟨hu, _⟩ := hrecv x (hlisted c.sources m' hmem x hdest')
    exact hnotUsable hu

/-- First stage of closure. Let the fact `ListedFirstStageSource` hold for the context
`ctx`, let the spend counts and the input totals of `c` agree, and let rule V3 hold. Then,
for every value pool `x` in the first stage of closure that the change of `m` goes to,
`0 < c.totals x`. -/
theorem ruleV3_firstStage_source {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hfirst : ctx.ListedFirstStageSource) (hagree : c.CountsAgree) (hv3 : RuleV3 ctx c m) :
    ∀ x, ctx.closures x = .firstStage → changePool m.destination = some x →
      0 < c.totals x := by
  intro x hx hdest
  obtain ⟨m', hmem, hdest'⟩ := ruleV3_listed hv3 hdest
  have hsource := hfirst c.sources m' hmem x hdest' hx
  rw [Candidate.sources_eq_true_iff] at hsource
  exact (hagree.totals_pos_iff x).mpr hsource

/-- Rule V2 by the forms, for a candidate in a change mode. Let `ctx.Guarantees` hold, let
the spend counts and the input totals of `c` agree, let every source value pool of `c` be
usable, and let rules V3 and V0 hold. Then the four hypotheses of `ruleV2_iff_forms` hold.
So rule V2 at the surplus holds exactly when the forms
`RuleV2Forms ctx.closures c.totals ctx.payouts m.destination (ctx.modeFee m c.counts)`
hold: for every value pool `x` in the first stage of closure,

* if the change does not go to `x`, then the condition of form 1 holds:
  `ctx.payouts.paymentValue x = 0 ∨ ctx.payouts.paymentValue x < c.totals x`;
* if the change goes to `x`, then the inequality of forms 2 and 3 holds:
  `sumExcept c.totals x < ctx.payouts.outflowExcept (ctx.modeFee m c.counts) x`. -/
theorem ruleV2_iff_forms_of_ruleV3 {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hguar : ctx.Guarantees) (hagree : c.CountsAgree) (husable : ctx.SourcesUsable c)
    (hv3 : RuleV3 ctx c m) (hv0 : RuleV0 ctx c m) :
    ctx.RuleV2Holds c m ↔
      RuleV2Forms ctx.closures c.totals ctx.payouts m.destination (ctx.modeFee m c.counts) :=
  ruleV2_iff_forms (ruleV0_balance hv0)
    (ruleV3_secondStage hguar.noSecondStagePayment hguar.receiveChangeUsable
      hguar.listedCanReceiveChange hv3)
    (ruleV3_notActive hguar.usableActive hguar.paymentsUsable hguar.receiveChangeUsable
      hguar.listedCanReceiveChange husable hv3)
    (ruleV3_firstStage_source hguar.listedFirstStageSource hagree hv3)

/-! ## Rule V1 as the last rule -/

/-- Let rule V3 hold, let the sum of the input totals be at most `MAX_MONEY`, and let rules
V0 and V2 hold. Then the candidate is admissible exactly when rule V1 holds at the
surplus. -/
theorem admissible_iff_ruleV1 {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hv3 : RuleV3 ctx c m) (hmax : sumPools c.totals ≤ MAX_MONEY) (hv0 : RuleV0 ctx c m)
    (hv2 : ctx.RuleV2Holds c m) :
    Admissible ctx c m ↔ m.RuleV1Admits ctx.settings.dustPolicy (ctx.surplus c m) :=
  ⟨fun h => h.v1, fun h1 => ⟨hv3, hmax, hv0, hv2, h1⟩⟩

/-- One change output under `allowDustChange`. Let rule V3 hold for one change output in
the value pool `x`, let the sum of the input totals be at most `MAX_MONEY`, and let rules V0
and V2 hold. Then the candidate is admissible in the context
`ctx.withDustAction .allowDustChange`, which differs from `ctx` only in the dust action. -/
theorem admissible_withDustAction_allowDustChange {ctx : RuleContext} {c : Candidate}
    {x : Pool} (hv3 : RuleV3 ctx c (.shielded x .one)) (hmax : sumPools c.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.shielded x .one)) (hv2 : ctx.RuleV2Holds c (.shielded x .one)) :
    Admissible (ctx.withDustAction .allowDustChange) c (.shielded x .one) :=
  ⟨hv3, hmax, hv0, hv2, trivial⟩

/-- One change output under `allowDustChange`. Let rule V3 hold for one change output in
the value pool `x`, let the sum of the input totals be at most `MAX_MONEY`, and let rules V0
and V2 hold. Then the candidate is sufficient in the context
`ctx.withDustAction .allowDustChange`, which differs from `ctx` only in the dust action. -/
theorem sufficient_withDustAction_allowDustChange {ctx : RuleContext} {c : Candidate}
    {x : Pool} (hv3 : RuleV3 ctx c (.shielded x .one)) (hmax : sumPools c.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.shielded x .one)) (hv2 : ctx.RuleV2Holds c (.shielded x .one)) :
    Sufficient (ctx.withDustAction .allowDustChange) c (.shielded x .one) :=
  ⟨admissible_withDustAction_allowDustChange hv3 hmax hv0 hv2, Nat.zero_le _⟩

/-- One change output with the surplus 0. Let rule V3 hold for one change output in the
value pool `x`, let the sum of the input totals be at most `MAX_MONEY`, let rules V0 and V2
hold, and let the surplus be 0. Then the candidate is admissible under every dust
action. -/
theorem admissible_one_of_surplus_eq_zero {ctx : RuleContext} {c : Candidate} {x : Pool}
    (hv3 : RuleV3 ctx c (.shielded x .one)) (hmax : sumPools c.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.shielded x .one)) (hv2 : ctx.RuleV2Holds c (.shielded x .one))
    (hzero : ctx.surplus c (.shielded x .one) = 0) :
    Admissible ctx c (.shielded x .one) := by
  refine ⟨hv3, hmax, hv0, hv2, ?_⟩
  rw [ChangeMode.ruleV1Admits_iff_changeThreshold]
  exact Or.inr ⟨hzero, rfl⟩

/-! ## Sufficient candidates -/

/-- A sufficient candidate is admissible. -/
theorem sufficient_admissible {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (h : Sufficient ctx c m) : Admissible ctx c m :=
  h.admissible

/-- An admissible candidate is sufficient, or its surplus is 0 and the change mode has one
change output. -/
theorem admissible_sufficient_or_surplus_eq_zero {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) :
    Sufficient ctx c m ∨ (ctx.surplus c m = 0 ∧ m.IsOneOutput) := by
  have h1 := h.v1
  rw [ChangeMode.ruleV1Admits_iff_changeThreshold] at h1
  cases h1 with
  | inl hle => exact Or.inl ⟨h, hle⟩
  | inr hzero => exact Or.inr hzero

/-- One change output under `allowDustChange` or `addDustToFee`. Every candidate that is
admissible in one change output in the value pool `x` is sufficient in it. -/
theorem sufficient_of_admissible_one_of_ne_reject {ctx : RuleContext} {c : Candidate}
    {x : Pool} (haction : ctx.settings.dustPolicy.action ≠ .reject)
    (h : Admissible ctx c (.shielded x .one)) : Sufficient ctx c (.shielded x .one) := by
  refine ⟨h, ?_⟩
  rw [ChangeMode.changeThreshold_one_of_ne_reject haction x]
  exact Nat.zero_le _

/-- One change output under `reject`. A candidate that is admissible in one change output
in the value pool `x` is sufficient in it exactly when the surplus is at least the policy
dust threshold. -/
theorem sufficient_iff_one_reject {ctx : RuleContext} {c : Candidate} {x : Pool}
    (haction : ctx.settings.dustPolicy.action = .reject)
    (h : Admissible ctx c (.shielded x .one)) :
    Sufficient ctx c (.shielded x .one) ↔
      ctx.settings.dustPolicy.dustThreshold ≤ ctx.surplus c (.shielded x .one) := by
  rw [sufficient_iff, ChangeMode.changeThreshold_one_of_reject haction x]
  exact ⟨fun hs => hs.2, fun hle => ⟨h, hle⟩⟩

/-- One change output with the surplus 0. A candidate that is admissible in one change
output in the value pool `x`, with the surplus 0, is sufficient exactly when the dust
action is not `reject` or the policy dust threshold is 0. -/
theorem sufficient_one_of_surplus_eq_zero_iff {ctx : RuleContext} {c : Candidate} {x : Pool}
    (h : Admissible ctx c (.shielded x .one)) (hzero : ctx.surplus c (.shielded x .one) = 0) :
    Sufficient ctx c (.shielded x .one) ↔
      ¬ (ctx.settings.dustPolicy.action = .reject ∧
        0 < ctx.settings.dustPolicy.dustThreshold) := by
  by_cases haction : ctx.settings.dustPolicy.action = .reject
  · rw [sufficient_iff_one_reject haction h, hzero]
    constructor
    · intro hle ⟨_, hpos⟩
      omega
    · intro hnot
      have hT : ¬ 0 < ctx.settings.dustPolicy.dustThreshold := fun hpos => hnot ⟨haction, hpos⟩
      omega
  · exact ⟨fun _ ⟨hr, _⟩ => haction hr,
      fun _ => sufficient_of_admissible_one_of_ne_reject haction h⟩

/-- A split. A candidate is sufficient in the change outputs `.split s` in the value pool
`x` exactly when the candidate is admissible in them. -/
theorem sufficient_iff_admissible_split (ctx : RuleContext) (c : Candidate) (x : Pool)
    (s : Split) :
    Sufficient ctx c (.shielded x (.split s)) ↔ Admissible ctx c (.shielded x (.split s)) :=
  ⟨sufficient_admissible, fun h => ⟨h, h.v1⟩⟩

/-! ## Rule V1 for an admissible candidate -/

/-- For an admissible candidate, rule V1 returns a result for the mode fee and the
surplus. -/
theorem admissible_applyRuleV1_isSome {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (h : Admissible ctx c m) :
    (m.applyRuleV1 ctx.settings (ctx.modeFee m c.counts) (ctx.surplus c m)).isSome :=
  (ChangeMode.applyRuleV1_isSome_iff ctx.settings m _ _).mpr h.v1

/-- For an admissible candidate, let `res` be the result of rule V1 for the mode fee and
the surplus. Then rule V2 holds when the change outputs together are worth
`res.changeValues.sum`. For every value pool, the rule of its closure state then holds for
the spends and the outputs in that value pool, with change outputs worth
`res.changeValues.sum`. -/
theorem admissible_ruleV2_of_applyRuleV1 {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    {res : RuleV1Result} (h : Admissible ctx c m)
    (hres : m.applyRuleV1 ctx.settings (ctx.modeFee m c.counts) (ctx.surplus c m) = some res) :
    RuleV2 ctx.closures c.counts c.totals ctx.payouts m.destination res.changeValues.sum := by
  cases m with
  | shielded x outputs => exact ruleV1_preserves_ruleV2 h.v2 hres

/-! ## Where an admissible candidate has outputs and spends -/

/-- The change of an admissible candidate. Let the fact `ListedFirstStageSource` hold for
the context `ctx`, and let `c` be admissible in `m`. If the change of `m` goes to the value
pool `x`, then `x` is open, or `x` is in the first stage of closure and is a source value
pool of `c`. -/
theorem admissible_changePool {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hfirst : ctx.ListedFirstStageSource) (h : Admissible ctx c m) :
    ∀ x, changePool m.destination = some x →
      ctx.closures x = .notClosed ∨ (ctx.closures x = .firstStage ∧ 0 < c.counts x) := by
  intro x hdest
  have hv2 : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) x := h.v2 x
  cases hstate : ctx.closures x with
  | notClosed => exact Or.inl rfl
  | firstStage =>
    obtain ⟨m', hmem, hdest'⟩ := ruleV3_listed h.v3 hdest
    have hsource := hfirst c.sources m' hmem x hdest' hstate
    exact Or.inr ⟨rfl, (Candidate.sources_eq_true_iff c x).mp hsource⟩
  | secondStage =>
    obtain ⟨_, hne⟩ := (ruleV2At_secondStage_iff hstate).mp hv2
    exact absurd hdest hne
  | notActive =>
    obtain ⟨_, _, hne⟩ := (ruleV2At_notActive_iff hstate).mp hv2
    exact absurd hdest hne

/-- An admissible candidate has no output in a value pool in the second stage of closure
or not active. If `c` is admissible in `m`, and the value pool `x` is in the second stage
of closure or not active, then `ctx.payouts.outputCountIn m.destination x = 0`. -/
theorem admissible_outputCountIn_eq_zero {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) :
    ∀ x, (ctx.closures x = .secondStage ∨ ctx.closures x = .notActive) →
      ctx.payouts.outputCountIn m.destination x = 0 := by
  intro x hx
  have hv2 : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) x := h.v2 x
  cases hx with
  | inl hsecond =>
    obtain ⟨hq, hne⟩ := (ruleV2At_secondStage_iff hsecond).mp hv2
    exact (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩
  | inr hinactive =>
    obtain ⟨_, hq, hne⟩ := (ruleV2At_notActive_iff hinactive).mp hv2
    exact (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩

/-- An admissible candidate spends nothing from a value pool that is not active. If `c` is
admissible in `m`, and the value pool `x` is not active, then `c.counts x = 0`. -/
theorem admissible_counts_eq_zero_of_notActive {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) :
    ∀ x, ctx.closures x = .notActive → c.counts x = 0 := by
  intro x hx
  obtain ⟨hn, _, _⟩ := (ruleV2At_notActive_iff hx).mp (h.v2 x)
  exact hn

end InputSelection
