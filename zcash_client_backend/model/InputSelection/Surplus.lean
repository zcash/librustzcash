import InputSelection.RuleContext
import InputSelection.RuleV2
import InputSelection.ChangeThreshold

/-!
# Rules V3 and V0, and the surplus

This module defines rule V3, rule V0 and the surplus of a candidate in a change mode, and the
surplus for a given fee.

* Rule V3: the change strategy of the wallet lists, for the source value pools of the
  candidate, a change mode with the change target of the change mode. Rule V3 depends on
  the change target alone, not on the number of change outputs or their least values.
* Rule V0: the payouts plus the mode fee are worth at most the sum of the input totals.

The surplus `ctx.surplus c m` is a natural number. When rule V0 holds, the surplus
satisfies the balance equation `sumClasses c.totals = po.total + fee + r` of the module
`InputSelection.Payouts`, with `po` the payouts and `fee` the mode fee. The checked
surplus `ctx.surplus? c m` is `none` exactly when rule V0 fails.

Rule V3 depends on the change target alone (`ruleV3_iff_of_target_eq`). The module holds the
theorems about rule V0 and the surplus: rule V0 as an inequality
(`ruleV0_iff`), the balance equation under rule V0 (`ruleV0_balance`, `ruleV0_of_balance`), the
range of the mode fee plus the surplus (`ruleV0_modeFee_add_surplus_le_maxMoney`), and the surplus
and rule V0 for larger input totals with the same spend counts
(`RuleContext.surplus_le_of_totals_le`, `ruleV0_of_totals_le`).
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

/-- Rule V3 depends on the change target alone. If `m'.target = m.target`, then rule V3 holds for
`m'` exactly when it holds for `m`. -/
theorem ruleV3_iff_of_target_eq {m m' : ChangeMode} (htarget : m'.target = m.target)
    (ctx : RuleContext) (c : Candidate) : RuleV3 ctx c m' ↔ RuleV3 ctx c m := by
  unfold RuleV3
  rw [htarget]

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
mode. The proposition is `ctx.payouts.total + ctx.modeFee m c.counts ≤ sumClasses c.totals`:
the payouts with the ZIP 233 amount, plus the mode fee, are worth at most the sum of the
input totals. -/
def RuleV0 (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  ctx.payouts.total + ctx.modeFee m c.counts ≤ sumClasses c.totals

/-- Rule V0 is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Decidable (RuleV0 ctx c m) :=
  inferInstanceAs (Decidable (ctx.payouts.total + ctx.modeFee m c.counts ≤ sumClasses c.totals))

/-- Rule V0 holds exactly when the payouts with the ZIP 233 amount plus the mode fee are worth at
most the sum of the input totals. -/
theorem ruleV0_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    RuleV0 ctx c m ↔ ctx.payouts.total + ctx.modeFee m c.counts ≤ sumClasses c.totals :=
  Iff.rfl

namespace RuleContext

/-- The surplus of a candidate in a change mode. The argument `ctx` is the context, `c` is
the candidate, and `m` is the change mode. The result is the sum of the input totals,
minus `ctx.payouts.total`, minus the mode fee `ctx.modeFee m c.counts`. For natural
numbers, `a - b` is 0 when `a < b`, so the result is the surplus only when rule V0
holds. -/
def surplus (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Nat :=
  sumClasses c.totals - (ctx.payouts.total + ctx.modeFee m c.counts)

/-- The checked surplus of a candidate in a change mode. The argument `ctx` is the
context, `c` is the candidate, and `m` is the change mode. The result is
`some (ctx.surplus c m)` when rule V0 holds, and `none` otherwise. -/
def surplus? (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Option Nat :=
  if RuleV0 ctx c m then some (ctx.surplus c m) else none

/-- If the balance equation
`sumClasses c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r` holds, then the
surplus `ctx.surplus c m` is `r`. -/
theorem surplus_eq_of_balance {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {r : Nat}
    (hbalance : sumClasses c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r) :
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
`sumClasses c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r` holds. -/
theorem surplus?_eq_some_iff {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    {r : Nat} :
    ctx.surplus? c m = some r ↔
      sumClasses c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r := by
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
the candidate, and `fee` is the fee. The result is `sumClasses c.totals`, minus
`ctx.payouts.total`, minus `fee`, and 0 when this difference is negative. -/
def surplusWith (ctx : RuleContext) (c : Candidate) (fee : Nat) : Nat :=
  sumClasses c.totals - (ctx.payouts.total + fee)

/-- The surplus for the mode fee is the surplus of the candidate:
`ctx.surplusWith c (ctx.modeFee m c.counts) = ctx.surplus c m`. -/
theorem surplusWith_modeFee (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    ctx.surplusWith c (ctx.modeFee m c.counts) = ctx.surplus c m :=
  rfl

/-- The surplus for a fee is at most the sum of the input totals. -/
theorem surplusWith_le_sumClasses (ctx : RuleContext) (c : Candidate) (fee : Nat) :
    ctx.surplusWith c fee ≤ sumClasses c.totals :=
  Nat.sub_le _ _

/-- Range lemma for a fee plus the surplus for that fee. If the sum of the input totals is
at most `MAX_MONEY`, and `ctx.payouts.total + fee` is at most that sum, then
`fee + ctx.surplusWith c fee` is at most `MAX_MONEY`. -/
theorem fee_add_surplusWith_le_maxMoney {ctx : RuleContext} {c : Candidate} {fee : Nat}
    (hmax : sumClasses c.totals ≤ MAX_MONEY) (hv0 : ctx.payouts.total + fee ≤ sumClasses c.totals) :
    fee + ctx.surplusWith c fee ≤ MAX_MONEY := by
  unfold surplusWith
  omega

end RuleContext

/-- Under rule V0, the surplus satisfies the balance equation:
`sumClasses c.totals = ctx.payouts.total + ctx.modeFee m c.counts + ctx.surplus c m`. -/
theorem ruleV0_balance {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hv0 : RuleV0 ctx c m) :
    sumClasses c.totals = ctx.payouts.total + ctx.modeFee m c.counts + ctx.surplus c m := by
  unfold RuleV0 at hv0
  unfold RuleContext.surplus
  omega

/-- If the balance equation
`sumClasses c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r` holds for some `r`,
then rule V0 holds. -/
theorem ruleV0_of_balance {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {r : Nat}
    (hbalance : sumClasses c.totals = ctx.payouts.total + ctx.modeFee m c.counts + r) :
    RuleV0 ctx c m := by
  unfold RuleV0
  omega

/-- Range lemma for the mode fee plus the surplus. If the sum of the input totals is at
most `MAX_MONEY` and rule V0 holds, then `ctx.modeFee m c.counts + ctx.surplus c m` is at
most `MAX_MONEY`. The range lemmas of rule V1 have this bound as their hypothesis. -/
theorem ruleV0_modeFee_add_surplus_le_maxMoney {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (hmax : sumClasses c.totals ≤ MAX_MONEY) (hv0 : RuleV0 ctx c m) :
    ctx.modeFee m c.counts + ctx.surplus c m ≤ MAX_MONEY :=
  Payouts.fee_add_surplus_le_maxMoney hmax (ruleV0_balance hv0)

/-- Larger input totals with the same spend counts do not lower the surplus. Let `c` and
`c'` have the same spend counts, and let `c.totals k ≤ c'.totals k` for every input class
`k`. Then the surplus of `c` is at most the surplus of `c'`, in every context and every
change mode. -/
theorem RuleContext.surplus_le_of_totals_le {c c' : Candidate} (hc : c.counts = c'.counts)
    (ht : ∀ k, c.totals k ≤ c'.totals k) (ctx : RuleContext) (m : ChangeMode) :
    ctx.surplus c m ≤ ctx.surplus c' m := by
  have hsum := sumClasses_le_sumClasses ht
  unfold RuleContext.surplus
  rw [hc]
  omega

/-- Rule V0 holds with larger input totals and the same spend counts. Let `c` and `c'` have the
same spend counts, and let `c.totals k ≤ c'.totals k` for every input class `k`. If rule V0
holds for `c` in the change mode `m`, then rule V0 holds for `c'` in `m`. -/
theorem ruleV0_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hc : c.counts = c'.counts) (ht : ∀ k, c.totals k ≤ c'.totals k) (hv0 : RuleV0 ctx c m) :
    RuleV0 ctx c' m := by
  have hsum := sumClasses_le_sumClasses ht
  unfold RuleV0 at hv0 ⊢
  rw [← hc]
  omega

end InputSelection
