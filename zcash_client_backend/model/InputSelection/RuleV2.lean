import InputSelection.Closure
import InputSelection.PayoutsRange

/-!
# Rule V2

Rule V2 is the condition that, for every value pool, the rule of its closure state holds
for the spends and the outputs of the transaction in that value pool. When the
transaction has a shielded change output, the outputs in the value pool of the shielded
change are the payments there and the shielded change outputs, worth the payments plus
the whole surplus. In every other value pool, the outputs are the payments there. When
the transaction has no shielded change output, the outputs in every value pool are the
payments there, whatever the surplus is.

An input from outside a value pool `x` is an input of an input class other than the notes of `x`.
The number of them is the sum of the spend counts of these input classes. For a value pool `x` in
the first stage of closure, rule V2 fails for a transaction with a payment or a change output in `x`
and an input from outside `x`, whatever the input totals are (`not_ruleV2At_of_outputCountIn_pos`).

For a value pool `x` in the first stage of closure, rule V2 has two forms:

* form 1: the change does not go to `x`. Rule V2 holds exactly when `x` holds no payment, or the
  transaction has no input from outside `x` and the payments in `x` are worth 0 or less than the
  spends there (`ruleV2At_form1_iff`);
* form 2: the change goes to `x`. Rule V2 holds exactly when the transaction has no input from
  outside `x`, and the value that leaves the transaction apart from the payments in `x` is positive
  (`ruleV2At_form2_iff`).

A source value pool of a transaction is a value pool from which the transaction spends at least one
note: a value pool with a positive spend count. Form 2 has three hypotheses beside the closure state
and the destination of the change: the notes of the value pool of the shielded change have a
positive input total; every input class with the spend count 0 has the input total 0; and the
balance equation `sumClasses t = po.total + fee + r` holds. Without the balance equation, for the
sum of the input totals minus the payouts and the fee as a natural number, rule V2 has one more
condition in form 2: the payments in `x` are worth less than the spends there
(`ruleV2At_form2_sub_iff`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Rule V2 -/

/-- What a transaction does in one value pool, under rule V2. The argument `n` is the
spend counts, `t` is the input totals, `po` is the payouts of the request, `dest` is the
change destination, `r` is the surplus, and `x` is the value pool. The result has these
fields:

* the number of spends is `n (.notes x)`, and the value of the spends is `t (.notes x)`;
* the number of inputs from outside `x` is `sumClassesExcept n (.notes x)`: the sum of the spend
  counts of the input classes other than the notes of `x`;
* the number of outputs is `po.outputCountIn dest x`: the number of payments in `x`,
  plus the number of shielded change outputs when the change goes to `x`;
* the value of the outputs is `po.outputValueIn dest r x`: the value of the payments in
  `x`, plus the whole surplus `r` when the change goes to `x`. -/
def RuleV2.usageIn (n : SpendCounts) (t : InputTotals) (po : Payouts)
    (dest : ChangeDestination) (r : Nat) (x : Pool) : PoolUsage :=
  { spendCount := n (.notes x)
    spendValue := t (.notes x)
    outsideCount := sumClassesExcept n (.notes x)
    outputCount := po.outputCountIn dest x
    outputValue := po.outputValueIn dest r x }

namespace RuleV2

variable (n : SpendCounts) (t : InputTotals) (po : Payouts) (dest : ChangeDestination)
  (r : Nat) (x : Pool)

/-- The number of spends of `usageIn n t po dest r x` is `n (.notes x)`. -/
@[simp]
theorem usageIn_spendCount : (usageIn n t po dest r x).spendCount = n (.notes x) :=
  rfl

/-- The value of the spends of `usageIn n t po dest r x` is `t (.notes x)`. -/
@[simp]
theorem usageIn_spendValue : (usageIn n t po dest r x).spendValue = t (.notes x) :=
  rfl

/-- The number of inputs from outside the value pool of `usageIn n t po dest r x` is
`sumClassesExcept n (.notes x)`. -/
@[simp]
theorem usageIn_outsideCount :
    (usageIn n t po dest r x).outsideCount = sumClassesExcept n (.notes x) :=
  rfl

/-- The number of outputs of `usageIn n t po dest r x` is `po.outputCountIn dest x`. -/
@[simp]
theorem usageIn_outputCount :
    (usageIn n t po dest r x).outputCount = po.outputCountIn dest x :=
  rfl

/-- The value of the outputs of `usageIn n t po dest r x` is
`po.outputValueIn dest r x`. -/
@[simp]
theorem usageIn_outputValue :
    (usageIn n t po dest r x).outputValue = po.outputValueIn dest r x :=
  rfl

/-- `usageIn n t po dest r x` is consistent: with no output in the value pool `x`, the
outputs in `x` are worth zero. -/
theorem usageIn_consistent : (usageIn n t po dest r x).Consistent :=
  fun h => Payouts.outputValueIn_eq_zero_of_outputCountIn_eq_zero h

end RuleV2

/-- Rule V2 for one value pool. The argument `closures` is the assignment of closure
states, `n` is the spend counts, `t` is the input totals, `po` is the payouts of the
request, `dest` is the change destination, `r` is the surplus, and `x` is the value pool.
The proposition is that the rule of the closure state `closures x` holds for
`RuleV2.usageIn n t po dest r x`. -/
def RuleV2At (closures : PoolClosures) (n : SpendCounts) (t : InputTotals) (po : Payouts)
    (dest : ChangeDestination) (r : Nat) (x : Pool) : Prop :=
  (closures x).Rule (RuleV2.usageIn n t po dest r x)

/-- Rule V2 for one value pool is decidable. -/
instance (closures : PoolClosures) (n : SpendCounts) (t : InputTotals) (po : Payouts)
    (dest : ChangeDestination) (r : Nat) (x : Pool) :
    Decidable (RuleV2At closures n t po dest r x) :=
  inferInstanceAs (Decidable ((closures x).Rule (RuleV2.usageIn n t po dest r x)))

/-- Rule V2: for every value pool `x`, the rule of the closure state `closures x` holds
for `RuleV2.usageIn n t po dest r x`. In the value pool of the shielded change, the
outputs are the payments there and the shielded change outputs, worth the payments plus
the whole surplus `r`. In every other value pool, the outputs are the payments there.
When `dest` is `none`, the outputs in every value pool are the payments there, whatever
`r` is.

The argument `closures` is the assignment of closure states, `n` is the spend counts, `t`
is the input totals, `po` is the payouts of the request, `dest` is the change
destination, and `r` is the surplus. -/
def RuleV2 (closures : PoolClosures) (n : SpendCounts) (t : InputTotals) (po : Payouts)
    (dest : ChangeDestination) (r : Nat) : Prop :=
  ∀ x, RuleV2At closures n t po dest r x

/-- Rule V2 is decidable. -/
instance (closures : PoolClosures) (n : SpendCounts) (t : InputTotals) (po : Payouts)
    (dest : ChangeDestination) (r : Nat) : Decidable (RuleV2 closures n t po dest r) :=
  inferInstanceAs (Decidable (∀ x, RuleV2At closures n t po dest r x))

/-! ## The forms of rule V2 for a value pool in the first stage of closure -/

/-- An output beside an input from outside. Let `x` be a value pool in the first stage of closure.
Let the transaction have a payment or a change output in `x`, `0 < po.outputCountIn dest x`, and an
input from outside `x`, `0 < sumClassesExcept n (.notes x)`. Then rule V2 fails for `x`, for all
input totals `t` and every surplus `r`. An output of the value zero counts as an output. -/
theorem not_ruleV2At_of_outputCountIn_pos {closures : PoolClosures} {n : SpendCounts}
    {po : Payouts} {dest : ChangeDestination} {x : Pool} (hx : closures x = .firstStage)
    (hout : 0 < po.outputCountIn dest x) (houtside : 0 < sumClassesExcept n (.notes x))
    (t : InputTotals) (r : Nat) : ¬ RuleV2At closures n t po dest r x := by
  unfold RuleV2At
  rw [hx]
  simp only [Closure.Rule, RuleV2.usageIn_outputCount, RuleV2.usageIn_outsideCount]
  omega

/-- No input from outside the value pool of the change. Let the change go to a value pool `x` in the
first stage of closure. If rule V2 holds for `x`, then the transaction has no input from outside
`x`: `sumClassesExcept n (.notes x) = 0`. -/
theorem sumClassesExcept_counts_eq_zero_of_ruleV2At {closures : PoolClosures} {n : SpendCounts}
    {t : InputTotals} {po : Payouts} {dest : ChangeDestination} {r : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest = some x)
    (h : RuleV2At closures n t po dest r x) : sumClassesExcept n (.notes x) = 0 :=
  Nat.eq_zero_of_not_pos fun hpos =>
    not_ruleV2At_of_outputCountIn_pos hx (Nat.pos_of_ne_zero fun hzero =>
      ((po.outputCountIn_eq_zero_iff dest x).mp hzero).2 hdest) hpos t r h

/-- Form 1. Let `x` be a value pool in the first stage of closure, and let the change not go to `x`.
Then rule V2 holds for `x` exactly when one of two cases holds: `po.paymentCount x = 0`; or
`sumClassesExcept n (.notes x) = 0`, and `po.paymentValue x = 0` or
`po.paymentValue x < t (.notes x)`. -/
theorem ruleV2At_form1_iff {closures : PoolClosures} {n : SpendCounts} {t : InputTotals}
    {po : Payouts} {dest : ChangeDestination} {r : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest ≠ some x) :
    RuleV2At closures n t po dest r x ↔
      (po.paymentCount x = 0 ∨ (sumClassesExcept n (.notes x) = 0 ∧
        (po.paymentValue x = 0 ∨ po.paymentValue x < t (.notes x)))) := by
  have hzero := Payouts.paymentValue_eq_zero_of_paymentCount_eq_zero (po := po) (x := x)
  unfold RuleV2At
  rw [hx]
  simp only [Closure.Rule, RuleV2.usageIn_outputValue, RuleV2.usageIn_spendValue,
    RuleV2.usageIn_outputCount, RuleV2.usageIn_outsideCount, Payouts.outputValueIn_of_ne hdest,
    Payouts.outputCountIn_of_ne hdest]
  omega

/-- Form 1 for a value pool that is not a source. Let `x` be a value pool in the first stage of
closure with `t (.notes x) = 0`, and let the change not go to `x`. Then rule V2 holds for `x`
exactly when `po.paymentCount x = 0`, or `sumClassesExcept n (.notes x) = 0` and
`po.paymentValue x = 0`. -/
theorem ruleV2At_form1_not_source_iff {closures : PoolClosures} {n : SpendCounts}
    {t : InputTotals} {po : Payouts} {dest : ChangeDestination} {r : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest ≠ some x) (hnot : t (.notes x) = 0) :
    RuleV2At closures n t po dest r x ↔
      (po.paymentCount x = 0 ∨ (sumClassesExcept n (.notes x) = 0 ∧ po.paymentValue x = 0)) := by
  rw [ruleV2At_form1_iff hx hdest, hnot]
  omega

/-- Form 2 at the natural-number surplus. Let `x` be a value pool in the first stage of closure with
`0 < t (.notes x)`, and let the change go to `x`. Let `t k = 0` for every input class `k` with
`n k = 0`. Take `sumClasses t - (po.total + fee)` as the surplus, which is 0 when the input totals
sum to less than the payouts plus the fee. Then rule V2 holds for `x` exactly when three conditions
hold: `sumClassesExcept n (.notes x) = 0`, so the transaction has no input from outside `x`;
`po.paymentValue x < t (.notes x)`; and `0 < po.outflowExcept fee x`. -/
theorem ruleV2At_form2_sub_iff {closures : PoolClosures} {n : SpendCounts} {t : InputTotals}
    {po : Payouts} {dest : ChangeDestination} {x : Pool} (hx : closures x = .firstStage)
    (hdest : changePool dest = some x) (hsource : 0 < t (.notes x))
    (hzero : ∀ k, n k = 0 → t k = 0) (fee : Nat) :
    RuleV2At closures n t po dest (sumClasses t - (po.total + fee)) x ↔
      (sumClassesExcept n (.notes x) = 0 ∧ po.paymentValue x < t (.notes x) ∧
        0 < po.outflowExcept fee x) := by
  have hsum := sumClasses_eq_add_sumClassesExcept t (.notes x)
  have hpay := po.outflowExcept_add_paymentValue fee x
  have hout : 0 < po.outputCountIn dest x := Nat.pos_of_ne_zero fun h =>
    ((po.outputCountIn_eq_zero_iff dest x).mp h).2 hdest
  have htotals := sumClassesExcept_eq_zero_of_imp (k := .notes x) hzero
  unfold RuleV2At
  rw [hx]
  simp only [Closure.Rule, RuleV2.usageIn_outputValue, RuleV2.usageIn_spendValue,
    RuleV2.usageIn_outputCount, RuleV2.usageIn_outsideCount, Payouts.outputValueIn_self hdest]
  omega

/-- Form 2. Let `x` be a value pool in the first stage of closure with `0 < t (.notes x)`, and let
the change go to `x`. Let `t k = 0` for every input class `k` with `n k = 0`, and let the balance
equation `sumClasses t = po.total + fee + r` hold. Then rule V2 holds for `x` exactly when two
conditions hold: `sumClassesExcept n (.notes x) = 0`, so the transaction has no input from outside
`x`; and `0 < po.outflowExcept fee x`, so the value that leaves the transaction apart from the
payments in `x` is positive. -/
theorem ruleV2At_form2_iff {closures : PoolClosures} {n : SpendCounts} {t : InputTotals}
    {po : Payouts} {dest : ChangeDestination} {fee r : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest = some x) (hsource : 0 < t (.notes x))
    (hzero : ∀ k, n k = 0 → t k = 0) (hbalance : sumClasses t = po.total + fee + r) :
    RuleV2At closures n t po dest r x ↔
      (sumClassesExcept n (.notes x) = 0 ∧ 0 < po.outflowExcept fee x) := by
  have hr : r = sumClasses t - (po.total + fee) := by omega
  have hsum := sumClasses_eq_add_sumClassesExcept t (.notes x)
  have hpay := po.outflowExcept_add_paymentValue fee x
  have htotals := sumClassesExcept_eq_zero_of_imp (k := .notes x) hzero
  rw [hr, ruleV2At_form2_sub_iff hx hdest hsource hzero]
  omega

/-! ## A value pool in the second stage of closure, and a value pool that is not active -/

/-- Let `x` be a value pool in the second stage of closure. Rule V2 holds for `x` exactly
when `po.paymentCount x = 0` and the change does not go to `x`. -/
theorem ruleV2At_secondStage_iff {closures : PoolClosures} {n : SpendCounts}
    {t : InputTotals} {po : Payouts} {dest : ChangeDestination} {r : Nat} {x : Pool}
    (hx : closures x = .secondStage) :
    RuleV2At closures n t po dest r x ↔
      (po.paymentCount x = 0 ∧ changePool dest ≠ some x) := by
  unfold RuleV2At
  rw [hx]
  exact po.outputCountIn_eq_zero_iff dest x

/-- Let `x` be a value pool in the second stage of closure, let `po.paymentCount x = 0`,
and let the change not go to `x`. Then rule V2 holds for `x` for all spend counts `n`,
all input totals `t` and every surplus `r`. -/
theorem ruleV2At_secondStage {closures : PoolClosures} {n : SpendCounts}
    {t : InputTotals} {po : Payouts} {dest : ChangeDestination} {r : Nat} {x : Pool}
    (hx : closures x = .secondStage) (hq : po.paymentCount x = 0)
    (hdest : changePool dest ≠ some x) : RuleV2At closures n t po dest r x :=
  (ruleV2At_secondStage_iff hx).mpr ⟨hq, hdest⟩

/-- Let `x` be a value pool that is not active. Rule V2 holds for `x` exactly when
`n (.notes x) = 0`, `po.paymentCount x = 0`, and the change does not go to `x`. -/
theorem ruleV2At_notActive_iff {closures : PoolClosures} {n : SpendCounts}
    {t : InputTotals} {po : Payouts} {dest : ChangeDestination} {r : Nat} {x : Pool}
    (hx : closures x = .notActive) :
    RuleV2At closures n t po dest r x ↔
      (n (.notes x) = 0 ∧ po.paymentCount x = 0 ∧ changePool dest ≠ some x) := by
  unfold RuleV2At
  rw [hx]
  simp only [Closure.Rule, RuleV2.usageIn_spendCount, RuleV2.usageIn_outputCount]
  rw [po.outputCountIn_eq_zero_iff]

/-! ## A transaction without a shielded change output -/

/-- Without a shielded change output, rule V2 for a value pool `x` holds exactly when the rule of
`closures x` holds for `n (.notes x)` spends worth `t (.notes x)`, for the inputs from outside `x`,
and for the payments in `x`, in number and in value. -/
theorem ruleV2At_none_iff (closures : PoolClosures) (n : SpendCounts) (t : InputTotals)
    (po : Payouts) (r : Nat) (x : Pool) :
    RuleV2At closures n t po none r x ↔
      (closures x).Rule
        { spendCount := n (.notes x), spendValue := t (.notes x)
          outsideCount := sumClassesExcept n (.notes x)
          outputCount := po.paymentCount x, outputValue := po.paymentValue x } := by
  unfold RuleV2At RuleV2.usageIn
  rw [po.outputValueIn_none, po.outputCountIn_none]

/-- Without a shielded change output, rule V2 holds exactly when, in every value pool `x`, the rule
of `closures x` holds for `n (.notes x)` spends worth `t (.notes x)`, for the inputs from outside
`x`, and for the payments in `x`, in number and in value. -/
theorem ruleV2_none_iff_payments (closures : PoolClosures) (n : SpendCounts)
    (t : InputTotals) (po : Payouts) (r : Nat) :
    RuleV2 closures n t po none r ↔
      ∀ x, (closures x).Rule
        { spendCount := n (.notes x), spendValue := t (.notes x)
          outsideCount := sumClassesExcept n (.notes x)
          outputCount := po.paymentCount x, outputValue := po.paymentValue x } := by
  unfold RuleV2
  constructor
  · intro h x
    exact (ruleV2At_none_iff closures n t po r x).mp (h x)
  · intro h x
    exact (ruleV2At_none_iff closures n t po r x).mpr (h x)

/-- Without a shielded change output, rule V2 does not depend on the surplus: rule V2
holds for the surplus `r` exactly when rule V2 holds for the surplus `r'`. -/
theorem ruleV2_none_iff (closures : PoolClosures) (n : SpendCounts) (t : InputTotals)
    (po : Payouts) (r r' : Nat) :
    RuleV2 closures n t po none r ↔ RuleV2 closures n t po none r' := by
  rw [ruleV2_none_iff_payments, ruleV2_none_iff_payments]

/-! ## Rule V2 by the forms -/

/-- The forms of rule V2. The argument `closures` is the assignment of closure states, `n` is the
spend counts, `t` is the input totals, `po` is the payouts of the request, `dest` is the change
destination, and `fee` is the fee. The proposition is that, for every value pool `x` in the first
stage of closure, two conditions hold:

* if the change does not go to `x`, the condition of form 1: `po.paymentCount x = 0`, or
  `sumClassesExcept n (.notes x) = 0` and
  `po.paymentValue x = 0 ∨ po.paymentValue x < t (.notes x)`;
* if the change goes to `x`, the condition of form 2: `sumClassesExcept n (.notes x) = 0` and
  `0 < po.outflowExcept fee x`. -/
def RuleV2Forms (closures : PoolClosures) (n : SpendCounts) (t : InputTotals) (po : Payouts)
    (dest : ChangeDestination) (fee : Nat) : Prop :=
  ∀ x, closures x = .firstStage →
    (changePool dest ≠ some x → (po.paymentCount x = 0 ∨ (sumClassesExcept n (.notes x) = 0 ∧
      (po.paymentValue x = 0 ∨ po.paymentValue x < t (.notes x))))) ∧
    (changePool dest = some x →
      (sumClassesExcept n (.notes x) = 0 ∧ 0 < po.outflowExcept fee x))

/-- The forms of rule V2 are decidable. -/
instance (closures : PoolClosures) (n : SpendCounts) (t : InputTotals) (po : Payouts)
    (dest : ChangeDestination) (fee : Nat) : Decidable (RuleV2Forms closures n t po dest fee) :=
  inferInstanceAs (Decidable (∀ x, closures x = .firstStage →
    (changePool dest ≠ some x → (po.paymentCount x = 0 ∨ (sumClassesExcept n (.notes x) = 0 ∧
      (po.paymentValue x = 0 ∨ po.paymentValue x < t (.notes x))))) ∧
    (changePool dest = some x →
      (sumClassesExcept n (.notes x) = 0 ∧ 0 < po.outflowExcept fee x))))

/-- Rule V2 by the forms, for every assignment of closure states `closures`.

Hypotheses:

* the balance equation `sumClasses t = po.total + fee + r`;
* the input total 0 in every input class with the spend count 0: `t k = 0` for every `k` with
  `n k = 0`;
* for every value pool `x` in the second stage of closure, `po.paymentCount x = 0`, and
  the change does not go to `x`;
* for every value pool `x` that is not active, `n (.notes x) = 0`, `po.paymentCount x = 0`, and
  the change does not go to `x`;
* for every value pool `x` in the first stage of closure that the change goes to,
  `0 < t (.notes x)`.

Conclusion: rule V2 holds exactly when the forms `RuleV2Forms closures n t po dest fee` hold. That
is, for every value pool `x` in the first stage of closure, the condition of form 1 holds if the
change does not go to `x`, and the condition of form 2 holds if the change goes to `x`.

The hypotheses other than the balance equation are properties that the wallet guarantees
independently of rule V2. The wallet spends no note and no output worth 0, so an input total agrees
with its spend count. A request has no payment at all, also none of the value zero, in a value pool
in the second stage of closure. The change never goes to a value pool in the second stage of
closure. A value pool that is not active is not a source, holds no payment and receives no change.
The change goes to a value pool in the first stage of closure only if that value pool is a source
value pool. `ruleV2_iff_forms` takes these properties as hypotheses. -/
theorem ruleV2_iff_forms {closures : PoolClosures} {n : SpendCounts} {t : InputTotals}
    {po : Payouts} {dest : ChangeDestination} {fee r : Nat}
    (hbalance : sumClasses t = po.total + fee + r) (hzero : ∀ k, n k = 0 → t k = 0)
    (hsecond : ∀ x, closures x = .secondStage →
      po.paymentCount x = 0 ∧ changePool dest ≠ some x)
    (hinactive : ∀ x, closures x = .notActive →
      n (.notes x) = 0 ∧ po.paymentCount x = 0 ∧ changePool dest ≠ some x)
    (hsource : ∀ x, closures x = .firstStage → changePool dest = some x → 0 < t (.notes x)) :
    RuleV2 closures n t po dest r ↔ RuleV2Forms closures n t po dest fee := by
  constructor
  · intro h x hx
    exact ⟨fun hd => (ruleV2At_form1_iff hx hd).mp (h x),
      fun hd => (ruleV2At_form2_iff hx hd (hsource x hx hd) hzero hbalance).mp (h x)⟩
  · intro h x
    cases hstate : closures x with
    | notClosed =>
      unfold RuleV2At
      rw [hstate]
      trivial
    | firstStage =>
      by_cases hd : changePool dest = some x
      · exact (ruleV2At_form2_iff hstate hd (hsource x hstate hd) hzero hbalance).mpr
          ((h x hstate).2 hd)
      · exact (ruleV2At_form1_iff hstate hd).mpr ((h x hstate).1 hd)
    | secondStage =>
      exact (ruleV2At_secondStage_iff hstate).mpr (hsecond x hstate)
    | notActive =>
      exact (ruleV2At_notActive_iff hstate).mpr (hinactive x hstate)

/-! ## Rule V2 and change outputs worth less than the surplus -/

/-- Let rule V2 hold for the surplus `r`. Let `outputs` give, for each value pool, a
value that is at most `po.outputValueIn dest r x`. Then, for each value pool `x`, the
rule of `closures x` holds for `RuleV2.usageIn n t po dest r x` with the value of the
outputs replaced by `outputs x`. -/
theorem rule_of_ruleV2_of_outputValue_le {closures : PoolClosures} {n : SpendCounts}
    {t : InputTotals} {po : Payouts} {dest : ChangeDestination} {r : Nat}
    (h : RuleV2 closures n t po dest r) (outputs : Pool → Nat)
    (hle : ∀ x, outputs x ≤ po.outputValueIn dest r x) (x : Pool) :
    (closures x).Rule { RuleV2.usageIn n t po dest r x with outputValue := outputs x } :=
  Closure.rule_of_outputValue_le (h x) (hle x)

/-- Let rule V2 hold for the surplus `r`, and let `c` be at most `r`. Then rule V2 holds
when the shielded change outputs together are worth `c`. The numbers of outputs are the
same for `c` as for `r`. -/
theorem ruleV2_of_change_le {closures : PoolClosures} {n : SpendCounts} {t : InputTotals}
    {po : Payouts} {dest : ChangeDestination} {c r : Nat}
    (h : RuleV2 closures n t po dest r) (hcr : c ≤ r) : RuleV2 closures n t po dest c :=
  fun x => Closure.rule_of_outputValue_le (h x) (po.outputValueIn_le_of_change_le dest hcr x)

/-! ## Rule V2 under a stricter assignment -/

/-- Rule V2 under an assignment implies rule V2 under every less strict assignment. Let
every value pool be at least as strict under the assignment `strict` as under the
assignment `lax`. If rule V2 holds for a transaction under `strict`, then rule V2 holds
for the same transaction under `lax`. -/
theorem ruleV2_of_le {lax strict : PoolClosures} {n : SpendCounts} {t : InputTotals}
    {po : Payouts} {dest : ChangeDestination} {r : Nat}
    (hle : lax ≤ strict) (h : RuleV2 strict n t po dest r) : RuleV2 lax n t po dest r :=
  fun x => Closure.rule_of_le (hle x) (RuleV2.usageIn_consistent n t po dest r x) (h x)

/-- If rule V2 holds for a transaction under the pointwise stricter of the assignments
`a` and `b`, then rule V2 holds for the same transaction under `a` and under `b`. -/
theorem ruleV2_of_stricter {a b : PoolClosures} {n : SpendCounts} {t : InputTotals}
    {po : Payouts} {dest : ChangeDestination} {r : Nat}
    (h : RuleV2 (PoolClosures.stricter a b) n t po dest r) :
    RuleV2 a n t po dest r ∧ RuleV2 b n t po dest r :=
  ⟨ruleV2_of_le (PoolClosures.le_stricter_left a b) h,
    ruleV2_of_le (PoolClosures.le_stricter_right a b) h⟩

/-! ## A value pool in the first stage of closure with no payments -/

/-- Let `x` be a value pool in the first stage of closure with `po.paymentCount x = 0`, and let the
change not go to `x`. Then rule V2 holds for `x`, whatever the inputs are. -/
theorem ruleV2At_form1_of_paymentCount_eq_zero {closures : PoolClosures}
    {n : SpendCounts} {t : InputTotals} {po : Payouts} {dest : ChangeDestination}
    {r : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest ≠ some x)
    (hq : po.paymentCount x = 0) : RuleV2At closures n t po dest r x :=
  (ruleV2At_form1_iff hx hdest).mpr (Or.inl hq)

/-- Let `x` be a value pool in the first stage of closure with `po.paymentValue x = 0` and
`0 < t (.notes x)`, and let the change go to `x`. Let `t k = 0` for every input class `k` with
`n k = 0`, and let the balance equation `sumClasses t = po.total + fee + r` hold. Then rule V2 holds
for `x` exactly when `sumClassesExcept n (.notes x) = 0` and `0 < po.total + fee`. -/
theorem ruleV2At_form2_of_paymentValue_eq_zero_iff {closures : PoolClosures}
    {n : SpendCounts} {t : InputTotals} {po : Payouts} {dest : ChangeDestination}
    {fee r : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest = some x) (hsource : 0 < t (.notes x))
    (hzero : ∀ k, n k = 0 → t k = 0) (hbalance : sumClasses t = po.total + fee + r)
    (hq : po.paymentValue x = 0) :
    RuleV2At closures n t po dest r x ↔
      (sumClassesExcept n (.notes x) = 0 ∧ 0 < po.total + fee) := by
  rw [ruleV2At_form2_iff hx hdest hsource hzero hbalance,
    Payouts.outflowExcept_of_paymentValue_eq_zero hq]

end InputSelection
