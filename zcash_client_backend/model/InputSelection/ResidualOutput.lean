import InputSelection.ModeRuleV1
import InputSelection.WholeSurplus

/-!
# The residual output of an all-funds request

An all-funds request asks the wallet to spend all funds, and names one output that has what is left
of the inputs: the residual output. This module defines the residual output (`ResidualOutput`), the
change mode of the transaction (`ResidualOutput.changeMode`), the payouts with the residual output
at a value (`ResidualOutput.payouts`), the value of the change at a residual
(`ResidualOutput.changeValue`), and the least residual that the output can have in a transaction
(`ResidualOutput.leastResidual`).

A residual output that is a payment is one of the payouts, and the transaction has no change output.
A residual output that is change is no payout. It has the shielded change outputs of the
transaction: one change output, or a split into two or more change outputs. The outputs of a split
have the residual together.

The module holds these theorems:

* the payouts with the residual output at `r`, plus the change, are worth the other payouts plus `r`
  (`ResidualOutput.total_payouts_add_changeValue`);
* the number of the payments in each value pool and the sizes of the transparent outputs do not
  depend on the value of the residual output (`ResidualOutput.paymentCount_payouts`,
  `ResidualOutput.transparentOutputSizes_payouts`);
* the least residual is at least the least value, so it is positive when the least value is positive
  (`ResidualOutput.leastValue_le_leastResidual`);
* under rule V1, the transaction pays exactly the mode fee, and the residual is at least the least
  values of the output, exactly when the residual is at least the least residual
  (`ResidualOutput.exists_applyRuleV1_changeValue_iff`). The change outputs then have the whole
  residual, for a residual output that is change.

No definition or theorem of this module names a particular value pool, and no other model module
does case analysis on a residual output.
-/

namespace InputSelection

/-- The residual output of an all-funds request: the output that has the input totals less the other
payouts, the ZIP 233 amount and the mode fee. -/
inductive ResidualOutput where
  /-- A payment in the value pool `pool`. -/
  | shieldedPayment (pool : Pool)
  /-- A transparent output of `size` bytes: the output of a transparent payment, or the ephemeral
  output of a ZIP 320 payment. -/
  | transparentOutput (size : Nat)
  /-- The shielded change outputs `outputs` of the transaction, in the value pool `pool`: one change
  output, or a split. -/
  | shieldedChange (pool : Pool) (outputs : ChangeOutputs)
  deriving DecidableEq, Repr

namespace ResidualOutput

/-- The change mode of the transaction. The argument `out` is the residual output. For a payment and
for a transparent output, the result is the change mode without a change output and without a
successor. For the shielded change outputs `outputs` in the value pool `x`, the result is
`.shielded x outputs`. -/
def changeMode (out : ResidualOutput) : ChangeMode :=
  match out with
  | shieldedPayment _ => .noChangeOutput none
  | transparentOutput _ => .noChangeOutput none
  | shieldedChange x outputs => .shielded x outputs

/-- The payouts with the residual output at a value. The argument `out` is the residual output,
`others` is the other payouts of the request, and `r` is the value. A payment in a value pool comes
after the other payments there, and a transparent output comes after the other transparent payments.
For shielded change, the result is `others`. -/
def payouts (out : ResidualOutput) (others : Payouts) (r : Nat) : Payouts :=
  match out with
  | shieldedPayment x =>
    { others with payments := Fun.update others.payments x (others.payments x ++ [r]) }
  | transparentOutput size =>
    { others with
      transparentPayments := others.transparentPayments ++ [{ value := r, size := size }] }
  | shieldedChange _ _ => others

/-- The value of the change when the residual output has the whole residual: the sum of the values
of the change outputs of the transaction. The argument `out` is the residual output, and `r` is the
residual. The result is `r` for shielded change, and 0 otherwise. -/
def changeValue (out : ResidualOutput) (r : Nat) : Nat :=
  match out with
  | shieldedPayment _ => 0
  | transparentOutput _ => 0
  | shieldedChange _ _ => r

/-- The relay dust threshold of the residual output. The argument `out` is the residual output. The
result is `relayDustThreshold size` for a transparent output of `size` bytes, and 0 for a shielded
output, which has no relay dust threshold. -/
def relayThreshold (out : ResidualOutput) : Nat :=
  match out with
  | shieldedPayment _ => 0
  | transparentOutput size => relayDustThreshold size
  | shieldedChange _ _ => 0

/-- The least residual that the residual output can have in a transaction. The argument `out` is
the residual output, `settings` is the settings of rule V1, and `leastValue` is the least value that
the request has for the output. The result is `leastValue` for a payment in a value pool, and the
greater of `leastValue` and the relay dust threshold for a transparent output. For one shielded
change output, it is the greater of `leastValue` and `settings.wholeSurplusThreshold`. For a split,
it is the greater of `leastValue` and the sum of the least values of its outputs, and the policy
dust threshold has no part in it. -/
def leastResidual (out : ResidualOutput) (settings : ChangeSettings) (leastValue : Nat) : Nat :=
  match out with
  | shieldedPayment _ => leastValue
  | transparentOutput size => max leastValue (relayDustThreshold size)
  | shieldedChange _ .one => max leastValue settings.wholeSurplusThreshold
  | shieldedChange _ (.split s) => max leastValue s.leastValues.sum

/-! ## The value of the outputs, and the numbers of the layout -/

/-- The payouts with the residual output at `r`, plus the change, are worth the other payouts plus
`r`. The totals include the ZIP 233 amount. -/
theorem total_payouts_add_changeValue (out : ResidualOutput) (others : Payouts) (r : Nat) :
    (out.payouts others r).total + out.changeValue r = others.total + r := by
  cases out with
  | shieldedPayment x =>
    have hsum : sumPools (Payouts.paymentValue
        { others with payments := Fun.update others.payments x (others.payments x ++ [r]) }) =
        sumPools others.paymentValue + r := by
      refine ListSum.sum_map_eq_add_of_eq_add Pool.all_nodup (Pool.mem_all x) ?_ fun y hy => ?_
      · show (Fun.update others.payments x (others.payments x ++ [r]) x).sum = _
        rw [Fun.update_self, List.sum_append, List.sum_singleton]
        rfl
      · show (Fun.update others.payments x (others.payments x ++ [r]) y).sum = _
        rw [Fun.update_of_ne hy]
        rfl
    unfold Payouts.total payouts changeValue
    dsimp only
    rw [hsum]
    show sumPools others.paymentValue + r + others.outsideValuePools + 0 = _
    omega
  | transparentOutput size =>
    have hsum : ((others.transparentPayments ++
        [({ value := r, size := size } : TransparentOutput)]).map TransparentOutput.value).sum =
        (others.transparentPayments.map TransparentOutput.value).sum + r := by
      rw [List.map_append, List.sum_append]
      rfl
    unfold Payouts.total Payouts.outsideValuePools payouts changeValue
    dsimp only
    rw [hsum]
    show sumPools others.paymentValue + _ + 0 = _
    omega
  | shieldedChange _ _ => rfl

/-- The number of payments in each value pool `y` does not depend on the value of the residual
output. -/
theorem paymentCount_payouts (out : ResidualOutput) (others : Payouts) (r r' : Nat) (y : Pool) :
    (out.payouts others r).paymentCount y = (out.payouts others r').paymentCount y := by
  cases out with
  | shieldedPayment x =>
    show (Fun.update others.payments x (others.payments x ++ [r]) y).length =
      (Fun.update others.payments x (others.payments x ++ [r']) y).length
    by_cases h : y = x
    · rw [h, Fun.update_self, Fun.update_self, List.length_append, List.length_append]
      rfl
    · rw [Fun.update_of_ne h, Fun.update_of_ne h]
  | transparentOutput _ => rfl
  | shieldedChange _ _ => rfl

/-- The sizes of the transparent outputs among the payouts do not depend on the value of the
residual output. -/
theorem transparentOutputSizes_payouts (out : ResidualOutput) (others : Payouts) (r r' : Nat) :
    (out.payouts others r).transparentOutputSizes =
      (out.payouts others r').transparentOutputSizes := by
  cases out with
  | shieldedPayment _ => rfl
  | transparentOutput size =>
    unfold Payouts.transparentOutputSizes Payouts.transparentOutputs payouts
    dsimp only
    rw [List.map_append, List.map_append, List.map_append, List.map_append]
    rfl
  | shieldedChange _ _ => rfl

/-! ## The least residual -/

/-- The least residual is at least the least value that the request has for the output. -/
theorem leastValue_le_leastResidual (out : ResidualOutput) (settings : ChangeSettings)
    (leastValue : Nat) : leastValue ≤ out.leastResidual settings leastValue :=
  match out with
  | shieldedPayment _ => Nat.le_refl _
  | transparentOutput _ => Nat.le_max_left ..
  | shieldedChange _ .one => Nat.le_max_left ..
  | shieldedChange _ (.split _) => Nat.le_max_left ..

/-- The conditions on the residual, as one bound.

Hypothesis: the least value is positive.

Conclusion: two statements are equivalent. First, the residual `r` is at least the least value and
the relay dust threshold of the output, and rule V1 at the surplus `out.changeValue r` returns some
change values with the fee `fee`. Second, `r` is at least `out.leastResidual settings leastValue`.

For a residual output that is a payment, the surplus is 0. The change values of a result with the
fee `fee` sum to the surplus (`ChangeMode.applyRuleV1_sum_add_feePaid`). -/
theorem exists_applyRuleV1_changeValue_iff (out : ResidualOutput) (settings : ChangeSettings)
    {leastValue : Nat} (hpos : 0 < leastValue) (aux? : Option Zatoshis) (fee r : Nat) :
    (leastValue ≤ r ∧ out.relayThreshold ≤ r ∧
      ∃ values, out.changeMode.applyRuleV1 settings aux? fee (out.changeValue r) =
        some { changeValues := values, feePaid := fee }) ↔
      out.leastResidual settings leastValue ≤ r := by
  have hzero : (ChangeMode.noChangeOutput none).applyRuleV1 settings aux? fee 0 =
      some { changeValues := [], feePaid := fee } :=
    (noChangeRuleV1_eq_some_iff settings none aux? fee 0 _).mpr ⟨Or.inl rfl, rfl⟩
  cases out with
  | shieldedPayment x => exact ⟨fun h => h.1, fun h => ⟨h, Nat.zero_le r, _, hzero⟩⟩
  | transparentOutput size =>
    exact ⟨fun h => Nat.max_le.mpr ⟨h.1, h.2.1⟩,
      fun h => ⟨(Nat.max_le.mp h).1, (Nat.max_le.mp h).2, _, hzero⟩⟩
  | shieldedChange x outputs =>
    cases outputs with
    | one =>
      show leastValue ≤ r ∧ 0 ≤ r ∧ (∃ values, ruleV1 settings .one fee r = some _) ↔ max _ _ ≤ r
      rw [Nat.max_le]
      constructor
      · intro ⟨hle, _, values, hv1⟩
        obtain ⟨value, rfl⟩ := List.length_eq_one_iff.mp (ruleV1_length_changeValues hv1)
        have hsum : [value].sum + fee = fee + r := ruleV1_sum_add_feePaid hv1
        rw [List.sum_singleton] at hsum
        have hvalue : value = r := by omega
        exact ⟨hle, (ruleV1_one_eq_whole_iff (Nat.lt_of_lt_of_le hpos hle) fee).mp (hvalue ▸ hv1)⟩
      · exact fun h => ⟨h.1, Nat.zero_le r, _,
          (ruleV1_one_eq_whole_iff (Nat.lt_of_lt_of_le hpos h.1) fee).mpr h.2⟩
    | split s =>
      show leastValue ≤ r ∧ 0 ≤ r ∧ (∃ values, ruleV1 settings (.split s) fee r = some _) ↔
        max _ _ ≤ r
      rw [Nat.max_le]
      exact ⟨fun ⟨hle, _, _, hv1⟩ => ⟨hle, (ruleV1_split_changeValues hv1).1⟩,
        fun h => ⟨h.1, Nat.zero_le r, _, ruleV1_split_of_le settings fee h.2⟩⟩

end ResidualOutput

end InputSelection
