import InputSelection.Payouts

/-!
# Range lemmas for the payouts

The fee `fee` is the fee under the fee rule of the wallet for the layout of the
transaction, before the wallet adds any part of the surplus to the fee that the
transaction pays. The balance equation uses that fee.

The balance equation for the input totals `t`, the payouts `po`, the fee `fee` and the
surplus `r` is `sumClasses t = po.total + fee + r`. Here `po.total` is the payouts plus the
ZIP 233 amount. The sum of the input totals equals the payouts plus the ZIP 233 amount,
plus the fee, plus the surplus.

Each range lemma of this module states that a value is at most `MAX_MONEY` when the sum
of the input totals is at most `MAX_MONEY` and the balance equation holds. The lemma
`le_maxMoney_of_sumClasses_le` of the module `InputSelection.Sums` states that each input
total is at most `MAX_MONEY`. Its only hypothesis is the bound on the sum of the input
totals.
-/

namespace InputSelection

namespace Payouts

/-! ## Range lemmas -/

/-- The payments in one value pool are worth at most `po.total`. -/
theorem paymentValue_le_total (po : Payouts) (x : Pool) : po.paymentValue x ≤ po.total := by
  have h := le_sumPools po.paymentValue x
  unfold total
  omega

/-- `po.outflowExcept fee x` is at most `po.total + fee`. -/
theorem outflowExcept_le_total_add_fee (po : Payouts) (fee : Nat) (x : Pool) :
    po.outflowExcept fee x ≤ po.total + fee := by
  have h := po.outflowExcept_add_paymentValue fee x
  omega

/-- The value of the outputs in one value pool with the change `change` is at most
`po.total + change`. -/
theorem outputValueIn_le_total_add (po : Payouts) (dest : ChangeDestination)
    (change : Nat) (x : Pool) : po.outputValueIn dest change x ≤ po.total + change := by
  have h := po.paymentValue_le_total x
  unfold outputValueIn
  split <;> omega

/-- If `sumClasses t = po.total + fee + r`, then `po.total + fee` is at most `sumClasses t`. -/
theorem total_add_fee_le_sumClasses {po : Payouts} {t : InputTotals} {fee r : Nat}
    (hbalance : sumClasses t = po.total + fee + r) : po.total + fee ≤ sumClasses t := by
  omega

/-- If `sumClasses t = po.total + fee + r`, then `r` is at most `sumClasses t`. -/
theorem surplus_le_sumClasses {po : Payouts} {t : InputTotals} {fee r : Nat}
    (hbalance : sumClasses t = po.total + fee + r) : r ≤ sumClasses t := by
  omega

/-- If `sumClasses t = po.total + fee + r`, then, for every change destination `dest` and
every value pool `x`, `po.outputValueIn dest r x` is at most `sumClasses t`. -/
theorem outputValueIn_le_sumClasses {po : Payouts} {t : InputTotals} {fee r : Nat}
    (hbalance : sumClasses t = po.total + fee + r) (dest : ChangeDestination) (x : Pool) :
    po.outputValueIn dest r x ≤ sumClasses t := by
  have h := po.outputValueIn_le_total_add dest r x
  omega

/-- Range lemma for `po.total + fee`. If `sumClasses t` is at most `MAX_MONEY` and
`sumClasses t = po.total + fee + r`, then `po.total + fee` is at most `MAX_MONEY`. -/
theorem total_add_fee_le_maxMoney {po : Payouts} {t : InputTotals} {fee r : Nat}
    (hmax : sumClasses t ≤ MAX_MONEY) (hbalance : sumClasses t = po.total + fee + r) :
    po.total + fee ≤ MAX_MONEY :=
  Nat.le_trans (total_add_fee_le_sumClasses hbalance) hmax

/-- Range lemma for the surplus. If `sumClasses t` is at most `MAX_MONEY` and
`sumClasses t = po.total + fee + r`, then `r` is at most `MAX_MONEY`. -/
theorem surplus_le_maxMoney {po : Payouts} {t : InputTotals} {fee r : Nat}
    (hmax : sumClasses t ≤ MAX_MONEY) (hbalance : sumClasses t = po.total + fee + r) :
    r ≤ MAX_MONEY :=
  Nat.le_trans (surplus_le_sumClasses hbalance) hmax

/-- Range lemma for the fee plus the surplus. If `sumClasses t` is at most `MAX_MONEY` and
`sumClasses t = po.total + fee + r`, then `fee + r` is at most `MAX_MONEY`. -/
theorem fee_add_surplus_le_maxMoney {po : Payouts} {t : InputTotals} {fee r : Nat}
    (hmax : sumClasses t ≤ MAX_MONEY) (hbalance : sumClasses t = po.total + fee + r) :
    fee + r ≤ MAX_MONEY := by
  omega

/-- Range lemma for the payments. If `sumClasses t` is at most `MAX_MONEY` and
`sumClasses t = po.total + fee + r`, then `po.paymentValue x` is at most `MAX_MONEY` for
every value pool `x`. -/
theorem paymentValue_le_maxMoney {po : Payouts} {t : InputTotals} {fee r : Nat}
    (hmax : sumClasses t ≤ MAX_MONEY) (hbalance : sumClasses t = po.total + fee + r)
    (x : Pool) : po.paymentValue x ≤ MAX_MONEY := by
  have h1 := po.paymentValue_le_total x
  have h2 := total_add_fee_le_maxMoney hmax hbalance
  omega

/-- Range lemma for `outflowExcept`. If `sumClasses t` is at most `MAX_MONEY` and
`sumClasses t = po.total + fee + r`, then `po.outflowExcept fee x` is at most `MAX_MONEY`
for every value pool `x`. -/
theorem outflowExcept_le_maxMoney {po : Payouts} {t : InputTotals} {fee r : Nat}
    (hmax : sumClasses t ≤ MAX_MONEY) (hbalance : sumClasses t = po.total + fee + r)
    (x : Pool) : po.outflowExcept fee x ≤ MAX_MONEY :=
  Nat.le_trans (po.outflowExcept_le_total_add_fee fee x)
    (total_add_fee_le_maxMoney hmax hbalance)

/-- Range lemma for the outputs. If `sumClasses t` is at most `MAX_MONEY` and
`sumClasses t = po.total + fee + r`, then `po.outputValueIn dest r x` is at most
`MAX_MONEY` for every change destination `dest` and every value pool `x`. -/
theorem outputValueIn_le_maxMoney {po : Payouts} {t : InputTotals} {fee r : Nat}
    (hmax : sumClasses t ≤ MAX_MONEY) (hbalance : sumClasses t = po.total + fee + r)
    (dest : ChangeDestination) (x : Pool) : po.outputValueIn dest r x ≤ MAX_MONEY :=
  Nat.le_trans (outputValueIn_le_sumClasses hbalance dest x) hmax

end Payouts

end InputSelection
