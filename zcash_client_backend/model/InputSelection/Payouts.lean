import InputSelection.Sums

/-!
# Payouts, the shielded change, and the outputs in a value pool

This module defines the payouts of a payment request (`Payouts`), the payouts that are all
payments in one value pool (`Payouts.InOnePool`, `Payouts.onePool?`), the shielded change of
a transaction (`ShieldedChange`, `ChangeDestination`), and the number and the value of
the outputs of a transaction in one value pool (`Payouts.outputCountIn`,
`Payouts.outputValueIn`), and the number of shielded change outputs in one value pool
(`changeCountIn`).

## Range lemmas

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

/-! ## Payouts -/

/-- The payouts of a payment request, with the ZIP 233 amount: the value that leaves a
transaction for the request. The payouts include neither the fee nor the change. -/
structure Payouts where
  /-- For each value pool, the list of the values of the payments in that value pool. A
  payment of the value zero is an element 0 of the list. -/
  payments : Pool → List Nat
  /-- The values of the transparent payments, one element for each payment. A transparent
  payment of the value zero is an element 0 of the list. -/
  transparentPayments : List Nat
  /-- The value of the ephemeral transparent output of a ZIP 320 payment, and `none` when the
  request is not a ZIP 320 payment. -/
  ephemeralOutput : Option Nat
  /-- The amount that the transaction removes from circulation under ZIP 233, and 0 when the
  request has none. -/
  zip233Amount : Nat

namespace Payouts

/-- The total value of everything else that leaves the transaction for the request. The
argument `po` is the payouts. The result is the sum of the values of the transparent
payments, the value of the ephemeral transparent output of ZIP 320 (0 when the request has
none), and the ZIP 233 amount. -/
def outsideValuePools (po : Payouts) : Nat :=
  po.transparentPayments.sum + po.ephemeralOutput.getD 0 + po.zip233Amount

/-- The number of payments in one value pool. The argument `po` is the payouts, and `x`
is the value pool. The result is the length of the list `po.payments x`. -/
def paymentCount (po : Payouts) (x : Pool) : Nat :=
  (po.payments x).length

/-- The value of the payments in one value pool. The argument `po` is the payouts, and
`x` is the value pool. The result is the sum of the list `po.payments x`. -/
def paymentValue (po : Payouts) (x : Pool) : Nat :=
  (po.payments x).sum

/-- A value pool with no payment has payments worth zero: if `po.paymentCount x = 0`,
then `po.paymentValue x = 0`. -/
theorem paymentValue_eq_zero_of_paymentCount_eq_zero {po : Payouts} {x : Pool}
    (h : po.paymentCount x = 0) : po.paymentValue x = 0 := by
  unfold paymentCount at h
  unfold paymentValue
  cases hl : po.payments x with
  | nil => rfl
  | cons a l => simp [hl] at h

/-- The total value that leaves a transaction for a request. The argument `po` is the
payouts of the request. The result is the sum of the payments in all value pools plus
`po.outsideValuePools`. -/
def total (po : Payouts) : Nat :=
  sumPools po.paymentValue + po.outsideValuePools

/-- The value that leaves a transaction apart from the payments in one value pool. The
argument `po` is the payouts of the request, `fee` is the fee of the transaction, and
`x` is the value pool. The result is the sum of three values: the payments in the value
pools other than `x`, everything else that leaves the transaction for the request
(`po.outsideValuePools`), and `fee`. -/
def outflowExcept (po : Payouts) (fee : Nat) (x : Pool) : Nat :=
  sumExcept po.paymentValue x + po.outsideValuePools + fee

/-- `po.outflowExcept fee x + po.paymentValue x = po.total + fee`. -/
theorem outflowExcept_add_paymentValue (po : Payouts) (fee : Nat) (x : Pool) :
    po.outflowExcept fee x + po.paymentValue x = po.total + fee := by
  have h := sumPools_eq_add_sumExcept po.paymentValue x
  unfold outflowExcept total
  omega

/-- If `po.paymentValue x = 0`, then `po.outflowExcept fee x = po.total + fee`. -/
theorem outflowExcept_of_paymentValue_eq_zero {po : Payouts} {fee : Nat} {x : Pool}
    (hq : po.paymentValue x = 0) : po.outflowExcept fee x = po.total + fee := by
  have h := po.outflowExcept_add_paymentValue fee x
  omega

/-! ## Payouts in one value pool -/

/-- Every payout of a request is a payment in one value pool. The argument `po` is the payouts,
and `x` is the value pool. The proposition holds when four conditions hold: the request has a
payment in `x`, no payment in any other value pool, no transparent payment, and no ephemeral
transparent output of ZIP 320. A payment of the value zero counts as a payment, in `x` and among
the transparent payments. The ZIP 233 amount is not a payout, and does not enter the
proposition. -/
structure InOnePool (po : Payouts) (x : Pool) : Prop where
  /-- The request has a payment in `x`. -/
  paymentCount_pos : 0 < po.paymentCount x
  /-- The request has no payment in a value pool other than `x`. -/
  paymentCount_of_ne : ∀ y, y ≠ x → po.paymentCount y = 0
  /-- The request has no transparent payment. -/
  transparentPayments_eq_nil : po.transparentPayments = []
  /-- The request has no ephemeral transparent output of ZIP 320. -/
  ephemeralOutput_eq_none : po.ephemeralOutput = none

/-- `InOnePool` holds exactly when its four conditions hold. -/
theorem inOnePool_iff (po : Payouts) (x : Pool) :
    po.InOnePool x ↔
      (0 < po.paymentCount x ∧ (∀ y, y ≠ x → po.paymentCount y = 0) ∧
        po.transparentPayments = [] ∧ po.ephemeralOutput = none) :=
  ⟨fun h => ⟨h.paymentCount_pos, h.paymentCount_of_ne, h.transparentPayments_eq_nil,
      h.ephemeralOutput_eq_none⟩,
    fun ⟨h1, h2, h3, h4⟩ => ⟨h1, h2, h3, h4⟩⟩

/-- `InOnePool` is decidable. -/
instance (po : Payouts) (x : Pool) : Decidable (po.InOnePool x) :=
  decidable_of_iff _ (po.inOnePool_iff x).symm

/-- At most one value pool holds every payout of a request: if `po.InOnePool x` and
`po.InOnePool y`, then `x = y`. -/
theorem InOnePool.eq {po : Payouts} {x y : Pool} (hx : po.InOnePool x) (hy : po.InOnePool y) :
    x = y := by
  by_cases hne : x = y
  · exact hne
  · have h0 := hy.paymentCount_of_ne x hne
    have hpos := hx.paymentCount_pos
    omega

/-- The value pool of a request whose payouts are all payments in one value pool. The argument
`po` is the payouts. The result is `some x` when `po.InOnePool x` holds, and `none` when no
value pool satisfies `InOnePool`: the first value pool `x` of the pool order with
`po.InOnePool x`. -/
def onePool? (po : Payouts) : Option Pool :=
  Pool.first? fun x => decide (po.InOnePool x)

/-- `po.onePool?` is `some x` exactly when every payout of the request is a payment in `x`. -/
theorem onePool?_eq_some_iff (po : Payouts) (x : Pool) : po.onePool? = some x ↔ po.InOnePool x := by
  rw [onePool?, Pool.first?_eq_some_iff, decide_eq_true_iff]
  constructor
  · intro ⟨hx, _⟩
    exact hx
  · intro hx
    refine ⟨hx, fun y hy => decide_eq_false fun hy' => ?_⟩
    rw [hy'.eq hx] at hy
    exact Nat.lt_irrefl _ hy

end Payouts

/-! ## The shielded change -/

/-- The shielded change of a transaction: the value pool of the shielded change outputs,
and their number, which is positive. A transaction with shielded change has at least one
change output, also when the surplus is zero. -/
structure ShieldedChange where
  /-- The value pool of the shielded change outputs. -/
  pool : Pool
  /-- The number of shielded change outputs. -/
  outputCount : Nat
  /-- Proof that the number of shielded change outputs is positive. -/
  outputCount_pos : 0 < outputCount
  deriving DecidableEq, Repr

/-- One shielded change output in the value pool `x`. -/
def ShieldedChange.one (x : Pool) : ShieldedChange :=
  { pool := x, outputCount := 1, outputCount_pos := Nat.one_pos }

/-- The change destination of a transaction. `some c` means that the transaction has
the shielded change `c`. `none` covers every transaction without a shielded change
output: a transaction with transparent change, and a transaction with no change output.
These two kinds of transaction have the same outputs in every value pool. Rule V2 uses
the change destination. A change mode also has a change target (`ChangeTarget`), which the
wallet compares under rule V3. Transparent change and no change output have the same
change destination `none`. The change target is the value that the wallet compares under
rule V3, so these two kinds of change can have different change targets. -/
abbrev ChangeDestination := Option ShieldedChange

/-- The value pool of the shielded change. The argument `dest` is the change
destination. The result is `some x` when the shielded change outputs are in the value
pool `x`, and `none` when there is no shielded change output. "The change goes to `x`"
means `changePool dest = some x`. -/
def changePool (dest : ChangeDestination) : Option Pool :=
  dest.map ShieldedChange.pool

/-- The number of shielded change outputs. The argument `dest` is the change
destination. The result is the number of shielded change outputs, and 0 when there is
no shielded change output. -/
def changeCount : ChangeDestination → Nat
  | none => 0
  | some c => c.outputCount

/-- With no shielded change output, there is no value pool of the shielded change. -/
@[simp]
theorem changePool_none : changePool none = none :=
  rfl

/-- The value pool of the shielded change `c` is `c.pool`. -/
@[simp]
theorem changePool_some (c : ShieldedChange) : changePool (some c) = some c.pool :=
  rfl

/-- With no shielded change output, the number of shielded change outputs is 0. -/
@[simp]
theorem changeCount_none : changeCount none = 0 :=
  rfl

/-- The number of shielded change outputs of the shielded change `c` is
`c.outputCount`. -/
@[simp]
theorem changeCount_some (c : ShieldedChange) : changeCount (some c) = c.outputCount :=
  rfl

/-- When the change goes to a value pool, the number of shielded change outputs is
positive. -/
theorem changeCount_pos {dest : ChangeDestination} {x : Pool}
    (h : changePool dest = some x) : 0 < changeCount dest := by
  cases dest with
  | none => simp at h
  | some c => exact c.outputCount_pos

/-- The number of shielded change outputs in one value pool. The argument `dest` is the change
destination, and `y` is the value pool. The result is `changeCount dest` when the change goes to
`y`, and 0 otherwise. -/
def changeCountIn (dest : ChangeDestination) (y : Pool) : Nat :=
  if changePool dest = some y then changeCount dest else 0

/-- When the change goes to `y`, the number of shielded change outputs in `y` is
`changeCount dest`. -/
theorem changeCountIn_of_eq {dest : ChangeDestination} {y : Pool} (h : changePool dest = some y) :
    changeCountIn dest y = changeCount dest :=
  ite_eq_left h

/-- When the change does not go to `y`, the number of shielded change outputs in `y` is 0. -/
theorem changeCountIn_of_ne {dest : ChangeDestination} {y : Pool} (h : changePool dest ≠ some y) :
    changeCountIn dest y = 0 :=
  ite_eq_right h

/-- The number of shielded change outputs in `y` is positive exactly when the change goes to
`y`. -/
theorem changeCountIn_pos_iff (dest : ChangeDestination) (y : Pool) :
    0 < changeCountIn dest y ↔ changePool dest = some y := by
  by_cases h : changePool dest = some y
  · rw [changeCountIn_of_eq h]
    exact ⟨fun _ => h, fun _ => changeCount_pos h⟩
  · rw [changeCountIn_of_ne h]
    exact ⟨fun hlt => absurd hlt (Nat.lt_irrefl 0), fun h' => absurd h' h⟩

/-! ## Outputs in a value pool -/

/-- The value of the outputs of a transaction in one value pool. The argument `po` is the
payouts of the request, `dest` is the change destination, `change` is the total value of
the shielded change outputs, and `x` is the value pool. When the change goes to `x`, the
result is `po.paymentValue x + change`. Otherwise the result is `po.paymentValue x`. -/
def Payouts.outputValueIn (po : Payouts) (dest : ChangeDestination) (change : Nat)
    (x : Pool) : Nat :=
  po.paymentValue x + if changePool dest = some x then change else 0

/-- The number of outputs of a transaction in one value pool. The argument `po` is the
payouts of the request, `dest` is the change destination, and `x` is the value pool.
The result is the number of payments in `x` plus the number of shielded change outputs in `x`
(`changeCountIn`): `po.paymentCount x + changeCount dest` when the change goes to `x`, and
`po.paymentCount x` otherwise. -/
def Payouts.outputCountIn (po : Payouts) (dest : ChangeDestination) (x : Pool) : Nat :=
  po.paymentCount x + changeCountIn dest x

/-- The number of outputs of a transaction in `x` is the number of payments in `x` plus the number
of shielded change outputs in `x`. -/
theorem Payouts.outputCountIn_eq_add_changeCountIn (po : Payouts) (dest : ChangeDestination)
    (x : Pool) : po.outputCountIn dest x = po.paymentCount x + changeCountIn dest x :=
  rfl

namespace Payouts

/-- With no shielded change output, the value of the outputs in each value pool `x` is
`po.paymentValue x`, whatever the value of `change`. -/
@[simp]
theorem outputValueIn_none (po : Payouts) (change : Nat) (x : Pool) :
    po.outputValueIn none change x = po.paymentValue x := by
  simp [outputValueIn]

/-- With no shielded change output, the number of outputs in each value pool `x` is
`po.paymentCount x`. -/
@[simp]
theorem outputCountIn_none (po : Payouts) (x : Pool) :
    po.outputCountIn none x = po.paymentCount x := by
  simp [outputCountIn, changeCountIn]

/-- When the change goes to `x`, the value of the outputs in `x` is
`po.paymentValue x + change`. -/
theorem outputValueIn_self {po : Payouts} {dest : ChangeDestination} {change : Nat}
    {x : Pool} (h : changePool dest = some x) :
    po.outputValueIn dest change x = po.paymentValue x + change := by
  simp [outputValueIn, h]

/-- When the change does not go to `x`, the value of the outputs in `x` is
`po.paymentValue x`. -/
theorem outputValueIn_of_ne {po : Payouts} {dest : ChangeDestination} {change : Nat}
    {x : Pool} (h : changePool dest ≠ some x) :
    po.outputValueIn dest change x = po.paymentValue x := by
  simp [outputValueIn, h]

/-- With more change, the value of the outputs in a value pool. For the change destination
`dest`, the value of the outputs in `x` with the change `change + d` is the value with the
change `change`, plus `d` when the change goes to `x`. -/
theorem outputValueIn_add_change (po : Payouts) (dest : ChangeDestination)
    (change d : Nat) (x : Pool) :
    po.outputValueIn dest (change + d) x =
      po.outputValueIn dest change x + if changePool dest = some x then d else 0 := by
  unfold Payouts.outputValueIn
  split <;> omega

/-- When the change goes to `x`, the number of outputs in `x` is
`po.paymentCount x + changeCount dest`. -/
theorem outputCountIn_self {po : Payouts} {dest : ChangeDestination} {x : Pool}
    (h : changePool dest = some x) :
    po.outputCountIn dest x = po.paymentCount x + changeCount dest := by
  simp [outputCountIn, changeCountIn, h]

/-- When the change does not go to `x`, the number of outputs in `x` is
`po.paymentCount x`. -/
theorem outputCountIn_of_ne {po : Payouts} {dest : ChangeDestination} {x : Pool}
    (h : changePool dest ≠ some x) : po.outputCountIn dest x = po.paymentCount x := by
  simp [outputCountIn, changeCountIn, h]

/-- A transaction has no output in the value pool `x` exactly when the request has no
payment in `x` and the change does not go to `x`. -/
theorem outputCountIn_eq_zero_iff (po : Payouts) (dest : ChangeDestination) (x : Pool) :
    po.outputCountIn dest x = 0 ↔ (po.paymentCount x = 0 ∧ changePool dest ≠ some x) := by
  by_cases h : changePool dest = some x
  · have hpos := changeCount_pos h
    rw [outputCountIn_self h]
    constructor
    · intro h'
      exact absurd h' (by omega)
    · intro ⟨_, h'⟩
      exact absurd h h'
  · rw [outputCountIn_of_ne h]
    constructor
    · intro h'
      exact ⟨h', h⟩
    · intro ⟨h', _⟩
      exact h'

/-- If a transaction has no output in the value pool `x`, then the value of its outputs
in `x` is zero, whatever the value of `change`. -/
theorem outputValueIn_eq_zero_of_outputCountIn_eq_zero {po : Payouts}
    {dest : ChangeDestination} {change : Nat} {x : Pool} (h : po.outputCountIn dest x = 0) :
    po.outputValueIn dest change x = 0 := by
  have h' := (po.outputCountIn_eq_zero_iff dest x).mp h
  rw [outputValueIn_of_ne h'.2]
  exact paymentValue_eq_zero_of_paymentCount_eq_zero h'.1

/-- If the change `c` is at most `r`, then the value of the outputs in each value pool
with the change `c` is at most the value with the change `r`. -/
theorem outputValueIn_le_of_change_le (po : Payouts) (dest : ChangeDestination)
    {c r : Nat} (hcr : c ≤ r) (x : Pool) :
    po.outputValueIn dest c x ≤ po.outputValueIn dest r x := by
  unfold outputValueIn
  split <;> omega

/-- The value identity for the value pool of the shielded change. Let the balance equation
`sumClasses t = po.total + fee + r` hold, and let the change go to `x`. Then
`po.outputValueIn dest r x + po.outflowExcept fee x` equals
`t (.notes x) + sumClassesExcept t (.notes x)`. The identity holds for every input total and
involves no closure state. -/
theorem outputValueIn_add_outflowExcept {po : Payouts} {t : InputTotals}
    {dest : ChangeDestination} {fee r : Nat} {x : Pool}
    (hbalance : sumClasses t = po.total + fee + r) (hdest : changePool dest = some x) :
    po.outputValueIn dest r x + po.outflowExcept fee x =
      t (.notes x) + sumClassesExcept t (.notes x) := by
  have hsum := sumClasses_eq_add_sumClassesExcept t (.notes x)
  have hout := po.outflowExcept_add_paymentValue fee x
  rw [outputValueIn_self hdest]
  omega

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
