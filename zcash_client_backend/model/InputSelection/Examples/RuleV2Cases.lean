import InputSelection.RuleV2
import InputSelection.Examples.Fixtures

/-!
# Examples for rule V2

Transactions for which rule V2 holds or does not hold, under the assignments of closure
states of `InputSelection.Examples.Fixtures` and under one assignment with a value
pool in the second stage of closure. In each example, the surplus `r` is the number for
which the balance equation `sumClasses t = po.total + fee + r` holds. Rule V2 is defined
for all payouts. In some examples, a value pool in the first or the second stage of
closure holds a payment. A request with such payouts does not pass the checks of a request
(`RuleContext.NoClosedPoolPayment`). The root module `InputSelection` and the model
modules import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.RuleV2Cases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 fromNU6_3 fromNU8 noPayouts saplingSecondStage zeroPaymentInSapling
    ironwoodPayment saplingPayment countsOf)

/-! ## Payouts and spends used by several examples -/

/-- Input totals: 50,000 in Sapling. -/
def saplingTotals : InputTotals := InputClass.ofPools (fun
  | .sapling => 50_000
  | _ => 0) 0

/-- Input totals: 50,000 in Ironwood. -/
def ironwoodTotals : InputTotals := InputClass.ofPools (fun
  | .ironwood => 50_000
  | _ => 0) 0

/-! ## Payments of the value zero and the second stage of closure -/

/-- Payouts: a payment of the value zero in Orchard, and a payment of 40,000 in
Ironwood. -/
def zeroPaymentInOrchard : Payouts :=
  { payments := fun
      | .orchard => [0]
      | .ironwood => [40_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- With the fee 10,000, the surplus is 0 for both payouts. -/
example : sumClasses ironwoodTotals = zeroPaymentInSapling.total + 10_000 + 0 ∧
    sumClasses ironwoodTotals = zeroPaymentInOrchard.total + 10_000 + 0 := by
  decide

/-- A payment of the value zero in Sapling, which is in the second stage of closure, makes rule V2
fail. The same payment in Orchard, which is in the first stage of closure, makes rule V2 fail when
the only input is a note of Ironwood, an input from outside Orchard. It does not make rule V2 fail
when the only input is a note of Orchard. The change is in Ironwood in every case. -/
example :
    ¬ RuleV2 saplingSecondStage (countsOf 0 0 1) ironwoodTotals zeroPaymentInSapling
        (some (ShieldedChange.one .ironwood)) 0 ∧
      ¬ RuleV2 saplingSecondStage (countsOf 0 0 1) ironwoodTotals zeroPaymentInOrchard
        (some (ShieldedChange.one .ironwood)) 0 ∧
      RuleV2 saplingSecondStage (countsOf 0 1 0) (countsOf 0 50_000 0) zeroPaymentInOrchard
        (some (ShieldedChange.one .ironwood)) 0 := by
  decide

/-- One spend of 55,000 in Sapling, which is in the second stage of closure, with a payment of
40,000 in Ironwood, the fee 10,000, and the change in Ironwood, which is open. The surplus is 5,000,
and rule V2 holds. -/
example :
    let t : InputTotals := InputClass.ofPools (fun
      | .sapling => 55_000
      | _ => 0) 0
    sumClasses t = ironwoodPayment.total + 10_000 + 5_000 ∧
      RuleV2 saplingSecondStage (countsOf 1 0 0) t ironwoodPayment
        (some (ShieldedChange.one .ironwood)) 5_000 := by
  decide

/-- A change output in Sapling, which is in the second stage of closure, makes rule V2 fail, also
when the surplus is 0. The transaction has one spend of 50,000 in Sapling, a payment of 40,000 in
Ironwood, the fee 10,000, and its change in Sapling. -/
example :
    sumClasses saplingTotals = ironwoodPayment.total + 10_000 + 0 ∧
      ¬ RuleV2 saplingSecondStage (countsOf 1 0 0) saplingTotals ironwoodPayment
        (some (ShieldedChange.one .sapling)) 0 := by
  decide

/-! ## A value pool that is not active -/

/-- From NU5 until NU6.3, rule V2 holds for a transaction with one spend of 50,000 in Sapling, a
payment of 40,000 in Sapling, the fee 10,000, and its change in Sapling. Ironwood, which is not
active, has no spend and no output. -/
example :
    sumClasses saplingTotals = saplingPayment.total + 10_000 + 0 ∧
      RuleV2 fromNU5UntilNU6_3 (countsOf 1 0 0) saplingTotals saplingPayment
        (some (ShieldedChange.one .sapling)) 0 := by
  decide

/-- From NU5 until NU6.3, a spend from Ironwood, which is not active, makes rule V2 fail. The
transaction has one spend of 50,000 in Ironwood, a payment of 40,000 in Sapling, the fee 10,000, and
its change in Sapling. -/
example :
    sumClasses ironwoodTotals = saplingPayment.total + 10_000 + 0 ∧
      ¬ RuleV2 fromNU5UntilNU6_3 (countsOf 0 0 1) ironwoodTotals saplingPayment
        (some (ShieldedChange.one .sapling)) 0 := by
  decide

/-- From NU5 until NU6.3, a payment in Ironwood alone makes rule V2 fail. The transaction has one
spend of 50,000 in Sapling, a payment of 40,000 in Ironwood, the fee 10,000, and its change in
Sapling. -/
example :
    sumClasses saplingTotals = ironwoodPayment.total + 10_000 + 0 ∧
      ¬ RuleV2 fromNU5UntilNU6_3 (countsOf 1 0 0) saplingTotals ironwoodPayment
        (some (ShieldedChange.one .sapling)) 0 := by
  decide

/-- From NU5 until NU6.3, a change output in Ironwood alone makes rule V2 fail. The transaction has
one spend of 50,000 in Sapling, a payment of 40,000 in Sapling, the fee 10,000, and its change in
Ironwood. -/
example :
    sumClasses saplingTotals = saplingPayment.total + 10_000 + 0 ∧
      ¬ RuleV2 fromNU5UntilNU6_3 (countsOf 1 0 0) saplingTotals saplingPayment
        (some (ShieldedChange.one .ironwood)) 0 := by
  decide

/-! ## Form 1 -/

/-- Payouts: one payment of 30,000 in Sapling, and nothing outside the value pools. -/
def saplingPayment30k : Payouts :=
  { payments := fun
      | .sapling => [30_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- Form 1 holds with a positive payment. From NU8, Sapling is in the first stage of closure. The
transaction has one spend of 50,000 in Sapling, a payment of 30,000 in Sapling, the fee 10,000, and
its change in Ironwood. The surplus is 10,000, and the payments 30,000 in Sapling are worth less
than the input total 50,000 of Sapling. -/
example :
    sumClasses saplingTotals = saplingPayment30k.total + 10_000 + 10_000 ∧
      RuleV2 fromNU8 (countsOf 1 0 0) saplingTotals saplingPayment30k
        (some (ShieldedChange.one .ironwood)) 10_000 := by
  decide

/-- Form 1 does not hold for a value pool that is not a source and holds a positive payment. From
NU8, Sapling is in the first stage of closure. The transaction has one spend of 50,000 in Ironwood,
none in Sapling, a payment of 40,000 in Sapling, the fee 10,000, and its change in Ironwood. The
surplus is 0. -/
example :
    sumClasses ironwoodTotals = saplingPayment.total + 10_000 + 0 ∧
      ¬ RuleV2At fromNU8 (countsOf 0 0 1) ironwoodTotals saplingPayment
        (some (ShieldedChange.one .ironwood)) 0 .sapling := by
  decide

/-- Form 1 for a value pool that is not a source, by `ruleV2At_form1_not_source_iff`: with one note
of Ironwood and change in Ironwood, rule V2 holds at Sapling exactly when the request has no payment
in Sapling. A payment of the value zero is a payment. -/
example (po : Payouts) (r : Nat) :
    RuleV2At fromNU8 (countsOf 0 0 1) ironwoodTotals po (some (ShieldedChange.one .ironwood)) r
      .sapling ↔ po.paymentCount .sapling = 0 :=
  (ruleV2At_form1_not_source_iff rfl (by decide) rfl).trans
    (or_iff_left fun h => absurd h.1 (by decide))

/-! ## A payment in Sapling from NU8 -/

/-- Input totals: Sapling 99,000, Orchard 0, Ironwood 21,000. -/
def saplingPaymentTotals : InputTotals := InputClass.ofPools (fun
  | .sapling => 99_000
  | .orchard => 0
  | .ironwood => 21_000) 0

/-- Payouts: one payment of 100,000 in Sapling, and nothing outside the value pools. -/
def saplingPayment100k : Payouts :=
  { payments := fun
      | .sapling => [100_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- With the fee 10,000, the surplus is 10,000. -/
example : sumClasses saplingPaymentTotals = saplingPayment100k.total + 10_000 + 10_000 := by
  decide

/-- Rule V2 does not hold with the change in Ironwood. Sapling is in form 1 and holds a payment, and
the note of Ironwood is an input from outside Sapling. Also, the input total 99,000 of Sapling is
not greater than the payments 100,000 in Sapling. -/
example : ¬ RuleV2 fromNU8 (countsOf 1 0 1) saplingPaymentTotals saplingPayment100k
    (some (ShieldedChange.one .ironwood)) 10_000 := by
  decide

/-- Rule V2 does not hold with the change in Sapling. Sapling is in form 2, and the note of Ironwood
is an input from outside Sapling. -/
example : ¬ RuleV2 fromNU8 (countsOf 1 0 1) saplingPaymentTotals saplingPayment100k
      (some (ShieldedChange.one .sapling)) 10_000 ∧
    sumClassesExcept (countsOf 1 0 1) (.notes .sapling) = 1 := by
  decide

/-- Without a shielded change output, rule V2 holds under the states from NU6.3 and does
not hold under the states from NU8. The states from NU8 are stricter, so the converse
of `ruleV2_of_le` does not hold. -/
example :
    RuleV2 fromNU6_3 (countsOf 1 0 1) saplingPaymentTotals saplingPayment100k none 10_000 ∧
      ¬ RuleV2 fromNU8 (countsOf 1 0 1) saplingPaymentTotals saplingPayment100k none
        10_000 := by
  decide

/-! ## Form 2 -/

/-- Input totals: 10,000 in Orchard. -/
def orchardTotals : InputTotals := InputClass.ofPools (fun
  | .orchard => 10_000
  | _ => 0) 0

/-- Form 2 does not hold when no value leaves the transaction. From NU8, Orchard is in
the first stage of closure and is the only source value pool. With no payouts, the fee
0 and the change in Orchard, the surplus is 10,000, and the outputs in Orchard are worth
as much as the spends. With the fee 1,000, the surplus is 9,000, and form 2 holds. -/
example :
    sumClasses orchardTotals = noPayouts.total + 0 + 10_000 ∧
      ¬ RuleV2At fromNU8 (countsOf 0 1 0) orchardTotals noPayouts
        (some (ShieldedChange.one .orchard)) 10_000 .orchard ∧
      sumClasses orchardTotals = noPayouts.total + 1_000 + 9_000 ∧
      RuleV2At fromNU8 (countsOf 0 1 0) orchardTotals noPayouts
        (some (ShieldedChange.one .orchard)) 9_000 .orchard := by
  decide

/-- Form 2 for one note of Orchard, by `ruleV2At_form2_iff`: with a payment in Ironwood, change in
Orchard and no other input, rule V2 holds at Orchard for every positive value of the note that
covers the payment and the fee 10,000. -/
example (value r : Nat) (hvalue : 0 < value)
    (hbalance : sumClasses (countsOf 0 value 0) = ironwoodPayment.total + 10_000 + r) :
    RuleV2At fromNU8 (countsOf 0 1 0) (countsOf 0 value 0) ironwoodPayment
      (some (ShieldedChange.one .orchard)) r .orchard :=
  (ruleV2At_form2_iff rfl rfl hvalue (InputClass.of_notes_of_transparent
    (fun x h => by cases x <;> first | rfl | exact absurd h (by decide)) fun _ _ => rfl)
    hbalance).mpr (by decide)

/-! ## An input from outside a value pool in the first stage of closure -/

/-- A note of Ironwood beside change in Orchard makes rule V2 fail from NU8, whatever the notes are
worth. The payouts are one payment of 40,000 in Ironwood, and the fee is 10,000. With a note of
55,000 in Orchard alone, the surplus is 5,000, and rule V2 holds. With a note of 50,000 in Orchard
and one of 5,000 in Ironwood, the surplus is the same, and rule V2 does not hold, although the
change is worth less than the note of Orchard. With a note of 1 in Ironwood beside the note of
55,000, the surplus is 5,001, and rule V2 does not hold. -/
example :
    RuleV2 fromNU8 (countsOf 0 1 0) (countsOf 0 55_000 0) ironwoodPayment
        (some (ShieldedChange.one .orchard)) 5_000 ∧
      ¬ RuleV2 fromNU8 (countsOf 0 1 1) (countsOf 0 50_000 5_000) ironwoodPayment
        (some (ShieldedChange.one .orchard)) 5_000 ∧
      ¬ RuleV2 fromNU8 (countsOf 0 1 1) (countsOf 0 55_000 1) ironwoodPayment
        (some (ShieldedChange.one .orchard)) 5_001 := by
  decide

/-- The same for all input totals `t` and every surplus `r`, by `not_ruleV2At_of_outputCountIn_pos`:
with one note in Orchard and one in Ironwood, and change in Orchard, rule V2 fails for Orchard. -/
example (t : InputTotals) (r : Nat) :
    ¬ RuleV2At fromNU8 (countsOf 0 1 1) t ironwoodPayment (some (ShieldedChange.one .orchard)) r
      .orchard :=
  not_ruleV2At_of_outputCountIn_pos rfl (by decide) (by decide) t r

/-- A transparent input of any class is an input from outside Orchard. Beside one, rule V2 fails for
a note of 55,000 in Orchard with change in Orchard, and with a payment of the value zero in Orchard
and change in Ironwood. Without an output in Orchard, rule V2 holds. The transparent input is worth
0 here, so that the surplus 5,000 does not depend on it. Rule V2 does not depend on the value of the
input. -/
example :
    ∀ k ∈ TransparentClass.all,
      let counts := (countsOf 0 1 0).addOne (.transparent k)
      ¬ RuleV2 fromNU8 counts (countsOf 0 55_000 0) ironwoodPayment
          (some (ShieldedChange.one .orchard)) 5_000 ∧
        ¬ RuleV2 fromNU8 counts (countsOf 0 55_000 0) zeroPaymentInOrchard
          (some (ShieldedChange.one .ironwood)) 5_000 ∧
        RuleV2 fromNU8 counts (countsOf 0 55_000 0) ironwoodPayment
          (some (ShieldedChange.one .ironwood)) 5_000 := by
  decide

/-! ## The hypotheses of form 2 -/

/-- Without the hypothesis `0 < t (.notes x)`, the equivalence of `ruleV2At_form2_iff` fails. The
transaction has no input, no payout, the fee 0 and the surplus 0, and its change goes to Orchard.
The change is worth 0 and the transaction has no input from outside Orchard, so rule V2 holds for
Orchard. But no value leaves the transaction. -/
example :
    sumClasses (countsOf 0 0 0) = noPayouts.total + 0 + 0 ∧
      RuleV2At fromNU8 (countsOf 0 0 0) (countsOf 0 0 0) noPayouts
        (some (ShieldedChange.one .orchard)) 0 .orchard ∧
      ¬ 0 < noPayouts.outflowExcept 0 .orchard := by
  decide

/-- Without the hypothesis that an input class with the spend count 0 has the input total 0, the
equivalence of `ruleV2At_form2_iff` fails. The transaction has one spend, in Orchard, and the input
totals 50,000 in Orchard and 50,000 in Ironwood. It has no input from outside Orchard, and the
payment of 40,000 and the fee 10,000 leave it. But the change of 50,000 in Orchard is not less than
the input total of Orchard, so rule V2 does not hold for Orchard. -/
example :
    sumClasses (countsOf 0 50_000 50_000) = ironwoodPayment.total + 10_000 + 50_000 ∧
      ¬ RuleV2At fromNU8 (countsOf 0 1 0) (countsOf 0 50_000 50_000) ironwoodPayment
        (some (ShieldedChange.one .orchard)) 50_000 .orchard ∧
      sumClassesExcept (countsOf 0 1 0) (.notes .orchard) = 0 ∧
      0 < ironwoodPayment.outflowExcept 10_000 .orchard := by
  decide

end InputSelection.Examples.RuleV2Cases
