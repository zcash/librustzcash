import InputSelection.RuleV2
import InputSelection.Examples.Fixtures

/-!
# Examples for rule V2

Transactions for which rule V2 holds or does not hold, under the assignments of closure
states of `InputSelection.Examples.Fixtures` and under one assignment with a value
pool in the second stage of closure. In each example, the surplus `r` is the number for
which the balance equation `sumClasses t = po.total + fee + r` holds. The root module
`InputSelection` and the model modules import no example module. `lake build`
checks every example module.
-/

namespace InputSelection.Examples.RuleV2Cases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 fromNU6_3 fromNU8 saplingSecondStage zeroPaymentInSapling)

/-! ## Payouts and spends used by several examples -/

/-- Payouts with no payment and nothing outside the value pools. -/
def noPayouts : Payouts :=
  { payments := fun _ => [], transparentPayments := [], ephemeralOutput := none,
    zip233Amount := 0 }

/-- Payouts: one payment of 40,000 in Ironwood, and nothing outside the value pools. -/
def ironwoodPayment : Payouts :=
  { payments := fun
      | .ironwood => [40_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- Payouts: one payment of 40,000 in Sapling, and nothing outside the value pools. -/
def saplingPayment40k : Payouts :=
  { payments := fun
      | .sapling => [40_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- Spend counts: one note of Sapling. -/
def oneSaplingNote : SpendCounts := InputClass.ofPools (fun
  | .sapling => 1
  | _ => 0) 0

/-- Input totals: 50,000 in Sapling. -/
def saplingTotals : InputTotals := InputClass.ofPools (fun
  | .sapling => 50_000
  | _ => 0) 0

/-- Spend counts: one note of Ironwood. -/
def oneIronwoodNote : SpendCounts := InputClass.ofPools (fun
  | .ironwood => 1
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

/-- A payment of the value zero in Sapling, which is in the second stage of closure,
makes rule V2 fail. The same payment in Orchard, which is in the first stage of closure
and from which the transaction spends nothing, does not make rule V2 fail. The change is
in Ironwood in both cases. -/
example :
    ¬ RuleV2 saplingSecondStage oneIronwoodNote ironwoodTotals zeroPaymentInSapling
        (some (ShieldedChange.one .ironwood)) 0 ∧
      RuleV2 saplingSecondStage oneIronwoodNote ironwoodTotals zeroPaymentInOrchard
        (some (ShieldedChange.one .ironwood)) 0 := by
  decide

/-- A transaction that spends one note of 55,000 from Sapling, which is in the second
stage of closure, with a payment of 40,000 in Ironwood, the fee 10,000, and the change
in Ironwood, which is open. The surplus is 5,000, and rule V2 holds. -/
example :
    let t : InputTotals := InputClass.ofPools (fun
      | .sapling => 55_000
      | _ => 0) 0
    sumClasses t = ironwoodPayment.total + 10_000 + 5_000 ∧
      RuleV2 saplingSecondStage oneSaplingNote t ironwoodPayment
        (some (ShieldedChange.one .ironwood)) 5_000 := by
  decide

/-- A change output in Sapling, which is in the second stage of closure, makes rule V2
fail, also when the surplus is 0. The transaction spends one note of 50,000 from
Sapling, pays 40,000 in Ironwood with the fee 10,000, and has its change in Sapling. -/
example :
    sumClasses saplingTotals = ironwoodPayment.total + 10_000 + 0 ∧
      ¬ RuleV2 saplingSecondStage oneSaplingNote saplingTotals ironwoodPayment
        (some (ShieldedChange.one .sapling)) 0 := by
  decide

/-! ## A value pool that is not active -/

/-- From NU5 until NU6.3, a transaction that spends one note of 50,000 from Sapling, pays
40,000 in Sapling with the fee 10,000, and has its change in Sapling satisfies rule V2.
Ironwood, which is not active, has no spend and no output. -/
example :
    sumClasses saplingTotals = saplingPayment40k.total + 10_000 + 0 ∧
      RuleV2 fromNU5UntilNU6_3 oneSaplingNote saplingTotals saplingPayment40k
        (some (ShieldedChange.one .sapling)) 0 := by
  decide

/-- From NU5 until NU6.3, a spend from Ironwood, which is not active, makes rule V2 fail.
The transaction spends one note of 50,000 from Ironwood, pays 40,000 in Sapling with the
fee 10,000, and has its change in Sapling. -/
example :
    sumClasses ironwoodTotals = saplingPayment40k.total + 10_000 + 0 ∧
      ¬ RuleV2 fromNU5UntilNU6_3 oneIronwoodNote ironwoodTotals saplingPayment40k
        (some (ShieldedChange.one .sapling)) 0 := by
  decide

/-- From NU5 until NU6.3, a payment in Ironwood alone makes rule V2 fail. The
transaction spends one note of 50,000 from Sapling, pays 40,000 in Ironwood with the fee
10,000, and has its change in Sapling. -/
example :
    sumClasses saplingTotals = ironwoodPayment.total + 10_000 + 0 ∧
      ¬ RuleV2 fromNU5UntilNU6_3 oneSaplingNote saplingTotals ironwoodPayment
        (some (ShieldedChange.one .sapling)) 0 := by
  decide

/-- From NU5 until NU6.3, a change output in Ironwood alone makes rule V2 fail. The
transaction spends one note of 50,000 from Sapling, pays 40,000 in Sapling with the fee
10,000, and has its change in Ironwood. -/
example :
    sumClasses saplingTotals = saplingPayment40k.total + 10_000 + 0 ∧
      ¬ RuleV2 fromNU5UntilNU6_3 oneSaplingNote saplingTotals saplingPayment40k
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

/-- Form 1 holds with a positive payment. From NU8, Sapling is in the first stage of
closure. The transaction spends one note of 50,000 from Sapling, pays 30,000 in Sapling
with the fee 10,000, and has its change in Ironwood. The surplus is 10,000, and the
payments 30,000 in Sapling are worth less than the input total 50,000 of Sapling. -/
example :
    sumClasses saplingTotals = saplingPayment30k.total + 10_000 + 10_000 ∧
      RuleV2 fromNU8 oneSaplingNote saplingTotals saplingPayment30k
        (some (ShieldedChange.one .ironwood)) 10_000 := by
  decide

/-- Form 1 does not hold for a value pool that is not a source and holds a positive
payment. From NU8, Sapling is in the first stage of closure. The transaction spends one
note of 50,000 from Ironwood and none from Sapling, pays 40,000 in Sapling with the fee
10,000, and has its change in Ironwood. The surplus is 0. -/
example :
    sumClasses ironwoodTotals = saplingPayment40k.total + 10_000 + 0 ∧
      ¬ RuleV2At fromNU8 oneIronwoodNote ironwoodTotals saplingPayment40k
        (some (ShieldedChange.one .ironwood)) 0 .sapling := by
  decide

/-! ## A payment in Sapling from NU8 -/

/-- Spend counts: one note of Sapling and one note of Ironwood. -/
def saplingPaymentCounts : SpendCounts := InputClass.ofPools (fun
  | .sapling => 1
  | .orchard => 0
  | .ironwood => 1) 0

/-- Input totals: Sapling 99,000, Orchard 0, Ironwood 21,000. -/
def saplingPaymentTotals : InputTotals := InputClass.ofPools (fun
  | .sapling => 99_000
  | .orchard => 0
  | .ironwood => 21_000) 0

/-- Payouts: one payment of 100,000 in Sapling, and nothing outside the value pools. -/
def saplingPayment : Payouts :=
  { payments := fun
      | .sapling => [100_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- With the fee 10,000, the surplus is 10,000. -/
example : sumClasses saplingPaymentTotals = saplingPayment.total + 10_000 + 10_000 := by
  decide

/-- Rule V2 does not hold with the change in Ironwood. Sapling is in form 1, and the
input total 99,000 of Sapling is not greater than the payments 100,000 in Sapling. -/
example : ¬ RuleV2 fromNU8 saplingPaymentCounts saplingPaymentTotals saplingPayment
    (some (ShieldedChange.one .ironwood)) 10_000 := by
  decide

/-- Rule V2 does not hold with the change in Sapling. Sapling is in form 3, and the input
total 21,000 of Ironwood is not less than `saplingPayment.outflowExcept 10_000 .sapling`,
which is 10,000. -/
example : ¬ RuleV2 fromNU8 saplingPaymentCounts saplingPaymentTotals saplingPayment
      (some (ShieldedChange.one .sapling)) 10_000 ∧
    ¬ sumClassesExcept saplingPaymentTotals (.notes .sapling)
      < saplingPayment.outflowExcept 10_000 .sapling := by
  decide

/-- Without a shielded change output, rule V2 holds under the states from NU6.3 and does
not hold under the states from NU8. The states from NU8 are stricter, so the converse
of `ruleV2_of_le` does not hold. -/
example :
    RuleV2 fromNU6_3 saplingPaymentCounts saplingPaymentTotals saplingPayment none 10_000 ∧
      ¬ RuleV2 fromNU8 saplingPaymentCounts saplingPaymentTotals saplingPayment none
        10_000 := by
  decide

/-! ## Form 2 -/

/-- Spend counts: one note of Orchard. -/
def oneOrchardNote : SpendCounts := InputClass.ofPools (fun
  | .orchard => 1
  | _ => 0) 0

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
      ¬ RuleV2At fromNU8 oneOrchardNote orchardTotals noPayouts
        (some (ShieldedChange.one .orchard)) 10_000 .orchard ∧
      sumClasses orchardTotals = noPayouts.total + 1_000 + 9_000 ∧
      RuleV2At fromNU8 oneOrchardNote orchardTotals noPayouts
        (some (ShieldedChange.one .orchard)) 9_000 .orchard := by
  decide

/-! ## Form 3 from NU8 -/

/-- Spend counts: one note of Orchard and one note of Ironwood. -/
def orchardIronwoodCounts : SpendCounts := InputClass.ofPools (fun
  | .sapling => 0
  | .orchard => 1
  | .ironwood => 1) 0

/-- Input totals: Sapling 0, Orchard 50,000, Ironwood 5,000. -/
def form3HoldsTotals : InputTotals := InputClass.ofPools (fun
  | .sapling => 0
  | .orchard => 50_000
  | .ironwood => 5_000) 0

/-- With the fee 10,000, the surplus is 5,000. -/
example : sumClasses form3HoldsTotals = ironwoodPayment.total + 10_000 + 5_000 := by decide

/-- Form 3 holds for Orchard. The input total 5,000 of Ironwood is less than
`ironwoodPayment.outflowExcept 10_000 .orchard`, which is 50,000, and rule V2 holds with
the change in Orchard. -/
example :
    sumClassesExcept form3HoldsTotals (.notes
        .orchard) < ironwoodPayment.outflowExcept 10_000 .orchard ∧
      RuleV2 fromNU8 orchardIronwoodCounts form3HoldsTotals ironwoodPayment
        (some (ShieldedChange.one .orchard)) 5_000 := by
  decide

/-- Input totals: Sapling 0, Orchard 50,000, Ironwood 60,000. -/
def form3FailsTotals : InputTotals := InputClass.ofPools (fun
  | .sapling => 0
  | .orchard => 50_000
  | .ironwood => 60_000) 0

/-- With the fee 10,000, the surplus is 60,000. -/
example : sumClasses form3FailsTotals = ironwoodPayment.total + 10_000 + 60_000 := by decide

/-- Form 3 does not hold for Orchard. The input total 60,000 of Ironwood is not less than
`ironwoodPayment.outflowExcept 10_000 .orchard`, which is 50,000. The spend counts, the
input total of Orchard, the payouts and the fee are the same as in the example with
`form3HoldsTotals`; only the input total of Ironwood differs. -/
example :
    ¬ sumClassesExcept form3FailsTotals (.notes
        .orchard) < ironwoodPayment.outflowExcept 10_000 .orchard ∧
      ¬ RuleV2 fromNU8 orchardIronwoodCounts form3FailsTotals ironwoodPayment
        (some (ShieldedChange.one .orchard)) 60_000 := by
  decide

/-! ## The hypothesis `0 < t (.notes x)` of forms 2 and 3 -/

/-- Without the hypothesis `0 < t (.notes x)`, the equivalence of `ruleV2At_forms2and3_iff` fails.
In this example the change goes to Orchard, which has the input total 0. The input total
of Ironwood is 50,000, and the surplus is 0. Rule V2 holds for Orchard, but the input
total 50,000 of Ironwood is not less than `ironwoodPayment.outflowExcept 10_000 .orchard`,
which is 50,000. -/
example :
    sumClasses ironwoodTotals = ironwoodPayment.total + 10_000 + 0 ∧
      RuleV2At fromNU8 oneIronwoodNote ironwoodTotals ironwoodPayment
        (some (ShieldedChange.one .orchard)) 0 .orchard ∧
      ¬ sumClassesExcept ironwoodTotals (.notes .orchard)
        < ironwoodPayment.outflowExcept 10_000 .orchard := by
  decide

/-! ## One added zatoshi in another value pool -/

/-- One more zatoshi in another source value pool changes the result of rule V2. The
value pool of the shielded change is Orchard. Orchard is in the first stage of closure
and is a source value pool with the positive input total 50,000. Ironwood is the other
source value pool, and the added zatoshi is in Ironwood. The spend counts and the fee
10,000 are the same in both cases. With Ironwood 49,999, the surplus is 49,999, and
rule V2 holds. With Ironwood 50,000, the surplus is 50,000, and rule V2 does not hold. -/
example :
    let before : InputTotals := InputClass.ofPools (fun
      | .orchard => 50_000
      | .ironwood => 49_999
      | _ => 0) 0
    let after : InputTotals := InputClass.ofPools (fun
      | .orchard => 50_000
      | .ironwood => 50_000
      | _ => 0) 0
    sumClasses before = ironwoodPayment.total + 10_000 + 49_999 ∧
      RuleV2 fromNU8 orchardIronwoodCounts before ironwoodPayment
        (some (ShieldedChange.one .orchard)) 49_999 ∧
      sumClasses after = ironwoodPayment.total + 10_000 + 50_000 ∧
      ¬ RuleV2 fromNU8 orchardIronwoodCounts after ironwoodPayment
        (some (ShieldedChange.one .orchard)) 50_000 := by
  decide

end InputSelection.Examples.RuleV2Cases
