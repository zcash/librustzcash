import InputSelection.BalanceErrors
import InputSelection.Examples.SplitFixtures

/-!
# Examples for `balanceInMode`

Calls of `balanceInMode` that return each of the six errors, calls in which two tests
fail, the values that the errors carry at the boundary of the range of `Zatoshis`, and
results for one change output under each dust action, for a split, and with a ZIP 233
amount.

The main context `nu8Context` has the closure states from NU8: Sapling and Orchard are in
the first stage of closure, and Ironwood is open. The other contexts change one or two of
its values. In most examples the fee argument is `some 10`, and the mode fee of the
context is 10, so the fee argument agrees with the mode fee. The result of
`balanceInMode` does not depend on the mode fee of the context. The root module
`InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.BalanceCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 fromNU8 saplingSecondStage zat oneNoteInputs countsOf)
open InputSelection.Examples.SplitFixtures (splitOf)

/-! ## Values used by several examples -/

/-- The fee argument `some 10`. -/
def fee10 : Option Zatoshis := some (zat 10)

/-- The inputs of a candidate with one note worth `v` in the value pool `x` and one note
worth `w` in the value pool `y`. The value pools `x` and `y` are different in every
use. -/
def twoNotes (x : Pool) (v : Zatoshis) (y : Pool) (w : Zatoshis) : BalanceInputs :=
  { counts := InputClass.ofPools (fun p => if p = x ∨ p = y then 1 else 0) 0
    totals := InputClass.ofPools (fun p => if p = x then v else if p = y then w else zat 0)
        (zat 0) }

/-- The inputs of a candidate with one note worth `s` in Sapling, one note worth `o` in
Orchard and one note worth `i` in Ironwood. -/
def threeNotes (s o i : Zatoshis) : BalanceInputs :=
  { counts := countsOf 1 1 1
    totals := InputClass.ofPools (fun
      | .sapling => s
      | .orchard => o
      | .ironwood => i) (zat 0) }

/-- The payouts with the payments `s` in Sapling, `o` in Orchard and `i` in Ironwood, no
transparent payment, no ephemeral output, and the ZIP 233 amount `outside`. -/
def payouts (s o i : List Nat) (outside : Nat) : Payouts :=
  { payments := fun
      | .sapling => s
      | .orchard => o
      | .ironwood => i
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := outside }

/-- One change output in Ironwood. -/
def ironwoodOne : ChangeMode := .shielded .ironwood .one

/-- One change output in Orchard. -/
def orchardOne : ChangeMode := .shielded .orchard .one

/-- One change output in Sapling. -/
def saplingOne : ChangeMode := .shielded .sapling .one

/-- Two change outputs in Ironwood, with the least values 10 and 5. -/
def ironwoodSplit : ChangeMode := splitOf .ironwood [10, 5]

/-- The settings of rule V1 with the dust action `action`, the policy dust threshold 5,
the cap `maxSurplusToFee` 100 and the division in equal parts, without a change memo. -/
def settingsWith (action : DustAction) : ChangeSettings :=
  { dustPolicy := { action := action, dustThreshold := 5 }
    maxSurplusToFee := 100
    splitDivision := .equalParts
    hasMemo := false }

/-- The closure states from NU8, one payment of 60 in Ironwood, the dust action `reject`
with the policy dust threshold 5, every value pool usable, the account able to receive
change in every value pool, the mode fee 10, and a change strategy that lists one change
output in Ironwood for every set of source value pools. -/
def nu8Context : RuleContext :=
  { closures := fromNU8
    payouts := payouts [] [] [60] 0
    settings := settingsWith .reject
    usable := fun _ => true
    canReceiveChange := fun _ => true
    modeFee := fun _ _ => 10
    changeModes := fun _ => [ironwoodOne] }

/-- The context `nu8Context` of a request with a change memo. -/
def nu8MemoContext : RuleContext := nu8Context.withMemo true

/-- `nu8Context.Guarantees` holds. -/
example : nu8Context.Guarantees := by decide

/-- The fee argument `fee10` agrees with the mode fee of `nu8Context`, for every change mode
and all spend counts. -/
example (m : ChangeMode) (counts : SpendCounts) : nu8Context.FeeAgrees m counts fee10 := by
  intro fee hfee
  cases hfee
  rfl

/-- The context `nu8Context` with a change strategy that lists no change mode. Rule V3
fails for every change mode. -/
def noModesContext : RuleContext :=
  { nu8Context with changeModes := fun _ => [] }

/-- The context `nu8Context` with a payment of 20 in Sapling and a payment of 60 in Ironwood. A
request with these payouts does not pass the checks of a request, because Sapling is in the first
stage of closure and holds a payment (`RuleContext.NoClosedPoolPayment`). The function
`balanceInMode` is defined for every context. -/
def saplingPaymentContext : RuleContext :=
  { nu8Context with payouts := payouts [20] [] [60] 0 }

/-! ## Each error -/

/-- Rule V3 fails: the change strategy lists no change mode with its change in Orchard. -/
example :
    balanceInMode nu8Context orchardOne (oneNoteInputs .ironwood (zat 100)) fee10 none =
      .error .changeModeNotPermitted := by
  decide

/-- The fee rule returned an error. -/
example :
    balanceInMode nu8Context ironwoodOne (oneNoteInputs .ironwood (zat 100)) none none =
      .error .feeUnavailable := by
  decide

/-- The sum of the input totals exceeds `MAX_MONEY`: a note worth `MAX_MONEY` in Sapling
and a note worth `MAX_MONEY` in Ironwood. -/
example :
    balanceInMode nu8Context ironwoodOne
        (twoNotes .sapling (zat MAX_MONEY) .ironwood (zat MAX_MONEY)) fee10 none =
      .error .inputTotalOutOfRange := by
  decide

/-- Rule V0 fails: a note of 50 against the payment of 60 and the fee 10. The amount
`required` is 70. -/
example :
    balanceInMode nu8Context ironwoodOne (oneNoteInputs .ironwood (zat 50)) fee10 none =
      .error (.valueTooLow (some (zat 70))) := by
  decide

/-- Rule V2 fails in Sapling: the payment of 20 in Sapling is not less than the input
total 20 of Sapling. The amount `required` is 21. -/
example :
    balanceInMode saplingPaymentContext ironwoodOne
        (twoNotes .sapling (zat 20) .ironwood (zat 100)) fee10 none =
      .error (.closedPoolDeposit .sapling (some (zat 21))) := by
  decide

/-- Rule V1 fails: with a note of 72, the surplus is 2, which is positive and less than
the policy dust threshold 5 under `reject`. -/
example :
    balanceInMode nu8Context ironwoodOne (oneNoteInputs .ironwood (zat 72)) fee10 none =
      .error (.changeBelowThreshold (zat 2)) := by
  decide

/-! ## Two tests fail: the wallet reports the failure of the earlier test -/

/-- Rule V3 and the fee fail. -/
example :
    let inputs := oneNoteInputs .ironwood (zat 100)
    ¬ RuleV3 noModesContext inputs.toCandidate ironwoodOne ∧
      balanceInMode noModesContext ironwoodOne inputs none none =
        .error .changeModeNotPermitted := by
  decide

/-- Rule V3 and the range of the sum of the input totals fail. -/
example :
    let inputs := twoNotes .sapling (zat MAX_MONEY) .ironwood (zat MAX_MONEY)
    ¬ RuleV3 noModesContext inputs.toCandidate ironwoodOne ∧
      MAX_MONEY < sumClasses inputs.toCandidate.totals ∧
      balanceInMode noModesContext ironwoodOne inputs fee10 none =
        .error .changeModeNotPermitted := by
  decide

/-- Rules V3 and V0 fail. -/
example :
    let inputs := oneNoteInputs .ironwood (zat 50)
    ¬ RuleV3 noModesContext inputs.toCandidate ironwoodOne ∧
      ¬ RuleV0 noModesContext inputs.toCandidate ironwoodOne ∧
      balanceInMode noModesContext ironwoodOne inputs fee10 none =
        .error .changeModeNotPermitted := by
  decide

/-- Rules V3 and V2 fail. -/
example :
    let ctx := { saplingPaymentContext with changeModes := fun _ => [] }
    let inputs := twoNotes .sapling (zat 20) .ironwood (zat 100)
    ¬ RuleV3 ctx inputs.toCandidate ironwoodOne ∧
      RuleV0 ctx inputs.toCandidate ironwoodOne ∧
      ¬ ctx.RuleV2Holds inputs.toCandidate ironwoodOne ∧
      balanceInMode ctx ironwoodOne inputs fee10 none = .error .changeModeNotPermitted := by
  decide

/-- Rules V3 and V1 fail. -/
example :
    let inputs := oneNoteInputs .ironwood (zat 72)
    ¬ RuleV3 noModesContext inputs.toCandidate ironwoodOne ∧
      noModesContext.RuleV2Holds inputs.toCandidate ironwoodOne ∧
      ¬ noModesContext.RuleV1Holds inputs.toCandidate ironwoodOne ∧
      balanceInMode noModesContext ironwoodOne inputs fee10 none =
        .error .changeModeNotPermitted := by
  decide

/-- The fee and the range of the sum of the input totals fail. -/
example :
    let inputs := twoNotes .sapling (zat MAX_MONEY) .ironwood (zat MAX_MONEY)
    MAX_MONEY < sumClasses inputs.toCandidate.totals ∧
      balanceInMode nu8Context ironwoodOne inputs none none = .error .feeUnavailable := by
  decide

/-- The range of the sum of the input totals and rule V0 fail. The context has payouts
worth 5,000,000,000,000,060, more than the sum `2 * MAX_MONEY` of the input totals. -/
example :
    let ctx := { nu8Context with payouts := payouts [] [] [60] 5_000_000_000_000_000 }
    let inputs := twoNotes .sapling (zat MAX_MONEY) .ironwood (zat MAX_MONEY)
    MAX_MONEY < sumClasses inputs.toCandidate.totals ∧
      ¬ RuleV0 ctx inputs.toCandidate ironwoodOne ∧
      balanceInMode ctx ironwoodOne inputs fee10 none = .error .inputTotalOutOfRange := by
  decide

/-- Rules V0 and V2 fail. Notes of 20 in Sapling and 30 in Ironwood are worth less than
the payments of 80 plus the fee 10, and the payment of 20 in Sapling is not less than
the input total 20 of Sapling. -/
example :
    let inputs := twoNotes .sapling (zat 20) .ironwood (zat 30)
    ¬ RuleV0 saplingPaymentContext inputs.toCandidate ironwoodOne ∧
      ¬ saplingPaymentContext.RuleV2Holds inputs.toCandidate ironwoodOne ∧
      balanceInMode saplingPaymentContext ironwoodOne inputs fee10 none =
        .error (.valueTooLow (some (zat 90))) := by
  decide

/-- Rules V2 and V1 fail. With notes of 20 in Sapling and 72 in Ironwood, the surplus is
2, which the wallet does not admit under rule V1 with `reject`, and rule V2 fails in
Sapling. -/
example :
    let inputs := twoNotes .sapling (zat 20) .ironwood (zat 72)
    ¬ saplingPaymentContext.RuleV2Holds inputs.toCandidate ironwoodOne ∧
      ¬ saplingPaymentContext.RuleV1Holds inputs.toCandidate ironwoodOne ∧
      balanceInMode saplingPaymentContext ironwoodOne inputs fee10 none =
        .error (.closedPoolDeposit .sapling (some (zat 21))) := by
  decide

/-- The range of the sum of the input totals and rule V2 fail. A note of 10 in Sapling is
worth less than the payment of 20 there, and notes worth `MAX_MONEY` in Orchard and in
Ironwood bring the sum above `MAX_MONEY`. -/
example :
    let inputs := threeNotes (zat 10) (zat MAX_MONEY) (zat MAX_MONEY)
    MAX_MONEY < sumClasses inputs.toCandidate.totals ∧
      ¬ saplingPaymentContext.RuleV2Holds inputs.toCandidate ironwoodOne ∧
      balanceInMode saplingPaymentContext ironwoodOne inputs fee10 none =
        .error .inputTotalOutOfRange := by
  decide

/-- The context `nu8Context` with the policy dust threshold 5,000,000,000,000,000 under
`reject`. -/
def highThresholdContext : RuleContext :=
  { nu8Context with
    settings := { settingsWith .reject with
      dustPolicy := { action := .reject, dustThreshold := 5_000_000_000_000_000 } } }

/-- The range of the sum of the input totals and rule V1 fail. The surplus is positive and
less than the policy dust threshold under `reject`. -/
example :
    let inputs := twoNotes .sapling (zat MAX_MONEY) .ironwood (zat MAX_MONEY)
    MAX_MONEY < sumClasses inputs.toCandidate.totals ∧
      highThresholdContext.RuleV2Holds inputs.toCandidate ironwoodOne ∧
      ¬ highThresholdContext.RuleV1Holds inputs.toCandidate ironwoodOne ∧
      balanceInMode highThresholdContext ironwoodOne inputs fee10 none =
        .error .inputTotalOutOfRange := by
  decide

/-- Rules V0 and V1 fail. With a note of 50, the surplus is 0 as a natural number, which is
less than the sum 15 of the least values of the split. -/
example :
    let inputs := oneNoteInputs .ironwood (zat 50)
    ¬ RuleV0 nu8Context inputs.toCandidate ironwoodSplit ∧
      ¬ nu8Context.RuleV1Holds inputs.toCandidate ironwoodSplit ∧
      balanceInMode nu8Context ironwoodSplit inputs fee10 none =
        .error (.valueTooLow (some (zat 70))) := by
  decide

/-! ## The amount `required` of "value too low" at the boundary -/

/-- The context `nu8Context` with one payment of `MAX_MONEY` in Ironwood and the mode fee
`fee`. -/
def maxPaymentContext (fee : Nat) : RuleContext :=
  { nu8Context with payouts := payouts [] [] [MAX_MONEY] 0, modeFee := fun _ _ => fee }

/-- With the fee 0, the payouts plus the fee are worth `MAX_MONEY`, and the amount
`required` is `MAX_MONEY`. -/
example :
    balanceInMode (maxPaymentContext 0) ironwoodOne (oneNoteInputs .ironwood (zat 1))
        (some (zat 0)) none =
      .error (.valueTooLow (some (zat MAX_MONEY))) := by
  decide

/-- With the fee 1, the payouts plus the fee exceed `MAX_MONEY`, and the error carries no
amount `required`. -/
example :
    balanceInMode (maxPaymentContext 1) ironwoodOne (oneNoteInputs .ironwood (zat 1))
        (some (zat 1)) none =
      .error (.valueTooLow none) := by
  decide

/-! ## The amount `required` of "closed pool deposit" -/

/-- The amount `required` is absent because Sapling is in the second stage of closure.
Sapling holds a payment of the value zero, which breaks the guarantee
`NoClosedPoolPayment`. -/
example :
    let ctx := { nu8Context with
      closures := saplingSecondStage, payouts := payouts [0] [] [60] 0 }
    balanceInMode ctx ironwoodOne (oneNoteInputs .ironwood (zat 100)) fee10 none =
      .error (.closedPoolDeposit .sapling none) := by
  decide

/-- The amount `required` is absent because Ironwood is not active. The closure states are
those from NU5 until NU6.3, the change goes to Sapling, and the candidate spends a note of
Ironwood, which is not usable. -/
example :
    let ctx := { nu8Context with
      closures := fromNU5UntilNU6_3, changeModes := fun _ => [saplingOne] }
    balanceInMode ctx saplingOne (twoNotes .sapling (zat 100) .ironwood (zat 5)) fee10 none =
      .error (.closedPoolDeposit .ironwood none) := by
  decide

/-- The amount `required` is absent because the change goes to Orchard. With notes of 50
in Orchard and 80 in Ironwood, the input total 80 of Ironwood is not less than the value
70 that leaves the transaction apart from the payments in Orchard, so form 3 fails. -/
example :
    let ctx := { nu8Context with changeModes := fun _ => [orchardOne] }
    balanceInMode ctx orchardOne (twoNotes .orchard (zat 50) .ironwood (zat 80)) fee10 none =
      .error (.closedPoolDeposit .orchard none) := by
  decide

/-- The context `nu8Context` with one payment of `MAX_MONEY` in Sapling and the mode fee 0. A
request with these payouts does not pass the checks of a request, because Sapling is in the first
stage of closure and holds a payment (`RuleContext.NoClosedPoolPayment`). -/
def maxSaplingPaymentContext : RuleContext :=
  { nu8Context with payouts := payouts [MAX_MONEY] [] [] 0, modeFee := fun _ _ => 0 }

/-- The fee argument `some 0` agrees with the mode fee of `maxSaplingPaymentContext`, for
every change mode and all spend counts. -/
example (m : ChangeMode) (counts : SpendCounts) :
    maxSaplingPaymentContext.FeeAgrees m counts (some (zat 0)) := by
  intro fee hfee
  cases hfee
  rfl

/-- The amount `required` is absent because the payment of `MAX_MONEY` in Sapling plus 1
exceeds `MAX_MONEY`. The fee is 0, and a note worth `MAX_MONEY` in Ironwood pays the
payment. -/
example :
    balanceInMode maxSaplingPaymentContext ironwoodOne (oneNoteInputs .ironwood (zat MAX_MONEY))
        (some (zat 0)) none =
      .error (.closedPoolDeposit .sapling none) := by
  decide

/-- Rule V2 fails in Sapling and in Orchard. The error holds Sapling, the first of the two
in the pool order. This context is a constructed case for the order of rule V2. A request
with these payouts does not pass the checks of a request, because Sapling and Orchard are
in the first stage of closure and hold payments (`RuleContext.NoClosedPoolPayment`). -/
example :
    let ctx := { nu8Context with payouts := payouts [20] [30] [] 0 }
    let inputs := oneNoteInputs .ironwood (zat 100)
    let c := inputs.toCandidate
    ¬ RuleV2At ctx.closures c.counts c.totals ctx.payouts ironwoodOne.destination
        (ctx.surplus c ironwoodOne) .sapling ∧
      ¬ RuleV2At ctx.closures c.counts c.totals ctx.payouts ironwoodOne.destination
        (ctx.surplus c ironwoodOne) .orchard ∧
      balanceInMode ctx ironwoodOne inputs fee10 none =
        .error (.closedPoolDeposit .sapling (some (zat 21))) := by
  decide

/-- An input total of Sapling of at least the amount `required` can make rule V2 fail in
another value pool. The change goes to Orchard, which is in the first stage of closure.
The payment of 20 in Sapling and the fee 10 leave the transaction apart from the payments
in Orchard. With notes of 10 in Sapling, 100 in Orchard and 9 in Ironwood, rule V2 fails
first in Sapling, and the amount `required` is 21. With a note of 21 in Sapling instead,
the rule of Sapling holds. The input totals 21 and 9 of the other value pools then sum to
30, which is not less than 30, so rule V2 fails in Orchard. A request with these payouts
does not pass the checks of a request, because Sapling is in the first stage of closure
and holds a payment (`RuleContext.NoClosedPoolPayment`). -/
example :
    let ctx := { nu8Context with
      payouts := payouts [20] [] [] 0, changeModes := fun _ => [orchardOne] }
    balanceInMode ctx orchardOne (threeNotes (zat 10) (zat 100) (zat 9)) fee10 none =
        .error (.closedPoolDeposit .sapling (some (zat 21))) ∧
      balanceInMode ctx orchardOne (threeNotes (zat 21) (zat 100) (zat 9)) fee10 none =
        .error (.closedPoolDeposit .orchard none) := by
  decide

/-! ## Results -/

/-- One change output under `reject`: with a note of 100, the surplus is 30, and the
change output is worth 30. -/
example :
    balanceInMode nu8Context ironwoodOne (oneNoteInputs .ironwood (zat 100)) fee10 none =
      .ok { changeValues := [zat 30], feePaid := zat 10 } := by
  decide

/-- One change output under `allowDustChange`: with a note of 72, the surplus is 2, and
the change output is worth 2. -/
example :
    balanceInMode (nu8Context.withDustAction .allowDustChange) ironwoodOne
        (oneNoteInputs .ironwood (zat 72)) fee10 none =
      .ok { changeValues := [zat 2], feePaid := zat 10 } := by
  decide

/-- One change output under `addDustToFee`, with a change memo: with a note of 72, the surplus is 2.
The wallet adds the surplus to the fee, so the change output is worth 0 and the transaction pays 12.
-/
example :
    balanceInMode (nu8MemoContext.withDustAction .addDustToFee) ironwoodOne
        (oneNoteInputs .ironwood (zat 72)) fee10 none =
      .ok { changeValues := [zat 0], feePaid := zat 12 } := by
  decide

/-- A split with the least values 10 and 5. With a note of 100, the surplus is 30. Of the
amount 15 beyond the least values, each output receives 7, and the first output also
receives the remainder 1. The change outputs are worth 18 and 12. -/
example :
    balanceInMode nu8Context ironwoodSplit (oneNoteInputs .ironwood (zat 100)) fee10 none =
      .ok { changeValues := [zat 18, zat 12], feePaid := zat 10 } := by
  decide

/-- The sum of the input totals is exactly `MAX_MONEY`, so the range test passes. With a note
worth `MAX_MONEY`, the change output is worth `MAX_MONEY - 70`. -/
example :
    let inputs := oneNoteInputs .ironwood (zat MAX_MONEY)
    sumClasses inputs.toCandidate.totals = MAX_MONEY ∧
      balanceInMode nu8Context ironwoodOne inputs fee10 none =
        .ok { changeValues := [zat (MAX_MONEY - 70)], feePaid := zat 10 } := by
  decide

/-- The surplus at the policy dust threshold. With a note of 75, the surplus is 5, and the
wallet admits it under `reject`. With a note of 74, the surplus is 4, and the wallet does
not admit it. -/
example :
    balanceInMode nu8Context ironwoodOne (oneNoteInputs .ironwood (zat 75)) fee10 none =
        .ok { changeValues := [zat 5], feePaid := zat 10 } ∧
      balanceInMode nu8Context ironwoodOne (oneNoteInputs .ironwood (zat 74)) fee10 none =
        .error (.changeBelowThreshold (zat 4)) := by
  decide

/-- The sum of the input totals equals the payouts plus the fee. With a note of 70, the
surplus is 0, and under `reject` with a change memo the change output is worth 0. -/
example :
    balanceInMode nu8MemoContext ironwoodOne (oneNoteInputs .ironwood (zat 70)) fee10 none =
      .ok { changeValues := [zat 0], feePaid := zat 10 } := by
  decide

/-- Conservation with a ZIP 233 amount. With the input total 100, the payment of 60, the
ZIP 233 amount 7 and the fee 10, the one change output is worth 23. The sum of the input
totals is the payouts with the ZIP 233 amount, plus the fee, plus the change. -/
example :
    let ctx := { nu8Context with payouts := payouts [] [] [60] 7 }
    let inputs := oneNoteInputs .ironwood (zat 100)
    balanceInMode ctx ironwoodOne inputs fee10 none =
        .ok { changeValues := [zat 23], feePaid := zat 10 } ∧
      sumClasses inputs.toCandidate.totals = ctx.payouts.total + 10 + 23 := by
  decide

/-! ## The theorems applied to examples -/

/-- The failure of rule V1 for the note of 72 under `reject` is followed by a result under
`allowDustChange`, by `balanceInMode_changeBelowThreshold_consequences`: the surplus 2 is positive.
-/
example :
    ∃ b, balanceInMode (nu8Context.withDustAction .allowDustChange) ironwoodOne
      (oneNoteInputs .ironwood (zat 72)) fee10 none = .ok b := by
  obtain ⟨_, _, _, _, hone⟩ := balanceInMode_changeBelowThreshold_consequences (aux? := none)
    (ctx := nu8Context) (m := ironwoodOne) (inputs := oneNoteInputs .ironwood (zat 72))
    (fee? := fee10) (s := zat 2) (fun _ h => by cases h; rfl) rfl (by decide)
  exact hone rfl (Or.inl (by decide))

end InputSelection.Examples.BalanceCases
