import InputSelection.FailureReport
import InputSelection.Examples.Fixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples for closed value pools that hold no payment

Under the guarantees of a context of the rules, a closed value pool holds no payment
(`RuleContext.NoClosedPoolPayment`). The examples are about what follows for rule V2:

* the payments in a closed value pool are worth 0, and every output there is a change output;
* rule V2 holds at every value pool to which the change does not go, and at every value pool when
  the change goes to an open value pool;
* for change in a value pool in the first stage of closure, rule V2 holds for one candidate and
  fails for another, by the input total of the other source value pool;
* the error `closedPoolDeposit` of `balanceInMode` holds the value pool of the change and no
  required amount;
* a request with a payment in an open value pool and change in a source value pool in the first
  stage of closure: one more zatoshi in the other source value pool changes a result to the report
  "closed value pool".

The closure states and the lists of change modes of this module are for tests of the general
functions under the guarantees. An open Sapling value pool beside an Ironwood value pool in the
first stage of closure is no state of the consensus rules.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ClosedPoolCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne orchardOne zat note notesOf twoNotes nu8Context orchardChangeContext)
open InputSelection.Examples.RequestFixtures
  (generalSaplingIronwood oneSaplingOneIronwood closedChangeSearch)

/-! ## The payments and the outputs in a closed value pool -/

/-- In `nu8Context`, Orchard is in the first stage of closure. The payments there are worth 0, by
`RuleContext.NoClosedPoolPayment.paymentValue_eq_zero`. For every change destination `dest`, the
outputs in Orchard are the shielded change outputs there, by
`RuleContext.NoClosedPoolPayment.outputCountIn_eq`. -/
example (dest : ChangeDestination) :
    nu8Context.payouts.paymentValue .orchard = 0 ∧
      nu8Context.payouts.outputCountIn dest .orchard = changeCountIn dest .orchard :=
  have h : nu8Context.NoClosedPoolPayment := by decide
  ⟨h.paymentValue_eq_zero (Or.inl rfl), h.outputCountIn_eq (Or.inl rfl) dest⟩

/-! ## Rule V2 and the value pool of the change -/

/-- In `orchardChangeContext`, Sapling and Orchard are in the first stage of closure. With change in
Orchard, rule V2 holds at Sapling for every candidate `c` that passes rule V3 and every surplus `r`,
by `ruleV2At_of_changePool_ne`. -/
example (c : Candidate) (hv3 : RuleV3 orchardChangeContext c orchardOne) (r : Nat) :
    RuleV2At orchardChangeContext.closures c.counts c.totals orchardChangeContext.payouts
      orchardOne.destination r .sapling :=
  ruleV2At_of_changePool_ne (by decide) (fun _ _ => rfl) hv3 (by decide) r

/-- In `nu8Context`, Ironwood is open. With change in Ironwood, rule V2 holds for every candidate
`c` that passes rule V3 and every surplus `r`, by `ruleV2_of_changePool_ne_firstStage`. -/
example (c : Candidate) (hv3 : RuleV3 nu8Context c ironwoodOne) (r : Nat) :
    RuleV2 nu8Context.closures c.counts c.totals nu8Context.payouts ironwoodOne.destination r :=
  ruleV2_of_changePool_ne_firstStage (by decide) (fun _ _ => rfl) hv3 (by decide) r

/-- Change in Orchard, in the first stage of closure, by `ruleV2Holds_iff_of_changePool_firstStage`.
The payment of 40,000 plus the mode fee 10,000 is 50,000. Both candidates hold a note of 50,000 in
Orchard. With a note of 5,000 in Ironwood, rule V2 holds, because 5,000 is less than 50,000. With a
note of 60,000 in Ironwood, rule V2 fails. -/
example :
    orchardChangeContext.RuleV2Holds (twoNotes .orchard 50_000 .ironwood 5_000) orchardOne ∧
      ¬ orchardChangeContext.RuleV2Holds (twoNotes .orchard 50_000 .ironwood 60_000) orchardOne :=
  ⟨(ruleV2Holds_iff_of_changePool_firstStage (x := .orchard) (by decide) (by decide) (by decide)
      (by decide) (by decide) rfl rfl).mpr (by decide),
    fun h => absurd ((ruleV2Holds_iff_of_changePool_firstStage (x := .orchard) (by decide)
      (by decide) (by decide) (by decide) (by decide) rfl rfl).mp h) (by decide)⟩

/-- The value pool of the error `closedPoolDeposit`. In `orchardChangeContext`, every value pool is
usable. For every change mode `m`, the inputs `inputs` and the fees `fee?` and `aux?`, the error
holds the value pool of the change of `m`, which is in the first stage of closure, and no required
amount, by `balanceInMode_closedPoolDeposit_changePool`. -/
example (m : ChangeMode) (inputs : BalanceInputs) (fee? aux? : Option Zatoshis) (x : Pool)
    (required : Option Zatoshis)
    (h : balanceInMode orchardChangeContext m inputs fee? aux? =
      .error (.closedPoolDeposit x required)) :
    orchardChangeContext.closures x = .firstStage ∧ changePool m.destination = some x ∧
      required = none :=
  balanceInMode_closedPoolDeposit_changePool (by decide) (fun _ _ => rfl) h

/-! ## A request with its change in a value pool in the first stage of closure -/

/-- The payment of 40,000 is in Sapling, which is open, and the change goes to Ironwood, which is in
the first stage of closure and is a source value pool. The payment plus the fee is 50,000. With a
Sapling note of 50,000, rule V2 fails at Ironwood: the change is worth 20,000, the value of the
Ironwood note, and the report is "closed value pool" with Ironwood. With a Sapling note of 49,999,
the change is worth 19,999, and the request has a result. -/
example :
    closedChangeSearch.runRequestReport (oneSaplingOneIronwood 50_000 20_000) =
        .ok (.failure (some (.closedValuePool .ironwood))) ∧
      closedChangeSearch.runRequestReport (oneSaplingOneIronwood 49_999 20_000) =
        .ok (.result
          { attempt := generalSaplingIronwood
            notes := notesOf [note 49_999 0] [] [note 20_000 1]
            changeMode := ironwoodOne
            balance := { changeValues := [zat 19_999], feePaid := zat 10_000 } }) := by
  decide

end InputSelection.Examples.ClosedPoolCases
