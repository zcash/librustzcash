import InputSelection.AllFundsAdmissible
import InputSelection.Examples.AllFundsFixtures

/-!
# Examples for the residual output and the admissible candidates of an all-funds request

The payouts, the change values and the least residual for each kind of residual output and each dust
action; the source classes, the bound and the preconditions of the requests of the paths; the
residual with a ZIP 233 amount and below 0; and the balance call for a shielding of one output of
2,500 with the fee 2,000, under each dust action. The root module `InputSelection` and the model
modules import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.ResidualCases

open InputSelection
open InputSelection.Examples.Fixtures (allPools noPayouts zat ironwoodPayment oneNote ironwoodOne)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.AllFundsFixtures

/-! ## The residual output -/

/-- The payouts with the residual output at 700. A payment comes after the other payments of its
value pool. A transparent output is one more transparent payment. Shielded change is no payout, and
is the one change output. -/
example :
    ((ResidualOutput.shieldedPayment .ironwood).payouts ironwoodPayment 700).payments .ironwood =
        [40_000, 700] ∧
      ((ResidualOutput.transparentOutput 34).payouts ironwoodPayment 700).transparentPayments =
        [⟨700, 34⟩] ∧
      ((ResidualOutput.shieldedChange .ironwood).payouts ironwoodPayment 700).payments .ironwood =
        [40_000] ∧
      (ResidualOutput.shieldedPayment .ironwood).changeValues 700 = [] ∧
      (ResidualOutput.shieldedChange .ironwood).changeValues 700 = [700] ∧
      (ResidualOutput.shieldedPayment .ironwood).changeMode = .noChangeOutput none ∧
      (ResidualOutput.shieldedChange .ironwood).changeMode = ironwoodOne := by
  decide

/-- The least residual of a shielding with the least value 100 and the policy dust threshold 1,000:
1,000 under `reject`, 100 under `allowDustChange`, and under `addDustToFee` 1,000 with the cap
20,000 and 401 with the cap 400. -/
example :
    (shieldP2pkh .reject).leastResidual = 1_000 ∧
      (shieldP2pkh .allowDustChange).leastResidual = 100 ∧
      (shieldP2pkh .addDustToFee).leastResidual = 1_000 ∧
      (ResidualOutput.shieldedChange .ironwood).leastResidual
        { (shieldP2pkh .addDustToFee).context.settings with maxSurplusToFee := 400 } 100 = 401 := by
  decide

/-- The least residual of a send-max: 1 for a shielded recipient, the relay dust threshold 54 for a
P2PKH recipient, and 2,054 for a P2PKH recipient of ZIP 320 with the fee 2,000 for the second
transaction. -/
example :
    let sc := allFunds allPools [p2pkh] fromNU8Rule
    (AllFundsRequest.sendMaxToPool sc .ironwood).leastResidual = 1 ∧
      (AllFundsRequest.sendMaxToTransparent sc p2pkhOutputSize).leastResidual = 54 ∧
      (AllFundsRequest.sendMaxZip320 sc 2_000 p2pkhOutputSize).leastResidual = 2_054 := by
  decide

/-- The least residual of every request is positive, by `AllFundsRequest.leastResidual_pos`. So a
request has no answer with the residual 0. -/
example (q : AllFundsRequest) : 0 < q.leastResidual := q.leastResidual_pos

/-! ## The requests of the paths -/

/-- The requests of the examples meet the preconditions. A send-max to a value pool in the first
stage of closure does not, and neither does a shielding into it. -/
example :
    sendMaxNotes.MeetsPreconditions ∧ (shieldP2pkh .reject).MeetsPreconditions ∧
      (shieldCoinbase 1).MeetsPreconditions ∧
      ¬ (AllFundsRequest.sendMaxToPool sendMaxNotes.context .orchard).MeetsPreconditions ∧
      ¬ (AllFundsRequest.shielding sendMaxNotes.context .orchard 100).MeetsPreconditions := by
  decide

/-- The source classes. A transparent residual output excludes the classes with coinbase outputs. A
shielding permits no value pool. A coinbase shielding has the classes with coinbase outputs
alone. -/
example :
    let sc := allFunds allPools [p2pkh, p2pkhCoinbase] fromNU8Rule
    ((AllFundsRequest.sendMaxToPool sc .ironwood).contextWith 0).isSourceClass p2pkhCoinbase =
        true ∧
      ((AllFundsRequest.sendMaxToTransparent sc 34).contextWith 0).isSourceClass p2pkhCoinbase =
        false ∧
      ((AllFundsRequest.sendMaxToTransparent sc 34).contextWith 0).isSourceClass p2pkh = true ∧
      ((shieldP2pkh .reject).contextWith 0).permitted .ironwood = false ∧
      ((shieldCoinbase 1).contextWith 0).isSourceClass p2pkh = false ∧
      ((shieldCoinbase 1).contextWith 0).isSourceClass otherCoinbase = true := by
  decide

/-- The bound of a coinbase shielding is on the inputs of all classes with coinbase outputs
together. With the count 1, one input of each class alone satisfies it, and one input of each does
not. -/
example :
    (shieldCoinbase 1).withinLimits (countsAt p2pkhCoinbase 1) = true ∧
      (shieldCoinbase 1).withinLimits (countsAt otherCoinbase 1) = true ∧
      (shieldCoinbase 1).withinLimits ((countsAt p2pkhCoinbase 1).addOne
        (.transparent otherCoinbase)) = false ∧
      (shieldCoinbase 2).withinLimits ((countsAt p2pkhCoinbase 1).addOne
        (.transparent otherCoinbase)) = true := by
  decide

/-- Smaller spend counts are within the limits of the request when greater ones are, by
`AllFundsRequest.withinLimits_of_le`. -/
example (counts counts' : SpendCounts) (hle : ∀ k, counts k ≤ counts' k)
    (hmono : (shieldCoinbase 1).context.layout.EstimateMonotone)
    (h : (shieldCoinbase 1).withinLimits counts' = true) :
    (shieldCoinbase 1).withinLimits counts = true :=
  AllFundsRequest.withinLimits_of_le hmono hle h

/-! ## The residual -/

/-- The residual is an integer. For an Ironwood note of 1,500, the mode fee of 2,000 leaves -500.
For one output of 1,100, a ZIP 233 amount of 500 and the fixed fee 1,000, the residual is -400: the
residual subtracts the ZIP 233 amount too. -/
example :
    sendMaxNotes.residualOf (oneNote .ironwood 1_500) = -500 ∧
      (AllFundsRequest.sendMaxToPool
        { allFunds allPools [p2pkh] (.fixed 1_000) with
          payouts := { noPayouts with zip233Amount := 500 } } .ironwood).residualOf
        (oneInput p2pkh 1_100) = -400 := by
  decide

/-- With one more input worth more than the floor of its class, the residual is greater, by
`AllFundsRequest.residualOf_lt_of_addsInput`. Here it is the first transparent input of the
candidate, and the residual before is less than 0. The example is about the numbers alone: the
request permits no transparent input, so no selection of the request has the candidate `c'`. -/
example (c' : Candidate)
    (hadd : (oneNote .ironwood 1_500).AddsInput c' (.transparent p2pkh) 1_200) :
    -500 < sendMaxNotes.residualOf c' :=
  sendMaxNotes.residualOf_lt_of_addsInput hadd (fun h => absurd h (by decide)) (by decide)

/-! ## Admissible candidates -/

/-- The balance call for a shielding of one output of 2,500, with the fee 2,000 and the residual
500. Under `reject` the wallet refuses the surplus. Under `allowDustChange` the change has it. Under
`addDustToFee` the call succeeds, and the change is worth 0. -/
example :
    let call := fun action => (oneInput p2pkh 2_500).balanceCall
      (shieldP2pkh action).context.layout (shieldP2pkh action).context.feeRule
      ((shieldP2pkh action).rules 500) (shieldP2pkh action).mode
    call .reject = .fails (.changeBelowThreshold (zat 500)) ∧
      call .allowDustChange = .ok { changeValues := [zat 500], feePaid := zat 2_000 } ∧
      call .addDustToFee = .ok { changeValues := [zat 0], feePaid := zat 2_500 } := by
  decide

/-- The candidate of the example before is admissible at 500 under `allowDustChange` alone, by
`AllFundsRequest.admissibleAt_iff`. -/
example (action : DustAction) :
    (shieldP2pkh action).AdmissibleAt (oneInput p2pkh 2_500) 500 ↔ action = .allowDustChange := by
  have h := AllFundsRequest.admissibleAt_iff (q := shieldP2pkh action)
    (c := oneInput p2pkh 2_500) (by cases action <;> decide) (by cases action <;> decide)
    (by decide) 500
  rw [h]
  cases action <;> decide

end InputSelection.Examples.ResidualCases
