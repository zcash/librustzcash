import InputSelection.AllFundsAdmissible
import InputSelection.Examples.AllFundsFixtures
import InputSelection.Examples.SplitFixtures

/-!
# Examples for the residual output and the admissible candidates of an all-funds request

The payouts, the value of the change and the least residual for each kind of residual output and
each dust action; the source classes, the bound and the preconditions of the requests of the paths;
the residual with a ZIP 233 amount and below 0; the balance call for a shielding of one output of
2,500 with the fee 2,000, under each dust action; and a shielding with a split into three change
outputs. The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.ResidualCases

open InputSelection
open InputSelection.Examples.Fixtures (allPools zat ironwoodPayment oneNote ironwoodOne)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.AllFundsFixtures
open InputSelection.Examples.SplitFixtures (splitOutputs)

/-! ## The residual output -/

/-- The payouts with the residual output at 700. A payment comes after the other payments of its
value pool. A transparent output is one more transparent payment. Shielded change is no payout, and
the change is then worth 700. -/
example :
    ((ResidualOutput.shieldedPayment .ironwood).payouts ironwoodPayment 700).payments .ironwood =
        [40_000, 700] ∧
      ((ResidualOutput.transparentOutput 34).payouts ironwoodPayment 700).transparentPayments =
        [⟨700, 34⟩] ∧
      ((ResidualOutput.shieldedChange .ironwood .one).payouts ironwoodPayment 700).payments
        .ironwood = [40_000] ∧
      (ResidualOutput.shieldedPayment .ironwood).changeValue 700 = 0 ∧
      (ResidualOutput.shieldedChange .ironwood .one).changeValue 700 = 700 ∧
      (ResidualOutput.shieldedPayment .ironwood).changeMode = .noChangeOutput none ∧
      (ResidualOutput.shieldedChange .ironwood .one).changeMode = ironwoodOne := by
  decide

/-- The least residual of a shielding with the least value 100 and the policy dust threshold 1,000:
1,000 under `reject`, 100 under `allowDustChange`, and under `addDustToFee` 1,000 with the cap
20,000 and 401 with the cap 400. -/
example :
    (shieldP2pkh .reject).leastResidual = 1_000 ∧
      (shieldP2pkh .allowDustChange).leastResidual = 100 ∧
      (shieldP2pkh .addDustToFee).leastResidual = 1_000 ∧
      (ResidualOutput.shieldedChange .ironwood .one).leastResidual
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

/-- Smaller spend counts with the same source classes are within the limits of the request when
greater ones are, by `AllFundsRequest.withinLimits_of_le`. -/
example (counts counts' : SpendCounts) (hle : LeSameSources counts counts')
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
      sendMaxZip233.residualOf (oneInput p2pkh 1_100) = -400 := by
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
500, without a change memo. Under `reject` and `addDustToFee` the wallet refuses the surplus. Under
`allowDustChange` the change has it. -/
example :
    let call := fun action =>
      let q := shieldP2pkh action
      (oneInput p2pkh 2_500).balanceCall q.context.layout q.context.feeRule (q.rules 500) q.mode
    call .reject = .fails (.changeBelowThreshold (zat 500)) ∧
      call .allowDustChange = .ok { changeValues := [zat 500], feePaid := zat 2_000 } ∧
      call .addDustToFee = .fails (.changeBelowThreshold (zat 500)) := by
  decide

/-- The same call with a change memo. Under `reject` the wallet refuses the surplus. Under
`allowDustChange` the change has it. Under `addDustToFee` the call succeeds, and the change is worth
0. -/
example :
    let call := fun action =>
      let q := { shieldP2pkh action with context := (shieldP2pkh action).context.withMemo true }
      (oneInput p2pkh 2_500).balanceCall q.context.layout q.context.feeRule (q.rules 500) q.mode
    call .reject = .fails (.changeBelowThreshold (zat 500)) ∧
      call .allowDustChange = .ok { changeValues := [zat 500], feePaid := zat 2_000 } ∧
      call .addDustToFee = .ok { changeValues := [zat 0], feePaid := zat 2_500 } := by
  decide

/-- The candidate of the two examples before is admissible at 500 under `allowDustChange` alone, by
`AllFundsRequest.admissibleAt_iff`. -/
example (action : DustAction) :
    (shieldP2pkh action).AdmissibleAt (oneInput p2pkh 2_500) 500 ↔ action = .allowDustChange := by
  have h := AllFundsRequest.admissibleAt_iff (q := shieldP2pkh action)
    (c := oneInput p2pkh 2_500) (by cases action <;> decide) (by cases action <;> decide)
    (by decide) 500
  rw [h]
  cases action <;> decide

/-! ## A residual output with a split -/

/-- The request `shieldP2pkh` with a split of the change into three outputs with the least value
2,000 each. The request of a shielding has one change output. -/
def shieldThree (action : DustAction) : AllFundsRequest :=
  { shieldP2pkh action with
    residualOutput := .shieldedChange .ironwood (splitOutputs [2_000, 2_000, 2_000]) }

/-- The request with a split has the rule context and the preconditions of the request with one
change output. Its least residual is the sum 6,000 of the least values, under each dust action. With
the least value 7,000 of the request, the least residual is 7,000. -/
example (action : DustAction) :
    (shieldThree action).rules 0 = (shieldP2pkh action).rules 0 ∧
      (shieldThree action).MeetsPreconditions ∧ (shieldThree action).leastResidual = 6_000 ∧
      ({ shieldThree action with leastValue := 7_000, leastValue_pos := by decide } :
        AllFundsRequest).leastResidual = 7_000 := by
  refine ⟨rfl, ?_⟩
  cases action <;> decide

/-- The policy dust threshold 1,000 has no part in the least residual of a split. For three outputs
with the least value 200 each and the least value 100 of the request, the least residual is 600
under each dust action. -/
example (action : DustAction) :
    ({ shieldP2pkh action with
        residualOutput := .shieldedChange .ironwood (splitOutputs [200, 200, 200]) } :
      AllFundsRequest).leastResidual = 600 := by
  cases action <;> decide

/-- An output of 9,000 leaves the residual 7,000 after the fixed fee 2,000. The balance call divides
the whole residual among the three outputs. The amount 1,000 beyond the least values has three equal
parts of 333, and the first output has the remainder 1 too. -/
example (action : DustAction) :
    (oneInput p2pkh 9_000).balanceCall (shieldThree action).context.layout
        (shieldThree action).context.feeRule ((shieldThree action).rules 7_000)
        (shieldThree action).mode =
      .ok { changeValues := [zat 2_334, zat 2_333, zat 2_333], feePaid := zat 2_000 } := by
  cases action <;> decide

/-- With a split, an output of 9,000 is admissible at 7,000, and an output of 7,999 is not at 5,999,
by `AllFundsRequest.admissibleAt_iff`. With one change output, the second is admissible too. -/
example (action : DustAction) :
    (shieldThree action).AdmissibleAt (oneInput p2pkh 9_000) 7_000 ∧
      ¬ (shieldThree action).AdmissibleAt (oneInput p2pkh 7_999) 5_999 ∧
      (shieldP2pkh action).AdmissibleAt (oneInput p2pkh 7_999) 5_999 := by
  rw [AllFundsRequest.admissibleAt_iff (by cases action <;> decide) (by cases action <;> decide)
      (by decide),
    AllFundsRequest.admissibleAt_iff (by cases action <;> decide) (by cases action <;> decide)
      (by decide),
    AllFundsRequest.admissibleAt_iff (by cases action <;> decide) (by cases action <;> decide)
      (by decide)]
  cases action <;> decide

end InputSelection.Examples.ResidualCases
