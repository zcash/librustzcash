import InputSelection.Examples.FreeOutputFixtures

/-!
# Values for the examples of exact payments from notes

The outcome of a request that spends one Ironwood note (`paid`), the fixed context of a payment with
a fixed fee (`fixedFeePayment`), and the fixed context of two payments for which the mode fee is
higher with a change output than without one (`twoPayments`), also with the change modes of a change
strategy (`listedPayments`). No fixed context of this module has a change memo. The modules
`CoveringCountCases`, `ExactPaymentCases`, `PaymentReportCases`, `RecordLimitCases`,
`SearchStepCases`, `StrategyReportCases`, `SweepChangeCases` and `ThresholdCases` use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ExactPaymentFixtures

open InputSelection
open InputSelection.Examples.Fixtures (note zat payIronwood notesOf)
open InputSelection.Examples.OutputPaymentFixtures (outputPayment ironwoodPayoutOf)
open InputSelection.Examples.FreeOutputFixtures (gracePayment toShielded)

/-- The outcome with a result that spends the Ironwood note of `value` alone, for the attempt in the
value pool of the payments. The argument `m` is the change mode, `change` is the values of the
change outputs, and `fee` is the fee that the transaction pays. -/
def paid (value : Nat) (m : ChangeMode) (change : List Zatoshis) (fee : Zatoshis) :
    Except RequestError RequestOutcome :=
  .ok (.result
    { attempt := payIronwood
      notes := notesOf [] [] [note value 0]
      changeMode := m
      balance := { changeValues := change, feePaid := fee } })

/-- The fixed context of a payment of 20,000 in Ironwood from notes alone, with the fixed fee 1,000
and the dust action `action`. The account can receive change in Ironwood. -/
def fixedFeePayment (action : DustAction) : SearchContext :=
  (outputPayment (ironwoodPayoutOf 20_000) []).withDustAction action

/-- The fixed context of two payments of 10,000 in Ironwood from notes alone, with the ZIP 317 rule
with the marginal fee 1,000 and 2 grace actions, and with the dust action `action`. With one or two
Ironwood notes and no other input, the Ironwood bundle has two logical actions without a change
output and three with one. So the mode fee is then 2,000 without a change output and 3,000 with one,
and the inputs pay exactly with 22,000 and with 23,000. The policy dust threshold is 1,000, and the
cap `maxSurplusToFee` is 20,000. -/
def twoPayments (action : DustAction) : SearchContext :=
  let payouts : Payouts :=
    { ironwoodPayoutOf 10_000 with
      payments := fun
        | .ironwood => [10_000, 10_000]
        | _ => [] }
  (gracePayment payouts [] 2).withDustAction action

/-- The fixed context `twoPayments action` with the change modes of the change strategy
`toShielded`: a change mode without a change output, and then one change output in Ironwood. -/
def listedPayments (action : DustAction) : SearchContext :=
  (twoPayments action).withStrategy toShielded

end InputSelection.Examples.ExactPaymentFixtures
