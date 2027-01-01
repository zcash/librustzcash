import InputSelection.Examples.OutputPaymentFixtures

/-!
# Values for the examples of free transparent inputs

A fixed context with a ZIP 317 rule and a number of grace actions (`gracePayment`), a class of
post-quantum coinbase outputs (`pqCoinbase`), a change strategy with shielded change (`toShielded`),
the proposals of the examples for any fee (`proposalWithFee`), and a fixed context with the dust
action `addDustToFee` (`dustToFee`). The modules `FreeOutputCases`, `FreeOutputRequestCases`,
`FreeOutputFeeCases`, `FreeOutputListCases`, `FreeOutputChoiceCases`, `FreeOutputAddressCases`,
`SweepOutputCases`, `ExactPaymentFixtures`, `ExactPaymentCases`, `RecordLimitCases`,
`SweepChangeCases`, `CoveringCountCases`, `StrategyReportCases`, `SuccessorTableCases` and
`PostQuantumOutputCases` use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeOutputFixtures

open InputSelection
open InputSelection.Examples.TransparentFixtures (pqSingle)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures (outputPayment ironwoodPayoutOf paymentProposal)

/-- The fixed context `outputPayment` with the ZIP 317 rule with the marginal fee 1,000, `grace`
grace actions and the rates from NU8. The floor of the notes and of the class of P2PKH outputs is
1,000, and that of a post-quantum class with inputs of 7,903 bytes is 10,000. -/
def gracePayment (payouts : Payouts) (classes : List TransparentClass) (grace : Nat) :
    SearchContext :=
  { outputPayment payouts classes with feeRule := .zip317 1_000 grace .standardFromNU8 }

/-- The post-quantum class of the size slot 0 whose outputs are coinbase outputs. -/
def pqCoinbase : TransparentClass := { pqSingle with coinbase := true }

/-- The change strategy `strategyWith` with the policy `shieldChange`. -/
def toShielded : ChangeStrategy := strategyWith .shieldChange

/-- The proposal `paymentProposal outputs notes m change` with the fee `fee` in place of 1,000. -/
def proposalWithFee (outputs : List SpendableOutput) (notes : List Note) (m : ChangeMode)
    (change fee : Zatoshis) : Proposal :=
  { paymentProposal outputs notes m change with
    balance := { changeValues := [change], feePaid := fee } }

/-- The fixed context `gracePayment` of a payment of 20,000 in Ironwood, with the dust action
`addDustToFee` and the policy dust threshold 1,000. -/
def dustToFee (classes : List TransparentClass) (grace : Nat) : SearchContext :=
  let sc := gracePayment (ironwoodPayoutOf 20_000) classes grace
  { sc with
    settings :=
      { sc.settings with dustPolicy := { action := .addDustToFee, dustThreshold := 1_000 } } }

end InputSelection.Examples.FreeOutputFixtures
