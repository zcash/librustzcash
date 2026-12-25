import InputSelection.Examples.OutputPaymentFixtures

/-!
# Values for the examples of free transparent inputs

A fixed context with a ZIP 317 rule and a number of grace actions (`gracePayment`), a class of
post-quantum coinbase outputs (`pqCoinbase`), and a change strategy with shielded change
(`toShielded`). The modules `FreeOutputCases` and `FreeOutputRequestCases` use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeOutputFixtures

open InputSelection
open InputSelection.Examples.TransparentFixtures (pqSingle)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures (outputPayment)

/-- The fixed context `outputPayment` with the ZIP 317 rule with the marginal fee 1,000, `grace`
grace actions and the rates from NU8. The floor of the notes and of the class of P2PKH outputs is
1,000, and that of a post-quantum class with inputs of 7,903 bytes is 10,000. -/
def gracePayment (payouts : Payouts) (classes : List TransparentClass) (grace : Nat) :
    SearchContext :=
  { outputPayment payouts classes with feeRule := .zip317 1_000 grace .standardFromNU8 }

/-- The post-quantum class of the size slot 0 whose outputs are coinbase outputs. -/
def pqCoinbase : TransparentClass := { pqSingle with coinbase := true }

/-- The change strategy `strategyWith` with the policy `shieldChange` and no change memo. -/
def toShielded : ChangeStrategy := strategyWith .shieldChange false

end InputSelection.Examples.FreeOutputFixtures
