import InputSelection.AllFundsPaths
import InputSelection.Examples.OutputPaymentFixtures

/-!
# Values for the examples of all-funds requests

The fixed context of the all-funds requests of the examples (`allFunds`), and requests: a
send-max of notes to Ironwood (`sendMaxNotes`), a shielding of P2PKH outputs (`shieldP2pkh`) and a
coinbase shielding of the outputs of two classes (`shieldCoinbase`). The module `ResidualCases`
uses these values. The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.AllFundsFixtures

open InputSelection
open InputSelection.Examples.Fixtures (allPools noPayouts)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase otherCoinbase fromNU8Rule)
open InputSelection.Examples.OutputPaymentFixtures (outputPayment)

/-- The fixed context `outputPayment` without a payout, with the permitted value pools `pools`, the
permitted transparent input classes `classes` and the fee rule `rule`. The closure states are those
from NU8, and the account can receive change in Ironwood alone. The spend policy admits no locked
input. The dust action is `allowDustChange`, the policy dust threshold is 1,000, and the cap
`maxSurplusToFee` is 20,000. -/
def allFunds (pools : PoolSet) (classes : List TransparentClass) (rule : FeeRule) : SearchContext :=
  { outputPayment noPayouts classes with permitted := pools, feeRule := rule }

/-- A send-max of the notes of every value pool to a recipient in Ironwood, under the standard ZIP
317 rule with the marginal fee 1,000 and 2 grace actions. -/
def sendMaxNotes : AllFundsRequest := .sendMaxToPool (allFunds allPools [] fromNU8Rule) .ironwood

/-- A shielding of P2PKH outputs into Ironwood with the threshold 100 of the caller, the fixed fee
2,000 and the dust action `action`. -/
def shieldP2pkh (action : DustAction) : AllFundsRequest :=
  .shielding ((allFunds allPools [p2pkh] (.fixed 2_000)).withDustAction action) .ironwood 100

/-- A coinbase shielding of the outputs of two classes with coinbase outputs into Ironwood, with the
threshold 100 of the caller, the count `limit` of the caller and the fixed fee 1,000. The fixed
context permits a class without coinbase outputs too, and the request does not. -/
def shieldCoinbase (limit : Nat) : AllFundsRequest :=
  .coinbaseShielding (allFunds allPools [p2pkh, p2pkhCoinbase, otherCoinbase] (.fixed 1_000))
    .ironwood 100 limit

end InputSelection.Examples.AllFundsFixtures
