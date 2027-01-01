import InputSelection.AllFundsFinal
import InputSelection.Examples.AllFundsFixtures

/-!
# Examples for a request that pays nothing

A payment request that pays nothing (`Payouts.paysNothing`) has the error
`RequestError.paysNothing`, for every list of notes and of transparent outputs, also when other
checks of the request fail too. A request with a payment of the value zero passes the check, and so
does one with a ZIP 233 amount alone. An all-funds request without another payout has no such check.
The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module. -/

namespace InputSelection.Examples.PaysNothingCases

open InputSelection
open InputSelection.Examples.Fixtures (noPayouts requestSearch)
open InputSelection.Examples.AllFundsFixtures (sendMaxNotes fiveNotes)

/-- The fixed context `requestSearch` with the payouts `payouts`. -/
def paying (payouts : Payouts) : SearchContext := { requestSearch with payouts := payouts }

/-- A request without a payout and without a ZIP 233 amount has the error
`RequestError.paysNothing`, for all lists `lists` of the search, by
`SearchContext.checkError?_eq_paysNothing_iff`. -/
example (lists : SearchLists) : (paying noPayouts).runRequest lists = .error .paysNothing :=
  SearchContext.runRequest_of_checkError?_eq_some
    ((SearchContext.checkError?_eq_paysNothing_iff _).mpr (by decide)) lists

/-- The check that the request pays something comes before the other checks. For a request that pays
nothing and whose change strategy lists no change mode, the check of the change modes fails too, and
the error is `RequestError.paysNothing`. -/
example :
    let sc : SearchContext := { paying noPayouts with listedModes := fun _ _ => [] }
    ¬ sc.HasPotentialChangeMode ∧ sc.checkError? = some .paysNothing := by
  decide

/-- One payment of the value zero in Ironwood is a payout: the request passes every check. So does a
request with a ZIP 233 amount of 1 alone. -/
example :
    (paying { noPayouts with payments := fun | .ironwood => [0] | _ => [] }).PassesChecks ∧
      (paying { noPayouts with zip233Amount := 1 }).PassesChecks := by
  decide

/-- Each part of the payouts alone is enough for a request to pay something: a payment in a value
pool, a transparent payment, an ephemeral output, and a ZIP 233 amount. The values of the payments
and of the ephemeral output can be 0. -/
example :
    noPayouts.paysNothing = true ∧
      { noPayouts with payments := fun | .sapling => [0] | _ => [] }.paysNothing = false ∧
      { noPayouts with transparentPayments := [⟨0, p2pkhOutputSize⟩] }.paysNothing = false ∧
      { noPayouts with ephemeralOutput := some 0 }.paysNothing = false ∧
      { noPayouts with zip233Amount := 1 }.paysNothing = false := by
  decide

/-- A request with a positive ZIP 233 amount pays something, whatever its payouts are, by
`Payouts.paysNothing_eq_true_iff`. -/
example (po : Payouts) (h : 0 < po.zip233Amount) : po.paysNothing = false :=
  Bool.eq_false_iff.mpr fun hp =>
    Nat.ne_of_gt h ((Payouts.paysNothing_eq_true_iff po).mp hp).2.2.2

/-- An all-funds request without another payout. The send-max `sendMaxNotes` has no payment and no
ZIP 233 amount beside its output, and the function for the inputs that one transaction can spend
returns a proposal: the function makes no check that the request pays something. -/
example :
    sendMaxNotes.context.payouts.paysNothing = true ∧
      (match sendMaxNotes.maxSpendableFinal fiveNotes none with
        | .ok (.result _) => true
        | _ => false) = true := by
  decide

end InputSelection.Examples.PaysNothingCases
