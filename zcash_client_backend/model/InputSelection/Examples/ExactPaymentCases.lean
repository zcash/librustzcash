import InputSelection.Examples.FreeOutputFixtures
import InputSelection.Examples.NoChangeFixtures

/-!
# Examples of exact payments from notes

Payments in Ironwood from Ironwood notes, with the lists of a change strategy
(`SearchContext.withStrategy`) and without a change memo, each with a view and the outcome of the
request:

* a note that pays exactly, for every policy for transparent change and every dust action, and the
  same request with a change memo;
* the first note alone, when a further note is not necessary;
* an account that can receive no change;
* a payment for which the mode fee is higher with a change output than without one: inputs that pay
  exactly without a change output and with one, and a small surplus above each of the two amounts,
  under each dust action; and inputs that pay exactly with a change output, for a request with a
  change memo;
* the theorem that no change output is worth 0 without a change memo, instantiated.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so these
proofs are `decide +kernel`. For the view with two notes, `#guard` evaluates the request.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ExactPaymentCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne payIronwood notesOf)
open InputSelection.Examples.NoChangeFixtures (noChangeThenIronwood noChangeLast)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures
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

/-! ## One fee -/

/-- The fixed context of a payment of 20,000 in Ironwood from notes alone, with the fixed fee 1,000
and the dust action `action`. The account can receive change in Ironwood. -/
def fixedFeePayment (action : DustAction) : SearchContext :=
  (outputPayment (ironwoodPayoutOf 20_000) []).withDustAction action

/-- An exact payment. The note of 21,000 pays the payment of 20,000 and the fee 1,000. The
transaction has no change output, for every policy for transparent change and every dust action. -/
example (policy : TransparentChangePolicy) (action : DustAction) :
    proposalFor (fixedFeePayment action) (strategyWith policy)
        (viewWith .ironwood [note 21_000 0] []) =
      paid 21_000 noChangeThenIronwood [] (zat 1_000) := by
  cases policy <;> cases action <;> decide +kernel

/-- The same request with a change memo. The transaction has one Ironwood change output, which is
worth 0 and carries the change memo. -/
example (policy : TransparentChangePolicy) (action : DustAction) :
    proposalFor ((fixedFeePayment action).withMemo true) (strategyWith policy)
        (viewWith .ironwood [note 21_000 0] []) =
      paid 21_000 ironwoodOne [zat 0] (zat 1_000) := by
  cases policy <;> cases action <;> decide +kernel

/-- An account that can receive no change: it has no receiver for shielded change and none for a
transparent change output. The change strategy lists a change mode without a change output alone.
The note of 21,000 pays exactly. The note of 21,500 leaves the surplus 500, which has no
destination. -/
example :
    let sc := withoutShieldedReceiver (fixedFeePayment .allowDustChange)
    proposalFor sc withoutReceivers (viewWith .ironwood [note 21_000 0] []) =
        paid 21_000 noChangeLast [] (zat 1_000) ∧
      proposalFor sc withoutReceivers (viewWith .ironwood [note 21_500 0] []) =
        .ok (.failure (some (.surplusHasNoDestination (zat 500)))) := by
  decide +kernel

/-! ## A higher fee with a change output -/

/-- The fixed context of two payments of 10,000 in Ironwood from notes alone, with the ZIP 317 rule
with the marginal fee 1,000 and 2 grace actions, and with the dust action `action`. The Ironwood
bundle has two logical actions without a change output and three with one. So the mode fee is 2,000
without a change output and 3,000 with one, and the inputs pay exactly with 22,000 and with 23,000.
The policy dust threshold is 1,000, and the cap `maxSurplusToFee` is 20,000. -/
def twoPayments (action : DustAction) : SearchContext :=
  let payouts : Payouts :=
    { ironwoodPayoutOf 10_000 with
      payments := fun
        | .ironwood => [10_000, 10_000]
        | _ => [] }
  (gracePayment payouts [] 2).withDustAction action

/-- A note of 22,000 pays exactly without a change output, under every dust action. -/
example (action : DustAction) :
    proposalFor (twoPayments action) toShielded (viewWith .ironwood [note 22_000 0] []) =
      paid 22_000 noChangeThenIronwood [] (zat 2_000) := by
  cases action <;> decide +kernel

/- With a further note of 5,000, the wallet still spends the note of 22,000 alone. `List.mergeSort`
does not reduce for two notes under `decide +kernel`, so `#guard` evaluates the request. -/
#guard decide (proposalFor (twoPayments .reject) toShielded
    (viewWith .ironwood [note 22_000 0, note 5_000 1] []) =
  paid 22_000 noChangeThenIronwood [] (zat 2_000))

/-- A surplus of 500 above the exact amount without a change output. The note of 22,500 does not
cover the mode fee with a change output. Under `reject` and `allowDustChange` the surplus has no
destination. Under `addDustToFee` the transaction pays it as fee. -/
example :
    let v := viewWith .ironwood [note 22_500 0] []
    proposalFor (twoPayments .reject) toShielded v =
        .ok (.failure (some (.surplusHasNoDestination (zat 500)))) ∧
      proposalFor (twoPayments .allowDustChange) toShielded v =
        .ok (.failure (some (.surplusHasNoDestination (zat 500)))) ∧
      proposalFor (twoPayments .addDustToFee) toShielded v =
        paid 22_500 noChangeThenIronwood [] (zat 2_500) := by
  decide +kernel

/-- A note of 23,000 pays exactly with a change output, which would then be worth 0. The request has
no change memo. Under `reject` and `allowDustChange` the wallet admits neither the surplus 1,000
without a change output nor the surplus 0 with one, and the change would be dust. Under
`addDustToFee` the transaction has no change output, and pays 3,000. -/
example :
    let v := viewWith .ironwood [note 23_000 0] []
    proposalFor (twoPayments .reject) toShielded v =
        .ok (.failure (some (.changeWouldBeDust (zat 0) (some (zat 1_000))))) ∧
      proposalFor (twoPayments .allowDustChange) toShielded v =
        .ok (.failure (some (.changeWouldBeDust (zat 0) (some (zat 1))))) ∧
      proposalFor (twoPayments .addDustToFee) toShielded v =
        paid 23_000 noChangeThenIronwood [] (zat 3_000) := by
  decide +kernel

/-- The same request with a change memo. The note of 23,000 pays exactly under every dust action,
with one Ironwood change output that is worth 0 and carries the change memo. -/
example (action : DustAction) :
    proposalFor ((twoPayments action).withMemo true) toShielded
        (viewWith .ironwood [note 23_000 0] []) =
      paid 23_000 ironwoodOne [zat 0] (zat 3_000) := by
  cases action <;> decide +kernel

/-- A surplus of 300 above the exact amount with a change output, for a note of 23,300. It is below
the policy dust threshold. Under `reject` the change would be dust. Under `allowDustChange` the
change output is worth 300. Under `addDustToFee` the transaction has no change output, and pays the
surplus 1,300 without a change output on top of the mode fee 2,000. -/
example :
    let v := viewWith .ironwood [note 23_300 0] []
    proposalFor (twoPayments .reject) toShielded v =
        .ok (.failure (some (.changeWouldBeDust (zat 300) (some (zat 1_000))))) ∧
      proposalFor (twoPayments .allowDustChange) toShielded v =
        paid 23_300 ironwoodOne [zat 300] (zat 3_000) ∧
      proposalFor (twoPayments .addDustToFee) toShielded v =
        paid 23_300 noChangeThenIronwood [] (zat 3_300) := by
  decide +kernel

/-! ## The values of the change outputs -/

/-- Without a change memo, no change output of a sound proposal is worth 0, by
`SearchContext.ProposalSound.changeValues_pos`: for every attempt, every list of change modes, all
notes, every change mode and every dust action. -/
example (action : DustAction) {v : WalletView} {a : Attempt} {modes : List ChangeMode}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (hs : (twoPayments action).ProposalSound v a modes notes m b) :
    ∀ val ∈ b.changeValues.map Zatoshis.val, 0 < val :=
  hs.changeValues_pos rfl

end InputSelection.Examples.ExactPaymentCases
