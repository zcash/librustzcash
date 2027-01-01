import InputSelection.AllFundsFinal
import InputSelection.Examples.AllFundsFailureFixtures
import InputSelection.Examples.FreeOutputFixtures
import InputSelection.Examples.SettingsFixtures

/-!
# Examples of requests that pay a post-quantum output

The payout of each request is a transparent output of 42 bytes, the size of a post-quantum output
(`pqChange.size`), and stands for such an output. The model has the value and the size of a payout.
It has neither the receiver nor the owner of a payout, so no example shows that the payout is at a
receiver of the account. One output of 42 bytes alone counts for two logical actions. The examples
are:

* a send-max to such a payout: of the notes of two value pools, of transparent outputs beside a
  coinbase output, and with a permitted value pool that is not usable;
* a payment to such a payout from one Orchard note: without a change output, with change for each
  policy for transparent change, and for an account whose transparent change output is a
  post-quantum output;
* a send-max of all notes of another value pool, beside that payment.

The note lists are written out, because `decide` does not reduce the function that sorts the notes
of a view. The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module. -/

namespace InputSelection.Examples.PostQuantumOutputCases

open InputSelection
open InputSelection.Examples.Fixtures (notesOf note zat noPayouts ironwoodOne)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase p2pkhMode pqChange fromNU8Rule output)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.SweepFixtures (noSplits)
open InputSelection.Examples.FreeOutputFixtures (gracePayment toShielded)
open InputSelection.Examples.SettingsFixtures (settingsWith)
open InputSelection.Examples.AllFundsFixtures
open InputSelection.Examples.AllFundsFailureFixtures (noReports)

/-! ## The requests -/

/-- A send-max to a payout with the size of a post-quantum output, with the permitted value pools
`pools` and the permitted transparent input classes `classes`, under the standard ZIP 317 rule with
the marginal fee 1,000. -/
def sendMaxToPostQuantum (pools : PoolSet) (classes : List TransparentClass) : AllFundsRequest :=
  .sendMaxToTransparent (allFunds pools classes fromNU8Rule) pqChange.size

/-- The fixed context of a payment of `amount` from Orchard notes alone, with a payout that has the
size of a post-quantum output, under the ZIP 317 rule with the marginal fee 1,000 and 2 grace
actions. The account can receive change in Ironwood. The dust action is `reject`, the policy dust
threshold is 5,000, and the cap `maxSurplusToFee` is 20,000. -/
def payPostQuantum (amount : Nat) : SearchContext :=
  { gracePayment
      { noPayouts with transparentPayments := [{ value := amount, size := pqChange.size }] } [] 2
    with
    permitted := PoolSet.single .orchard
    settings := settingsWith .reject 5_000 20_000 }

/-- One Orchard note of 36,000, and no other note. -/
def orchardNote : Pool → List Note := notesOf [] [note 36_000 0] []

/-- The outcome of the payment `payPostQuantum amount` with the change strategy `s` for the note
`orchardNote`, without lists with splits and without a sweep. -/
def payFromOrchard (s : ChangeStrategy) (amount : Nat) : Except RequestError RequestOutcome :=
  (payPostQuantum amount).proposeRequestFor s (notesByValue orchardNote) noSplits none

/-! ## A send-max -/

/-- A send-max of all notes of Sapling and Ironwood. The notes are worth 17,000 and the fee is
6,000, so the output has 11,000. The request for everything has the same proposal. -/
example :
    let q := sendMaxToPostQuantum (fun x => decide (x ≠ .orchard)) []
    let notes := notesOf [note 9_000 0] [] [note 8_000 0]
    let P := allFundsProposal notes [] (.noChangeOutput none) [] (zat 6_000)
    q.maxSpendableFinal (notesByValue notes) none = .ok (.result P) ∧
      q.everythingFinal noReports (notesByValue notes) none = .ok (.result P) ∧
      q.residualOf P.candidate = 11_000 := by
  decide

/-- A send-max of P2PKH outputs, with coinbase outputs permitted. The output of the request is
transparent, so the class of the coinbase output of 30,000 is no source class. The wallet spends the
output of 20,000 alone. -/
example :
    let q := sendMaxToPostQuantum (fun _ => false) [p2pkh, p2pkhCoinbase]
    let view := viewOf [output p2pkhCoinbase 30_000 0, output p2pkh 20_000 1]
    q.maxSpendableFinal (view.searchLists q.params) none =
      .ok (.result (allFundsProposal (fun _ => []) [output p2pkh 20_000 1] (.noChangeOutput none) []
        (zat 2_000))) := by
  decide

/-- A send-max with a permitted value pool that is not usable. The spend policy permits Sapling and
Ironwood, and Sapling is not usable, so Sapling is no named value pool of the request. The argument
`lists` has a Sapling note of 9,000 and an Ironwood note of 8,000. The wallet does not read the
Sapling list, because the wallet reads the lists of the named input classes alone. Both functions,
for the inputs that one transaction can spend and for everything, return the proposal with the
Ironwood note alone. The fee is 4,000, and the output has 4,000. The reports are empty arguments of
the example too, and are no statement about the notes of Sapling. -/
example :
    let q := sendMaxToPostQuantum (fun x => decide (x ≠ .orchard)) []
    let q := { q with context := { q.context with usable := fun x => decide (x ≠ Pool.sapling) } }
    let lists := notesByValue (notesOf [note 9_000 0] [] [note 8_000 0])
    let P := allFundsProposal (notesOf [] [] [note 8_000 0]) [] (.noChangeOutput none) []
      (zat 4_000)
    q.context.permitted .sapling = true ∧ q.namedPool .sapling = false ∧
      q.maxSpendableFinal lists none = .ok (.result P) ∧
      q.everythingFinal noReports lists none = .ok (.result P) ∧
      q.residualOf P.candidate = 4_000 := by
  decide

/-! ## A payment -/

/-- A payment of 30,000 from the Orchard note of 36,000 with the policy `shieldChange`. The
transaction has no change output. The mode fee is then 4,000, and the surplus of 2,000 is what a
change output would add to the fee. The transaction pays 6,000. -/
example :
    payFromOrchard toShielded 30_000 =
      .ok (.result (allFundsProposal orchardNote []
        (.noChangeOutput (some (.shielded .ironwood))) [] (zat 6_000))) := by
  decide

/-- The change of a payment of 24,000 from the same note with each policy for transparent change.
With `requireTransparentChange`, the change is the transparent change output of the account, because
the transaction has no source class with post-quantum outputs. In the change strategy
`strategyWith`, that output is a P2PKH output. The change is 7,000, and the fee is 5,000. With the
two other policies, the change is an Ironwood output of 6,000, and the fee is 6,000. -/
example (policy : TransparentChangePolicy) :
    payFromOrchard (strategyWith policy) 24_000 =
      .ok (.result (if policy = .requireTransparentChange then
          allFundsProposal orchardNote [] p2pkhMode [zat 7_000] (zat 5_000)
        else allFundsProposal orchardNote [] ironwoodOne [zat 6_000] (zat 6_000))) := by
  cases policy <;> decide

/-- The same payment with `requireTransparentChange`, for an account whose transparent change output
is a post-quantum output of 42 bytes. The change is that output, also without a source class with
post-quantum outputs. The two transparent outputs have 84 bytes and count for three logical actions,
as with a P2PKH change output of 34 bytes. So the change is 7,000 and the fee is 5,000 too. -/
example :
    let s := { strategyWith .requireTransparentChange with
      accountTransparentChange? := some pqChange }
    payFromOrchard s 24_000 =
      .ok (.result (allFundsProposal orchardNote [] (.transparent pqChange) [zat 7_000]
        (zat 5_000))) := by
  decide

/-! ## A send-max beside a payment -/

/-- A send-max of all notes of Sapling, beside the payment of 24,000 from the Orchard note in the
example with each policy. The send-max is of one Sapling note of 9,000. It pays the fee 4,000, and
its output has 5,000. With Ironwood change, the two transactions pay 10,000 in fees, and their two
payouts have 29,000 together. -/
example :
    let q := sendMaxToPostQuantum (PoolSet.single .sapling) []
    let notes := notesOf [note 9_000 0] [] []
    let P := allFundsProposal notes [] (.noChangeOutput none) [] (zat 4_000)
    q.everythingFinal noReports (notesByValue notes) none = .ok (.result P) ∧
      q.residualOf P.candidate = 5_000 := by
  decide

end InputSelection.Examples.PostQuantumOutputCases
