import InputSelection.TransparentOutputs
import InputSelection.Examples.FreeOutputFixtures

/-!
# Examples of the number of free transparent inputs

Requests with uneconomic transparent outputs, each from a view, with the proposal that the wallet
returns. The outputs of one kind and one size slot are at one address, unless the example says
otherwise. The examples are about the tests that limit the number of the free inputs:

* the fee: the shared rounding of the transparent input bytes, and an uneconomic output that the
  wallet adds beside an eligible output that stays unspent, although it would cost nothing either;
* the byte budget of a new candidate, which is for all its transparent inputs together;
* the cap of a class, which bounds its list, and a class with the floor 0;
* a change mode without a change output;
* change in a value pool in the first stage of closure;
* the policy dust threshold under `addDustToFee`.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so these
proofs are `decide +kernel`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeOutputFeeCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat notesOf ironwoodOne orchardOne unlockedAlone)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.FreeOutputFixtures

/-! ## The fee -/

/-- The fixed context of a payment of 40,000 in Ironwood with `grace` grace actions. The sources are
the legacy class of the size slot 1 with inputs of 165 bytes and the post-quantum class with inputs
of 7,903 bytes. The size of 165 bytes is for the example. -/
def roundingSearch (grace : Nat) : SearchContext :=
  let sc := gracePayment (ironwoodPayoutOf 40_000) [otherLegacy, pqSingle] grace
  { sc with
    layout :=
      { sc.layout with
        inputSize := fun
          | .legacy, s => if s = slot0 then 151 else 165
          | k, s => v7InputSize k s } }

/-- The shared rounding of the input bytes. A legacy output and a post-quantum output of 30,000 each
pay, and the legacy output of 500 is uneconomic. The transparent part has 12 logical actions with
all three inputs: under the rule, the sum of their weighted bytes is rounded once. The two legacy
inputs alone have 3, and the post-quantum input alone has 10. Without the output of 500, the
transparent part has 11. With the two Ironwood actions, the transaction has 14 logical actions with
that output. With 14 grace actions, the wallet adds the output, for the fee 14,000. With 13 grace
actions, it does not add the output. -/
example :
    let fixed := [output otherLegacy 30_000 0, output pqSingle 30_000 1]
    let free := output otherLegacy 500 2
    let v := viewWith .ironwood [] [output otherLegacy 30_000 0, output pqSingle 30_000 1,
      output otherLegacy 500 2]
    let actions := fun outputs => TransparentRates.standardFromNU8.actions
      { inputs := SpendableOutput.countIn outputs
        inputSize := (roundingSearch 14).layout.classSize
        outputSizes := [] }
    (actions (fixed ++ [free]), actions [output otherLegacy 30_000 0, free],
        actions [output pqSingle 30_000 1], actions fixed) = (12, 3, 10, 11) ∧
      proposalFor (roundingSearch 14) toShielded v =
        .ok (.result
          (proposalWithFee (fixed ++ [free]) [] ironwoodOne (zat 6_500) (zat 14_000))) ∧
      proposalFor (roundingSearch 13) toShielded v =
        .ok (.result (proposalWithFee fixed [] ironwoodOne (zat 7_000) (zat 13_000))) := by
  decide +kernel

/-- An eligible output that would cost nothing and stays unspent, with 5 grace actions. The P2PKH
output of 40,000 pays 20,000 and the fee 5,000. The output of 5,000 is worth more than the floor
1,000 of the class, so it is no free input, and the wallet adds the output of 500 alone. The fee
would be 5,000 with all three inputs too. With the marginal fee 5,000, the floor is 5,000 and the
fee is 25,000. Both smaller outputs are then uneconomic, and the search has no result: the eligible
output of 40,000 does not cover 45,000. With an output of 60,000 in its place, the wallet spends all
three. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5
    let highFee := { sc with feeRule := .zip317 5_000 5 .standardFromNU8 }
    let v := viewWith .ironwood [] [output p2pkh 40_000 0, output p2pkh 5_000 1, output p2pkh 500 2]
    proposalFor sc toShielded v =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output p2pkh 500 2] [] ironwoodOne
          (zat 15_500) (zat 5_000))) ∧
      proposalFor highFee toShielded v =
        .ok (.failure (some (.insufficientFunds (zat 40_000) (some (zat 45_000))))) ∧
      proposalFor highFee toShielded (viewWith .ironwood []
          [output p2pkh 60_000 0, output p2pkh 5_000 1, output p2pkh 500 2]) =
        .ok (.result (proposalWithFee
          [output p2pkh 60_000 0, output p2pkh 5_000 1, output p2pkh 500 2] [] ironwoodOne
          (zat 20_500) (zat 25_000))) := by
  decide +kernel

/-! ## The byte budget of a new candidate -/

/-- The byte budget is for all transparent inputs together, with 5 grace actions. The P2PKH output
of 40,000 and the coinbase output of 500 at its address each have an input of 151 bytes, and are in
two classes. With the budgets 301 and 302, the list of each class holds its output, and the fee is
5,000 with both inputs. With the budget 302, the wallet adds the output of 500, for the change
15,500. With the budget 301, the bytes of the two inputs exceed the budget, and the change is
15,000. -/
example :
    let sc := fun budget =>
      withSizes (gracePayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase] 5) budget 320_000
    let v := viewWith .ironwood [] [output p2pkh 40_000 0, output p2pkhCoinbase 500 1]
    let listed := fun budget t =>
      (listsFor (sc budget) toShielded v).outputs unlockedAlone t
    (listed 301 p2pkh, listed 301 p2pkhCoinbase) =
        ([output p2pkh 40_000 0], [output p2pkhCoinbase 500 1]) ∧
      (listed 302 p2pkh, listed 302 p2pkhCoinbase) =
        ([output p2pkh 40_000 0], [output p2pkhCoinbase 500 1]) ∧
      proposalFor (sc 301) toShielded v =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0] [] ironwoodOne (zat 15_000)
          (zat 5_000))) ∧
      proposalFor (sc 302) toShielded v =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output p2pkhCoinbase 500 1] []
          ironwoodOne (zat 15_500) (zat 5_000))) := by
  decide +kernel

/-! ## The cap and the floor of a class -/

/-- The cap of a class, with 5 grace actions. The byte budget 302 gives the class of P2PKH outputs
the cap 2, for inputs of 151 bytes, and the budget 301 gives it the cap 1. With the cap 1, the list
of the class holds the output of 40,000 alone, so the wallet makes no candidate with the output of
500. With the cap 2, the list holds both, and the wallet adds the output of 500. -/
example :
    let sc := fun budget =>
      withSizes (gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5) budget 320_000
    let v := viewWith .ironwood [] [output p2pkh 40_000 0, output p2pkh 500 1]
    let listed := fun budget => (listsFor (sc budget) toShielded v).outputs unlockedAlone p2pkh
    ((sc 301).params.outputCap p2pkh, listed 301) = (1, [output p2pkh 40_000 0]) ∧
      ((sc 302).params.outputCap p2pkh, listed 302) =
        (2, [output p2pkh 40_000 0, output p2pkh 500 1]) ∧
      proposalFor (sc 301) toShielded v =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0] [] ironwoodOne (zat 15_000)
          (zat 5_000))) ∧
      proposalFor (sc 302) toShielded v =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output p2pkh 500 1] [] ironwoodOne
          (zat 15_500) (zat 5_000))) := by
  decide +kernel

/-- A class with the floor 0. With the fixed fee 1,000, the floor of the class of P2PKH outputs is
0. The output of 500 is then no uneconomic output, and the wallet does not add it. -/
example :
    outputPaymentSearch.params.outputFloor p2pkh = 0 ∧
      proposalFor outputPaymentSearch toShielded
          (viewWith .ironwood [] [output p2pkh 40_000 0, output p2pkh 500 1]) =
        .ok (.result (paymentProposal [output p2pkh 40_000 0] [] ironwoodOne (zat 19_000))) := by
  decide +kernel

/-! ## A change mode without a change output -/

/-- A transparent payment of 20,000 with 2 grace actions and P2PKH change. An output of 22,000 pays
the payment and the fee 2,000 exactly, in the change mode without a change output. The wallet then
adds no free input. An output of 30,000 pays with P2PKH change, and the wallet adds the output of
500, for the change 8,500. -/
example :
    let sc := gracePayment (transparentPayoutOf 20_000) [p2pkh] 2
    proposalFor sc toP2pkh (viewWith .ironwood [] [output p2pkh 22_000 0, output p2pkh 500 1]) =
        .ok (.result { proposalWithFee [output p2pkh 22_000 0] [] p2pkhMode (zat 0) (zat 2_000) with
          changeMode := .noChangeOutput (some (.transparent p2pkhChange))
          balance := { changeValues := [], feePaid := zat 2_000 } }) ∧
      proposalFor sc toP2pkh (viewWith .ironwood [] [output p2pkh 30_000 0, output p2pkh 500 1]) =
        .ok (.result (proposalWithFee [output p2pkh 30_000 0, output p2pkh 500 1] [] p2pkhMode
          (zat 8_500) (zat 2_000))) := by
  decide +kernel

/-! ## Change in a value pool in the first stage of closure -/

/-- An uneconomic output beside change in a value pool in the first stage of closure. The request
has two transparent payments of 10,000, and the account can receive shielded change in Orchard
alone. The change strategy lists Orchard change only for the notes of Orchard as the only source
class, so no proposal has Orchard change and a transparent input. An Orchard note of 30,000 pays,
with the fee 4,000 and Orchard change of 6,000. In this proposal, the wallet spends no transparent
output, so a P2PKH output of 1 is no free output, and the wallet does not add it. This holds with
and without a change memo. The second view has a P2PKH output of 23,999 in the place of the output
of 1. That output is an eligible legacy output, and the output of 1 is not. So the wallet starts
with a nonempty set of eligible legacy outputs, makes no attempt with the note alone, and the
request has no proposal. Without a change memo, the report is "the surplus has no destination" with
the surplus 1,999 of the output alone. With a change memo, the wallet makes no attempt, and the
report is "insufficient funds" with the sum 0. -/
example (hasMemo : Bool) :
    let payouts : Payouts :=
      { transparentPayoutOf 10_000 with
        transparentPayments := [⟨10_000, p2pkhOutputSize⟩, ⟨10_000, p2pkhOutputSize⟩] }
    let sc :=
      { (gracePayment payouts [p2pkh] 2).withMemo hasMemo with
        canReceiveChange := PoolSet.single .orchard }
    let P := proposalWithFee [] [] orchardOne (zat 6_000) (zat 4_000)
    proposalFor sc toShielded (viewWith .orchard [note 30_000 0] [output p2pkh 1 1]) =
        .ok (.result { P with
          attempt := { P.attempt with sources := PoolSet.single .orchard }
          notes := notesOf [] [note 30_000 0] [] }) ∧
      proposalFor sc toShielded (viewWith .orchard [note 30_000 0] [output p2pkh 23_999 0]) =
        .ok (.failure (some (if hasMemo then .insufficientFunds (zat 0) (some (zat 24_000))
          else .surplusHasNoDestination (zat 1_999) false))) := by
  cases hasMemo <;> decide +kernel

/-! ## The policy dust threshold under `addDustToFee` -/

/-- Two uneconomic outputs that pass together where neither passes alone, for a request with a
change memo. The P2PKH output of 25,300 leaves a surplus of 300 above the mode fee 5,000, and the
wallet adds it to the fee, 5,300. With the output of 500 or that of 400 alone, the surplus stays
under the threshold. The fee would then be higher, and the wallet adds neither. With both, the
surplus is 1,200. It goes to the change, and the transaction pays 5,000. -/
example :
    let sc := (dustToFee [p2pkh] 5).withMemo true
    let unswept := proposalWithFee [output p2pkh 25_300 0] [] ironwoodOne (zat 0) (zat 5_300)
    proposalFor sc toShielded (viewWith .ironwood [] [output p2pkh 25_300 0]) =
        .ok (.result unswept) ∧
      proposalFor sc toShielded
        (viewWith .ironwood [] [output p2pkh 25_300 0, output p2pkh 500 1]) =
        .ok (.result unswept) ∧
      proposalFor sc toShielded
        (viewWith .ironwood [] [output p2pkh 25_300 0, output p2pkh 400 2]) =
        .ok (.result unswept) ∧
      proposalFor sc toShielded
        (viewWith .ironwood []
          [output p2pkh 25_300 0, output p2pkh 500 1, output p2pkh 400 2]) =
        .ok (.result (proposalWithFee
          [output p2pkh 25_300 0, output p2pkh 500 1, output p2pkh 400 2] [] ironwoodOne
          (zat 1_200) (zat 5_000))) := by
  decide +kernel

/-- When the wallet passes over the outputs of a class, it does not try them again together with
those of a later class. The request has 5 grace actions and a change memo. The P2PKH output of
25,300 leaves the surplus 300. The P2PKH output of 500 and the coinbase output of 400 are at its
address. The transaction would have 5 logical actions with both, for the change 1,200. The wallet
first tries the output of 500, and passes over it. It then tries the output of 400 without that of
500, and adds neither. -/
example :
    let sc := (dustToFee [p2pkh, p2pkhCoinbase] 5).withMemo true
    let outputs := [output p2pkh 25_300 0, output p2pkh 500 1, output p2pkhCoinbase 400 2]
    proposalFor sc toShielded (viewWith .ironwood [] outputs) =
        .ok (.result (proposalWithFee [output p2pkh 25_300 0] [] ironwoodOne (zat 0)
          (zat 5_300))) ∧
      sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext Fixtures.ironwoodAttempt) ironwoodOne
        (Candidate.ofNotes (notesOf [] [] []) outputs).counts = some (zat 5_000) := by
  decide +kernel

end InputSelection.Examples.FreeOutputFeeCases
