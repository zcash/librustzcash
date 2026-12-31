import InputSelection.TransparentOutputs
import InputSelection.Examples.FreeOutputFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.SplitFixtures

/-!
# Examples of the list of change modes for a free transparent input

Requests with uneconomic transparent outputs, each from a view. The wallet adds such an output only
when the change strategy lists the change mode of the unswept proposal for the source summary and
the kind of the new candidate. In the examples, the mode fee with the output is that without it, and
the output is at the address of a transparent input. So the outcome depends on the list alone. The
examples cover:

* beside a coinbase input, an output that changes no fact of the source summary;
* a first coinbase output for which the list has no change mode with a change output;
* a split that the list for the new candidate does not hold;
* a choice of the change mode that returns no change mode for the result.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so these
proofs are `decide +kernel`.

The lists with splits are a case of the model and not of a wallet. They are given for the two values
of the fact about coinbase outputs that the example reads, and need not be lists with splits for
every other source summary.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeOutputListCases

open InputSelection
open InputSelection.Examples.Fixtures (zat ironwoodOne)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.NoChangeFixtures (noChangeThenIronwood noChangeLast)
open InputSelection.Examples.SplitFixtures (splitOf)
open InputSelection.Examples.SweepFixtures (noSplits)
open InputSelection.Examples.FreeOutputFixtures

/-! ## The facts about coinbase outputs and post-quantum outputs -/

/-- An output that is no coinbase output, beside a coinbase input at its address, with 4 grace
actions. The P2PKH coinbase output of 40,000 pays, with Ironwood change. The wallet adds the P2PKH
output of 500, and the change goes from 16,000 to 16,500. The free input is the first input of its
class. Neither fact changes: the attempt spends a coinbase output before and after. -/
example :
    let fixed := output p2pkhCoinbase 40_000 0
    let facts := fun P : Proposal =>
      (P.attempt.sourceSummary.coinbase, P.attempt.sourceSummary.postQuantum)
    let unswept := proposalWithFee [fixed] [] ironwoodOne (zat 16_000) (zat 4_000)
    let withFree := proposalWithFee [fixed, output p2pkh 500 1] [] ironwoodOne (zat 16_500)
      (zat 4_000)
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkhCoinbase, p2pkh] 4
    (facts unswept, facts withFree) = ((true, false), (true, false)) ∧
      proposalFor sc toShielded (viewWith .ironwood [] [fixed]) = .ok (.result unswept) ∧
      proposalFor sc toShielded (viewWith .ironwood [] [fixed, output p2pkh 500 1]) =
        .ok (.result withFree) := by
  decide +kernel

/-- A first coinbase output for which the list has no change mode with a change output, with 4 grace
actions. The policy is `transparentChangeAllowed`, the account can receive shielded change in no
value pool, and the P2PKH output of 30,000 pays with P2PKH change. With a coinbase output, a
transaction has no transparent change, and the change strategy lists a change mode without a change
output alone. The wallet does not add the coinbase output of 500, and the proposal is the unswept
proposal. The P2PKH output of 500 is at the same address and is no coinbase output. The wallet adds
it. -/
example :
    let sc := withoutShieldedReceiver
      (gracePayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase] 4)
    let s := strategyWith .transparentChangeAllowed
    let fixed := output p2pkh 30_000 0
    let unswept := proposalWithFee [fixed] [] p2pkhMode (zat 6_000) (zat 4_000)
    let withCoinbase := unswept.attempt.withSources unswept.attempt.sources
      [fixed, output p2pkhCoinbase 500 1]
    (sc.withStrategy s).listedModes withCoinbase.kind withCoinbase.sourceSummary =
        [noChangeLast] ∧
      proposalFor sc s (viewWith .ironwood [] [fixed, output p2pkhCoinbase 500 1]) =
        .ok (.result unswept) ∧
      proposalFor sc s (viewWith .ironwood [] [fixed, output p2pkh 500 1]) =
        .ok (.result (proposalWithFee [fixed, output p2pkh 500 1] [] p2pkhMode (zat 6_500)
          (zat 4_000))) := by
  decide +kernel

/-! ## The lists with splits -/

/-- Two Ironwood change outputs, with the least values 1,000 and 1,000. -/
def twoOutputSplit : ChangeMode := splitOf .ironwood [1_000, 1_000]

/-- A split and the list for a coinbase input, with 6 grace actions. The split and the payment have
three logical actions, and one or two P2PKH inputs have one or two. So the fee is 6,000 with the
coinbase output of 500 and without it. The P2PKH output of 40,000 pays with the split, for the
change values 7,000 and 7,000. When the list for a coinbase input has the split too, the wallet adds
the coinbase output, and the change values are 7,250 and 7,250. When that list has no split, the
wallet does not add the output, and does not change to another change mode. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase] 6
    let lists := listsFor sc toShielded
      (viewWith .ironwood [] [output p2pkh 40_000 0, output p2pkhCoinbase 500 1])
    let withSplit := [noChangeThenIronwood, twoOutputSplit, ironwoodOne]
    let request := fun forCoinbase : List ChangeMode =>
      sc.proposeRequestFor toShielded lists
        (fun _ => some fun _ src => if src.coinbase = true then forCoinbase else withSplit) none
    let split := fun (outputs : List SpendableOutput) (value : Zatoshis) =>
      { proposalWithFee outputs [] twoOutputSplit value (zat 6_000) with
        balance := { changeValues := [value, value], feePaid := zat 6_000 } }
    request withSplit =
        .ok (.result (split [output p2pkh 40_000 0, output p2pkhCoinbase 500 1] (zat 7_250))) ∧
      request [noChangeThenIronwood, ironwoodOne] =
        .ok (.result (split [output p2pkh 40_000 0] (zat 7_000))) := by
  decide +kernel

/-- A choice of the change mode that returns no change mode for the result, with 5 grace actions.
The function returns the empty list for every kind and source summary, which is no list with splits.
The wallet keeps the change mode and the balance of the result, and goes on without lists with
splits. It adds the output of 500, and the proposal is the one for `noSplits`. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5
    let lists := listsFor sc toShielded
      (viewWith .ironwood [] [output p2pkh 40_000 0, output p2pkh 500 1])
    let fixed := proposalWithFee [output p2pkh 40_000 0] [] ironwoodOne (zat 15_000) (zat 5_000)
    let request := sc.proposeRequestFor toShielded lists
    (sc.withStrategy toShielded).unsweptProposal fixed.attempt fixed.notes fixed.changeMode
        fixed.balance (some []) = .noChangeMode ∧
      request (fun _ => some fun _ _ => []) none =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output p2pkh 500 1] [] ironwoodOne
          (zat 15_500) (zat 5_000))) ∧
      request (fun _ => some fun _ _ => []) none = request noSplits none := by
  decide +kernel

end InputSelection.Examples.FreeOutputListCases
