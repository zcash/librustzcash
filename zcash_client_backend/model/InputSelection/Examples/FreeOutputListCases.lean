import InputSelection.TransparentOutputs
import InputSelection.Examples.FreeOutputFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.SplitFixtures

/-!
# Examples of the list of change modes for a free transparent input

Requests with uneconomic transparent outputs, each from a view. The wallet adds such an output only
when the change strategy lists the change mode of the unswept proposal for the source summary and
the kind of the new candidate. In the examples, the mode fee with the output is that without it, so
the outcome depends on the list alone. The examples with a post-quantum input have 14 grace actions
or more. The examples cover:

* a list that depends on the kind of the attempt alone;
* a further coinbase output that changes the fact about post-quantum outputs, and one that changes
  no fact;
* a first coinbase output for which the list has no change mode with a change output;
* a first post-quantum output beside post-quantum change;
* a split that the list for the new candidate does not hold;
* a choice of the change mode that returns no change mode for the result.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so these
proofs are `decide +kernel`.

Some examples are cases of the model and not of a wallet:

* the list in which the kind alone decides is written by hand, and no change strategy of the wallet
  gives it;
* the examples of post-quantum change compare the change outputs, with their size slots, because the
  model has no receiver of the account;
* the lists with splits are given for the two values of the fact about post-quantum outputs that the
  example reads, and need not be lists with splits for every other source summary.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeOutputListCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.NoChangeFixtures (noChangeThenIronwood noChangeLast)
open InputSelection.Examples.SplitFixtures (splitOf)
open InputSelection.Examples.SweepFixtures (noSplits)
open InputSelection.Examples.FreeOutputFixtures

/-! ## The kind and the two facts -/

/-- The kind alone. The Ironwood note of 30,000 pays 20,000 in Ironwood, with 2 grace actions and
P2PKH change, for an attempt of the kind `paymentPool`. The P2PKH output of 500 changes the kind to
`general`, and no fact of the source summary. When the list for the kind `general` has the P2PKH
change output, the wallet adds the output. When that list has Ironwood change alone, the wallet does
not add it, and the kind stays `paymentPool`. -/
example :
    let listed := fun general : List ChangeMode =>
      { gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 2 with
        listedModes := fun k _ => if k = AttemptKind.general then general else [p2pkhMode] }
    let request := fun general : List ChangeMode =>
      (listed general).proposeRequest
        ((viewWith .ironwood [note 30_000 0] [output p2pkh 500 0]).searchLists
          (listed general).params) noSplits none
    let unswept := proposalWithFee [] [note 30_000 0] p2pkhMode (zat 7_000) (zat 3_000)
    request [p2pkhMode] =
        .ok (.result (proposalWithFee [output p2pkh 500 0] [note 30_000 0] p2pkhMode (zat 7_500)
          (zat 3_000))) ∧
      request [ironwoodOne] =
        .ok (.result
          { unswept with attempt := { unswept.attempt with kind := .paymentPool } }) := by
  decide +kernel

/-- A further coinbase output of 500 beside a P2PKH coinbase output of 40,000, with Ironwood change.
A post-quantum coinbase output changes the fact about post-quantum outputs alone, and the change is
6,500 with 14 grace actions. A coinbase output of another legacy class changes neither fact, and the
change is 14,500 with 6 grace actions. The wallet adds each: with a coinbase input, the change
strategy lists shielded change whatever the other fact is. -/
example :
    let onCoinbase := output p2pkhCoinbase 40_000 0
    let facts := fun P : Proposal =>
      (P.attempt.sourceSummary.coinbase, P.attempt.sourceSummary.postQuantum)
    let fixed := proposalWithFee [onCoinbase] [] ironwoodOne (zat 6_000) (zat 14_000)
    let withPq := proposalWithFee [onCoinbase, output pqCoinbase 500 1] [] ironwoodOne (zat 6_500)
      (zat 14_000)
    let withOther := proposalWithFee [onCoinbase, output otherCoinbase 500 1] [] ironwoodOne
      (zat 14_500) (zat 6_000)
    (facts fixed, facts withPq, facts withOther) =
        ((true, false), (true, true), (true, false)) ∧
      proposalFor (gracePayment (ironwoodPayoutOf 20_000) [p2pkhCoinbase, pqCoinbase] 14) toShielded
        (viewWith .ironwood [] [output p2pkhCoinbase 40_000 0, output pqCoinbase 500 1]) =
        .ok (.result withPq) ∧
      proposalFor (gracePayment (ironwoodPayoutOf 20_000) [p2pkhCoinbase, otherCoinbase] 6)
        toShielded
        (viewWith .ironwood [] [output p2pkhCoinbase 40_000 0, output otherCoinbase 500 1]) =
        .ok (.result withOther) := by
  decide +kernel

/-- A first coinbase output for which the list has no change mode with a change output, with 2 grace
actions. The account can receive shielded change in no value pool, and the Ironwood note of 30,000
pays with P2PKH change. With a coinbase output, a transaction has no transparent change, and the
change strategy lists a change mode without a change output alone. The wallet does not add the
coinbase output of 500, and the proposal is the unswept proposal. The P2PKH output of 500 has the
same input size and is no coinbase output. The wallet adds it. -/
example :
    let sc := withoutShieldedReceiver
      (gracePayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase] 2)
    let unswept := proposalWithFee [] [note 30_000 0] p2pkhMode (zat 7_000) (zat 3_000)
    let withCoinbase := unswept.attempt.withSources unswept.attempt.sources
      [output p2pkhCoinbase 500 0]
    (sc.withStrategy toP2pkh).listedModes withCoinbase.kind withCoinbase.sourceSummary =
        [noChangeLast] ∧
      proposalFor sc toP2pkh
        (viewWith .ironwood [note 30_000 0] [output p2pkhCoinbase 500 0]) =
        .ok (.result
          { unswept with attempt := { unswept.attempt with kind := .paymentPool } }) ∧
      proposalFor sc toP2pkh (viewWith .ironwood [note 30_000 0] [output p2pkh 500 0]) =
        .ok (.result (proposalWithFee [output p2pkh 500 0] [note 30_000 0] p2pkhMode (zat 7_500)
          (zat 3_000))) := by
  decide +kernel

/-! ## Post-quantum change -/

/-- The change strategy `toP2pkh` for an account whose transparent change receiver gives the
post-quantum change output `pqChange`. The argument `postQuantum?` is the size and the size slot of
the change output for a source class with post-quantum outputs, or `none`. -/
def toPostQuantum (postQuantum? : Option PostQuantumChange) : ChangeStrategy :=
  { toP2pkh with
    accountTransparentChange? := some pqChange, postQuantumChange? := postQuantum? }

/-- A first post-quantum output beside post-quantum change, with 14 grace actions. The P2PKH output
of 40,000 pays, and the change is the output `pqChange`. With a post-quantum output of 500, the
list takes its transparent change output from the field `postQuantumChange?`. The wallet adds the
output when that field has the size and the size slot of `pqChange`. It does not add the output when
the field is `none`, and when the field has the size slot 1. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh, pqSingle] 14
    let v := viewWith .ironwood [] [output p2pkh 40_000 0, output pqSingle 500 1]
    let unswept := proposalWithFee [output p2pkh 40_000 0] [] (.transparent pqChange) (zat 6_000)
      (zat 14_000)
    proposalFor sc (toPostQuantum (some { size := pqChange.size, slot := pqChange.slot })) v =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output pqSingle 500 1] []
          (.transparent pqChange) (zat 6_500) (zat 14_000))) ∧
      proposalFor sc (toPostQuantum none) v = .ok (.result unswept) ∧
      proposalFor sc (toPostQuantum (some { size := pqChange.size, slot := slot1 })) v =
        .ok (.result unswept) := by
  decide +kernel

/-! ## The lists with splits -/

/-- Two Ironwood change outputs, with the least values 1,000 and 1,000. -/
def twoOutputSplit : ChangeMode := splitOf .ironwood [1_000, 1_000]

/-- A split and the list for a post-quantum input, with 15 grace actions. With the post-quantum
output, the transaction has 14 logical actions, three of them for the split and the payment, so the
fee is 15,000 with that output and without it. The P2PKH output of 40,000 pays with the split, for
the change values 2,500 and 2,500. When the list for a post-quantum input has the split too, the
wallet adds the post-quantum output of 500, and the change values are 2,750 and 2,750. When that
list has no split, the wallet does not add the output, and does not change to another change mode.
-/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh, pqSingle] 15
    let lists := listsFor sc toShielded
      (viewWith .ironwood [] [output p2pkh 40_000 0, output pqSingle 500 1])
    let withSplit := [noChangeThenIronwood, twoOutputSplit, ironwoodOne]
    let request := fun forPostQuantum : List ChangeMode =>
      sc.proposeRequestFor toShielded lists
        (fun _ => some fun _ src =>
          if src.postQuantum = true then forPostQuantum else withSplit) none
    let split := fun (outputs : List SpendableOutput) (value : Zatoshis) =>
      { proposalWithFee outputs [] twoOutputSplit value (zat 15_000) with
        balance := { changeValues := [value, value], feePaid := zat 15_000 } }
    request withSplit =
        .ok (.result (split [output p2pkh 40_000 0, output pqSingle 500 1] (zat 2_750))) ∧
      request [noChangeThenIronwood, ironwoodOne] =
        .ok (.result (split [output p2pkh 40_000 0] (zat 2_500))) := by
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
