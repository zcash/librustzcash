import InputSelection.TransparentOutputs
import InputSelection.Examples.FreeOutputFixtures
import InputSelection.Examples.OutputSetFixtures

/-!
# Examples of the transparent outputs that the wallet adds as free inputs

Requests with uneconomic transparent outputs, each from a view, with the outputs that the proposal
spends. The examples cover:

* a payout that is the transparent part of the transaction: a transparent payment, and the ephemeral
  output of a ZIP 320 payment;
* the order of the steps: the notes before the outputs, also where the outputs first would give
  another proposal, and one class after another;
* the lock classes.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so the proofs
on a view are `decide +kernel`. For the policy `preferUnlocked`, `#guard` evaluates the request.

The example with one input size for two size slots of legacy outputs is a case of the model and not
of a wallet: in the wallet, legacy outputs with one input size and one coinbase status are in one
class.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeOutputChoiceCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne unlockedFirst)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.FreeOutputFixtures
open InputSelection.Examples.OutputSetFixtures (outputLists)

/-! ## A payout as the transparent part -/

/-- A transparent payment of 20,000 from an Ironwood note of 30,000, with Ironwood change and 3
grace actions. The payment is the one transparent output of the transaction, and the result has no
transparent input. The wallet adds the P2PKH output of 500, and the change is 7,500. A reader of the
transaction then sees an outpoint of the account, and sees none without the free input. -/
example :
    proposalFor (gracePayment (transparentPayoutOf 20_000) [p2pkh] 3) toShielded
        (viewWith .ironwood [note 30_000 0] [output p2pkh 500 1]) =
      .ok (.result (proposalWithFee [output p2pkh 500 1] [note 30_000 0] ironwoodOne (zat 7_500)
        (zat 3_000))) := by
  decide +kernel

/-! The same payment with the policy `preferUnlocked` and a further admitted-locked P2PKH output of
5,000. The first attempts have the unlocked class alone, and one of them has a result. So the wallet
never reaches the eligible output of 5,000, and the proposal is the same. An output of the model has
an outpoint and no address: the example shows which outpoints the proposal spends. The note lists
for both lock classes use `List.merge`, which does not reduce under `decide +kernel`, also for empty
lists, so `#guard` evaluates the request. -/
#guard decide (proposalFor
    { gracePayment (transparentPayoutOf 20_000) [p2pkh] 3 with policy := .preferUnlocked }
    toShielded
    (viewWith .ironwood [note 30_000 0] [output p2pkh 500 1] [output p2pkh 5_000 2]) =
  .ok (.result (proposalWithFee [output p2pkh 500 1] [note 30_000 0] ironwoodOne (zat 7_500)
    (zat 3_000))))

/-- The first transaction of a ZIP 320 payment with an ephemeral output of 20,000, from an Ironwood
note of 30,000, with 4 grace actions. The ephemeral output is the transparent part of the
transaction, and the wallet adds the P2PKH output of 500. The spend policy permits the class of
P2PKH coinbase outputs, but that class is no source class of a request with a transparent output.
The wallet does not add the coinbase output of 600, although the transaction would have only 4
logical actions with it. -/
example :
    let payouts : Payouts :=
      { payments := fun _ => [], transparentPayments := [], ephemeralOutput := some 20_000,
        zip233Amount := 0 }
    let sc := gracePayment payouts [p2pkh, p2pkhCoinbase] 4
    (sc.transparentSources.permitted p2pkhCoinbase, sc.isSourceClass p2pkhCoinbase) =
        (true, false) ∧
      proposalFor sc toShielded
        (viewWith .ironwood [note 30_000 0] [output p2pkh 500 0, output p2pkhCoinbase 600 1]) =
        .ok (.result (proposalWithFee [output p2pkh 500 0] [note 30_000 0] ironwoodOne (zat 6_500)
          (zat 4_000))) := by
  decide +kernel

/-! ## The order of the steps -/

/-- A free note and a free output, with 5 grace actions. The P2PKH output of 30,000 pays. The
wallet first adds the Ironwood dust note of 600, which the two Ironwood actions cover, and then the
P2PKH output of 500. The change is 6,100. -/
example :
    proposalFor (gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5) toShielded
        (viewWith .ironwood [note 600 0] [output p2pkh 30_000 0, output p2pkh 500 1]) =
      .ok (.result (proposalWithFee [output p2pkh 30_000 0, output p2pkh 500 1] [note 600 0]
        ironwoodOne (zat 6_100) (zat 5_000))) := by
  decide +kernel

/-- The notes before the outputs, where the other order would give another proposal: the dust action
`addDustToFee` with the policy dust threshold 1,000, 5 grace actions, and a change memo. The P2PKH
output of 25,300 leaves the surplus 300, which goes to the fee, 5,300. The dust note of 800 comes
first and lifts the surplus to 1,100, so the change is 1,100 and the fee 5,000. The P2PKH output of
500 then gives the change 1,600. That output alone would lift the surplus to 800, for the fee 5,800,
and the wallet does not add it to the result when the view has no dust note. -/
example :
    let sc := (dustToFee [p2pkh] 5).withMemo true
    proposalFor sc toShielded
        (viewWith .ironwood [note 800 0] [output p2pkh 25_300 0, output p2pkh 500 1]) =
        .ok (.result (proposalWithFee [output p2pkh 25_300 0, output p2pkh 500 1] [note 800 0]
          ironwoodOne (zat 1_600) (zat 5_000))) ∧
      proposalFor sc toShielded (viewWith .ironwood [note 800 0] [output p2pkh 25_300 0]) =
        .ok (.result (proposalWithFee [output p2pkh 25_300 0] [note 800 0] ironwoodOne (zat 1_100)
          (zat 5_000))) ∧
      proposalFor sc toShielded
        (viewWith .ironwood [] [output p2pkh 25_300 0, output p2pkh 500 1]) =
        .ok (.result (proposalWithFee [output p2pkh 25_300 0] [] ironwoodOne (zat 0)
          (zat 5_300))) := by
  decide +kernel

/-- An output of one class that leaves no room for a later class, with 5 grace actions. The P2PKH
inputs have 151 bytes, and an input of the other legacy class has 179. Beside the P2PKH output of
40,000, the P2PKH output of 400 gives 302 bytes and 2 logical actions, and the output of 600 in the
other class gives 330 bytes and 3. Both together give 481 bytes and 4. With the two Ironwood
actions, the fees are 5,000, 5,000 and 6,000. The kinds that the wallet spends before notes come
first, and within a kind the class with the smaller input. Both classes here are legacy classes, so
the wallet first adds the output of 400. It does not go back to that class to leave out the output
of 400 for that of 600. Without the output of 400, the wallet adds the output of 600. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh, otherLegacy] 5
    proposalFor sc toShielded
        (viewWith .ironwood []
          [output p2pkh 40_000 0, output p2pkh 400 1, output otherLegacy 600 2]) =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output p2pkh 400 1] [] ironwoodOne
          (zat 15_400) (zat 5_000))) ∧
      proposalFor sc toShielded
        (viewWith .ironwood [] [output p2pkh 40_000 0, output otherLegacy 600 2]) =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output otherLegacy 600 2] []
          ironwoodOne (zat 15_600) (zat 5_000))) := by
  decide +kernel

/-- Two classes with inputs of 151 bytes, and a byte budget of 302 for two inputs, with 5 grace
actions. The class without coinbase outputs comes first, so the wallet adds the output of 400 and
not the coinbase output of 500. That holds for two classes of one size slot, and for the coinbase
class of the size slot 0 and the class of the size slot 1. -/
example :
    let sc := withSizes
      (gracePayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase, otherLegacy] 5) 302 320_000
    let oneSize : SearchContext :=
      { sc with
        layout :=
          { sc.layout with
            inputSize := fun
              | .legacy, _ => 151
              | k, s => v7InputSize k s } }
    proposalFor sc toShielded
        (viewWith .ironwood []
          [output p2pkh 40_000 0, output p2pkhCoinbase 500 1, output p2pkh 400 2]) =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output p2pkh 400 2] [] ironwoodOne
          (zat 15_400) (zat 5_000))) ∧
      proposalFor oneSize toShielded
        (viewWith .ironwood []
          [output p2pkh 40_000 0, output p2pkhCoinbase 500 1, output otherLegacy 400 2]) =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output otherLegacy 400 2] []
          ironwoodOne (zat 15_400) (zat 5_000))) := by
  decide +kernel

/-! ## The lock classes -/

/-- The fixed context `gracePayment` of a payment of 20,000 in Ironwood from P2PKH outputs, with 5
grace actions and the policy `preferUnlocked`: the attempts with the unlocked class alone come
before those with both lock classes. -/
def unlockedPreferred : SearchContext :=
  { gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5 with policy := .preferUnlocked }

/-! Two uneconomic outputs of one value in two lock classes. An unlocked output of 15,000 and an
admitted-locked one pay together, for an attempt with both lock classes. For the fee 5,000, the
transaction can have one more input. Of the two outputs of 500, the wallet adds the unlocked one,
with the outpoint 2, and not the admitted-locked one, with the outpoint 0. `#guard` evaluates the
request, because of `List.merge`. -/
#guard decide (proposalFor unlockedPreferred toShielded
    (viewWith .ironwood [] [output p2pkh 15_000 3, output p2pkh 500 2]
      [output p2pkh 15_000 1, output p2pkh 500 0]) =
  .ok (.result
    (let P := proposalWithFee [output p2pkh 15_000 3, output p2pkh 15_000 1, output p2pkh 500 2] []
      ironwoodOne (zat 5_500) (zat 5_000)
    { P with attempt := { P.attempt with locks := unlockedFirst } })))

/-- The same step with the ordered list of the class written out, for the result with both lock
classes. The list has the two outputs of 15,000 and then the unlocked output of 500, with the
outpoint 2, before the admitted-locked one, with the outpoint 0. The wallet adds the first output
of 500 alone. The order of the list itself is that of `WalletView.outputsFor`. -/
example :
    let fixed := [output p2pkh 15_000 3, output p2pkh 15_000 1]
    let result := proposalWithFee fixed [] ironwoodOne (zat 5_000) (zat 5_000)
    let a := { result.attempt with locks := unlockedFirst }
    (unlockedPreferred.withStrategy toShielded).addFreeInputs
        (outputLists (fixed ++ [output p2pkh 500 2, output p2pkh 500 0])) none a result.notes
        ironwoodOne result.balance =
      { attempt := { a with outputs := fixed ++ [output p2pkh 500 2] }
        notes := result.notes
        changeMode := ironwoodOne
        balance := { changeValues := [zat 5_500], feePaid := zat 5_000 } } := by
  decide

/-! An admitted-locked uneconomic output that the wallet does not add. The unlocked output of 40,000
pays, for an attempt with the unlocked class alone. The lists of that attempt do not hold the
admitted-locked output of 500, and the change is 15,000. When that output is unlocked, the wallet
adds it, and the change is 15,500. `#guard` evaluates both requests, because of `List.merge`. -/
#guard decide (proposalFor unlockedPreferred toShielded
    (viewWith .ironwood [] [output p2pkh 40_000 0] [output p2pkh 500 1]) =
  .ok (.result (proposalWithFee [output p2pkh 40_000 0] [] ironwoodOne (zat 15_000) (zat 5_000))))

#guard decide (proposalFor unlockedPreferred toShielded
    (viewWith .ironwood [] [output p2pkh 40_000 0, output p2pkh 500 1]) =
  .ok (.result (proposalWithFee [output p2pkh 40_000 0, output p2pkh 500 1] [] ironwoodOne
    (zat 15_500) (zat 5_000))))

end InputSelection.Examples.FreeOutputChoiceCases
