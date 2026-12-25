import InputSelection.Examples.OutputPaymentFixtures

/-!
# Examples of reports for requests with transparent inputs

Requests with a set of transparent outputs and without a result, each with a view and the report:

* each of the five reasons, with a set that is not empty;
* a set alone that is short, and the same set with a note over the size bound;
* a record of the first set that the wallet discards, and the same request under `allowDustChange`;
* a last set without a listed change mode, for which the wallet makes no all-notes call. One request
  has no legacy output, and one has a legacy output beside the post-quantum output;
* the same request with the post-quantum output in another group of lock classes, and with a record
  of the first set; and a class whose cap is 0, for which the report has the sum 0 too.

The module also has the two ways in which a request that fails with the error for a change memo has
a result without the memo: transparent change, and no change output.

The fee is the fixed fee 1,000. Each view gives the lists of the search (`WalletView.searchLists`).
These lists use `List.mergeSort`, which does not reduce under plain `decide`, so the proofs are
`decide +kernel`. For the example with both lock classes, `#guard` runs the function, because
`List.merge` does not reduce under `decide`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OutputReportCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat saplingSecondStage)
open InputSelection.Examples.TransparentFixtures (p2pkh pqSingle p2pkhMode pqChange output)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures

/-- The fixed context of most examples: a transparent payment of 20,000 with P2PKH outputs as a
source. With the fee 1,000, the payment needs 21,000. -/
def payment : SearchContext := outputPayment (transparentPayoutOf 20_000) [p2pkh]

/-! ## The five reasons -/

/-- Change would be dust. The output of 21,500 alone leaves the surplus 500. Under `reject`, the
P2PKH change output must be worth at least the policy dust threshold 1,000. -/
example :
    proposalFor (payment.withDustAction .reject) toP2pkh
        (viewWith .ironwood [] [output p2pkh 21_500 0]) =
      .ok (.failure (some (.changeWouldBeDust (zat 500) (some (zat 1_000))))) := by
  decide +kernel

/-- The surplus has no destination. The account has no receiver for a change output, so the change
strategy lists the change mode without a change output alone. The output of 25,000 leaves the
surplus 4,000, which the wallet does not admit under `allowDustChange`. -/
example :
    proposalFor (withoutShieldedReceiver payment) withoutReceivers
        (viewWith .ironwood [] [output p2pkh 25_000 0]) =
      .ok (.failure (some (.surplusHasNoDestination (zat 4_000)))) := by
  decide +kernel

/-- Limit exceeded, for a request with a change memo. The set alone is short: the output is worth
10,000. With the note of 30,000 the inputs are worth 40,000, and the size estimate is 12,809 bytes,
over the size bound 10,000. With the default size bound, the same request has a result, with
Ironwood change of 19,000. -/
example :
    let v := viewWith .ironwood [note 30_000 0] [output p2pkh 10_000 0]
    proposalFor (withSizes (payment.withMemo true) 302 10_000) toP2pkh v =
      .ok (.failure (some (.limitExceeded .size))) ∧
    proposalFor (payment.withMemo true) toP2pkh v =
      .ok (.result
        (paymentProposal [output p2pkh 10_000 0] [note 30_000 0] (.shielded .ironwood .one)
        (zat 19_000))) := by
  decide +kernel

/-- Closed value pool. The closure states are those from NU8, with Orchard in the first stage of
closure, and the account can receive shielded change in Orchard alone. The caller gave a change
memo, so the output of 50,000 alone has no listed change mode. With the Orchard note of 5,000, the
Orchard change would be 34,000, more than the Orchard inputs. -/
example :
    proposalFor
        { payment.withMemo true with canReceiveChange := PoolSet.single .orchard }
        (strategyWith .shieldChange)
        (viewWith .orchard [note 5_000 0] [output p2pkh 50_000 0]) =
      .ok (.failure (some (.closedValuePool .orchard))) := by
  decide +kernel

/-- Insufficient funds. The output of 10,000 and the note of 5,000 are worth 15,000. The report has
the values of the call with the note, whose excess of the required amount over the sum is the least.
-/
example :
    proposalFor payment toP2pkh (viewWith .ironwood [note 5_000 0] [output p2pkh 10_000 0]) =
      .ok (.failure (some (.insufficientFunds (zat 15_000) (some (zat 21_000))))) := by
  decide +kernel

/-! ## A record that the wallet discards -/

/-- The fixed context `payment` with the dust action `action`, the byte budget 302 and the size
bound 310. The cap of P2PKH outputs is 2. The size estimate of a transaction with P2PKH change is
219 bytes with one input, and 370 bytes with two. Without a change output, it is 336 bytes with two
inputs. -/
def smallPayment (action : DustAction) : SearchContext :=
  (withSizes payment 302 310).withDustAction action

/-- The view with P2PKH outputs of 21,500 and 10,000, and no note. -/
def recordView : WalletView :=
  viewWith .ironwood [] [output p2pkh 21_500 0, output p2pkh 10_000 1]

/-- The report is about the last set alone. Under `reject`, the first set has the output of 21,500,
which leaves the surplus 500 and sets a record. The wallet discards that record, because the group
has a later set. The last set has both outputs, and breaks the size bound, so the report is "limit
exceeded". When the view has the first output alone, the record stays, and the report is "change
would be dust" with the surplus 500. Under `allowDustChange`, the request with both outputs has a
result: the first set, with P2PKH change of 500. -/
example :
    ((smallPayment .reject).withStrategy toP2pkh).params.outputCap p2pkh = 2 ∧
      proposalFor (smallPayment .reject) toP2pkh recordView =
        .ok (.failure (some (.limitExceeded .size))) ∧
      proposalFor (smallPayment .reject) toP2pkh
          (viewWith .ironwood [] [output p2pkh 21_500 0]) =
        .ok (.failure (some (.changeWouldBeDust (zat 500) (some (zat 1_000))))) ∧
      proposalFor (smallPayment .allowDustChange) toP2pkh recordView =
        .ok (.result (paymentProposal [output p2pkh 21_500 0] [] p2pkhMode (zat 500))) := by
  decide +kernel

/-! ## A last set without a listed change mode -/

/-- The change strategy with the policy `shieldChange`, for an account whose only receiver for a
transparent change output is a P2PKH receiver. Let the request have no change memo, let a payment in
a value pool be worth more than 0, and let the transaction spend no coinbase output. For a set
alone, the list has the change outputs of `ChangeStrategy.changeOutputs_of_shielded` alone: shielded
change. With a note, it has those of `ChangeStrategy.changeOutputs_of_source` alone: shielded
change, or transparent change when the account can receive no shielded change. With a post-quantum
output in the set, there is no transparent change output, so the list is empty for an account that
can receive no shielded change. -/
def noPostQuantumChange : ChangeStrategy :=
  { strategyWith .shieldChange with postQuantumChange? := none }

/-- The fixed context of a payment of 20,000 in Ironwood with the transparent source classes
`classes`, for an account that can receive shielded change in no value pool. -/
def noShieldedChange (classes : List TransparentClass) : SearchContext :=
  withoutShieldedReceiver (outputPayment (ironwoodPayoutOf 20_000) classes)

/-- The wallet makes no all-notes call, although the last set is not empty. Post-quantum outputs are
the only transparent source, Sapling notes are the only other source, and Sapling is in the second
stage of closure (`saplingSecondStage`). These closure states are an input of the model, and later
than those from NU8. Orchard is in the first stage in both, and has no bearing on the result. The
view has a Sapling note of 5,000 and one post-quantum output of 6,000. The rounds have the empty
set, with the note, and then the output. The attempt of the first round is short by 16,000. For a
set with the output, the change strategy lists no change mode, with the note or without it. So the
report has no attempt. Its sum is 0, although the inputs are worth 11,000. Its required amount is
the value for a transaction with Sapling notes alone: the payment of 20,000 and the fee 1,000. -/
example :
    let sc :=
      { noShieldedChange [pqSingle] with
        closures := saplingSecondStage
        permitted := PoolSet.single .sapling }
    let v := viewWith .sapling [note 5_000 0] [output pqSingle 6_000 0]
    let lists := listsFor sc noPostQuantumChange v
    let listed := sc.withStrategy noPostQuantumChange
    (listed.rounds lists).map Round.outputs = [[], [output pqSingle 6_000 0]] ∧
      lists.outputTotal? pqSingle = some 6_000 ∧
      (listed.attempts lists).map Attempt.outputs = [[]] ∧
      listed.reportAttempts lists = [] ∧
      proposalFor sc noPostQuantumChange v =
        .ok (.failure (some (.insufficientFunds (zat 0) (some (zat 21_000))))) := by
  decide +kernel

/-- One more source class can take the sum from the report. The view has an Ironwood note of 5,000,
a P2PKH output of 10,000 and a post-quantum output of 30,000. With P2PKH outputs as the only
transparent source, the last set has the P2PKH output, and the report has the sum 15,000. With
post-quantum outputs as a source too, the last set has both outputs, and the change strategy lists
no change mode for it. The report then has the sum 0. With a receiver for post-quantum change, the
request has a result: it spends the note and both outputs, worth 45,000. -/
example :
    let v := viewWith .ironwood [note 5_000 0] [output p2pkh 10_000 0, output pqSingle 30_000 1]
    let both := noShieldedChange [p2pkh, pqSingle]
    proposalFor (noShieldedChange [p2pkh]) noPostQuantumChange v =
        .ok (.failure (some (.insufficientFunds (zat 15_000) (some (zat 21_000))))) ∧
      proposalFor both noPostQuantumChange v =
        .ok (.failure (some (.insufficientFunds (zat 0) (some (zat 21_000))))) ∧
      proposalFor both (strategyWith .shieldChange) v =
        .ok (.result (paymentProposal [output p2pkh 10_000 0, output pqSingle 30_000 1]
          [note 5_000 0] (.transparent pqChange) (zat 24_000))) := by
  decide +kernel

/- The sum is 0 only when no group has an all-notes call. Here the post-quantum output of 30,000 is
admitted-locked, and the policy is `preferUnlocked`. The group with the unlocked class alone has the
call for the P2PKH output and the note, so the report has the sum 15,000. The group with both lock
classes has no call. -/
#guard
    let sc := { noShieldedChange [p2pkh, pqSingle] with policy := .preferUnlocked }
    let v := viewWith .ironwood [note 5_000 0] [output p2pkh 10_000 0] [output pqSingle 30_000 1]
    let lists := listsFor sc noPostQuantumChange v
    ((sc.withStrategy noPostQuantumChange).reportAttempts lists).map Attempt.outputs =
        [[output p2pkh 10_000 0]] ∧
      proposalFor sc noPostQuantumChange v =
        .ok (.failure (some (.insufficientFunds (zat 15_000) (some (zat 21_000)))))

/-- The sum 0 does not show that a receiver is missing. With a byte budget of 150, no P2PKH input of
151 bytes fits, and the cap of P2PKH outputs is 0. The view has one P2PKH output of 25,000 and no
note, so the wallet makes no attempt and no call. The report has the sum 0, although the account has
receivers for every kind of change. With a byte budget of 151, the request has a result, with P2PKH
change of 4,000. -/
example :
    let v := viewWith .ironwood [] [output p2pkh 25_000 0]
    ((withSizes payment 150 320_000).withStrategy toP2pkh).params.outputCap p2pkh = 0 ∧
      proposalFor (withSizes payment 150 320_000) toP2pkh v =
        .ok (.failure (some (.insufficientFunds (zat 0) (some (zat 21_000))))) ∧
      proposalFor (withSizes payment 151 320_000) toP2pkh v =
        .ok (.result (paymentProposal [output p2pkh 25_000 0] [] p2pkhMode (zat 4_000))) := by
  decide +kernel

/-- The report "insufficient funds" says nothing of an earlier set. Under `reject`, the P2PKH output
of 16,500 and the note of 5,000 are worth 21,500. With them the wallet can pay 21,000, and the
surplus 500 is below the policy dust threshold 1,000, so the candidate sets a record. With P2PKH
outputs as the only transparent source, the report is "change would be dust". With post-quantum
outputs as a source too, the group has a later set, with the output of 30,000. The wallet discards
the record, and the change strategy lists no change mode for the later set. The report is
"insufficient funds" with the sum 0. -/
example :
    let v := viewWith .ironwood [note 5_000 0] [output p2pkh 16_500 0, output pqSingle 30_000 1]
    let legacyAlone := (noShieldedChange [p2pkh]).withDustAction .reject
    let both := (noShieldedChange [p2pkh, pqSingle]).withDustAction .reject
    proposalFor legacyAlone noPostQuantumChange v =
        .ok (.failure (some (.changeWouldBeDust (zat 500) (some (zat 1_000))))) ∧
      proposalFor both noPostQuantumChange v =
        .ok (.failure (some (.insufficientFunds (zat 0) (some (zat 21_000))))) := by
  decide +kernel

/-! ## A request that has a result without its change memo -/

/-- The first way: transparent change. The account can receive shielded change in no value pool, and
has a P2PKH receiver. With a change memo, the request has the error for a change memo. Without it,
the output of 25,000 pays, with P2PKH change of 4,000. -/
example :
    let sc := withoutShieldedReceiver payment
    let v := viewWith .ironwood [] [output p2pkh 25_000 0]
    proposalFor (sc.withMemo true) toP2pkh v = .error .noChangeOutputForMemo ∧
      proposalFor sc toP2pkh v =
        .ok (.result (paymentProposal [output p2pkh 25_000 0] [] p2pkhMode (zat 4_000))) := by
  decide +kernel

/-- The second way: no change output. The account has no receiver for a change output. With a change
memo, the request has the error for a change memo. Without it, the change strategy lists the change
mode without a change output alone, and the output of 21,000 pays the payment and the fee. -/
example :
    let sc := withoutShieldedReceiver payment
    let v := viewWith .ironwood [] [output p2pkh 21_000 0]
    proposalFor (sc.withMemo true) withoutReceivers v = .error .noChangeOutputForMemo ∧
      proposalFor sc withoutReceivers v =
        .ok (.result
          { paymentProposal [output p2pkh 21_000 0] [] (.noChangeOutput none) (zat 0) with
          balance := { changeValues := [], feePaid := zat 1_000 } }) := by
  decide +kernel

end InputSelection.Examples.OutputReportCases
