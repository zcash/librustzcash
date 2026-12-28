import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.OutputPaymentFixtures

/-!
# Examples of reports for requests with transparent inputs

Requests with a set of transparent outputs and without a result, each with a view and the report:

* each of the five reasons, with a set that is not empty;
* a set alone that is short, and the same set with a note over the size bound with Ironwood change,
  without a change memo and with one; and the closed value pool, without a change memo and with one;
* a record of the first set that the wallet discards, and the same request under `allowDustChange`;
* a last set for which the account can receive no change, so that the change strategy lists a change
  mode without a change output alone. One request has no legacy output, and one has a legacy output
  beside the post-quantum output;
* the same request with the post-quantum output in another group of lock classes, and with a record
  of the first set;
* a set without a listed change mode, for a request with a change memo, and a class whose cap is 0.
  For both, the wallet makes no all-notes call, and the report has the sum 0.

The module also has the two ways in which a request that fails with the error for a change memo has
a result without the memo: transparent change, and no change output. For an account that can receive
change in Orchard alone, in the first stage of closure, it has the lists of the attempts with the
policy `transparentChangeAllowed`, and the outcomes with each policy for transparent change.

The fee is the fixed fee 1,000. Each view gives the lists of the search (`WalletView.searchLists`).
These lists use `List.mergeSort`, which does not reduce under plain `decide`, so the proofs are
`decide +kernel`. For the example with both lock classes, `#guard` runs the function, because
`List.merge` does not reduce under `decide`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OutputReportCases

open InputSelection
open InputSelection.Examples.Fixtures (note notesOf zat orchardOne saplingSecondStage)
open InputSelection.Examples.TransparentFixtures
  (p2pkh pqSingle p2pkhMode pqChange classSources output)
open InputSelection.Examples.NoChangeFixtures (noChangeThenP2pkh)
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
surplus 4,000, which the wallet does not admit under `allowDustChange`. The value in the report is
`false`: the list has no change output. -/
example :
    proposalFor (withoutShieldedReceiver payment) withoutReceivers
        (viewWith .ironwood [] [output p2pkh 25_000 0]) =
      .ok (.failure (some (.surplusHasNoDestination (zat 4_000) false))) := by
  decide +kernel

/-- Limit exceeded. The set alone is short: the output is worth 10,000. With the note of 30,000 the
inputs are worth 40,000. With Ironwood change, the size estimate is 12,809 bytes, over the size
bound 10,000. Without a change output, the transaction is within the size bound and has the surplus
19,000, which the wallet does not admit. Ironwood change breaks the limit, so the wallet keeps no
record of that surplus, and the report is "limit exceeded". With the default size bound, the same
request has a result, with Ironwood change of 19,000. The policy is `shieldChange`, so the change
goes to Ironwood. -/
example :
    let v := viewWith .ironwood [note 30_000 0] [output p2pkh 10_000 0]
    proposalFor (withSizes payment 302 10_000) (strategyWith .shieldChange) v =
      .ok (.failure (some (.limitExceeded .size))) ∧
    proposalFor payment (strategyWith .shieldChange) v =
      .ok (.result
        (paymentProposal [output p2pkh 10_000 0] [note 30_000 0] (.shielded .ironwood .one)
        (zat 19_000))) := by
  decide +kernel

/-- The same requests with a change memo. The policy is `shieldChange`, so the change strategy lists
Ironwood change alone, and each request has the same outcome. -/
example :
    let v := viewWith .ironwood [note 30_000 0] [output p2pkh 10_000 0]
    proposalFor (withSizes (payment.withMemo true) 302 10_000) (strategyWith .shieldChange) v =
      .ok (.failure (some (.limitExceeded .size))) ∧
    proposalFor (payment.withMemo true) (strategyWith .shieldChange) v =
      .ok (.result
        (paymentProposal [output p2pkh 10_000 0] [note 30_000 0] (.shielded .ironwood .one)
        (zat 19_000))) := by
  decide +kernel

/-- The fixed context `payment` for an account that can receive shielded change in Orchard alone.
The closure states are those from NU8, with Orchard in the first stage of closure. -/
def orchardChangePayment : SearchContext :=
  { payment with canReceiveChange := PoolSet.single .orchard }

/-- The view with an Orchard note of 5,000 and an unlocked P2PKH output of 50,000. -/
def orchardChangeView : WalletView :=
  viewWith .orchard [note 5_000 0] [output p2pkh 50_000 0]

/-- The surplus has no destination, before a closed value pool. The output of 50,000 alone leaves
the surplus 29,000 without a change output. No value pool can take its change, because Orchard is no
source value pool, so the change strategy lists no other change mode. That record stays through the
attempt with the Orchard note. There the Orchard change would be 34,000, more than the Orchard
inputs, so rule V2 fails. The report is about the record. Its value `false` is about the list for
the output alone. The list for the output with the note has Orchard change. -/
example :
    proposalFor orchardChangePayment (strategyWith .shieldChange) orchardChangeView =
      .ok (.failure (some (.surplusHasNoDestination (zat 29_000) false))) := by
  decide +kernel

/-- Closed value pool: the same request with a change memo. The output of 50,000 alone has no listed
change mode, so the wallet makes no attempt with it alone, and has no record. -/
example :
    proposalFor (orchardChangePayment.withMemo true) (strategyWith .shieldChange)
        orchardChangeView =
      .ok (.failure (some (.closedValuePool .orchard))) := by
  decide +kernel

/-- Insufficient funds. The output of 10,000 and the note of 5,000 are worth 15,000. The report has
the values of the call with the note, whose excess of the required amount over the sum is the least.
-/
example :
    proposalFor payment toP2pkh (viewWith .ironwood [note 5_000 0] [output p2pkh 10_000 0]) =
      .ok (.failure (some (.insufficientFunds (zat 15_000) (some (zat 21_000))))) := by
  decide +kernel

/-! ## Change in a value pool in the first stage of closure -/

/-- The lists of the attempts of a request of `orchardChangePayment` with the policy
`transparentChangeAllowed`. The view has an Orchard note of 30,000 and an unlocked P2PKH output of
10,000. The attempts are the output alone, and the output with the note. The first has the P2PKH
change output, because Orchard is no source value pool. The second has Orchard change. -/
example :
    let s := strategyWith .transparentChangeAllowed
    let sc := orchardChangePayment.withStrategy s
    let lists := listsFor orchardChangePayment s
      (viewWith .orchard [note 30_000 0] [output p2pkh 10_000 0])
    (sc.attempts lists).map
        (fun a => (a.outputs, a.sources .orchard, sc.listedModes a.kind a.sourceSummary)) =
      [([output p2pkh 10_000 0], false, [noChangeThenP2pkh, p2pkhMode]),
        ([output p2pkh 10_000 0], true,
          [.noChangeOutput (some (.shielded .orchard)), orchardOne])] := by
  decide +kernel

/-- The proposal for the same view, with each policy. The output alone is short, and the output with
the note pays, with change of 19,000. The change is P2PKH change with the policy
`requireTransparentChange`, and Orchard change with the two other policies. -/
example (policy : TransparentChangePolicy) :
    let P := paymentProposal [output p2pkh 10_000 0] []
      (if policy = .requireTransparentChange then p2pkhMode else orchardOne) (zat 19_000)
    proposalFor orchardChangePayment (strategyWith policy)
        (viewWith .orchard [note 30_000 0] [output p2pkh 10_000 0]) =
      .ok (.result { P with
        attempt := { P.attempt with sources := PoolSet.single .orchard }
        notes := notesOf [] [note 30_000 0] [] }) := by
  cases policy <;> decide +kernel

/-- The request with the view `orchardChangeView`, with each policy. With the policy `shieldChange`,
the surplus 29,000 of the output of 50,000 alone has no destination, and the list for that attempt
has no change output (`false`). With the two other policies, the output alone pays, with P2PKH
change of 29,000. The wallet makes that attempt first, and the search ends with its result. -/
example (policy : TransparentChangePolicy) :
    proposalFor orchardChangePayment (strategyWith policy) orchardChangeView =
      if policy = .shieldChange then
        .ok (.failure (some (.surplusHasNoDestination (zat 29_000) false)))
      else .ok (.result (paymentProposal [output p2pkh 50_000 0] [] p2pkhMode (zat 29_000))) := by
  cases policy <;> decide +kernel

/-- A note alone that could pay with shielded change, with each policy. The view has an Orchard note
of 50,000 and a P2PKH output of 50,000. The wallet makes the attempt with the output alone first,
and no attempt with the note alone. With the policy `shieldChange`, the request fails: the surplus
29,000 has no destination, and the list for the output alone has no change output (`false`). With
the two other policies, the output pays, with P2PKH change of 29,000. Without a transparent source
class, the same view gives a proposal that spends the note alone. Its change of 29,000 is P2PKH
change with the policy `requireTransparentChange`, and Orchard change with the two other policies.
-/
example (policy : TransparentChangePolicy) :
    let s := strategyWith policy
    let v := viewWith .orchard [note 50_000 0] [output p2pkh 50_000 0]
    let onNote := paymentProposal [] []
      (if policy = .requireTransparentChange then p2pkhMode else orchardOne) (zat 29_000)
    proposalFor orchardChangePayment s v =
        (if policy = .shieldChange then
          .ok (.failure (some (.surplusHasNoDestination (zat 29_000) false)))
        else .ok (.result (paymentProposal [output p2pkh 50_000 0] [] p2pkhMode (zat 29_000)))) ∧
      proposalFor { orchardChangePayment with transparentSources := classSources [] } s v =
        .ok (.result { onNote with
          attempt := { onNote.attempt with sources := PoolSet.single .orchard }
          notes := notesOf [] [note 50_000 0] [] }) := by
  cases policy <;> decide +kernel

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

/-! ## A last set with a change mode without a change output alone -/

/-- The change strategy with the policy `transparentChangeAllowed`, for an account whose only
receiver for a transparent change output is a P2PKH receiver. Let the account be able to receive
change in no value pool, let the caller give no change memo, and let the transaction spend no
coinbase output. The list starts with a change mode without a change output. The P2PKH change output
follows when the transaction spends no post-quantum output. When it spends one, there is no
transparent change output, and the list is the change mode without a change output alone. -/
def noPostQuantumChange : ChangeStrategy :=
  { strategyWith .transparentChangeAllowed with postQuantumChange? := none }

/-- The fixed context of a payment of 20,000 in Ironwood with the transparent source classes
`classes`, for an account that can receive shielded change in no value pool. -/
def noShieldedChange (classes : List TransparentClass) : SearchContext :=
  withoutShieldedReceiver (outputPayment (ironwoodPayoutOf 20_000) classes)

/-- The report has the inputs of the last set, although the account can receive no change for it.
Post-quantum outputs are the only transparent source, Sapling notes are the only other source, and
Sapling is in the second stage of closure (`saplingSecondStage`). These closure states are an input
of the model, and later than those from NU8. Orchard is in the first stage in both, and has no
bearing on the result. The view has a Sapling note of 5,000 and one post-quantum output of 6,000.
The rounds have the empty set, with the note, and then the output. The attempts are the note alone,
the output alone, and the output with the note. The all-notes calls are for the last two, in a
change mode without a change output. The report has the call with the greater sum, 11,000. The
required amount is the payment of 20,000 and the fee 1,000. -/
example :
    let sc :=
      { noShieldedChange [pqSingle] with
        closures := saplingSecondStage
        permitted := PoolSet.single .sapling }
    let v := viewWith .sapling [note 5_000 0] [output pqSingle 6_000 0]
    let lists := listsFor sc noPostQuantumChange v
    let listed := sc.withStrategy noPostQuantumChange
    (listed.rounds lists).map Round.outputs = [[], [output pqSingle 6_000 0]] ∧
      (listed.attempts lists).map Attempt.outputs =
        [[], [output pqSingle 6_000 0], [output pqSingle 6_000 0]] ∧
      (listed.reportAttempts lists).map (fun a => (a.outputs, a.sources .sapling)) =
        [([output pqSingle 6_000 0], false), ([output pqSingle 6_000 0], true)] ∧
      proposalFor sc noPostQuantumChange v =
        .ok (.failure (some (.insufficientFunds (zat 11_000) (some (zat 21_000))))) := by
  decide +kernel

/-- One more source class changes the reason. The view has an Ironwood note of 5,000, a P2PKH output
of 10,000 and a post-quantum output of 30,000. With P2PKH outputs as the only transparent source,
the inputs are worth 15,000, and the report is "insufficient funds". With post-quantum outputs as a
source too, the last set has both outputs, worth 40,000. The change strategy lists no change output
for it (`false` in the report), and the surplus 19,000 has no destination. With a receiver for
post-quantum change, both outputs alone pay, with post-quantum change of 19,000, and the note stays
unspent. -/
example :
    let v := viewWith .ironwood [note 5_000 0] [output p2pkh 10_000 0, output pqSingle 30_000 1]
    let both := noShieldedChange [p2pkh, pqSingle]
    proposalFor (noShieldedChange [p2pkh]) noPostQuantumChange v =
        .ok (.failure (some (.insufficientFunds (zat 15_000) (some (zat 21_000))))) ∧
      proposalFor both noPostQuantumChange v =
        .ok (.failure (some (.surplusHasNoDestination (zat 19_000) false))) ∧
      proposalFor both (strategyWith .transparentChangeAllowed) v =
        .ok (.result (paymentProposal [output p2pkh 10_000 0, output pqSingle 30_000 1] []
          (.transparent pqChange) (zat 19_000))) := by
  decide +kernel

/- The same outputs in two groups of lock classes. The post-quantum output of 30,000 is
admitted-locked, and the policy is `preferUnlocked`. The group with the unlocked class alone has the
last set with the P2PKH output, and the group with both lock classes has the last set with both
outputs. Each group has two attempts of the report: its last set alone, and with the note. The
record of the second group gives the report. For its set with the post-quantum output, the list has
no change output (`false`). -/
#guard
    let sc := { noShieldedChange [p2pkh, pqSingle] with policy := .preferUnlocked }
    let v := viewWith .ironwood [note 5_000 0] [output p2pkh 10_000 0] [output pqSingle 30_000 1]
    let lists := listsFor sc noPostQuantumChange v
    let both := [output p2pkh 10_000 0, output pqSingle 30_000 1]
    ((sc.withStrategy noPostQuantumChange).reportAttempts lists).map Attempt.outputs =
        [[output p2pkh 10_000 0], [output p2pkh 10_000 0], both, both] ∧
      proposalFor sc noPostQuantumChange v =
        .ok (.failure (some (.surplusHasNoDestination (zat 19_000) false)))

/-- The report says nothing of an earlier set. Under `reject`, the P2PKH output of 16,500 and the
note of 5,000 are worth 21,500. With them the wallet can pay 21,000, and the surplus 500 is below
the policy dust threshold 1,000, so the candidate sets a record. With P2PKH outputs as the only
transparent source, the report is "change would be dust". With post-quantum outputs as a source too,
the group has a later set, with the output of 30,000. The wallet discards the record. The change
strategy lists no change output for the later set, which leaves the surplus 25,500 alone. The report
is that this surplus has no destination, with a list without a change output (`false`). -/
example :
    let v := viewWith .ironwood [note 5_000 0] [output p2pkh 16_500 0, output pqSingle 30_000 1]
    let legacyAlone := (noShieldedChange [p2pkh]).withDustAction .reject
    let both := (noShieldedChange [p2pkh, pqSingle]).withDustAction .reject
    proposalFor legacyAlone noPostQuantumChange v =
        .ok (.failure (some (.changeWouldBeDust (zat 500) (some (zat 1_000))))) ∧
      proposalFor both noPostQuantumChange v =
        .ok (.failure (some (.surplusHasNoDestination (zat 25_500) false))) := by
  decide +kernel

/-! ## No all-notes call -/

/-- A set without a listed change mode, for a request with a change memo. The account can receive
shielded change in Orchard alone, and the view has a P2PKH output of 50,000 and no note. For the
output alone, no value pool can take the change, so the change strategy lists no change mode. The
wallet makes no attempt and no all-notes call. The report has the sum 0, although the output is
worth more than the payment and the fee. Without the change memo, the surplus 29,000 has no
destination, and the list has no change output (`false`). -/
example :
    let sc := orchardChangePayment.withMemo true
    let s := strategyWith .shieldChange
    let v := viewWith .orchard [] [output p2pkh 50_000 0]
    let lists := listsFor sc s v
    ((sc.withStrategy s).rounds lists).map Round.outputs = [[output p2pkh 50_000 0]] ∧
      (sc.withStrategy s).attempts lists = [] ∧
      (sc.withStrategy s).reportAttempts lists = [] ∧
      proposalFor sc s v =
        .ok (.failure (some (.insufficientFunds (zat 0) (some (zat 21_000))))) ∧
      proposalFor orchardChangePayment s v =
        .ok (.failure (some (.surplusHasNoDestination (zat 29_000) false))) := by
  decide +kernel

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
