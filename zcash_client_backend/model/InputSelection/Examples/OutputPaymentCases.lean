import InputSelection.TransparentOutputs
import InputSelection.Examples.OutputPaymentFixtures

/-!
# Examples of payments with transparent inputs

Requests whose sources are transparent outputs and Ironwood notes, each with a view and the proposal
that the wallet returns:

* a legacy set alone pays, the first one or the second;
* the last legacy set pays with a note, and the proposal spends every output of that set, also when
  the note alone would pay;
* a set with post-quantum outputs pays;
* a set alone pays, with a change memo and without one;
* a coinbase output, for a request with a transparent payment and for one without;
* two groups of lock classes, with a locked output and an unlocked note that can each pay;
* a request without a result, although one output and the note would pay, without a change memo and
  with one;
* a payment from a transparent output and one from a note, with each policy for transparent change;
  and the policy `requireTransparentChange` with a change memo and with a coinbase output, which can
  make a request fail that other inputs would pay.

Before the examples for each policy, a request with Ironwood change has a change strategy with the
policy `shieldChange`, and a request with P2PKH change or post-quantum change has `toP2pkh`, with
the policy `requireTransparentChange`. The later examples name each policy or have `toP2pkh`. The
fee is the fixed fee 1,000, and each view gives the lists of the search (`WalletView.searchLists`).
These lists use `List.mergeSort`, which does not reduce under plain `decide`, so the proofs are
`decide +kernel`. For the example with both lock classes, `#guard` runs the function.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OutputPaymentCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne unlockedFirst)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase pqSingle p2pkhMode pqChange output)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures

/-! ## Legacy sets -/

/-- The view with an Ironwood note of `value`, and unlocked P2PKH outputs of 25,000 and 10,000. -/
def twoOutputView (value : Nat) : WalletView :=
  viewWith .ironwood [note value 0] [output p2pkh 25_000 0, output p2pkh 10_000 1]
    (hnotes := List.pairwise_singleton _ _)

/-- A legacy set alone pays, for transparent payments of 20,000 and 30,000 with the fee 1,000. For
20,000, the first set pays: the output of 25,000 alone, with P2PKH change of 4,000. For 30,000, the
first set is short by 6,000, and the second pays: both outputs, worth 35,000, with P2PKH change of
4,000. The note of 30,000 stays unspent in both cases. -/
example :
    proposalFor (outputPayment (transparentPayoutOf 20_000) [p2pkh]) toP2pkh
        (twoOutputView 30_000) =
      .ok (.result (paymentProposal [output p2pkh 25_000 0] [] p2pkhMode (zat 4_000))) ∧
    proposalFor (outputPayment (transparentPayoutOf 30_000) [p2pkh]) toP2pkh
        (twoOutputView 30_000) =
      .ok (.result (paymentProposal [output p2pkh 25_000 0, output p2pkh 10_000 1] [] p2pkhMode
        (zat 4_000))) := by
  decide +kernel

/-- The last legacy set needs a note, for a transparent payment of 40,000 with the fee 1,000. The
two outputs are worth 35,000, so no set alone pays. With the note of 10,000, the inputs are worth
45,000, and the Ironwood change is 4,000. -/
example :
    proposalFor (outputPayment (transparentPayoutOf 40_000) [p2pkh]) (strategyWith .shieldChange)
        (twoOutputView 10_000) =
      .ok (.result (paymentProposal [output p2pkh 25_000 0, output p2pkh 10_000 1] [note 10_000 0]
        ironwoodOne (zat 4_000))) := by
  decide +kernel

/-- When no legacy set alone pays, the proposal spends every legacy output that the wallet accepted,
also when notes alone would pay. For a transparent payment of 40,000 with the fee 1,000, the note of
50,000 is enough. With P2PKH outputs as a source, the proposal spends the note and both outputs, and
the Ironwood change is 44,000. Without a transparent source, it spends the note alone, and the
change is 9,000. -/
example :
    proposalFor (outputPayment (transparentPayoutOf 40_000) [p2pkh]) (strategyWith .shieldChange)
        (twoOutputView 50_000) =
      .ok (.result (paymentProposal [output p2pkh 25_000 0, output p2pkh 10_000 1] [note 50_000 0]
        ironwoodOne (zat 44_000))) ∧
    proposalFor (outputPayment (transparentPayoutOf 40_000) []) (strategyWith .shieldChange)
        (twoOutputView 50_000) =
      .ok (.result (paymentProposal [] [note 50_000 0] ironwoodOne (zat 9_000))) := by
  decide +kernel

/-! ## Post-quantum outputs -/

/-- The view with the Ironwood notes `notes`, an unlocked P2PKH output of 10,000, and unlocked
post-quantum outputs of 9,000 and 8,000. -/
def postQuantumView (notes : List Note)
    (hnotes : Note.DistinctPositions (notes ++ []) := by decide) : WalletView :=
  viewWith .ironwood notes [output p2pkh 10_000 0, output pqSingle 9_000 1, output pqSingle 8_000 2]
    (hnotes := hnotes)

/-- A payment that needs a post-quantum output: a transparent payment of 20,000 with the fee 1,000.
With a note of 3,000, one post-quantum output is the first number with a result. The P2PKH output,
the output of 9,000 and the note are worth 22,000, and the Ironwood change is 1,000. Without one of
the two post-quantum outputs and without a note, the inputs are worth at most 19,000. So without a
note, two post-quantum outputs are the first number with a result. The inputs are worth 27,000, and
the change is 6,000. The first request has the policy `shieldChange`, so its change goes to
Ironwood. The second has the policy `requireTransparentChange`, so its change is post-quantum
change. -/
example :
    let sc := outputPayment (transparentPayoutOf 20_000) [p2pkh, pqSingle]
    proposalFor sc (strategyWith .shieldChange) (postQuantumView [note 3_000 0]) =
      .ok (.result (paymentProposal [output p2pkh 10_000 0, output pqSingle 9_000 1] [note 3_000 0]
        ironwoodOne (zat 1_000))) ∧
    proposalFor sc toP2pkh (postQuantumView []) =
      .ok (.result (paymentProposal
        [output p2pkh 10_000 0, output pqSingle 9_000 1, output pqSingle 8_000 2] []
        (.transparent pqChange) (zat 6_000))) := by
  decide +kernel

/-! ## A change memo -/

/-- A set alone with a change memo has shielded change: one Ironwood change output, also when it is
worth 0. The change strategy lists no change mode without a change output. The output of 21,000 pays
the transparent payment of 20,000 and the fee 1,000. Without the memo, the same request has the
change mode without a change output, whose successor is Ironwood change. -/
example :
    let sc := outputPayment (transparentPayoutOf 20_000) [p2pkh]
    let v := viewWith .ironwood [] [output p2pkh 21_000 0]
    proposalFor (sc.withMemo true) (strategyWith .shieldChange) v =
      .ok (.result (paymentProposal [output p2pkh 21_000 0] [] ironwoodOne (zat 0))) ∧
    proposalFor sc (strategyWith .shieldChange) v =
      .ok (.result { paymentProposal [output p2pkh 21_000 0] []
          (.noChangeOutput (some (.shielded .ironwood))) (zat 0) with
        balance := { changeValues := [], feePaid := zat 1_000 } }) := by
  decide +kernel

/-! ## Coinbase outputs -/

/-- The view with an Ironwood note of 25,000 and an unlocked P2PKH coinbase output of 30,000. -/
def coinbaseView : WalletView :=
  viewWith .ironwood [note 25_000 0] [output p2pkhCoinbase 30_000 0]

/-- A P2PKH coinbase output of 30,000, for payments of 20,000 with the fee 1,000. The spend policy
permits both P2PKH classes. For a transparent payment, the coinbase class is no source class, and
the proposal spends the note alone, with Ironwood change of 4,000. For a payment in Ironwood, it is
a source class, and the proposal spends the coinbase output alone, with Ironwood change of 9,000.
That transaction has no transparent output. The policy of the change strategy is `shieldChange`. -/
example :
    let classes := [p2pkh, p2pkhCoinbase]
    let toTransparent := outputPayment (transparentPayoutOf 20_000) classes
    let toIronwood := outputPayment (ironwoodPayoutOf 20_000) classes
    let P := paymentProposal [output p2pkhCoinbase 30_000 0] [] ironwoodOne (zat 9_000)
    toTransparent.isSourceClass p2pkhCoinbase = false ∧
      proposalFor toTransparent (strategyWith .shieldChange) coinbaseView =
        .ok (.result (paymentProposal [] [note 25_000 0] ironwoodOne (zat 4_000))) ∧
      proposalFor toIronwood (strategyWith .shieldChange) coinbaseView = .ok (.result P) ∧
      toIronwood.proposalTransparentOutputs P = [] := by
  decide +kernel

/-! ## Two groups of lock classes -/

/-- The view with the unlocked Ironwood notes `notes`, an unlocked P2PKH output of 5,000, and an
admitted-locked P2PKH output of 50,000. The unlocked output and the unlocked notes are in both
groups of lock classes. -/
def lockedOutputView (notes : List Note)
    (hnotes : Note.DistinctPositions (notes ++ []) := by decide) : WalletView :=
  viewWith .ironwood notes [output p2pkh 5_000 1] [output p2pkh 50_000 0] (hnotes := hnotes)

/- The groups of lock classes come before the sets of outputs. The request has a transparent payment
of 20,000, the fee 1,000 and the policy `preferUnlocked`. The locked output of 50,000 alone would
pay, and so would the unlocked note of 30,000. The proposal comes from the group with the unlocked
class alone: it spends the note and the unlocked output of 5,000, with Ironwood change of 14,000.
Without the note, no unlocked input pays, and the proposal spends the locked output alone, with
P2PKH change of 29,000. The first request has the policy `shieldChange`, and the second the policy
`requireTransparentChange`, so the change also has another destination. The search within an attempt
with both lock classes uses `List.merge`, which does not reduce under `decide`, so `#guard` runs the
function. -/
#guard
    let sc := { outputPayment (transparentPayoutOf 20_000) [p2pkh] with policy := .preferUnlocked }
    let spendLocked := paymentProposal [output p2pkh 50_000 0] [] p2pkhMode (zat 29_000)
    proposalFor sc (strategyWith .shieldChange) (lockedOutputView [note 30_000 0]) =
      .ok (.result (paymentProposal [output p2pkh 5_000 1] [note 30_000 0] ironwoodOne
        (zat 14_000))) ∧
    proposalFor sc toP2pkh (lockedOutputView []) =
      .ok (.result { spendLocked with
        attempt := { spendLocked.attempt with locks := unlockedFirst } })

/-! ## One output with the note would pay -/

/-- The fixed context of a payment of 40,000 in Ironwood with P2PKH outputs as a source, the byte
budget 302 and the size bound 15,931. The budget holds two P2PKH inputs. The size estimate with
Ironwood change and one Ironwood note is 15,931 bytes with one P2PKH input, and 16,082 bytes with
two. -/
def oneInputPayment : SearchContext :=
  withSizes (outputPayment (ironwoodPayoutOf 40_000) [p2pkh]) 302 15_931

/-- The view with an Ironwood note of 25,000 and unlocked P2PKH outputs of 20,000 and 19,000. -/
def noteAndTwoOutputs : WalletView :=
  viewWith .ironwood [note 25_000 0] [output p2pkh 20_000 0, output p2pkh 19_000 1]

/-- The view with an Ironwood note of 25,000 and an unlocked P2PKH output of 20,000. -/
def noteAndOneOutput : WalletView :=
  viewWith .ironwood [note 25_000 0] [output p2pkh 20_000 0]

/-- The search has no result, although one output with the note would pay. The P2PKH outputs are
worth 20,000 and 19,000, and the note 25,000. No set alone pays: the two outputs are worth 39,000,
and the payment and the fee need 41,000. The wallet forms candidates with a note for the last legacy
set alone, and both outputs with the note break the size bound with Ironwood change. Without a
change output they are within the size bound, and leave the surplus 23,000, which the wallet does
not admit. The change output breaks a limit for them, so the wallet keeps no record of that surplus.
The inputs would pay for the change output, and the report is "limit exceeded" with the size bound.
Without the output of 19,000, the last legacy set is the output of 20,000. It pays with the note,
and the Ironwood change is 4,000. -/
example :
    proposalFor oneInputPayment (strategyWith .shieldChange) noteAndTwoOutputs =
      .ok (.failure (some (.limitExceeded .size))) ∧
    proposalFor oneInputPayment (strategyWith .shieldChange) noteAndOneOutput =
      .ok (.result (paymentProposal [output p2pkh 20_000 0] [note 25_000 0] ironwoodOne
        (zat 4_000))) := by
  decide +kernel

/-- The same requests with a change memo. The change strategy lists Ironwood change alone, and each
request has the same outcome. -/
example :
    proposalFor (oneInputPayment.withMemo true) (strategyWith .shieldChange) noteAndTwoOutputs =
      .ok (.failure (some (.limitExceeded .size))) ∧
    proposalFor (oneInputPayment.withMemo true) (strategyWith .shieldChange) noteAndOneOutput =
      .ok (.result (paymentProposal [output p2pkh 20_000 0] [note 25_000 0] ironwoodOne
        (zat 4_000))) := by
  decide +kernel

/-! ## The policy for transparent change -/

/-- A P2PKH output of 25,000 and a payment of 20,000 in Ironwood, for an account that can receive
change in no value pool and has a P2PKH receiver. With the policy `shieldChange`, the surplus 4,000
has no destination. With the two other policies, the transaction has P2PKH change of 4,000. -/
example (policy : TransparentChangePolicy) :
    proposalFor (withoutShieldedReceiver (outputPayment (ironwoodPayoutOf 20_000) [p2pkh]))
        (strategyWith policy) (viewWith .ironwood [] [output p2pkh 25_000 0]) =
      if policy = .shieldChange then .ok (.failure (some (.surplusHasNoDestination (zat 4_000))))
      else .ok (.result (paymentProposal [output p2pkh 25_000 0] [] p2pkhMode (zat 4_000))) := by
  cases policy <;> decide +kernel

/-- A P2PKH output of 25,000 and a transparent payment of 20,000, for an account that can receive
change in Ironwood. The change of 4,000 is P2PKH change with the policy `requireTransparentChange`,
and Ironwood change with the two other policies. -/
example (policy : TransparentChangePolicy) :
    proposalFor (outputPayment (transparentPayoutOf 20_000) [p2pkh]) (strategyWith policy)
        (viewWith .ironwood [] [output p2pkh 25_000 0]) =
      .ok (.result (paymentProposal [output p2pkh 25_000 0] []
        (if policy = .requireTransparentChange then p2pkhMode else ironwoodOne) (zat 4_000))) := by
  cases policy <;> decide +kernel

/-- An Ironwood note of 30,000 and a payment of 20,000 in Ironwood, for an account that can receive
change in Ironwood. The change of 9,000 is P2PKH change with the policy `requireTransparentChange`,
and Ironwood change with the two other policies. The attempt is the one in the value pool of the
payment. -/
example (policy : TransparentChangePolicy) :
    let onNote := paymentProposal [] [note 30_000 0]
      (if policy = .requireTransparentChange then p2pkhMode else ironwoodOne) (zat 9_000)
    proposalFor (outputPayment (ironwoodPayoutOf 20_000) []) (strategyWith policy)
        (viewWith .ironwood [note 30_000 0] []) =
      .ok (.result { onNote with attempt := { onNote.attempt with kind := .paymentPool } }) := by
  cases policy <;> decide +kernel

/-- The same payment with a change memo. With the policy `requireTransparentChange`, the request has
the error for a change memo, although the account can receive change in Ironwood. With the two other
policies, the Ironwood change of 9,000 carries the memo. -/
example (policy : TransparentChangePolicy) :
    let onNote := paymentProposal [] [note 30_000 0] ironwoodOne (zat 9_000)
    proposalFor ((outputPayment (ironwoodPayoutOf 20_000) []).withMemo true) (strategyWith policy)
        (viewWith .ironwood [note 30_000 0] []) =
      if policy = .requireTransparentChange then .error .noChangeOutputForMemo
      else .ok (.result { onNote with
        attempt := { onNote.attempt with kind := .paymentPool } }) := by
  cases policy <;> decide +kernel

/-! ## A coinbase output with the policy `requireTransparentChange`

A transaction that spends a coinbase output has no transparent output. With the policy
`requireTransparentChange`, it has no shielded change either. So a set with a coinbase output pays
only when it pays exactly. The payments of these examples are worth 20,000 in Ironwood, and the fee
is 1,000. The spend policy of the last three examples permits both P2PKH classes. -/

/-- A P2PKH coinbase output alone. The output of 21,000 pays exactly, and the change mode has no
successor. The output of 30,000 leaves the surplus 9,000, which has no destination. -/
example :
    let sc := outputPayment (ironwoodPayoutOf 20_000) [p2pkhCoinbase]
    proposalFor sc toP2pkh (viewWith .ironwood [] [output p2pkhCoinbase 21_000 0]) =
        .ok (.result { paymentProposal [output p2pkhCoinbase 21_000 0] [] (.noChangeOutput none)
            (zat 0) with
          balance := { changeValues := [], feePaid := zat 1_000 } }) ∧
      proposalFor sc toP2pkh (viewWith .ironwood [] [output p2pkhCoinbase 30_000 0]) =
        .ok (.failure (some (.surplusHasNoDestination (zat 9_000)))) := by
  decide +kernel

/-- A coinbase output of 30,000 and an Ironwood note of 25,000. The request fails: the wallet makes
the attempt with the coinbase output alone first, and no attempt with the note alone. The report is
about the coinbase output alone, whose surplus 9,000 has no destination. The note alone would pay,
with P2PKH change of 4,000. It does so for the view without the coinbase output. -/
example :
    let sc := outputPayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase]
    let onNote := paymentProposal [] [note 25_000 0] p2pkhMode (zat 4_000)
    proposalFor sc toP2pkh coinbaseView =
        .ok (.failure (some (.surplusHasNoDestination (zat 9_000)))) ∧
      proposalFor sc toP2pkh (viewWith .ironwood [note 25_000 0] []) =
        .ok (.result { onNote with attempt := { onNote.attempt with kind := .paymentPool } }) := by
  decide +kernel

/-- A coinbase output of 50,000 and a P2PKH output of 40,000 that is no coinbase output. The request
fails: the first set has the coinbase output, and so has the last. The report is about the last set,
whose surplus 69,000 has no destination. The P2PKH output of 40,000 alone would pay, with P2PKH
change of 19,000. It does so for the view without the coinbase output. -/
example :
    let sc := outputPayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase]
    proposalFor sc toP2pkh
        (viewWith .ironwood [] [output p2pkhCoinbase 50_000 0, output p2pkh 40_000 1]) =
        .ok (.failure (some (.surplusHasNoDestination (zat 69_000)))) ∧
      proposalFor sc toP2pkh (viewWith .ironwood [] [output p2pkh 40_000 1]) =
        .ok (.result (paymentProposal [output p2pkh 40_000 1] [] p2pkhMode (zat 19_000))) := by
  decide +kernel

/-- A coinbase output of 5,000, a P2PKH output of 10,000 that is no coinbase output, and an Ironwood
note of 30,000. The request fails: both outputs alone are short, and the wallet forms candidates
with the note for the last set alone, which has the coinbase output. The surplus 24,000 of the note
and both outputs has no destination. The note with the P2PKH output would pay, with P2PKH change of
19,000. It does so for the view without the coinbase output. -/
example :
    let sc := outputPayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase]
    proposalFor sc toP2pkh (viewWith .ironwood [note 30_000 0]
          [output p2pkhCoinbase 5_000 0, output p2pkh 10_000 1]) =
        .ok (.failure (some (.surplusHasNoDestination (zat 24_000)))) ∧
      proposalFor sc toP2pkh (viewWith .ironwood [note 30_000 0] [output p2pkh 10_000 1]) =
        .ok (.result (paymentProposal [output p2pkh 10_000 1] [note 30_000 0] p2pkhMode
          (zat 19_000))) := by
  decide +kernel

end InputSelection.Examples.OutputPaymentCases
