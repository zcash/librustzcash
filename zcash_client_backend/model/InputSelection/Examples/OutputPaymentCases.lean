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
* a set alone with the policy `transparentChangeAllowed`, for an account with a receiver for
  shielded change and for one without.

The change strategy of most examples is `toP2pkh`. The fee is the fixed fee 1,000, and each view
gives the lists of the search (`WalletView.searchLists`). These lists use `List.mergeSort`, which
does not reduce under plain `decide`, so the proofs are `decide +kernel`. For the example with both
lock classes, `#guard` runs the function.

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
    proposalFor (outputPayment (transparentPayoutOf 40_000) [p2pkh]) toP2pkh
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
    proposalFor (outputPayment (transparentPayoutOf 40_000) [p2pkh]) toP2pkh
        (twoOutputView 50_000) =
      .ok (.result (paymentProposal [output p2pkh 25_000 0, output p2pkh 10_000 1] [note 50_000 0]
        ironwoodOne (zat 44_000))) ∧
    proposalFor (outputPayment (transparentPayoutOf 40_000) []) toP2pkh (twoOutputView 50_000) =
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
the post-quantum change is 6,000. -/
example :
    let sc := outputPayment (transparentPayoutOf 20_000) [p2pkh, pqSingle]
    proposalFor sc toP2pkh (postQuantumView [note 3_000 0]) =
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
That transaction has no transparent output, although the policy of the change strategy is
`transparentChangeFromTransparentInputs`. -/
example :
    let classes := [p2pkh, p2pkhCoinbase]
    let toTransparent := outputPayment (transparentPayoutOf 20_000) classes
    let toIronwood := outputPayment (ironwoodPayoutOf 20_000) classes
    let P := paymentProposal [output p2pkhCoinbase 30_000 0] [] ironwoodOne (zat 9_000)
    toTransparent.isSourceClass p2pkhCoinbase = false ∧
      proposalFor toTransparent toP2pkh coinbaseView =
        .ok (.result (paymentProposal [] [note 25_000 0] ironwoodOne (zat 4_000))) ∧
      proposalFor toIronwood toP2pkh coinbaseView = .ok (.result P) ∧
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
P2PKH change of 29,000. The search within an attempt with both lock classes uses `List.merge`, which
does not reduce under `decide`, so `#guard` runs the function. -/
#guard
    let sc := { outputPayment (transparentPayoutOf 20_000) [p2pkh] with policy := .preferUnlocked }
    let spendLocked := paymentProposal [output p2pkh 50_000 0] [] p2pkhMode (zat 29_000)
    proposalFor sc toP2pkh (lockedOutputView [note 30_000 0]) =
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
    proposalFor oneInputPayment toP2pkh noteAndTwoOutputs =
      .ok (.failure (some (.limitExceeded .size))) ∧
    proposalFor oneInputPayment toP2pkh noteAndOneOutput =
      .ok (.result (paymentProposal [output p2pkh 20_000 0] [note 25_000 0] ironwoodOne
        (zat 4_000))) := by
  decide +kernel

/-- The same requests with a change memo. The change strategy lists Ironwood change alone, and each
request has the same outcome. -/
example :
    proposalFor (oneInputPayment.withMemo true) toP2pkh noteAndTwoOutputs =
      .ok (.failure (some (.limitExceeded .size))) ∧
    proposalFor (oneInputPayment.withMemo true) toP2pkh noteAndOneOutput =
      .ok (.result (paymentProposal [output p2pkh 20_000 0] [note 25_000 0] ironwoodOne
        (zat 4_000))) := by
  decide +kernel

/-! ## The policy `transparentChangeAllowed` -/

/-- A payment of 20,000 with the fee 1,000 from a P2PKH output of 25,000, with the policy
`transparentChangeAllowed`. An account that can receive change in no value pool has P2PKH change of
4,000 for a payment in Ironwood. An account that can receive change in Ironwood has Ironwood change
of 4,000, also when the payment is transparent. -/
example :
    let s := strategyWith .transparentChangeAllowed
    let v := viewWith .ironwood [] [output p2pkh 25_000 0]
    proposalFor (withoutShieldedReceiver (outputPayment (ironwoodPayoutOf 20_000) [p2pkh])) s v =
        .ok (.result (paymentProposal [output p2pkh 25_000 0] [] p2pkhMode (zat 4_000))) ∧
      proposalFor (outputPayment (transparentPayoutOf 20_000) [p2pkh]) s v =
        .ok (.result (paymentProposal [output p2pkh 25_000 0] [] ironwoodOne (zat 4_000))) := by
  decide +kernel

end InputSelection.Examples.OutputPaymentCases
