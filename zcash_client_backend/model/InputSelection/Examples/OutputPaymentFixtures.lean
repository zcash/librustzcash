import InputSelection.StrategyRequest
import InputSelection.Examples.ChangeStrategyFixtures
import InputSelection.Examples.SweepFixtures

/-!
# Values for the examples of payments with transparent inputs

Payouts with one payment (`ironwoodPayoutOf`, `transparentPayoutOf`), a view with the notes of one
value pool and transparent outputs (`viewWith`), a layout context whose size estimate counts the
transparent outputs (`outputBytesLayout`), the fixed context of a payment with transparent sources
(`outputPayment`), one such context with the notes of a candidate (`outputPaymentSearch`,
`ironwoodThirty`), change strategies (`toP2pkh`, `withoutTransparentChange`, `withP2pkhChangeAlone`,
`withoutReceivers`), the value of a request for a view (`proposalFor`), and the proposals of the
examples (`paymentProposal`). The modules `OutputPaymentCases`, `OutputReportCases`,
`ExactPaymentFixtures`, `ExactPaymentCases`, `RecordLimitCases`, `SuccessorTableCases`,
`CoveringCountCases`, `FurtherOutputCases`, `ClassInputCases`, `FreeOutputFixtures`,
`FreeOutputCases`, `FreeOutputRequestCases`, `FreeOutputFeeCases`, `FreeOutputListCases`,
`FreeOutputChoiceCases`, `FreeOutputAddressCases`, `SweepOutputCases`, `AllFundsFixtures`,
`AllFundsFailureFixtures`, `AllFundsPathCases`, `AllFundsFreeInputCases`, `AllFundsFinalCases`,
`ClassRequestCases`, `ClassSelectionCases`, `ClassAnswerCases` and `StrategyReportCases` use these
values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OutputPaymentFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (requestSearch unlockedAlone partialEstimate note notesOf zat fromNU8)
open InputSelection.Examples.TransparentFixtures (p2pkh v7Layout classSources)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.SweepFixtures (noSplits)

/-! ## Payouts and views -/

/-- Payouts: one payment of `n` in Ironwood, and nothing outside the value pools. -/
def ironwoodPayoutOf (n : Nat) : Payouts :=
  { payments := fun
      | .ironwood => [n]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- Payouts: one transparent payment of `n` with an output of 34 bytes, and no payment in a value
pool. -/
def transparentPayoutOf (n : Nat) : Payouts :=
  { payments := fun _ => []
    transparentPayments := [{ value := n, size := p2pkhOutputSize }]
    ephemeralOutput := none
    zip233Amount := 0 }

/-- The view with the unlocked notes `notes` in the value pool `x`, the unlocked transparent outputs
`unlocked` and the admitted-locked transparent outputs `locked`. The arguments `hnotes` and
`houtputs` are the proofs that no two notes have the same position and that no two outputs have the
same outpoint. For lists that are written out, `decide` supplies them. -/
def viewWith (x : Pool) (notes : List Note) (unlocked : List SpendableOutput)
    (locked : List SpendableOutput := [])
    (hnotes : Note.DistinctPositions (notes ++ []) := by decide)
    (houtputs : ((unlocked ++ locked).map SpendableOutput.outpoint).Nodup := by decide) :
    WalletView where
  notes := fun y =>
    if y = x then
      { notes := fun
          | .unlocked => notes
          | .admittedLocked => []
        distinctPositions := hnotes }
    else { notes := fun _ => [], distinctPositions := by decide }
  outputs
    | .unlocked => unlocked
    | .admittedLocked => locked
  outpoints_nodup := houtputs

/-! ## The fixed context of a payment -/

/-- The layout context `v7Layout` with a size estimate that counts the bytes of the transparent
outputs too: `partialEstimate`, plus the output bytes of the transparent part. A P2PKH input has 151
bytes, and a P2PKH output has 34. -/
def outputBytesLayout : LayoutContext :=
  { v7Layout with sizeEstimate := fun L => partialEstimate L + L.transparent.outputBytes }

/-- The fixed context `requestSearch` with the payouts `payouts`, the transparent source classes
`classes` and notes of every value pool as sources. The spend policy admits no locked input. The
fee is the fixed fee 1,000, so every floor is 0. The dust action is `allowDustChange`, the policy
dust threshold is 1,000, and the cap `maxSurplusToFee` is 20,000. The account can receive shielded
change in Ironwood alone. The layout context is `outputBytesLayout`, with input sizes of transaction
version 7. The closure states are an input of the model. Here they are those from NU8 (`fromNU8`):
Sapling and Orchard are in the first stage of closure, and Ironwood is open. -/
def outputPayment (payouts : Payouts) (classes : List TransparentClass) : SearchContext :=
  { requestSearch with
    closures := fromNU8
    payouts := payouts
    settings :=
      { dustPolicy := { action := .allowDustChange, dustThreshold := 1_000 }
        maxSurplusToFee := 20_000
        splitDivision := .equalParts
        hasMemo := false }
    canReceiveChange := PoolSet.single .ironwood
    transparentSources := classSources classes
    policy := .exclude
    layout := outputBytesLayout
    feeRule := .fixed 1_000 }

/-- The fixed context `outputPayment` of a payment of 20,000 in Ironwood with P2PKH outputs as a
source. Its own lists have one Ironwood change output alone, for every attempt. The lists of
`outputPaymentSearch.withStrategy toShielded`, for a change strategy with the policy `shieldChange`,
have a change mode without a change output first and then the Ironwood change output. The fee is
fixed, so the floor of every input class is 0: no note and no output is worth more than 0 and at
most its floor, and the wallet adds no free input to a proposal for a request of this context. -/
def outputPaymentSearch : SearchContext := outputPayment (ironwoodPayoutOf 20_000) [p2pkh]

/-- One Ironwood note of 30,000, and no note in another value pool. -/
def ironwoodThirty : Pool → List Note := notesOf [] [] [note 30_000 0]

/-- The fixed context `sc` with the byte budget `budget` for the transparent inputs and the size
bound `sizeBound`. -/
def withSizes (sc : SearchContext) (budget sizeBound : Nat) : SearchContext :=
  { sc with
    limits := { sc.limits with sizeBound := sizeBound, transparentInputBudget := budget } }

/-- The fixed context `sc` for an account that can receive shielded change in no value pool. -/
def withoutShieldedReceiver (sc : SearchContext) : SearchContext :=
  { sc with canReceiveChange := fun _ => false }

/-! ## Change strategies -/

/-- The change strategy `strategyWith` with the policy `requireTransparentChange`. Without a change
memo, for a transaction without a coinbase output, the list has the change mode without a change
output first, and then the transparent change output. That output is a post-quantum one when the
transaction spends a post-quantum output, and a P2PKH one otherwise. No list has shielded change. -/
def toP2pkh : ChangeStrategy := strategyWith .requireTransparentChange

/-- The change strategy `strategyWith policy` for an account without a receiver for a transparent
change output. -/
def withoutTransparentChange (policy : TransparentChangePolicy) : ChangeStrategy :=
  { strategyWith policy with accountTransparentChange? := none, postQuantumChange? := none }

/-- The change strategy `strategyWith policy` for an account whose only receiver for a transparent
change output is a P2PKH receiver. -/
def withP2pkhChangeAlone (policy : TransparentChangePolicy) : ChangeStrategy :=
  { strategyWith policy with postQuantumChange? := none }

/-- The change strategy `toP2pkh` for an account without a receiver for a transparent change output.
-/
def withoutReceivers : ChangeStrategy := withoutTransparentChange .requireTransparentChange

/-! ## The value of a request -/

/-- The lists of the search of a request for the view `v`, with the change strategy `s`. -/
def listsFor (sc : SearchContext) (s : ChangeStrategy) (v : WalletView) : SearchLists :=
  v.searchLists (sc.withStrategy s).params

/-- The value of the function for the proposal of a request with the change strategy `s`, for the
lists of the view `v`, without lists with splits and without a sweep. The value is a proposal, a
failure with its reason, or an error. -/
def proposalFor (sc : SearchContext) (s : ChangeStrategy) (v : WalletView) :
    Except RequestError RequestOutcome :=
  sc.proposeRequestFor s (listsFor sc s v) noSplits none

/-- The proposal of the kind `general`, for the unlocked class alone, that spends the transparent
outputs `outputs` and the Ironwood notes `notes`, with the change mode `m`, one change output of
`change` and the fee 1,000. The source value pools are Ironwood when `notes` has a note, and none
otherwise. -/
def paymentProposal (outputs : List SpendableOutput) (notes : List Note) (m : ChangeMode)
    (change : Zatoshis) : Proposal :=
  { attempt :=
      { sources := fun x => decide (x = .ironwood ∧ notes ≠ [])
        locks := unlockedAlone
        kind := .general
        outputs := outputs }
    notes := notesOf [] [] notes
    changeMode := m
    balance := { changeValues := [change], feePaid := zat 1_000 } }

end InputSelection.Examples.OutputPaymentFixtures
