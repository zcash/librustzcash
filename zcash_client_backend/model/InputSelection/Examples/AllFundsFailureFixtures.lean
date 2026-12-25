import InputSelection.AllFundsLists
import InputSelection.EverythingReports
import InputSelection.Examples.AllFundsFixtures

/-!
# Values for the examples of all-funds requests without a proposal

Requests for which the wallet has no proposal on some lists: a shielding with room for one output
(`shieldRoomForOne`), a send-max with a bound that no input of its first class satisfies
(`secondClassOnly`), a coinbase shielding with a byte budget (`shieldCoinbaseWithin`), a send-max of
the outputs of two classes with four logical actions for the payments (`fourPayments`), with its
lists (`feeErrorLists`), and a send-max of notes with the cap 0 of Sapling (`saplingCapZero`), with
a view of one Sapling note (`oneSaplingNote`) and its lists (`oneSaplingNoteLists`). The module also
has reports of storage (`noReports`, `lockedReport`). The modules `AllFundsFailureCases`,
`EverythingCases`, `AllFundsPathCases`, `AllFundsFinalCases`, `ClassSelectionCases`,
`ClassReasonCases`, `ClassAnswerCases`, `ClassFinalCases` and `ClassQuoteCases` use these values.
The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.AllFundsFailureFixtures

open InputSelection
open InputSelection.Examples.Fixtures (allPools noPayouts defaultLimits listWith note zat)
open InputSelection.Examples.TransparentFixtures (slot0 p2pkh otherLegacy output)
open InputSelection.Examples.OutputPaymentFixtures (outputBytesLayout withSizes viewWith)
open InputSelection.Examples.AllFundsFixtures

/-- A shielding of P2PKH outputs into Ironwood with the threshold 100 of the caller, the fixed fee
1,000, the dust action `allowDustChange`, and a byte budget for one input. -/
def shieldRoomForOne : AllFundsRequest :=
  .shielding (withSizes (allFunds allPools [p2pkh] (.fixed 1_000)) 151 320_000) .ironwood 100

/-- The bound that spend counts without a P2PKH input satisfy. No path of a wallet has this
bound. -/
def noP2pkh : PathBound where
  holds := fun counts => decide (counts (.transparent p2pkh) = 0)
  mono := fun _ _ hle h => decide_eq_true
    (Nat.eq_zero_of_le_zero (Nat.le_trans (hle _) (Nat.le_of_eq (of_decide_eq_true h))))

/-- A send-max of the outputs of two legacy classes to a recipient in Ironwood, with the fixed fee
1,000, the byte budget 200 and the bound `noP2pkh`. An input has 151 bytes in the first class, that
of P2PKH outputs, and 250 bytes in the second. -/
def secondClassOnly : AllFundsRequest :=
  { AllFundsRequest.sendMaxToPool
      { withSizes (allFunds (fun _ => false) [p2pkh, otherLegacy] (.fixed 1_000)) 200 320_000 with
        layout := { outputBytesLayout with
          inputSize := fun
            | .legacy, s => if s = slot0 then 151 else 250
            | .postQuantum, _ => 100 } } .ironwood with
    pathBound := noP2pkh }

/-- The coinbase shielding `shieldCoinbase limit` with the byte budget `budget`. -/
def shieldCoinbaseWithin (limit budget : Nat) : AllFundsRequest :=
  { shieldCoinbase limit with context := withSizes (shieldCoinbase limit).context budget 320_000 }

/-- A send-max of the outputs of two legacy classes to a recipient in Ironwood, with three other
payments of 1,000 in Ironwood, a marginal fee of 400,000,000,000,000 and the byte budget 300. An
input has 151 bytes in the first class, that of P2PKH outputs, and 200 bytes in the second. The
marginal fee and the size of 200 bytes are values of the example. No standard rule has this marginal
fee. -/
def fourPayments : AllFundsRequest :=
  .sendMaxToPool
    { withSizes (allFunds (fun _ => false) [p2pkh, otherLegacy]
        (.zip317 400_000_000_000_000 2 .standardFromNU8)) 300 320_000 with
      payouts := { noPayouts with payments := fun
        | .ironwood => [1_000, 1_000, 1_000]
        | _ => [] }
      layout := { outputBytesLayout with
        inputSize := fun
          | .legacy, s => if s = slot0 then 151 else 200
          | .postQuantum, _ => 100 } } .ironwood

/-- The lists of the request `fourPayments` for a P2PKH output of 500,000,000,000,000 and an output
of 900,000,000,000,000 of the other class. -/
def feeErrorLists : SearchLists :=
  (viewOf [output p2pkh 500_000_000_000_000 0,
    output otherLegacy 900_000_000_000_000 1]).searchLists fourPayments.params

/-- The request `sendMaxNotes` with no room for a Sapling spend: the bundle limit of Sapling is 0,
and so is its cap. The recipient is in Ironwood. -/
def saplingCapZero : AllFundsRequest :=
  { sendMaxNotes with context := { sendMaxNotes.context with
    limits := { defaultLimits with bundleLimit := fun
      | .sapling => 0
      | y => defaultLimits.bundleLimit y } } }

/-- A view with one Sapling note of 30,000, and no other input. -/
def oneSaplingNote : WalletView := viewWith .sapling [note 30_000 0] []

/-- The lists of the view `oneSaplingNote` for the request `saplingCapZero`, written out. The lists
of Sapling are empty, because the cap is 0, and their remainder has the one note. The other value
pools have empty lists. -/
def oneSaplingNoteLists : SearchLists :=
  let lists := fun (x : Pool) (_ : AttemptLocks) => match x with
    | .sapling => { notes := [], remainder := { count := 1, totalValue := some (zat 30_000) } }
    | _ => listWith []
  { oldestFirst := lists, mostValuable := lists }

/-- The reports of storage without a reported input. -/
def noReports : EverythingReports :=
  { unqualified := fun _ => .ofValues []
    ephemeral := fun _ => .ofValues []
    excluded := fun _ => .ofValues 0 [] }

/-- The reports of storage with P2PKH outputs of the values `values` that qualify in no lock class
of the policy, and no other reported input. -/
def lockedReport (values : List Nat) : EverythingReports :=
  { noReports with
    unqualified := fun k => .ofValues (if k = .transparent p2pkh then values else []) }

end InputSelection.Examples.AllFundsFailureFixtures
