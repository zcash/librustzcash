import InputSelection.AllFundsPaths
import InputSelection.Examples.OutputPaymentFixtures

/-!
# Values for the examples of all-funds requests

The fixed context of the all-funds requests of the examples (`allFunds`), a fee rule with ten grace
actions (`graceTen`), and requests: a send-max to Ironwood beside other payouts (`sendMaxBeside`), a
send-max of notes to Ironwood (`sendMaxNotes`), a shielding of P2PKH outputs with the dust action,
the fee rule and the threshold as arguments (`shieldAbove`), and one with a fixed fee
(`shieldP2pkh`), a coinbase shielding of the outputs of two classes (`shieldCoinbase`), a send-max
of the outputs of two classes with a byte budget (`sendMaxOutputs`) and the counts of such outputs
(`legacyCounts`), `sendMaxNotes` with a smaller bundle limit (`sendMaxThree`), and a send-max with a
ZIP 233 amount (`sendMaxZip233`). The function `allFundsProposal` builds a proposal for the
comparison with a result. The module also has a view with transparent outputs alone (`viewOf`), one
with two outputs of each of two classes (`fourOutputsView`), lists of written-out notes and of
outputs from a view (`notesAndOutputs`), written-out lists of notes (`notesByValue`,
`orchardAndIronwood`, `fiveNotes`, `threeOfFiveNotes`), the last two of a view with five notes
(`fiveNotesView`), and the properties of the size estimate of the fixed context
(`outputBytesLayout_validEstimate`, `outputBytesLayout_coversTransparentInputs`). The modules
`ResidualCases`, `AllFundsDeliveryCases`, `AllFundsSplitCases`, `AllFundsFreeInputCases`,
`AllFundsFinalCases`, `AllFundsCases`, `AllFundsViewCases`, `AllFundsFailureFixtures`,
`AllFundsFailureCases`, `EverythingCases`, `AllFundsPathCases`, `PostQuantumOutputCases`,
`AllFundsFirstGreatestCases`, `AllFundsWorkCases` and `EphemeralReceiverCases` use these values. The
root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module. -/

namespace InputSelection.Examples.AllFundsFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (allPools noPayouts defaultLimits zat note notesOf listWith unlockedLists unlockedAlone
    partialContext_validEstimate stylesFromNU6_3 partialEstimate)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase otherCoinbase otherLegacy fromNU8Rule transparentCounts output)
open InputSelection.Examples.OutputPaymentFixtures
  (outputPayment withSizes viewWith outputBytesLayout)

/-- The fixed context `outputPayment` without a payout, with the permitted value pools `pools`, the
permitted transparent input classes `classes` and the fee rule `rule`. The closure states are those
from NU8, and the account can receive change in Ironwood alone. The spend policy admits no locked
input. The dust action is `allowDustChange`, the policy dust threshold is 1,000, and the cap
`maxSurplusToFee` is 20,000. -/
def allFunds (pools : PoolSet) (classes : List TransparentClass) (rule : FeeRule) : SearchContext :=
  { outputPayment noPayouts classes with permitted := pools, feeRule := rule }

/-- The ZIP 317 rule with the rates from NU8, the marginal fee 1,000 and ten grace actions. The fee
is 10,000 for up to ten logical actions. No standard rule has ten grace actions. -/
def graceTen : FeeRule := .zip317 1_000 10 .standardFromNU8

/-- A send-max to a recipient in Ironwood with the other payouts `others`, the permitted value pools
`pools` and the permitted transparent input classes `classes`, under the standard ZIP 317 rule. -/
def sendMaxBeside (others : Payouts) (pools : PoolSet) (classes : List TransparentClass) :
    AllFundsRequest :=
  .sendMaxToPool { allFunds pools classes fromNU8Rule with payouts := others } .ironwood

/-- A send-max of the notes of every value pool to a recipient in Ironwood, under the standard ZIP
317 rule with the marginal fee 1,000 and 2 grace actions. -/
def sendMaxNotes : AllFundsRequest := .sendMaxToPool (allFunds allPools [] fromNU8Rule) .ironwood

/-- A shielding of P2PKH outputs into Ironwood with the threshold `threshold` of the caller, the fee
rule `rule` and the dust action `action`. The policy dust threshold is 1,000. -/
def shieldAbove (action : DustAction) (rule : FeeRule) (threshold : Nat) : AllFundsRequest :=
  .shielding ((allFunds allPools [p2pkh] rule).withDustAction action) .ironwood threshold

/-- A shielding of P2PKH outputs into Ironwood with the threshold 100 of the caller, the fixed fee
2,000 and the dust action `action`. -/
def shieldP2pkh (action : DustAction) : AllFundsRequest := shieldAbove action (.fixed 2_000) 100

/-- A coinbase shielding of the outputs of two classes with coinbase outputs into Ironwood, with the
threshold 100 of the caller, the count `limit` of the caller and the fixed fee 1,000. The fixed
context permits a class without coinbase outputs too, and the request does not. -/
def shieldCoinbase (limit : Nat) : AllFundsRequest :=
  .coinbaseShielding (allFunds allPools [p2pkh, p2pkhCoinbase, otherCoinbase] (.fixed 1_000))
    .ironwood 100 limit

/-- A send-max of P2PKH outputs and of the outputs of another legacy class to a P2PKH recipient,
with the fixed fee 1,000 and the byte budget `budget`. The inputs of the two classes have 151 and
179 bytes. -/
def sendMaxOutputs (budget : Nat) : AllFundsRequest :=
  .sendMaxToTransparent (withSizes (allFunds (fun _ => false) [p2pkh, otherLegacy] (.fixed 1_000))
    budget 320_000) p2pkhOutputSize

/-- The counts of `a` P2PKH outputs and `b` outputs of the other legacy class. -/
def legacyCounts (a b : Nat) : SpendCounts :=
  transparentCounts fun t => if t = p2pkh then a else if t = otherLegacy then b else 0

/-- A send-max of P2PKH outputs alone to a recipient in Ironwood, with a ZIP 233 amount of 500
and the fixed fee 1,000. -/
def sendMaxZip233 : AllFundsRequest :=
  .sendMaxToPool { allFunds (fun _ => false) [p2pkh] (.fixed 1_000) with
    payouts := { noPayouts with zip233Amount := 500 } } .ironwood

/-! ## Proposals -/

/-- A proposal for an all-funds request: the notes `notes`, the transparent inputs `outputs`, the
change mode `m`, the change values `change` and the fee `fee`. The value pools with a note are the
source value pools, and the policy admits no locked input. -/
def allFundsProposal (notes : Pool → List Note) (outputs : List SpendableOutput) (m : ChangeMode)
    (change : List Zatoshis) (fee : Zatoshis) : Proposal :=
  { attempt :=
      { sources := fun x => decide (notes x ≠ [])
        locks := unlockedAlone
        kind := .general
        outputs := outputs }
    notes := notes
    changeMode := m
    balance := { changeValues := change, feePaid := fee } }

/-! ## Views and lists -/

/-- The view with the unlocked transparent outputs `outputs` and no note. The argument `h` is a
proof that no two outputs have the same outpoint, which `decide` supplies for a list that is written
out. -/
def viewOf (outputs : List SpendableOutput)
    (h : ((outputs ++ []).map SpendableOutput.outpoint).Nodup := by decide) : WalletView :=
  viewWith .ironwood [] outputs [] (by decide) h

/-- The lists of the notes `notes` of each value pool, written out by value. The notes are unlocked,
and every list holds all notes of its value pool. The lists by age hold the notes in the same order:
the wallet takes only their number and their total value for an all-funds request. -/
def notesByValue (notes : Pool → List Note) : SearchLists := unlockedLists notes notes

/-- The lists for the parameters `params`, with the unlocked notes `notes` of each value pool,
written out by value, and the unlocked transparent outputs `outputs`, from their view. The lists by
value hold all notes. The lists by age hold the notes worth more than the floor alone, in the same
order: the wallet takes only their number and their total value for an all-funds request. `decide`
does not reduce the function that sorts the notes of a view. The argument `h` is a proof that no two
outputs have the same outpoint, which `decide` supplies for a list that is written out. -/
def notesAndOutputs (params : SearchParams) (notes : Pool → List Note)
    (outputs : List SpendableOutput)
    (h : ((outputs ++ []).map SpendableOutput.outpoint).Nodup := by decide) : SearchLists :=
  let fromView := (viewOf outputs h).searchLists params
  let eligible := fun x => (notes x).filter fun note => decide (params.floor < note.value)
  { unlockedLists eligible notes with
    outputs := fromView.outputs
    outputTotal? := fromView.outputTotal?
    outputCount := fromView.outputCount }

/-- A view with two outputs of 5,000 of the P2PKH class and two of 5,000 of the other legacy class,
and no other input. -/
def fourOutputsView : WalletView :=
  viewOf [output p2pkh 5_000 0, output p2pkh 5_000 1, output otherLegacy 5_000 2,
    output otherLegacy 5_000 3]

/-- One Orchard note of 1,001 and one Ironwood note of 30,000. -/
def orchardAndIronwood : SearchLists := notesByValue (notesOf [] [note 1_001 0] [note 30_000 0])

/-- A view with five Ironwood notes of 9,000, 8,000, 7,000, 5,000 and 4,000, and no other input. -/
def fiveNotesView : WalletView :=
  viewWith .ironwood [note 5_000 0, note 9_000 1, note 4_000 2, note 8_000 3, note 7_000 4] []

/-- The lists of the view `fiveNotesView` for a request with room for all five notes, written out.
`decide` does not reduce the function that sorts the notes of a view. -/
def fiveNotes : SearchLists :=
  unlockedLists
    (notesOf [] [] [note 5_000 0, note 9_000 1, note 4_000 2, note 8_000 3, note 7_000 4])
    (notesOf [] [] [note 9_000 1, note 8_000 3, note 7_000 4, note 5_000 0, note 4_000 2])

/-- The request `sendMaxNotes` with at most three actions in the Ironwood bundle. -/
def sendMaxThree : AllFundsRequest :=
  { sendMaxNotes with context := { sendMaxNotes.context with
    limits := { defaultLimits with bundleLimit := fun
      | .ironwood => 3
      | y => defaultLimits.bundleLimit y } } }

/-- The lists of the view `fiveNotesView` for the request `sendMaxThree`, written out. The cap of
Ironwood is 3. The list by value has the notes of 9,000, 8,000 and 7,000, and its remainder has two
notes worth 9,000 together. The list by age has the first three positions, and its remainder has two
notes worth 15,000. Sapling and Orchard have empty lists. -/
def threeOfFiveNotes : SearchLists :=
  { oldestFirst := fun
      | .ironwood, _ =>
        { notes := [note 5_000 0, note 9_000 1, note 4_000 2]
          remainder := { count := 2, totalValue := some (zat 15_000) } }
      | _, _ => listWith []
    mostValuable := fun
      | .ironwood, _ =>
        { notes := [note 9_000 1, note 8_000 3, note 7_000 4]
          remainder := { count := 2, totalValue := some (zat 9_000) } }
      | _, _ => listWith [] }

/-- The size estimate of `outputBytesLayout` does not fall as a layout grows, and covers the
spends. -/
theorem outputBytesLayout_validEstimate : outputBytesLayout.ValidEstimate where
  monotone := fun L L' h => by
    have hpartial := (partialContext_validEstimate stylesFromNU6_3).monotone L L' h
    have hout := h.transparent.outputBytes_le
    change partialEstimate L ≤ partialEstimate L' at hpartial
    change partialEstimate L + L.transparent.outputBytes ≤
      partialEstimate L' + L'.transparent.outputBytes
    omega
  coversSpends := fun closures spends outputs transparent x =>
    Nat.le_trans ((partialContext_validEstimate stylesFromNU6_3).coversSpends closures spends
      outputs transparent x) (Nat.le_add_right ..)
  spendSize_pos := (partialContext_validEstimate stylesFromNU6_3).spendSize_pos

/-- The size estimate of `outputBytesLayout` covers the transparent inputs. -/
theorem outputBytesLayout_coversTransparentInputs :
    outputBytesLayout.EstimateCoversTransparentInputs := by
  intro closures spends outputs transparent t
  have h := TransparentLayout.inputBytes_le_totalInputBytes transparent t
  change transparent.inputBytes t ≤ partialEstimate _ + transparent.outputBytes
  unfold partialEstimate
  change _ ≤ _ + _ + _ + transparent.totalInputBytes + _
  omega

end InputSelection.Examples.AllFundsFixtures
