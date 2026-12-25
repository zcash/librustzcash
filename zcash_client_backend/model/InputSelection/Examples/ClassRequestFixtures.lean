import InputSelection.ClassRequest
import InputSelection.Examples.AllFundsFixtures
import InputSelection.Examples.SettingsFixtures

/-!
# Values for the examples of requests by class

A request by class with the fee rule, the settings and what it takes from each class as arguments
(`classRequest`), the same with other limits (`withLimits`), for an account that cannot receive
change (`withoutChangeReceiver`) and with another closure state of the value pool of the change
(`withChangeClosure`); limits with other bundle limits (`bundleLimits`); settings of rule V1
(`rejectFive`); and lists of unlocked notes of each value pool with transparent outputs
(`classLists`), and with a remainder (`listsOf`, `cappedList`). The module also has these requests
with their lists: an exact amount that five old notes or one valuable note is worth (`worked`,
`workedLists`); every Sapling note beside what one transaction can spend of Ironwood (`bothModes`,
`bothModesLists`); a request for which the fee rule has no fee for one choice (`highMarginalFee`,
`highMarginalFeeLists`); and an exact amount of 30,000 with a fixed fee (`exactThirty`,
`exactThirtyLists`, `exactThirtyCapped`). The output of each request has 42 bytes, the size of a
post-quantum output, and the value pool of the change is Ironwood. The modules `ClassRequestCases`,
`ClassSelectionCases`, `ClassReasonCases`, `ClassAnswerCases`, `ClassFinalCases` and
`ClassQuoteCases` use these values. The root module `InputSelection` and the model modules import no
example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.ClassRequestFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (allPools defaultLimits unlockedLists notesOf note zat listWith)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase fromNU8Rule output)
open InputSelection.Examples.AllFundsFixtures (allFunds viewOf)
open InputSelection.Examples.SettingsFixtures (settingsWith)

/-- A request by class. The fixed context is `allFunds`: Sapling and Orchard are in the first stage
of closure, Ironwood is open, and the account can receive change there. The legacy outputs are the
P2PKH outputs, with and without a coinbase transaction as their origin. The argument `rule` is the
fee rule, and `settings` is the settings of rule V1. The arguments `s`, `o` and `i` are what the
request takes from Sapling, Orchard and Ironwood, and `legacy` is what it takes from the legacy
outputs. -/
def classRequest (rule : FeeRule) (settings : ChangeSettings) (s o i : ClassTake)
    (legacy : ClassTake := .nothing) : ClassRequest :=
  { context := { allFunds allPools [p2pkh, p2pkhCoinbase] rule with settings := settings }
    pools := fun
      | .sapling => s
      | .orchard => o
      | .ironwood => i
    legacy := legacy
    outputSize := 42
    hasOutputReceiver := true
    poolOfChange := .ironwood }

/-- The request `q` with the limits `limits`. -/
def withLimits (q : ClassRequest) (limits : Limits) : ClassRequest :=
  { q with context := { q.context with limits := limits } }

/-- The request `q` for an account that can receive change in no value pool. -/
def withoutChangeReceiver (q : ClassRequest) : ClassRequest :=
  { q with context := { q.context with canReceiveChange := fun _ => false } }

/-- The request `q` with the closure state `state` of Ironwood. -/
def withChangeClosure (q : ClassRequest) (state : Closure) : ClassRequest :=
  { q with context := { q.context with
    closures := fun
      | .ironwood => state
      | y => q.context.closures y } }

/-- The default limits with the bundle limits `s` of Sapling, `o` of Orchard and `i` of
Ironwood. -/
def bundleLimits (s o i : Nat) : Limits :=
  { defaultLimits with bundleLimit := fun
      | .sapling => s
      | .orchard => o
      | .ironwood => i }

/-- The settings `reject` with the policy dust threshold 5,000 and the cap 20,000. -/
def rejectFive : ChangeSettings := settingsWith .reject 5_000 20_000

/-- The lists of a request `q` with the unlocked notes `byAge`, oldest first, the unlocked notes
`byValue`, most valuable first, and the unlocked transparent outputs `outputs`. The two lists of
notes are written out, because `decide` does not reduce the function that sorts the notes of a view.
The list by value has every note of each value pool. The query by age excludes the dust notes, so
the list by age has the notes worth more than the floor alone. For value pools without a dust note,
the two lists have the same notes. The argument `h` is a proof that no two outputs have the same
outpoint, which `decide` supplies for a list that is written out. -/
def classLists (q : ClassRequest) (byAge byValue : Pool → List Note)
    (outputs : List SpendableOutput := [])
    (h : ((outputs ++ []).map SpendableOutput.outpoint).Nodup := by decide) : SearchLists :=
  let fromView := (viewOf outputs h).searchLists q.params
  { unlockedLists byAge byValue with
    outputs := fromView.outputs
    outputTotal? := fromView.outputTotal?
    outputCount := fromView.outputCount }

/-! ## Lists with a remainder -/

/-- The list of notes `notes` whose remainder has `count` notes worth `total` together. The argument
`h` is a proof that `total` is at most `MAX_MONEY`. -/
def cappedList (notes : List Note) (count total : Nat) (h : total ≤ MAX_MONEY := by decide) :
    NoteList :=
  { notes := notes, remainder := { count := count, totalValue := some (zat total h) } }

/-- The lists with the lists of notes `byAge` and `byValue` of each value pool, and no transparent
output. -/
def listsOf (byAge byValue : Pool → NoteList) : SearchLists :=
  { oldestFirst := fun x _ => byAge x, mostValuable := fun x _ => byValue x }

/-! ## Requests with their lists -/

/-- The ZIP 317 rule with the rates from NU8, the marginal fee 5,000 and two grace actions. -/
def marginalFive : FeeRule := .zip317 5_000 2 .standardFromNU8

/-- A request for 30,000 of Orchard, and for `ironwood` of Ironwood, under the fee rule
`marginalFive`. The dust action is `allowDustChange`, the policy dust threshold is 1,000, and the
cap is 20,000. -/
def worked (ironwood : ClassTake) : ClassRequest :=
  classRequest marginalFive (settingsWith .allowDustChange 1_000 20_000) .nothing (.exact 30_000)
    ironwood

/-- The lists of the request `worked t` for five Orchard notes of 6,000, a younger Orchard note of
30,000, and the Ironwood notes `ironwood`, which have the same order by age and by value. -/
def workedLists (t : ClassTake) (ironwood : List Note) : SearchLists :=
  let old := [note 6_000 0, note 6_000 1, note 6_000 2, note 6_000 3, note 6_000 4]
  classLists (worked t) (notesOf [] (old ++ [note 30_000 5]) ironwood)
    (notesOf [] (note 30_000 5 :: old) ironwood)

/-- A request for everything of Sapling and for what one transaction can spend of Ironwood, under
the standard ZIP 317 rule with the marginal fee 1,000. The Ironwood bundle has at most two
actions. -/
def bothModes : ClassRequest :=
  withLimits (classRequest fromNU8Rule rejectFive (.all .everything) .nothing (.all .maxSpendable))
    (bundleLimits 300 330 2)

/-- The lists of the request `bothModes` for a Sapling note of 9,000 and Ironwood notes of 8,000,
7,000 and 6,000. The cap of Ironwood is 2, and the note of 6,000 is in the remainder. -/
def bothModesLists : SearchLists :=
  let lists := fun
    | .sapling => listWith [note 9_000 0]
    | .orchard => listWith []
    | .ironwood => cappedList [note 8_000 0, note 7_000 1] 1 6_000
  listsOf lists lists

/-- A request for 1,090,000,000,000,000 of Orchard, and for what one transaction can spend of
Sapling, of Ironwood and of the legacy outputs. The marginal fee is 270,000,000,000,000, with two
grace actions. The byte budget is 100, and a legacy input has 151 bytes. No standard rule has this
marginal fee. -/
def highMarginalFee : ClassRequest :=
  withLimits (classRequest (.zip317 270_000_000_000_000 2 .standardFromNU8)
    (settingsWith .allowDustChange 1_000 20_000) (.all .maxSpendable)
    (.exact 1_090_000_000_000_000) (.all .maxSpendable) (.all .maxSpendable))
    { defaultLimits with transparentInputBudget := 100 }

/-- The lists of the request `highMarginalFee` for one Orchard note of the exact amount, and one
Sapling note, one Ironwood note and one P2PKH output of 271,000,000,000,000 each. -/
def highMarginalFeeLists : SearchLists :=
  let notes := notesOf [note 271_000_000_000_000 0] [note 1_090_000_000_000_000 0]
    [note 271_000_000_000_000 0]
  classLists highMarginalFee notes notes [output p2pkh 271_000_000_000_000 0]

/-- A request for 30,000 of Orchard with the settings `settings` and the fixed fee 1,000. -/
def exactThirty (settings : ChangeSettings) : ClassRequest :=
  classRequest (.fixed 1_000) settings .nothing (.exact 30_000) .nothing

/-- Lists with the Orchard list `orchard`, by age and by value, and no other input. -/
def exactThirtyCapped (orchard : NoteList) : SearchLists :=
  let lists := fun
    | .orchard => orchard
    | _ => listWith []
  listsOf lists lists

/-- Lists with the Orchard notes `orchard`, by age and by value, without a remainder and without
another input. -/
def exactThirtyLists (orchard : List Note) : SearchLists := exactThirtyCapped (listWith orchard)

end InputSelection.Examples.ClassRequestFixtures
