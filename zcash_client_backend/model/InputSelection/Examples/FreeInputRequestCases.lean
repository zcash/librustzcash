import InputSelection.FreeInputValue
import InputSelection.Examples.Fixtures
import InputSelection.Examples.SplitFixtures

/-!
# Examples for the tests of a candidate with free inputs

The fixed contexts of this module change some values of the fixed context `requestSearch` of the
module `Fixtures`. Each fixed context has the guarantees (the theorems `..._guarantees`). `decide`
evaluates the function for a request, the procedure with free inputs and its parts on these values.

The examples of the module:

* under `reject`, one free input is not kept and two are (`rejectSearch` with a change memo);
* under `addDustToFee` with a change memo, an unswept proposal that adds its surplus to the fee:
  with one free input, the fee would be higher, and the wallet does not keep it; with two free
  inputs, the surplus is at least the policy dust threshold, so the transaction pays the mode fee
  and the fee saved goes to the change (`addDustMemoSearch`); the same on the lists of a view, with
  `SearchContext.FreeInputsSound.threshold_le_or_cap_lt_of_lt_feePaid` (`dustToFeeView`); and the
  same with a limit that the two free inputs break, so the wallet keeps neither
  (`limitDustMemoSearch`);
* the same with a cap below the policy dust threshold: with a free input of 1, the surplus is above
  the cap (`capMemoSearch`);
* two value pools, each with a dust note with which alone the surplus stays below the policy dust
  threshold: the wallet adds neither, and does not combine them (`twoPoolDustMemoSearch`); and the
  same fixed context where, with the dust note of one value pool alone, the surplus is at least the
  threshold, so that which dust notes the wallet spends depends on the order of the value pools;
* a free input whose input total would exceed `MAX_MONEY`, which the wallet does not keep, without
  an error;
* a full request whose unswept proposal has a split in Orchard, a value pool in the first stage of
  closure and the only source value pool (`closedSourcesSearch` of the module `SplitFixtures`): the
  wallet cannot add a dust note of Ironwood. The mode fee with that note is the mode fee of the
  unswept proposal, but the change strategy lists no change in Orchard beside an input of another
  value pool.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeInputRequestCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne orchardOne saplingOne zat note unlockedLists notesOf requestSearch payIronwood
    rejectSettings generalSapling paySearch defaultLimits)
open InputSelection.Examples.SplitFixtures
  (closedSourcesSearch orchardAttempt orchardSplitEleven)

/-! ## One free input fails and two pass under `reject` -/

/-- The fixed context `requestSearch` with the ZIP 317 rule with the marginal fee 1,000 and 10 grace
actions, and the dust action `reject` with the policy dust threshold 1,000. -/
def rejectSearch : SearchContext :=
  { requestSearch with
    feeRule := .zip317 1_000 10 .standardFromNU8
    settings :=
      { rejectSettings with dustPolicy := { action := .reject, dustThreshold := 1_000 } } }

/-- The fixed context `rejectSearch` has the guarantees, by `decide`. -/
theorem rejectSearch_guarantees : rejectSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of 50,000, and two unlocked Ironwood dust notes of 600 and 500. -/
def exactLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 50_000 0])
    (notesOf [] [] [note 50_000 0, note 600 1, note 500 2])

/-- The notes of the result: the Ironwood note of 50,000. -/
def exactNotes : Pool → List Note := notesOf [] [] [note 50_000 0]

/-- An exact payment with a change memo. The note of 50,000 pays the payment of 40,000 and the fee
10,000 of the grace actions, and the change output is worth 0. With one free input the surplus 600
is below the policy dust threshold 1,000, and rule V1 fails under `reject`. With two free inputs the
surplus 1,100 passes. The greatest number of further spends is 2, and the wallet goes through 2
first and keeps it, although 1 fails. -/
example :
    let sc := rejectSearch.withMemo true
    (sc.runRequest exactLists).map SearchRun.outcome =
        .ok (.result payIronwood exactNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 }) ∧
      sc.freeCount payIronwood ironwoodOne 10_000
        (Candidate.ofNotes exactNotes).counts (.notes .ironwood) 2 = 2 ∧
      sc.freeInputBalance? none payIronwood ironwoodOne (zat 10_000)
        (notesOf [] [] [note 50_000 0, note 600 1]) [] = none ∧
      sc.freeInputBalance? none payIronwood ironwoodOne (zat 10_000)
        (notesOf [] [] [note 50_000 0, note 600 1, note 500 2]) [] =
        some { changeValues := [zat 1_100], feePaid := zat 10_000 } ∧
      sc.addFreeInputs exactLists none payIronwood exactNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 } =
        { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 600 1, note 500 2],
          changeMode := ironwoodOne,
          balance := { changeValues := [zat 1_100], feePaid := zat 10_000 } } := by
  decide

/-! ## The fee of the unswept proposal under `addDustToFee` -/

/-- The fixed context `rejectSearch` with the dust action `addDustToFee` with the policy dust
threshold 1,000, and with a change memo. -/
def addDustMemoSearch : SearchContext :=
  { rejectSearch with
    settings := { rejectSettings with
      dustPolicy := { action := .addDustToFee, dustThreshold := 1_000 }
      hasMemo := true } }

/-- The fixed context `addDustMemoSearch` has the guarantees, by `decide`. -/
theorem addDustMemoSearch_guarantees : addDustMemoSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of 50,300, and two unlocked Ironwood dust notes of 600 and 500. -/
def dustToFeeLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 50_300 0])
    (notesOf [] [] [note 50_300 0, note 600 1, note 500 2])

/-- The notes of the result: the Ironwood note of 50,300. -/
def dustToFeeNotes : Pool → List Note := notesOf [] [] [note 50_300 0]

/-- The fee of the unswept proposal and the fee saved. The surplus 300 is above 0, below the policy
dust threshold 1,000 and at most the cap 100,000, so the change output, which carries the change
memo, is worth 0 and the transaction pays 10,300, more than the mode fee 10,000. The greatest number
of further spends is 2, and the wallet tries the count 2 first. With both free inputs, the surplus
1,400 is at least the policy dust threshold: it is a change output, and the transaction pays the
mode fee 10,000, at most 10,300, so the wallet keeps the candidate. The change 1,400 is the value
1,100 of the free inputs plus the fee saved, 300. With the first free input alone, the surplus 900
would go to the fee, and the transaction would pay 10,900, more than 10,300: the count 1 does not
pass. -/
example :
    (addDustMemoSearch.runRequest dustToFeeLists).map SearchRun.outcome =
        .ok (.result payIronwood dustToFeeNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_300 }) ∧
      addDustMemoSearch.layout.modeFeeUnder addDustMemoSearch.feeRule
          (addDustMemoSearch.attemptContext payIronwood) ironwoodOne
          (Candidate.ofNotes dustToFeeNotes).counts = 10_000 ∧
      addDustMemoSearch.freeCount payIronwood ironwoodOne 10_000
        (Candidate.ofNotes dustToFeeNotes).counts (.notes .ironwood) 2 = 2 ∧
      addDustMemoSearch.balanceCall payIronwood
          (Candidate.ofNotes (notesOf [] [] [note 50_300 0, note 600 1])) ironwoodOne =
        .ok { changeValues := [zat 0], feePaid := zat 10_900 } ∧
      addDustMemoSearch.freeInputBalance? none payIronwood ironwoodOne (zat 10_300)
        (notesOf [] [] [note 50_300 0, note 600 1]) [] = none ∧
      addDustMemoSearch.addFreeInputs dustToFeeLists none payIronwood dustToFeeNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_300 } =
        { attempt := payIronwood, notes := notesOf [] [] [note 50_300 0, note 600 1, note 500 2],
          changeMode := ironwoodOne,
          balance := { changeValues := [zat 1_400], feePaid := zat 10_000 } } := by
  decide

/-- One unlocked Ironwood note of 50,300, and one unlocked Ironwood dust note of 600. -/
def oneDustLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 50_300 0]) (notesOf [] [] [note 50_300 0, note 600 1])

/-- One dust note of 600 alone. The surplus 900 is still below the policy dust threshold, so the
transaction with the free input would pay 10,900, more than the fee 10,300 of the unswept proposal.
The wallet keeps no free input. -/
example :
    (addDustMemoSearch.runRequest oneDustLists).map SearchRun.outcome =
        .ok (.result payIronwood dustToFeeNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_300 }) ∧
      addDustMemoSearch.addFreeInputs oneDustLists none payIronwood dustToFeeNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_300 } =
        { attempt := payIronwood, notes := dustToFeeNotes, changeMode := ironwoodOne,
          balance := { changeValues := [zat 0], feePaid := zat 10_300 } } := by
  decide

/-- The view: unlocked Ironwood notes of 50,300, 600 and 500, and no note in Sapling and Orchard. -/
def dustToFeeView : WalletView where
  notes
    | .ironwood =>
      { notes := fun
          | .unlocked => [note 50_300 0, note 600 1, note 500 2]
          | .admittedLocked => []
        distinctPositions := by decide }
    | _ => { notes := fun _ => [], distinctPositions := by decide }

/-- The lists of the view agree with the view. -/
theorem dustToFeeView_agreesWith :
    (dustToFeeView.searchLists addDustMemoSearch.params).AgreesWith dustToFeeView
      addDustMemoSearch.params :=
  WalletView.searchLists_agreesWith _ _

/-! The values of the procedure on the lists of the view, by `#guard`, because `decide` cannot
reduce the sorting of the lists of a view: the result, the unswept proposal, and the proposal with
free inputs, which pays 10,000, less than the 10,300 of the unswept proposal. -/
#guard decide ((addDustMemoSearch.runRequest
    (dustToFeeView.searchLists addDustMemoSearch.params)).map SearchRun.outcome =
  .ok (.result payIronwood dustToFeeNotes ironwoodOne
    { changeValues := [zat 0], feePaid := zat 10_300 }))

#guard decide (addDustMemoSearch.unsweptProposal payIronwood dustToFeeNotes ironwoodOne
    { changeValues := [zat 0], feePaid := zat 10_300 } none =
  .passes ironwoodOne { changeValues := [zat 0], feePaid := zat 10_300 })

#guard decide (addDustMemoSearch.addFreeInputs
    (dustToFeeView.searchLists addDustMemoSearch.params) none payIronwood dustToFeeNotes ironwoodOne
    { changeValues := [zat 0], feePaid := zat 10_300 } =
  { attempt := payIronwood, notes := notesOf [] [] [note 50_300 0, note 600 1, note 500 2],
    changeMode := ironwoodOne,
    balance := { changeValues := [zat 1_400], feePaid := zat 10_000 } })

/-- The surplus when the fee falls, on the lists of the view, by
`SearchContext.FreeInputsSound.threshold_le_or_cap_lt_of_lt_feePaid` with the guarantees of
`addDustMemoSearch`. The mode fee stays the same (`SearchContext.KeepsModeAndFee.modeFee_eq`). For
every result of the function for a request on these lists and its unswept proposal, when the
proposal with free inputs pays less than the unswept proposal, the surplus of the unswept proposal
plus the total value of the free inputs is at least the policy dust threshold 1,000 or above the cap
100,000. The checks above show that the hypothesis holds for this view: the fee falls from 10,300 to
10,000, and the surplus is 1,400. -/
example (r : SearchRun) (a : Attempt) (notes : Pool → List Note) (m₀ m : ChangeMode)
    (b₀ b : TransactionBalance)
    (h : addDustMemoSearch.runRequest (dustToFeeView.searchLists addDustMemoSearch.params) = .ok r)
    (hr : r.outcome = .result a notes m₀ b₀)
    (hp : addDustMemoSearch.unsweptProposal a notes m₀ b₀ none = .passes m b)
    (hlt : (addDustMemoSearch.addFreeInputs (dustToFeeView.searchLists addDustMemoSearch.params)
      none a notes m b).balance.feePaid.val < b.feePaid.val) :
    1_000 ≤ (addDustMemoSearch.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m +
        (addDustMemoSearch.addFreeInputs (dustToFeeView.searchLists addDustMemoSearch.params) none a
          notes m b).freeValue a notes ∨
      100_000 < (addDustMemoSearch.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m +
        (addDustMemoSearch.addFreeInputs (dustToFeeView.searchLists addDustMemoSearch.params) none a
          notes m b).freeValue a notes := by
  have hs := SearchContext.runRequest_addFreeInputs_sound (splits? := none)
    addDustMemoSearch_guarantees dustToFeeView_agreesWith h hr hp
  obtain ⟨hne, hF⟩ := hs.feePaid_lt_iff.mp hlt
  have hle := hs.threshold_le_or_cap_lt_of_lt_feePaid hne (hs.kept.modeFee_eq ▸ hF)
  rw [hs.kept.modeFee_eq, Nat.sub_self] at hle
  exact hle

/-! ## A limit that the free inputs break -/

/-- The fixed context `addDustMemoSearch` with the limit 2 on the sum of the ZIP 218 numbers. The
limit does not bound the cap, so the lists hold both dust notes. -/
def limitDustMemoSearch : SearchContext :=
  { addDustMemoSearch with limits := { defaultLimits with globalLimit := 2 } }

/-- The fixed context `limitDustMemoSearch` has the guarantees, by `decide`. -/
theorem limitDustMemoSearch_guarantees : limitDustMemoSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Free inputs with which the surplus would no longer go to the fee and the layout would break a
limit. The result and the unswept proposal are those of `addDustMemoSearch`: the Ironwood bundle has
one spend and two outputs, two actions, and the transaction pays 10,300. The greatest number of
further spends is 2. With both dust notes, the surplus 1,400 is at least the policy dust threshold,
so the transaction would pay the mode fee 10,000, which passes the condition on the fee. But the
bundle has three spends and three actions, more than the limit 2, so the candidate fails the limit
test. With the first dust note alone, the transaction would pay 10,900. The wallet keeps no free
input. -/
example :
    (limitDustMemoSearch.runRequest dustToFeeLists).map SearchRun.outcome =
        .ok (.result payIronwood dustToFeeNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_300 }) ∧
      limitDustMemoSearch.freeCount payIronwood ironwoodOne 10_000
        (Candidate.ofNotes dustToFeeNotes).counts (.notes .ironwood) 2 = 2 ∧
      limitDustMemoSearch.balanceCall payIronwood
          (Candidate.ofNotes (notesOf [] [] [note 50_300 0, note 600 1, note 500 2])) ironwoodOne =
        .ok { changeValues := [zat 1_400], feePaid := zat 10_000 } ∧
      ¬ limitDustMemoSearch.PassesLimitTest payIronwood
        (Candidate.ofNotes (notesOf [] [] [note 50_300 0, note 600 1, note 500 2])) ironwoodOne ∧
      limitDustMemoSearch.addFreeInputs dustToFeeLists none payIronwood dustToFeeNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_300 } =
        { attempt := payIronwood, notes := dustToFeeNotes, changeMode := ironwoodOne,
          balance := { changeValues := [zat 0], feePaid := zat 10_300 } } := by
  decide

/-! ## A cap below the policy dust threshold -/

/-- The fixed context `rejectSearch` with the dust action `addDustToFee` with the policy dust
threshold 1,100, the cap 1,000 on a surplus that the wallet adds to the fee, and a change memo. -/
def capMemoSearch : SearchContext :=
  { rejectSearch with
    settings := { rejectSettings with
      dustPolicy := { action := .addDustToFee, dustThreshold := 1_100 }
      maxSurplusToFee := 1_000
      hasMemo := true } }

/-- The fixed context `capMemoSearch` has the guarantees, by `decide`. -/
theorem capMemoSearch_guarantees : capMemoSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of 51,000, and one unlocked Ironwood dust note of 1. -/
def capLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 51_000 0]) (notesOf [] [] [note 51_000 0, note 1 1])

/-- The notes of the result: the Ironwood note of 51,000. -/
def capNotes : Pool → List Note := notesOf [] [] [note 51_000 0]

/-- A free input with which the surplus is above the cap. The surplus 1,000 of the unswept proposal
is at most the cap 1,000 and below the policy dust threshold 1,100, so the transaction of the
unswept proposal pays 11,000 and has a change output worth 0. With the dust note of 1, the surplus
1,001 is above the cap and still below the policy dust threshold. Under rule V1 it is change: the
transaction pays the mode fee 10,000, and the change is 1,001, the value 1 of the free input plus
the fee saved, 1,000. -/
example :
    (capMemoSearch.runRequest capLists).map SearchRun.outcome =
        .ok (.result payIronwood capNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 11_000 }) ∧
      capMemoSearch.addFreeInputs capLists none payIronwood capNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 11_000 } =
        { attempt := payIronwood, notes := notesOf [] [] [note 51_000 0, note 1 1],
          changeMode := ironwoodOne,
          balance := { changeValues := [zat 1_001], feePaid := zat 10_000 } } := by
  decide

/-! ## Dust notes of two value pools are not combined -/

/-- The fixed context `paySearch` with the ZIP 317 rule with the marginal fee 1,000 and 5 grace
actions, and the dust action `addDustToFee` with the policy dust threshold 1,000, and with a change
memo. -/
def twoPoolDustMemoSearch : SearchContext :=
  { paySearch with
    feeRule := .zip317 1_000 5 .standardFromNU8
    settings := { rejectSettings with
      dustPolicy := { action := .addDustToFee, dustThreshold := 1_000 }
      hasMemo := true } }

/-- The fixed context `twoPoolDustMemoSearch` has the guarantees, by `decide`. -/
theorem twoPoolDustMemoSearch_guarantees : twoPoolDustMemoSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 45,300 with one Sapling dust note of 500, and one Ironwood dust
note of 600. -/
def twoPoolDustLists : SearchLists :=
  unlockedLists (notesOf [note 45_300 0] [] [])
    (notesOf [note 45_300 0, note 500 1] [] [note 600 0])

/-- The notes of the result: the Sapling note of 45,300. -/
def twoPoolDustNotes : Pool → List Note := notesOf [note 45_300 0] [] []

/-- Dust notes of two value pools. The transaction of the result has four logical actions and the
mode fee 5,000, and the surplus 300 goes to the fee: it pays 5,300. In each value pool, the greatest
number of further spends is 1. With the Sapling dust note alone, the surplus is 800, and with the
Ironwood dust note alone, 900: both below the policy dust threshold, so either transaction would pay
more than 5,300. The wallet looks at one value pool at a time and adds neither. With both dust
notes, the surplus would be 1,400, a change output, and the transaction would pay 5,000; the wallet
does not try that candidate.
-/
example :
    (twoPoolDustMemoSearch.runRequest twoPoolDustLists).map SearchRun.outcome =
        .ok (.result generalSapling twoPoolDustNotes saplingOne
          { changeValues := [zat 0], feePaid := zat 5_300 }) ∧
      twoPoolDustMemoSearch.freeCount generalSapling saplingOne 5_000
        (Candidate.ofNotes twoPoolDustNotes).counts (.notes .sapling) 1 = 1 ∧
      twoPoolDustMemoSearch.freeCount generalSapling saplingOne 5_000
        (Candidate.ofNotes twoPoolDustNotes).counts (.notes .ironwood) 1 = 1 ∧
      twoPoolDustMemoSearch.balanceCall
          (generalSapling.withSources (PoolSet.ofBools true false true))
          (Candidate.ofNotes (notesOf [note 45_300 0, note 500 1] [] [note 600 0])) saplingOne =
        .ok { changeValues := [zat 1_400], feePaid := zat 5_000 } ∧
      twoPoolDustMemoSearch.addFreeInputs twoPoolDustLists none generalSapling twoPoolDustNotes
          saplingOne { changeValues := [zat 0], feePaid := zat 5_300 } =
        { attempt := generalSapling, notes := twoPoolDustNotes, changeMode := saplingOne,
          balance := { changeValues := [zat 0], feePaid := zat 5_300 } } := by
  decide

/-- One unlocked Sapling note of 45,300 with one Sapling dust note of 500, and one Ironwood dust
note of 900. -/
def orderDustLists : SearchLists :=
  unlockedLists (notesOf [note 45_300 0] [] [])
    (notesOf [note 45_300 0, note 500 1] [] [note 900 0])

/-- Which dust notes the wallet spends depends on the order of the value pools. With the Sapling
dust note alone, the surplus is 800, below the policy dust threshold, so the wallet does not keep
it. With the Ironwood dust note alone, the surplus is 1,200, a change output, and the transaction
pays 5,000: the wallet keeps it. In the pool order, Sapling comes first and fails, and the proposal
spends the Ironwood dust note alone, with the change 1,200. In the other order, the steps of the
procedure keep the Ironwood dust note first, and then the Sapling dust note, whose surplus 1,700 is
now change: the proposal spends both, with the change 1,700. -/
example :
    (twoPoolDustMemoSearch.runRequest orderDustLists).map SearchRun.outcome =
        .ok (.result generalSapling twoPoolDustNotes saplingOne
          { changeValues := [zat 0], feePaid := zat 5_300 }) ∧
      twoPoolDustMemoSearch.addFreeInputs orderDustLists none generalSapling twoPoolDustNotes
          saplingOne { changeValues := [zat 0], feePaid := zat 5_300 } =
        { attempt :=
            { sources := PoolSet.ofBools true false true
              locks := { preferred := .unlocked, both := false }
              kind := .general }
          notes := notesOf [note 45_300 0] [] [note 900 0]
          changeMode := saplingOne
          balance := { changeValues := [zat 1_200], feePaid := zat 5_000 } } ∧
      ([Pool.ironwood, .sapling].map fun x =>
          ClassInputs.notes x (twoPoolDustMemoSearch.dustIn orderDustLists generalSapling x)).foldl
          (twoPoolDustMemoSearch.freeInputStep
            (twoPoolDustMemoSearch.freeInputBalance? none generalSapling saplingOne (zat 5_300))
            generalSapling saplingOne 5_000)
          { attempt := generalSapling, notes := twoPoolDustNotes, changeMode := saplingOne,
            balance := { changeValues := [zat 0], feePaid := zat 5_300 } } =
        { attempt :=
            { sources := PoolSet.ofBools true false true
              locks := { preferred := .unlocked, both := false }
              kind := .general }
          notes := notesOf [note 45_300 0, note 500 1] [] [note 900 0]
          changeMode := saplingOne
          balance := { changeValues := [zat 1_700], feePaid := zat 5_000 } } := by
  decide

/-! ## A free input beyond the range -/

/-- One unlocked Ironwood note of `MAX_MONEY - 200`, and one unlocked Ironwood dust note of 500. -/
def nearMaxLists : SearchLists :=
  unlockedLists (notesOf [] [] [note (MAX_MONEY - 200) 0])
    (notesOf [] [] [note (MAX_MONEY - 200) 0, note 500 1])

/-- A free input beyond the range. The eligible notes are worth `MAX_MONEY - 200`, so the lists pass
the test of the range, and the search has a result. With the dust note of 500, the Ironwood input
total exceeds `MAX_MONEY`. The candidate fails the test of the range, the call of the balance
function would end with an error, and the wallet keeps the proposal without an error. -/
example :
    (rejectSearch.runRequest nearMaxLists).map SearchRun.outcome =
        .ok (.result payIronwood (notesOf [] [] [note (MAX_MONEY - 200) 0]) ironwoodOne
          { changeValues := [zat (MAX_MONEY - 50_200)], feePaid := zat 10_000 }) ∧
      ¬ (Candidate.ofNotes (notesOf [] [] [note (MAX_MONEY - 200) 0, note 500 1])).InRange ∧
      rejectSearch.balanceCall payIronwood
          (Candidate.ofNotes (notesOf [] [] [note (MAX_MONEY - 200) 0, note 500 1])) ironwoodOne =
        .ends .poolTotalOutOfRange ∧
      rejectSearch.addFreeInputs nearMaxLists none payIronwood
          (notesOf [] [] [note (MAX_MONEY - 200) 0]) ironwoodOne
          { changeValues := [zat (MAX_MONEY - 50_200)], feePaid := zat 10_000 } =
        { attempt := payIronwood, notes := notesOf [] [] [note (MAX_MONEY - 200) 0],
          changeMode := ironwoodOne,
          balance := { changeValues := [zat (MAX_MONEY - 50_200)], feePaid := zat 10_000 } } := by
  decide

/-! ## A dust note that the wallet cannot add beside change in the first stage of closure -/

/-- One unlocked Orchard note of 100,000, and one unlocked Ironwood note of 5,000 in the
most-valuable list alone. -/
def closedSourcesLists : SearchLists :=
  unlockedLists (notesOf [] [note 100_000 0] []) (notesOf [] [note 100_000 0] [note 5_000 0])

/-- The notes of the result: the Orchard note of 100,000. -/
def closedSourcesNotes : Pool → List Note := notesOf [] [note 100_000 0] []

/-- Lists with splits for every kind and source summary. When the notes of Orchard are the only
source class, the list has two change outputs in Orchard with the least values 11,000 each, and then
one change output in Orchard. When the notes of Sapling are the only source class, it has one change
output in Sapling. Otherwise it is empty. -/
def closedSourcesSplits : AttemptKind → SourceSummary → List ChangeMode := fun _ src =>
  if src.OnlySource .orchard then [orchardSplitEleven, orchardOne]
  else if src.OnlySource .sapling then [saplingOne] else []

/-- The attempt of a proposal with the source value pools Orchard and Ironwood. -/
def orchardIronwoodAttempt : Attempt :=
  orchardAttempt.withSources (PoolSet.ofBools false true true)

/-- A dust note that the wallet cannot add, because the change strategy does not list the change
mode beside it. The Ironwood note of 5,000 is at most the floor 5,000 of the standard rule, so it is
a dust note and no eligible note, and the result is the result of the request without it: the
Orchard note, with one change output in Orchard. With the lists with splits, the unswept proposal
has two change outputs in Orchard, with the mode fee 25,000. Ironwood holds the payment, so the
wallet looks for free inputs in it, and its bundle has an output and a spare action, so the greatest
number of further spends is 1 and the mode fee with the dust note stays 25,000. But Orchard is in
the first stage of closure, and with the note of Ironwood the notes of Orchard are not the only
source class. The list for the source value pools Orchard and Ironwood does not have the split. So
rule V3 does not hold for the candidate with the dust note. The wallet does not add the note, and
the proposal is the unswept proposal. -/
example :
    (closedSourcesSearch.runRequest closedSourcesLists).map SearchRun.outcome =
        .ok (.result orchardAttempt closedSourcesNotes orchardOne
          { changeValues := [zat 40_000], feePaid := zat 20_000 }) ∧
      closedSourcesSearch.unsweptProposal orchardAttempt closedSourcesNotes orchardOne
          { changeValues := [zat 40_000], feePaid := zat 20_000 }
          (some (closedSourcesSplits orchardAttempt.kind orchardAttempt.sourceSummary)) =
        .passes orchardSplitEleven
          { changeValues := [zat 17_500, zat 17_500], feePaid := zat 25_000 } ∧
      closedSourcesSearch.searchesFreeNotes orchardAttempt orchardSplitEleven .ironwood = true ∧
      closedSourcesSearch.freeCount orchardAttempt orchardSplitEleven 25_000
        (Candidate.ofNotes closedSourcesNotes).counts (.notes .ironwood) 1 = 1 ∧
      closedSourcesSearch.layout.modeFeeUnder closedSourcesSearch.feeRule
          (closedSourcesSearch.attemptContext orchardIronwoodAttempt) orchardSplitEleven
          (Candidate.ofNotes (notesOf [] [note 100_000 0] [note 5_000 0])).counts =
        25_000 ∧
      ¬ closedSourcesSearch.ListsForSources (some closedSourcesSplits) orchardAttempt
        (PoolSet.ofBools false true true) orchardSplitEleven ∧
      closedSourcesSearch.balanceCall orchardIronwoodAttempt
          (Candidate.ofNotes (notesOf [] [note 100_000 0] [note 5_000 0])) orchardSplitEleven =
        .fails .changeModeNotPermitted ∧
      closedSourcesSearch.addFreeInputs closedSourcesLists (some closedSourcesSplits)
          orchardAttempt closedSourcesNotes orchardSplitEleven
          { changeValues := [zat 17_500, zat 17_500], feePaid := zat 25_000 } =
        { attempt := orchardAttempt, notes := closedSourcesNotes,
          changeMode := orchardSplitEleven,
          balance := { changeValues := [zat 17_500, zat 17_500], feePaid := zat 25_000 } } := by
  decide

end InputSelection.Examples.FreeInputRequestCases
