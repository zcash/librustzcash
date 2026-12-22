import InputSelection.FreeInputValue
import InputSelection.Examples.Fixtures

/-!
# Examples for the tests of a candidate with free inputs

The fixed contexts of this module change some values of the fixed context `requestSearch` of the
module `Fixtures`. Each fixed context has the guarantees (the theorems `..._guarantees`). `decide`
evaluates the function for a request, the procedure with free inputs and its parts on these values.

The examples of the module:

* under `reject`, one free input is not kept and two are (`rejectSearch`);
* under `addDustToFee`, no free input is kept, because the fee would differ from the fee of the
  unswept proposal (`addDustSearch`);
* a free input whose input total would exceed `MAX_MONEY`, which the wallet does not keep, without
  an error;
* a full request whose unswept proposal has a split in Orchard, a value pool in the first stage of
  closure (`closedSourcesSearch` of the module `Fixtures`): the mode fee with a free input in
  Ironwood is the mode fee of the result, and the candidate with it passes the test of the list, but
  rule V2 refuses that candidate.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeInputRequestCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne orchardOne saplingOne zat note unlockedLists notesOf requestSearch payIronwood
    rejectSettings closedSourcesSearch saplingOrchardAttempt orchardSplitEleven)

/-! ## One free input fails and two pass under `reject` -/

/-- The fixed context `requestSearch` with the ZIP 317 rule with the marginal fee 1,000 and 10 grace
actions, and the dust action `reject` with the policy dust threshold 1,000. -/
def rejectSearch : SearchContext :=
  { requestSearch with
    feeRule := .zip317 1_000 10
    settings :=
      { rejectSettings with dustPolicy := { action := .reject, dustThreshold := 1_000 } } }

/-- The fixed context `rejectSearch` has the guarantees, by `decide`. -/
theorem rejectSearch_guarantees : rejectSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of 50,000, and two unlocked Ironwood dust notes of 600 and 500. -/
def exactLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 50_000 0])
    (notesOf [] [] [note 50_000 0, note 600 1, note 500 2])

/-- The notes of the result: the Ironwood note of 50,000. -/
def exactNotes : Pool → List Note := notesOf [] [] [note 50_000 0]

/-- An exact payment. The note of 50,000 pays the payment of 40,000 and the fee 10,000 of the grace
actions, and the change output is worth 0. With one free input the surplus 600 is below the policy
dust threshold 1,000, and rule V1 fails under `reject`. With two free inputs the surplus 1,100
passes. `k` is 2, and the wallet goes through 2 first and keeps it, although 1 fails. -/
example :
    (rejectSearch.runRequest exactLists).map SearchRun.outcome =
        .ok (.result payIronwood exactNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 }) ∧
      rejectSearch.freeCount payIronwood ironwoodOne 10_000
        (Candidate.ofNotes exactNotes).counts .ironwood 2 = 2 ∧
      rejectSearch.freeInputBalance? none payIronwood ironwoodOne (zat 10_000) exactNotes
        .ironwood [note 600 1, note 500 2] 1 = none ∧
      rejectSearch.freeInputBalance? none payIronwood ironwoodOne (zat 10_000) exactNotes
        .ironwood [note 600 1, note 500 2] 2 =
        some { changeValues := [zat 1_100], feePaid := zat 10_000 } ∧
      rejectSearch.addFreeInputs exactLists none payIronwood exactNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 } =
        { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 600 1, note 500 2],
          changeMode := ironwoodOne,
          balance := { changeValues := [zat 1_100], feePaid := zat 10_000 } } := by
  decide

/-! ## The fee of the unswept proposal under `addDustToFee` -/

/-- The fixed context `rejectSearch` with the dust action `addDustToFee` with the policy dust
threshold 1,000. -/
def addDustSearch : SearchContext :=
  { rejectSearch with
    settings := { rejectSettings with
      dustPolicy := { action := .addDustToFee, dustThreshold := 1_000 } } }

/-- The fixed context `addDustSearch` has the guarantees, by `decide`. -/
theorem addDustSearch_guarantees : addDustSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of 50,300, and two unlocked Ironwood dust notes of 600 and 500. -/
def dustToFeeLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 50_300 0])
    (notesOf [] [] [note 50_300 0, note 600 1, note 500 2])

/-- The notes of the result: the Ironwood note of 50,300. -/
def dustToFeeNotes : Pool → List Note := notesOf [] [] [note 50_300 0]

/-- The fee of the unswept proposal. The surplus 300 is above 0, below the policy dust threshold and
at most the cap, so the change output is worth 0 and the transaction pays 10,300, more than the mode
fee 10,000. With both free inputs, the surplus 1,400 is a change output and the transaction pays
10,000; with the first, the surplus 900 goes to the fee, 10,900. Both fees differ from 10,300, so
the wallet keeps no free input, and the value of the free inputs does not go to the fee. The theorem
`SearchContext.FreeInputsSound.eq_unswept_of_modeFee_lt` shows that this holds for every unswept
proposal that pays more than its mode fee. -/
example :
    (addDustSearch.runRequest dustToFeeLists).map SearchRun.outcome =
        .ok (.result payIronwood dustToFeeNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_300 }) ∧
      addDustSearch.layout.modeFeeUnder addDustSearch.feeRule
          (addDustSearch.attemptContext payIronwood) ironwoodOne
          (Candidate.ofNotes dustToFeeNotes).counts < 10_300 ∧
      addDustSearch.balanceCall payIronwood
          (Candidate.ofNotes (notesOf [] [] [note 50_300 0, note 600 1])) ironwoodOne =
        .ok { changeValues := [zat 0], feePaid := zat 10_900 } ∧
      addDustSearch.balanceCall payIronwood
          (Candidate.ofNotes (notesOf [] [] [note 50_300 0, note 600 1, note 500 2])) ironwoodOne =
        .ok { changeValues := [zat 1_400], feePaid := zat 10_000 } ∧
      addDustSearch.addFreeInputs dustToFeeLists none payIronwood dustToFeeNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_300 } =
        { attempt := payIronwood, notes := dustToFeeNotes, changeMode := ironwoodOne,
          balance := { changeValues := [zat 0], feePaid := zat 10_300 } } := by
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

/-! ## Rule V2 refuses a free input -/

/-- One unlocked Sapling note of 70,000 and one unlocked Orchard note of 30,000, and one unlocked
Ironwood note of 5,000 in the most-valuable list alone. -/
def closedSourcesLists : SearchLists :=
  unlockedLists (notesOf [note 70_000 0] [note 30_000 0] [])
    (notesOf [note 70_000 0] [note 30_000 0] [note 5_000 0])

/-- The notes of the result: the Sapling note of 70,000 and the Orchard note of 30,000. -/
def closedSourcesNotes : Pool → List Note := notesOf [note 70_000 0] [note 30_000 0] []

/-- Lists with splits for every kind and set of source value pools: two change outputs in Orchard
with the least values 11,000 each and then one change output in Orchard, for every set with Orchard,
followed by one change output in Sapling, for every set with Sapling. -/
def closedSourcesSplits : AttemptKind → PoolSet → List ChangeMode := fun _ U =>
  (if U .orchard then [orchardSplitEleven, orchardOne] else []) ++
    (if U .sapling then [saplingOne] else [])

/-- The attempt of a proposal with the source value pools Sapling, Orchard and Ironwood. -/
def threePoolAttempt : Attempt := saplingOrchardAttempt.withSources (PoolSet.ofBools true true true)

/-- A free input that rule V2 refuses. The Ironwood note of 5,000 is at most the floor 5,000 of the
standard rule, so it is a dust note and no eligible note, and the result is the result of the
request without it: the Sapling note and the Orchard note, with one change output in Sapling. With
the lists with splits, the unswept proposal has two change outputs in Orchard, with the mode fee
35,000. Ironwood holds the payment, so the wallet looks for free inputs in it, and its bundle has an
output and a spare action, so `k` is 1 and the mode fee with the free input stays 35,000. The list
for the source value pools Sapling, Orchard and Ironwood has the split. But Orchard is in the first
stage of closure, and the change goes to Orchard. The inputs in the other value pools, 70,000 in
Sapling and 5,000 in Ironwood, are at least the payment 40,000 plus the fee 35,000, 75,000. So rule
V2 does not hold for the candidate, and the proposal is the unswept proposal. -/
example :
    (closedSourcesSearch.runRequest closedSourcesLists).map SearchRun.outcome =
        .ok (.result saplingOrchardAttempt closedSourcesNotes saplingOne
          { changeValues := [zat 30_000], feePaid := zat 30_000 }) ∧
      closedSourcesSearch.unsweptProposal saplingOrchardAttempt closedSourcesNotes saplingOne
          { changeValues := [zat 30_000], feePaid := zat 30_000 }
          (some (closedSourcesSplits saplingOrchardAttempt.kind saplingOrchardAttempt.sources)) =
        .passes orchardSplitEleven
          { changeValues := [zat 12_500, zat 12_500], feePaid := zat 35_000 } ∧
      closedSourcesSearch.searchesFreeInputs saplingOrchardAttempt orchardSplitEleven .ironwood =
        true ∧
      closedSourcesSearch.freeCount saplingOrchardAttempt orchardSplitEleven 35_000
        (Candidate.ofNotes closedSourcesNotes).counts .ironwood 1 = 1 ∧
      closedSourcesSearch.layout.modeFeeUnder closedSourcesSearch.feeRule
          (closedSourcesSearch.attemptContext threePoolAttempt) orchardSplitEleven
          (Candidate.ofNotes (notesOf [note 70_000 0] [note 30_000 0] [note 5_000 0])).counts =
        35_000 ∧
      closedSourcesSearch.ListsForSources (some closedSourcesSplits) saplingOrchardAttempt
        (PoolSet.ofBools true true true) orchardSplitEleven ∧
      closedSourcesSearch.balanceCall threePoolAttempt
          (Candidate.ofNotes (notesOf [note 70_000 0] [note 30_000 0] [note 5_000 0]))
          orchardSplitEleven =
        .fails (.closedPoolDeposit .orchard none) ∧
      closedSourcesSearch.addFreeInputs closedSourcesLists (some closedSourcesSplits)
          saplingOrchardAttempt closedSourcesNotes orchardSplitEleven
          { changeValues := [zat 12_500, zat 12_500], feePaid := zat 35_000 } =
        { attempt := saplingOrchardAttempt, notes := closedSourcesNotes,
          changeMode := orchardSplitEleven,
          balance := { changeValues := [zat 12_500, zat 12_500], feePaid := zat 35_000 } } := by
  decide

end InputSelection.Examples.FreeInputRequestCases
