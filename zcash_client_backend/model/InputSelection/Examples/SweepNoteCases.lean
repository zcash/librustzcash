import InputSelection.RequestProposal
import InputSelection.Examples.Fixtures
import InputSelection.Examples.SweepFixtures

/-!
# Examples for the choice of a sweep and for the notes of a sweep

The examples of this module use the fixed contexts `sweepSearch` of the module `SweepFixtures` and
`paySearch` of the module `Fixtures`. `decide` evaluates the function for a request, the proposal
of a request and the facts of the lists of a sweep plan on these values.

The examples of the module:

* a result with two source value pools: the wallet adds free inputs and does not sweep;
* a result whose only source is the managed value pool and a plan whose lists all fail: the proposal
  is the unswept proposal, although a free input would pass;
* the two failures of storage on one fixed context: with no lists with splits and no sweep plan, the
  wallet adds a free input; with a sweep plan without lists, the proposal is the unswept proposal;
* notes of a sweep that are worth no more than the floor, and an eligible note that the search did
  not select; a managed value pool that is not a source value pool of the result;
* for each fact of `SweepPlan.ListsValid`, a list without it, which the wallet sweeps: the proposal
  then has one note twice, a note worth 0, or a note that is not spendable.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SweepNoteCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne saplingOne zat note unlockedLists notesOf requestSearch payIronwood rejectSettings
    paySearch nu8Layout ironwoodAttempt)
open InputSelection.Examples.SweepFixtures
  (sweepSearch sweepSearch_guarantees noSplits noSplits_splitsFor resultNotes resultLists
    resultBalance threeNotes threePlan sweepView viewList viewPlan)

/-! ## The choice between a sweep and free inputs -/

/-- One unlocked Sapling note of 30,000, one unlocked Ironwood note of 20,000, and one unlocked
Ironwood dust note of 500 in the most-valuable list. -/
def twoSourceLists : SearchLists :=
  unlockedLists (notesOf [note 30_000 0] [] [note 20_000 0])
    (notesOf [note 30_000 0] [] [note 20_000 0, note 500 1])

/-- The attempt of the kind `general` with the source value pools Sapling and Ironwood and the
unlocked lock class alone. -/
def saplingIronwood : Attempt :=
  { sources := PoolSet.ofBools true false true
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- A sweep plan with one Ironwood note of 700 and at most 10 logical actions. -/
def sevenHundredPlan : SweepPlan :=
  { pool := .ironwood, maxActions := 10, lists := [[note 700 2]] }

/-- A result with two source value pools and a sweep plan. The result has the Sapling note and the
Ironwood note of 20,000 (`paySearch` of the module `Fixtures`). The managed value pool Ironwood
is not the only source value pool, so the wallet does not sweep: it adds the Ironwood dust note of
500 as a free input, and the note of 700 of the plan is not spent. -/
example :
    (paySearch.runRequest twoSourceLists).map SearchRun.outcome =
        .ok (.result saplingIronwood (notesOf [note 30_000 0] [] [note 20_000 0]) saplingOne
          { changeValues := [zat 6_000], feePaid := zat 4_000 }) ∧
      paySearch.sweepPlan? saplingIronwood (some sevenHundredPlan) = none ∧
      paySearch.proposeRequest twoSourceLists noSplits (some sevenHundredPlan) =
        .ok (.result
          { attempt := saplingIronwood,
            notes := notesOf [note 30_000 0] [] [note 20_000 0, note 500 1],
            changeMode := saplingOne,
            balance := { changeValues := [zat 6_500], feePaid := zat 4_000 } }) := by
  decide

/-- One unlocked Ironwood note of 50,000, and one unlocked Ironwood dust note of 500 in the
most-valuable list. -/
def dustLists : SearchLists :=
  unlockedLists resultNotes (notesOf [] [] [note 50_000 0, note 500 9])

/-- A sweep plan with one Ironwood note of 300 and at most 1 logical action. -/
def oneActionPlan : SweepPlan := { pool := .ironwood, maxActions := 1, lists := [[note 300 1]] }

/-- A sweep whose lists all fail. With the note of 300, the Ironwood bundle has two logical actions,
more than the 1 of the plan, so the wallet keeps no candidate and the proposal is the unswept
proposal. The wallet adds no free input after the sweep, although the dust note of 500 would pass as
a free input: with it, the bundle keeps its two logical actions and the fee 2,000. -/
example :
    (sweepSearch.runRequest dustLists).map SearchRun.outcome =
        .ok (.result payIronwood resultNotes ironwoodOne resultBalance) ∧
      sweepSearch.proposeRequest dustLists noSplits (some oneActionPlan) =
        .ok (.result
          { attempt := payIronwood, notes := resultNotes, changeMode := ironwoodOne,
            balance := resultBalance }) ∧
      sweepSearch.addFreeInputs dustLists none payIronwood resultNotes ironwoodOne resultBalance =
        { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 500 9],
          changeMode := ironwoodOne,
          balance := { changeValues := [zat 8_500], feePaid := zat 2_000 } } := by
  decide

/-- A sweep plan with no list: storage gave no answer to a query of the sweep. -/
def noListPlan : SweepPlan := { pool := .ironwood, maxActions := 10, lists := [] }

/-- The two failures of storage, on one fixed context and one set of lists. When storage gives no
answer to the request to storage before the choice of the change mode, the wallet has no lists with
splits and no sweep plan, and it adds the dust note of 500 as a free input: the change is 8,500.
When storage gives no answer to a query of the sweep, the sweep plan has no list, and the proposal
is the unswept proposal: the change is 8,000, and the dust note stays unspent. -/
example :
    sweepSearch.proposeRequest dustLists noSplits none =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 500 9],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 8_500], feePaid := zat 2_000 } }) ∧
      sweepSearch.proposeRequest dustLists noSplits (some noListPlan) =
        .ok (.result
          { attempt := payIronwood, notes := resultNotes, changeMode := ironwoodOne,
            balance := resultBalance }) := by
  decide

/-! ## The notes of a sweep -/

/-- Unlocked Ironwood notes of 50,000 and 2,000, both eligible. -/
def eligibleLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 50_000 0, note 2_000 1])
    (notesOf [] [] [note 50_000 0, note 2_000 1])

/-- A sweep plan with the eligible Ironwood note of 2,000 and at most 4 logical actions. -/
def eligiblePlan : SweepPlan := { pool := .ironwood, maxActions := 4, lists := [[note 2_000 1]] }

/-- A note of a sweep that is an eligible note. The result has the note of 50,000 alone, and the
eligible note of 2,000 is not a note of the result. The wallet sweeps it. The notes of `threePlan`
are worth no more than the floor 1,000, and the wallet sweeps them too. -/
example :
    (sweepSearch.runRequest eligibleLists).map SearchRun.outcome =
        .ok (.result payIronwood resultNotes ironwoodOne resultBalance) ∧
      sweepSearch.proposeRequest eligibleLists noSplits (some eligiblePlan) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 2_000 1],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 10_000], feePaid := zat 2_000 } }) ∧
      threeNotes.all (fun n => decide (n.value ≤ sweepSearch.params.floor)) = true := by
  decide

/-- The lists of `viewPlan` and `eligiblePlan` fit the result in the view `sweepView`. -/
example :
    viewPlan.ListsValid sweepView payIronwood resultNotes ∧
      eligiblePlan.ListsValid sweepView payIronwood resultNotes := by
  decide

/-- A sweep plan whose managed value pool, Sapling, is not a source value pool of the result, with
one Sapling note of 2,500 and at most 10 logical actions. With the note, the transaction has a
Sapling bundle with two logical actions, and the mode fee rises by 2,000. -/
def saplingPlan : SweepPlan := { pool := .sapling, maxActions := 10, lists := [[note 2_500 1]] }

/-- The managed value pool must be a source value pool of the result. The procedure of a sweep
tests a new candidate in the rule context of the attempt of the result. With a note in a value pool
that is not a source value pool of the result, the attempt of the proposal is not the attempt of the
result: it has Sapling as a further source value pool and the kind `general`. So the facts of the
notes (`SearchContext.sweep_sweptNotes`) have the hypothesis that the managed value pool is a source
value pool of the result. The wallet sweeps only when the managed value pool is the only source
value pool of the result (`SearchContext.sweepPlan?`). -/
example :
    (sweepSearch.sweep noSplits payIronwood resultNotes ironwoodOne resultBalance
        saplingPlan).attempt ≠ payIronwood ∧
      (sweepSearch.sweep noSplits payIronwood resultNotes ironwoodOne resultBalance
        saplingPlan).attempt.kind = .general ∧
      sweepSearch.sweepPlan? payIronwood (some saplingPlan) = none := by
  decide

/-! ## Lists without the facts of `SweepPlan.ListsValid` -/

/-- A list with the note of the result. The lists do not fit the result: the note of 50,000 at
position 0 is a note of the result. The wallet sweeps it all the same, and the proposal would have
one note twice: its Ironwood notes do not have distinct positions. -/
example :
    ¬ ({ pool := .ironwood, maxActions := 4, lists := [[note 50_000 0]] } : SweepPlan).ListsValid
        sweepView payIronwood resultNotes ∧
      sweepSearch.proposeRequest resultLists noSplits
          (some { pool := .ironwood, maxActions := 4, lists := [[note 50_000 0]] }) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 50_000 0],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 58_000], feePaid := zat 2_000 } }) ∧
      ¬ Note.DistinctPositions [note 50_000 0, note 50_000 0] := by
  decide

/-- A list with two copies of one note. The lists of the plan fail only the fact of distinct
positions: the note of 600 at position 2 is a spendable note of the view, worth more than 0, and not
a note of the result. The wallet sweeps both copies, worth 1,200 together for a rise of 1,000 in the
fee, and the proposal would have one note twice. -/
example :
    ¬ ({ pool := .ironwood, maxActions := 4, lists := [[note 600 2, note 600 2]] } :
        SweepPlan).ListsValid sweepView payIronwood resultNotes ∧
      ({ pool := .ironwood, maxActions := 4, lists := [[note 600 2]] } : SweepPlan).ListsValid
        sweepView payIronwood resultNotes ∧
      sweepSearch.proposeRequest resultLists noSplits
          (some { pool := .ironwood, maxActions := 4, lists := [[note 600 2, note 600 2]] }) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 600 2, note 600 2],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 8_200], feePaid := zat 3_000 } }) ∧
      ¬ Note.DistinctPositions [note 50_000 0, note 600 2, note 600 2] := by
  decide

/-- A list with a note worth 0, and a list with a note that is not a spendable note of the view. The
wallet sweeps each of them: no test of a candidate is about the value of a single note or about the
view. -/
example :
    ¬ ({ pool := .ironwood, maxActions := 4, lists := [[note 0 5]] } : SweepPlan).ListsValid
        sweepView payIronwood resultNotes ∧
      sweepSearch.proposeRequest resultLists noSplits
          (some { pool := .ironwood, maxActions := 4, lists := [[note 0 5]] }) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 0 5],
            changeMode := ironwoodOne, balance := resultBalance }) ∧
      ¬ ({ pool := .ironwood, maxActions := 4, lists := [[note 300 7]] } : SweepPlan).ListsValid
        sweepView payIronwood resultNotes ∧
      sweepSearch.proposeRequest resultLists noSplits
          (some { pool := .ironwood, maxActions := 4, lists := [[note 300 7]] }) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 300 7],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 8_300], feePaid := zat 2_000 } }) := by
  decide

end InputSelection.Examples.SweepNoteCases
