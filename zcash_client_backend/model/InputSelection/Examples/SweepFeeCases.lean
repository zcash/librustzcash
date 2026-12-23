import InputSelection.RequestProposal
import InputSelection.Examples.Fixtures
import InputSelection.Examples.SplitFixtures
import InputSelection.Examples.SweepFixtures

/-!
# Examples for the test of the fee of a sweep

The fixed contexts of this module change some values of the fixed context `sweepSearch` of the
module `SweepFixtures`. Each fixed context has the guarantees (the theorems `..._guarantees`).
`decide` evaluates the function for a request, the procedure of a sweep and its parts on these
values.

The examples of the module:

* under `addDustToFee`, a candidate with which the whole change would become fee, which the wallet
  does not keep (`dustToFeeSearch`);
* the amount above the mode fee kept equal, kept lower, failed by one note of a list whose two notes
  pass, and failed by every part;
* a mode fee that falls, with a split that the change strategy can list (`lowDustSearch`,
  `splitWithoutSweep`);
* a mode fee that rises by 5,000 with no amount above it (`allowSearch`), and the bound on the rise
  of the mode fee (`SearchContext.sweep_modeFee_le`) applied to it.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SweepFeeCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne zat note unlockedLists notesOf payIronwood rejectSettings)
open InputSelection.Examples.SweepFixtures
  (sweepSearch noSplits resultNotes smallNotes smallBalance firstList)
open InputSelection.Examples.SplitFixtures (splitOf splitOutputs)

/-! ## The fee test under `addDustToFee` -/

/-- The fixed context `sweepSearch` with the dust action `addDustToFee` and the policy dust
threshold 5,000. -/
def dustToFeeSearch : SearchContext :=
  { sweepSearch with
    settings := { rejectSettings with
      dustPolicy := { action := .addDustToFee, dustThreshold := 5_000 } } }

/-- The fixed context `dustToFeeSearch` has the guarantees, by `decide`. -/
theorem dustToFeeSearch_guarantees : dustToFeeSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- A sweep plan with the list `firstList` and at most 4 logical actions. -/
def firstListPlan : SweepPlan := { pool := .ironwood, maxActions := 4, lists := [firstList] }

/-- The wallet does not keep a candidate whose transaction would pay more above its mode fee than
the unswept proposal. The unswept proposal has the change 5,500 and the fee 2,000, its mode fee: it
pays nothing above its mode fee. With both notes of the plan, the choice returns one change output
with a balance: the mode fee is 3,000 and the surplus 4,700 is below the policy dust threshold and
at most the cap, so under `addDustToFee` the transaction would pay 7,700, 4,700 above its mode fee,
with a change output worth 0. The wallet does not keep that candidate. With the first note alone,
the mode fee is 2,000 and the change 5,600, and the wallet keeps it. -/
example :
    (dustToFeeSearch.runRequest (unlockedLists smallNotes smallNotes)).map SearchRun.outcome =
        .ok (.result payIronwood smallNotes ironwoodOne smallBalance) ∧
      dustToFeeSearch.chooseChangeMode payIronwood
          (Candidate.ofNotes (Note.appendIn smallNotes .ironwood firstList))
          (dustToFeeSearch.modesFor (noSplits firstList) payIronwood.kind payIronwood.sources) =
        .passes ironwoodOne { changeValues := [zat 0], feePaid := zat 7_700 } ∧
      dustToFeeSearch.sweepBalance? noSplits payIronwood smallNotes ironwoodOne smallBalance
        firstListPlan firstList = none ∧
      dustToFeeSearch.proposeRequest (unlockedLists smallNotes smallNotes) noSplits
          (some firstListPlan) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 47_500 0, note 100 1],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 5_600], feePaid := zat 2_000 } }) := by
  decide

/-! ## The amount above the mode fee -/

/-- The lists of one unlocked Ironwood note of `n`. -/
def oneIronwoodLists (n : Nat) : SearchLists :=
  unlockedLists (notesOf [] [] [note n 0]) (notesOf [] [] [note n 0])

/-- A sweep plan for Ironwood with the lists `ls` and at most 4 logical actions. -/
def ironwoodPlan (ls : List (List Note)) : SweepPlan :=
  { pool := .ironwood, maxActions := 4, lists := ls }

/-- An equal amount above the mode fee. With the note of 42,300, the surplus 300 goes to the fee:
the unswept proposal pays 2,300, 300 above its mode fee 2,000, with a change output worth 0. With
two notes of 500, the mode fee is 3,000 and the surplus is again 300: the transaction pays 3,300,
300 above its mode fee, and the wallet keeps the candidate. -/
example :
    dustToFeeSearch.proposeRequest (oneIronwoodLists 42_300) noSplits none =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 42_300 0],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 0], feePaid := zat 2_300 } }) ∧
      dustToFeeSearch.proposeRequest (oneIronwoodLists 42_300) noSplits
          (some (ironwoodPlan [[note 500 1, note 500 2]])) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 42_300 0, note 500 1, note 500 2],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 0], feePaid := zat 3_300 } }) := by
  decide

/-- A lower amount above the mode fee. With the note of 42,800, the unswept proposal pays 2,800, 800
above its mode fee. With two notes of 200, the mode fee rises by 1,000 to 3,000, the surplus 200
goes to the fee, and the transaction pays 3,200, 200 above its mode fee. The wallet keeps the
candidate: the rise of 1,000 in the mode fee comes from the swept notes, worth 400, and from 600 of
the amount above the mode fee. -/
example :
    dustToFeeSearch.proposeRequest (oneIronwoodLists 42_800) noSplits none =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 42_800 0],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 0], feePaid := zat 2_800 } }) ∧
      dustToFeeSearch.proposeRequest (oneIronwoodLists 42_800) noSplits
          (some (ironwoodPlan [[note 200 1, note 200 2]])) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 42_800 0, note 200 1, note 200 2],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 0], feePaid := zat 3_200 } }) := by
  decide

/-- One note of the two notes of 500 fails the fee test. With the note of 42,300, the unswept
proposal pays 2,300, 300 above its mode fee 2,000. With the first note of 500 alone, the mode fee
stays 2,000 and the surplus 800 goes to the fee: the transaction would pay 2,800, 800 above its mode
fee. The wallet does not keep that candidate. With both notes, the wallet keeps the candidate (the
example of an equal amount above the mode fee) before it reaches the count 1. -/
example :
    dustToFeeSearch.sweepBalance? noSplits payIronwood (notesOf [] [] [note 42_300 0]) ironwoodOne
        { changeValues := [zat 0], feePaid := zat 2_300 }
        (ironwoodPlan [[note 500 1, note 500 2]]) [note 500 1] = none := by
  decide

/-- Every part fails the fee test. With the note of 42,300, the unswept proposal pays 300 above its
mode fee. With the note of 100, the mode fee stays 2,000 and the surplus 400 goes to the fee: the
transaction would pay 400 above its mode fee. The wallet keeps no candidate, and the proposal is the
unswept proposal. -/
example :
    dustToFeeSearch.proposeRequest (oneIronwoodLists 42_300) noSplits
        (some (ironwoodPlan [[note 100 1]])) =
      .ok (.result
        { attempt := payIronwood, notes := notesOf [] [] [note 42_300 0],
          changeMode := ironwoodOne,
          balance := { changeValues := [zat 0], feePaid := zat 2_300 } }) := by
  decide

/-- The fixed context `sweepSearch` with the dust action `reject` and the policy dust threshold
3,000. -/
def lowDustSearch : SearchContext :=
  { sweepSearch with
    settings := { rejectSettings with
      dustPolicy := { action := .reject, dustThreshold := 3_000 } } }

/-- The fixed context `lowDustSearch` has the guarantees, by `decide`. -/
theorem lowDustSearch_guarantees : lowDustSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Lists with splits for the result alone: with no further note, two change outputs in Ironwood
with the least values 3,000 and 3,000 and then one change output in Ironwood; with further notes,
`none`, the list of the change strategy with one change output. -/
def splitWithoutSweep : List Note → Option (AttemptKind → PoolSet → List ChangeMode) := fun e =>
  if e = [] then some (fun _ _ => [splitOf .ironwood [3_000, 3_000], ironwoodOne]) else none

/-- The mode fee falls. Under `lowDustSearch`, the change strategy can list the split of
`splitWithoutSweep`: its least values 3,000 and 3,000 are at least the policy dust threshold 3,000
(`ChangeOutputs.Listable`), and they are below the policy dust threshold 5,000 of `sweepSearch`. The
unswept proposal has two change outputs in Ironwood, with the mode fee 3,000 and the change 3,500
and 3,500. With the note of 300, the change strategy lists one change output, and the choice returns
it: the mode fee is 2,000 and the change 8,300. Both transactions pay their mode fee, and the wallet
keeps the candidate. -/
example :
    ChangeOutputs.Listable lowDustSearch.settings.dustPolicy (splitOutputs [3_000, 3_000]) ∧
      ¬ ChangeOutputs.Listable sweepSearch.settings.dustPolicy (splitOutputs [3_000, 3_000]) ∧
      lowDustSearch.proposeRequest (oneIronwoodLists 50_000) splitWithoutSweep none =
        .ok (.result
          { attempt := payIronwood, notes := resultNotes,
            changeMode := splitOf .ironwood [3_000, 3_000],
            balance := { changeValues := [zat 3_500, zat 3_500], feePaid := zat 3_000 } }) ∧
      lowDustSearch.proposeRequest (oneIronwoodLists 50_000) splitWithoutSweep
          (some (ironwoodPlan [[note 300 1]])) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 300 1],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 8_300], feePaid := zat 2_000 } }) := by
  decide

/-- The fixed context `sweepSearch` with the dust action `allowDustChange` and the policy dust
threshold 5,000. -/
def allowSearch : SearchContext :=
  { sweepSearch with
    settings := { rejectSettings with
      dustPolicy := { action := .allowDustChange, dustThreshold := 5_000 } } }

/-- The fixed context `allowSearch` has the guarantees, by `decide`. -/
theorem allowSearch_guarantees : allowSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Six Ironwood notes of 1 each. -/
def sixOnes : List Note := [note 1 1, note 1 2, note 1 3, note 1 4, note 1 5, note 1 6]

/-- A sweep plan for Ironwood with the list `sixOnes` and at most 7 logical actions. -/
def sixOnesPlan : SweepPlan := { pool := .ironwood, maxActions := 7, lists := [sixOnes] }

/-- The fee test does not bound the rise of the mode fee. Under `allowDustChange`, the unswept
proposal has the change 5,500 and pays its mode fee 2,000. With six notes of 1, the Ironwood bundle
has seven logical actions, within the 7 of `sixOnesPlan`: the mode fee is 7,000, the change 506, and
the transaction pays its mode fee. The wallet keeps the candidate. The rise of the mode fee has the
bound of `SearchContext.sweep_modeFee_le` (the example below). -/
example :
    allowSearch.proposeRequest (oneIronwoodLists 47_500) noSplits (some sixOnesPlan) =
      .ok (.result
        { attempt := payIronwood, notes := notesOf [] [] (note 47_500 0 :: sixOnes),
          changeMode := ironwoodOne,
          balance := { changeValues := [zat 506], feePaid := zat 7_000 } }) := by
  decide

/-! ## The bound on the rise of the mode fee -/

/-- The bound on the rise of the mode fee, by `SearchContext.sweep_modeFee_le`, for `sixOnesPlan`
under `allowSearch`. The Ironwood bundle of the unswept proposal has two logical actions, and the
floor of the fee rule is the marginal fee 1,000. So the mode fee of the proposal of the sweep is at
most 2,000 plus 5 times 1,000. The bound is 7,000, and it is the mode fee of the proposal of the
sweep (the example of a rise of the mode fee). -/
example :
    allowSearch.layout.modeFeeUnder allowSearch.feeRule (allowSearch.attemptContext payIronwood)
        (allowSearch.sweep noSplits payIronwood smallNotes ironwoodOne smallBalance
          sixOnesPlan).changeMode
        (Candidate.ofNotes (allowSearch.sweep noSplits payIronwood smallNotes ironwoodOne
          smallBalance sixOnesPlan).notes).counts ≤ 7_000 :=
  Nat.le_trans
    (SearchContext.sweep_modeFee_le (sc := allowSearch) (splitsOf := noSplits) (a := payIronwood)
      (notes := smallNotes) (mu := ironwoodOne) (bu := smallBalance) (plan := sixOnesPlan))
    (by decide)

end InputSelection.Examples.SweepFeeCases
