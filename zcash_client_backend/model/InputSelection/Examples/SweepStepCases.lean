import InputSelection.RequestProposal
import InputSelection.Examples.Fixtures
import InputSelection.Examples.SplitFixtures
import InputSelection.Examples.SweepFixtures

/-!
# Examples for the procedure of a sweep

The fixed contexts of this module change some values of the fixed contexts `requestSearch` of the
module `Fixtures` and `sweepSearch` of the module `SweepFixtures`. Each fixed context has the
guarantees (the theorems `..._guarantees`). `decide` evaluates the function for a request, the
procedure of a sweep and its parts on these values.

The examples of the module:

* a sweep in which the wallet keeps three notes of the first list, with the fee 4,000 in place of
  2,000 and the change 7,200 in place of 8,000 (`threePlan`);
* a list whose whole fails and whose shorter part passes: because the bundle of the managed value
  pool would have more logical actions than the policy allows (`threeActionsPlan`), and because the
  fee rule returns an error for the longer part (`edgeSearch`);
* two lists, the first with a passing part of one note and the second with a passing part of three:
  the wallet keeps the part of the first list (`twoListPlan`);
* a split with one more change output in a value pool other than the managed value pool: the
  wallet does not keep that candidate (`otherSearch`);
* under `addDustToFee`, a sweep with which the whole change becomes fee (`dustToFeeSearch`);
* the theorems of the layout, applied to these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SweepStepCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne saplingOne zat note unlockedLists notesOf requestSearch payIronwood rejectSettings
    paySearch nu8Layout ironwoodAttempt)
open InputSelection.Examples.SweepFixtures
  (sweepSearch sweepSearch_guarantees noSplits noSplits_splitsFor resultNotes resultLists
    resultBalance threeNotes threePlan sweepView viewList viewPlan)
open InputSelection.Examples.SplitFixtures (splitOf)

/-! ## The result -/

/-- The result. The Ironwood bundle has one spend and two real outputs, two logical actions, and
the fee 2,000. -/
example :
    (sweepSearch.runRequest resultLists).map SearchRun.outcome =
      .ok (.result payIronwood resultNotes ironwoodOne resultBalance) := by
  decide

/-! ## Three notes of one list -/

/-- The proposal of the sweep of `threePlan`: the note of the result and the three notes of the
list. -/
def threeProposal : Proposal :=
  { attempt := payIronwood, notes := notesOf [] [] (note 50_000 0 :: threeNotes),
    changeMode := ironwoodOne, balance := { changeValues := [zat 7_200], feePaid := zat 4_000 } }

/-- The wallet keeps three notes of the first list. With the three notes, the Ironwood bundle has
four spends and four logical actions, which the policy allows. The fee is 4,000 in place of 2,000,
and the change is 7,200 in place of 8,000: the further notes are worth 1,200, and the fee is 2,000
higher. The value is conserved: 51,200 is 40,000 plus 4,000 plus 7,200. -/
example :
    sweepSearch.sweepList? noSplits payIronwood resultNotes ironwoodOne threePlan threeNotes =
        some (3, ironwoodOne, { changeValues := [zat 7_200], feePaid := zat 4_000 }) ∧
      sweepSearch.proposeRequest resultLists noSplits (some threePlan) =
        .ok (.result threeProposal) ∧
      sweepSearch.layout.modeFeeUnder sweepSearch.feeRule (sweepSearch.attemptContext payIronwood)
          ironwoodOne (Candidate.ofNotes threeProposal.notes).counts = 4_000 := by
  decide

/-! ## The whole of a list fails and a shorter part passes -/

/-- The plan `threePlan` with at most 3 logical actions. -/
def threeActionsPlan : SweepPlan := { threePlan with maxActions := 3 }

/-- The policy allows fewer actions. With all three notes, the choice returns a change mode with a
balance, but the Ironwood bundle has four logical actions, more than the 3 of the plan: the wallet
does not keep the candidate, and tries no other change mode for it. With the first two notes, the
bundle has three logical actions, and the wallet keeps the candidate. -/
example :
    sweepSearch.chooseChangeMode payIronwood
        (Candidate.ofNotes (Note.appendIn resultNotes .ironwood threeNotes))
        (sweepSearch.modesFor (noSplits threeNotes) payIronwood.kind payIronwood.sources) =
      .passes ironwoodOne { changeValues := [zat 7_200], feePaid := zat 4_000 } ∧
      sweepSearch.sweepBalance? noSplits payIronwood resultNotes ironwoodOne threeActionsPlan
        threeNotes = none ∧
      sweepSearch.sweepList? noSplits payIronwood resultNotes ironwoodOne threeActionsPlan
          threeNotes =
        some (2, ironwoodOne, { changeValues := [zat 7_700], feePaid := zat 3_000 }) := by
  decide

/-- The fixed context `requestSearch` with one payment of the value zero in Ironwood, the dust
action `allowDustChange`, the ZIP 317 rule with the marginal fee 1,000 and 2 grace actions, and
`MAX_MONEY / 1_000 - 4` logical actions outside the shielded bundles. The number of logical actions
outside the shielded bundles is not a realistic value. The number is chosen so that the fee with
five logical actions in the Ironwood bundle exceeds `MAX_MONEY`, while with four it is
`MAX_MONEY`. -/
def edgeSearch : SearchContext :=
  { requestSearch with
    payouts := { payments := fun | .ironwood => [0] | _ => [], transparentPayments := [],
                 ephemeralOutput := none, zip233Amount := 0 }
    settings := { rejectSettings with
      dustPolicy := { action := .allowDustChange, dustThreshold := 5_000 } }
    feeRule := .zip317 1_000 2
    layout := { nu8Layout with transparentActions := MAX_MONEY / 1_000 - 4 } }

/-- The fixed context `edgeSearch` has the guarantees, by `decide`. -/
theorem edgeSearch_guarantees : edgeSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The notes of the result: one Ironwood note of `MAX_MONEY - 2_000`. -/
def edgeNotes : Pool → List Note := notesOf [] [] [note (MAX_MONEY - 2_000) 0]

/-- Four Ironwood notes of 1 each. -/
def edgeList : List Note := [note 1 1, note 1 2, note 1 3, note 1 4]

/-- A sweep plan with the list `edgeList` and at most 10 logical actions. -/
def edgePlan : SweepPlan := { pool := .ironwood, maxActions := 10, lists := [edgeList] }

/-- The fee rule returns an error for the longer part. The result pays the fee `MAX_MONEY - 2_000`
with two logical actions in the Ironwood bundle, and its change is 0. With all four notes of the
list, the bundle has five logical actions, and the fee rule returns an error for the change mode
with one change output: the choice ends with the error, the wallet does not keep the candidate, and
nothing ends with an error. With three or two notes, the fee rises by 1,000 for each logical
action, more than the notes add, and rule V0 fails. With one note, the fee is that of the result,
and the wallet keeps the candidate with the change 1. -/
example :
    (edgeSearch.runRequest (unlockedLists edgeNotes edgeNotes)).map SearchRun.outcome =
        .ok (.result payIronwood edgeNotes ironwoodOne
          { changeValues := [zat 0], feePaid := zat (MAX_MONEY - 2_000) }) ∧
      edgeSearch.chooseChangeMode payIronwood
          (Candidate.ofNotes (Note.appendIn edgeNotes .ironwood edgeList)) [ironwoodOne] =
        .error .feeUnavailable ∧
      edgeSearch.chooseChangeMode payIronwood
          (Candidate.ofNotes (Note.appendIn edgeNotes .ironwood (edgeList.take 3))) [ironwoodOne] =
        .noChangeMode ∧
      edgeSearch.sweepList? noSplits payIronwood edgeNotes ironwoodOne edgePlan edgeList =
        some (1, ironwoodOne, { changeValues := [zat 1], feePaid := zat (MAX_MONEY - 2_000) }) ∧
      edgeSearch.proposeRequest (unlockedLists edgeNotes edgeNotes) noSplits (some edgePlan) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note (MAX_MONEY - 2_000) 0, note 1 1],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 1], feePaid := zat (MAX_MONEY - 2_000) } }) := by
  decide

/-! ## The wallet keeps the first list with a passing part -/

/-- The notes of the result: one Ironwood note of 47,500. -/
def smallNotes : Pool → List Note := notesOf [] [] [note 47_500 0]

/-- Two Ironwood notes of 100 each. -/
def firstList : List Note := [note 100 1, note 100 2]

/-- Three Ironwood notes of 900 each. -/
def secondList : List Note := [note 900 3, note 900 4, note 900 5]

/-- A sweep plan with the lists `firstList` and `secondList`, in that order, and at most 4 logical
actions. -/
def twoListPlan : SweepPlan :=
  { pool := .ironwood, maxActions := 4, lists := [firstList, secondList] }

/-- Two lists. The unswept proposal has the change 5,500 and the fee 2,000. With both notes of the
first list, the fee is 3,000 and the change 4,700 is below the policy dust threshold 5,000, so the
choice returns no change mode under `reject`. With the first note alone, the change is 5,600, and
the wallet keeps it. With all three notes of the second list, the change would be 6,200, and that
candidate would pass; the wallet keeps the first list, with one note, although the second list has a
passing part of three notes. -/
example :
    (sweepSearch.runRequest (unlockedLists smallNotes smallNotes)).map SearchRun.outcome =
        .ok (.result payIronwood smallNotes ironwoodOne
          { changeValues := [zat 5_500], feePaid := zat 2_000 }) ∧
      sweepSearch.sweepList? noSplits payIronwood smallNotes ironwoodOne twoListPlan firstList =
        some (1, ironwoodOne, { changeValues := [zat 5_600], feePaid := zat 2_000 }) ∧
      sweepSearch.sweepList? noSplits payIronwood smallNotes ironwoodOne twoListPlan secondList =
        some (3, ironwoodOne, { changeValues := [zat 6_200], feePaid := zat 4_000 }) ∧
      sweepSearch.sweepLists? noSplits payIronwood smallNotes ironwoodOne twoListPlan =
        some ([note 100 1], ironwoodOne,
          { changeValues := [zat 5_600], feePaid := zat 2_000 }) := by
  decide

/-! ## A split in another value pool -/

/-- The fixed context `requestSearch` with one payment of 40,000 in Sapling, the dust action
`reject` with the policy dust threshold 1,000, and the ZIP 317 rule with the marginal fee 1,000 and
2 grace actions. The change strategy lists one change output in Sapling for the attempt in the value
pool of the payments, and one change output in Sapling and then one in Ironwood for every other
attempt. -/
def otherSearch : SearchContext :=
  { requestSearch with
    payouts := { payments := fun | .sapling => [40_000] | _ => [], transparentPayments := [],
                 ephemeralOutput := none, zip233Amount := 0 }
    settings := { rejectSettings with
      dustPolicy := { action := .reject, dustThreshold := 1_000 } }
    feeRule := .zip317 1_000 2
    changeModes := fun k _ => match k with
      | .paymentPool => [saplingOne]
      | .general => [saplingOne, ironwoodOne] }

/-- The fixed context `otherSearch` has the guarantees, by `decide`. -/
theorem otherSearch_guarantees : otherSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Lists with splits for the further notes of a candidate: with two further notes, two change
outputs in Sapling with the least values 2,000 and 2,000 before the list of `otherSearch`; with
every other number of further notes, `none`, the list of the change strategy with one change output
for that candidate. Storage gave an answer to the request to storage before the choice of the change
mode, and a policy can return different lists for different further notes. -/
def splitOnTwo : List Note → Option (AttemptKind → PoolSet → List ChangeMode) := fun e =>
  if e.length = 2 then
    some (fun k U => splitOf .sapling [2_000, 2_000] :: otherSearch.changeModes k U)
  else none

/-- `splitOnTwo` holds lists with splits for every list of further notes. -/
theorem splitOnTwo_splitsFor : ∀ e, otherSearch.SplitsFor (splitOnTwo e) := by
  intro e f hf k
  by_cases he : e.length = 2
  · rw [splitOnTwo, ite_eq_left he] at hf
    rw [← Option.some.inj hf]
    cases k <;> decide
  · rw [splitOnTwo, ite_eq_right he] at hf
    nomatch hf

/-- A sweep plan with two Ironwood notes of 1,000 each, worth no more than the floor, and at most 10
logical actions. -/
def otherPlan : SweepPlan :=
  { pool := .ironwood, maxActions := 10, lists := [[note 1_000 1, note 1_000 2]] }

/-- The managed value pool Ironwood is not the value pool of the change. The result has the
Ironwood note of 50,000 and one change output in Sapling, where the payment is: the Sapling bundle
has two real outputs. With both notes of the plan, the change strategy lists two change outputs in
Sapling first, and the choice returns that split: the Sapling bundle would have three real outputs.
The wallet does not keep that candidate. With one note, the change strategy lists no split, the
choice returns one change output in Sapling, the Sapling bundle keeps its two real outputs, and the
wallet keeps the candidate. -/
example :
    (otherSearch.runRequest (unlockedLists resultNotes resultNotes)).map SearchRun.outcome =
        .ok (.result ironwoodAttempt resultNotes saplingOne
          { changeValues := [zat 6_000], feePaid := zat 4_000 }) ∧
      otherSearch.chooseChangeMode ironwoodAttempt
          (Candidate.ofNotes (notesOf [] [] [note 50_000 0, note 1_000 1, note 1_000 2]))
          (otherSearch.modesFor (splitOnTwo [note 1_000 1, note 1_000 2]) ironwoodAttempt.kind
            ironwoodAttempt.sources) =
        .passes (splitOf .sapling [2_000, 2_000])
          { changeValues := [zat 3_000, zat 3_000], feePaid := zat 6_000 } ∧
      otherSearch.sweepBalance? splitOnTwo ironwoodAttempt resultNotes saplingOne otherPlan
        [note 1_000 1, note 1_000 2] = none ∧
      otherSearch.proposeRequest (unlockedLists resultNotes resultNotes) splitOnTwo
          (some otherPlan) =
        .ok (.result
          { attempt := ironwoodAttempt, notes := notesOf [] [] [note 50_000 0, note 1_000 1],
            changeMode := saplingOne,
            balance := { changeValues := [zat 7_000], feePaid := zat 4_000 } }) := by
  decide

/-! ## A sweep with which the change becomes fee -/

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

/-- A sweep with which the change becomes fee. The unswept proposal has the change 5,500 and the fee
2,000. With both notes of the plan, the mode fee is 3,000 and the surplus 4,700 is below the policy
dust threshold and at most the cap, so under `addDustToFee` the transaction pays 7,700 and has a
change output worth 0. The wallet keeps the candidate: no condition of a sweep is about the fee.
The change of 5,500 and the 200 of the swept notes go to the fee. -/
example :
    (dustToFeeSearch.runRequest (unlockedLists smallNotes smallNotes)).map SearchRun.outcome =
        .ok (.result payIronwood smallNotes ironwoodOne
          { changeValues := [zat 5_500], feePaid := zat 2_000 }) ∧
      dustToFeeSearch.proposeRequest (unlockedLists smallNotes smallNotes) noSplits
          (some firstListPlan) =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] (note 47_500 0 :: firstList),
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 0], feePaid := zat 7_700 } }) := by
  decide

/-! ## The theorems applied to these values -/

/-- The bundles outside the managed value pool, by `SweepPlan.LayoutHolds.shielded_eq` with
`SearchContext.sweep_layoutHolds`: the Sapling bundle of the proposal of the sweep of `threePlan` is
the Sapling bundle of the unswept proposal. -/
example :
    (sweepSearch.layout.layout (sweepSearch.attemptContext payIronwood)
        (sweepSearch.sweep noSplits payIronwood resultNotes ironwoodOne resultBalance
          threePlan).changeMode
        (Candidate.ofNotes (sweepSearch.sweep noSplits payIronwood resultNotes ironwoodOne
          resultBalance threePlan).notes).counts).shielded .sapling =
      (sweepSearch.layout.layout (sweepSearch.attemptContext payIronwood) ironwoodOne
        (Candidate.ofNotes resultNotes).counts).shielded .sapling :=
  (SearchContext.sweep_layoutHolds (by decide)).shielded_eq (by decide)

/-- The change outside the managed value pool, by `SweepPlan.LayoutHolds.changePool_eq_some_iff`
and `SweepPlan.LayoutHolds.changeCountIn_eq`: in the proposal of the sweep of `otherPlan`, the
change goes to Sapling as in the unswept proposal, with one change output. -/
example :
    (changePool (otherSearch.sweep splitOnTwo ironwoodAttempt resultNotes saplingOne
        { changeValues := [zat 6_000], feePaid := zat 4_000 } otherPlan).changeMode.destination =
        some .sapling ↔ changePool saplingOne.destination = some .sapling) ∧
      changeCountIn (otherSearch.sweep splitOnTwo ironwoodAttempt resultNotes saplingOne
        { changeValues := [zat 6_000], feePaid := zat 4_000 } otherPlan).changeMode.destination
        .sapling = changeCountIn saplingOne.destination .sapling := by
  have hl := SearchContext.sweep_layoutHolds (sc := otherSearch) (splitsOf := splitOnTwo)
    (a := ironwoodAttempt) (notes := resultNotes) (mu := saplingOne)
    (bu := { changeValues := [zat 6_000], feePaid := zat 4_000 }) (plan := otherPlan) (by decide)
  exact ⟨(hl.changePool_eq_some_iff (by decide)).1,
    hl.changeCountIn_eq (by decide)⟩

end InputSelection.Examples.SweepStepCases
