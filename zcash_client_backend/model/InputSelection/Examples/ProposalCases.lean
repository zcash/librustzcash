import InputSelection.ProposalSound
import InputSelection.Examples.Fixtures

/-!
# Examples for the change mode of a proposal

Most examples use the fixed context `requestSearch` of the module `Fixtures`: every value pool open,
one payment of 40,000 in Ironwood, the dust action `reject` with the policy dust threshold 5,000,
the division in equal parts, the fixed fee 10,000, the default limits, and one change output in
Ironwood for every attempt. It has the guarantees. The fixed contexts of this module change some of
its values or of the values of `evalSearch` of the module `Fixtures`, and each has the guarantees
(`maxNoteSearch_guarantees`, `limitTwoSearch_guarantees`, `orderSearch_guarantees`,
`closedOrchardSearch_guarantees`, `closedSourcesSearch_guarantees`). `decide` evaluates the function
for a request, the evaluation of a candidate and the choice of the change mode on these values.

The examples of the module:

* lists that are lists with splits, and lists that are not: a change mode with two change outputs
  after the change mode with one change output of its value pool, a change mode with two change
  outputs in a value pool of no change mode of the first list, two change modes of one value pool
  with the same number of change outputs or in increasing number, and a list with the change modes
  with one change output in another order;
* a result whose unswept proposal has two change outputs, and the same result with a split whose
  least values the surplus does not cover, whose unswept proposal has one change output;
* the case of a split whose fee is not available: one Ironwood note worth `MAX_MONEY`, where the
  wallet skips the split, while an evaluation over the same list would end with the error of the
  fee rule (`maxNoteSearch`);
* a split that breaks a limit, which the wallet goes past by the limit test (`limitTwoSearch`);
* two splits of one value pool in decreasing number of change outputs, of which the first fails
  the balance test and the second passes;
* a split with least values below the policy dust threshold under `reject`, which the change
  strategy cannot list, and which a list with splits can hold: the list does not satisfy the
  hypothesis on listing of `SearchContext.ProposalSound.dustThreshold_le_of_listable`;
* the change modes with one change output in another order than the list of the attempt, over which
  the choice ends with the error of the fee rule for the candidate of a passing evaluation
  (`orderSearch`);
* for one candidate in one attempt, a split in a value pool in the first stage of closure whose
  change mode with one change output fails rule V2, so that the change of the choice goes to another
  value pool than the change of the evaluation (`closedOrchardSearch`);
* a full request with Sapling and Orchard in the first stage of closure, whose result has its
  change in Sapling and whose unswept proposal has its change in Orchard, split
  (`closedSourcesSearch`), with the theorems `SearchContext.chooseChangeMode_passes_split` and
  `SearchContext.exists_after_passesLimitTest` applied to it;
* a list without the change mode of the result, which is not a list with splits, and over which
  the choice returns no change mode.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ProposalCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne orchardOne saplingOne zat note unlockedLists notesOf requestSearch payIronwood
    ironwoodAttempt evalSearch fromNU8 rejectSettings partialContext_validEstimate stylesFromNU6_3)

/-! ## Change modes with splits -/

/-- The change outputs of a split with the least values `l`. The argument `h` is a proof that `l`
has at least two elements and that each element of `l` is at least every later element, which
`decide` supplies for a literal list. -/
def splitOutputs (l : List Nat)
    (h : 2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) := by decide) : ChangeOutputs :=
  .split { leastValues := l, two_le_length := h.1, largestFirst := h.2 }

/-- Two or more change outputs in the value pool `x` with the least values `l`. The argument `h` is
a proof that `l` has at least two elements and that each element of `l` is at least every later
element, which `decide` supplies for a literal list. -/
def splitOf (x : Pool) (l : List Nat)
    (h : 2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) := by decide) : ChangeMode :=
  .shielded x (splitOutputs l h)

/-- Two change outputs in Sapling with the least values 20,000 and 20,000. -/
def saplingSplit : ChangeMode := splitOf .sapling [20_000, 20_000]

/-- Two change outputs in Ironwood with the least values 20,000 and 20,000. -/
def splitTwo : ChangeMode := splitOf .ironwood [20_000, 20_000]

/-- Three change outputs in Ironwood with the least values 20,000, 20,000 and 20,000. -/
def splitThree : ChangeMode := splitOf .ironwood [20_000, 20_000, 20_000]

/-! ## Lists with splits -/

/-- Lists with splits for the list of one change output in Sapling and then one in Ironwood: the
list itself; and the list with three and then two change outputs in Ironwood directly before the
change mode with one change output in Ironwood. -/
example :
    ListWithSplits [saplingOne, ironwoodOne] [saplingOne, ironwoodOne] ∧
      ListWithSplits [saplingOne, ironwoodOne] [saplingOne, splitThree, splitTwo, ironwoodOne] := by
  decide

/-- Lists that are not lists with splits for the list of one change output in Ironwood, or of one
change output in Sapling and then one in Ironwood:

* a change mode with two change outputs after the change mode with one change output of its value
  pool;
* a change mode with two change outputs in Sapling, a value pool of no change mode of the first
  list;
* two change modes of one value pool with the same number of change outputs;
* two change modes of one value pool in increasing number of change outputs;
* a change mode with two change outputs in Ironwood that is not directly before the change mode
  with one change output in Ironwood;
* the change modes with one change output in another order. -/
example :
    ¬ ListWithSplits [ironwoodOne] [ironwoodOne, splitTwo] ∧
      ¬ ListWithSplits [ironwoodOne] [saplingSplit, ironwoodOne] ∧
      ¬ ListWithSplits [ironwoodOne] [splitTwo, splitOf .ironwood [30_000, 10_000], ironwoodOne] ∧
      ¬ ListWithSplits [ironwoodOne] [splitTwo, splitThree, ironwoodOne] ∧
      ¬ ListWithSplits [saplingOne, ironwoodOne] [splitTwo, saplingOne, ironwoodOne] ∧
      ¬ ListWithSplits [saplingOne, ironwoodOne] [ironwoodOne, saplingOne] := by
  decide

/-! ## A result with a split -/

/-- One Ironwood note of 100,000. -/
def hundredLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 100_000 0]) (notesOf [] [] [note 100_000 0])

/-- The candidate of the Ironwood note of 100,000. -/
def hundredCandidate : Candidate := Candidate.ofNotes (notesOf [] [] [note 100_000 0])

/-- A result with one change output: 100,000 pays the payment of 40,000, the fee 10,000 and the
change 50,000. Over the list with two change outputs of 20,000 each before one change output, the
unswept proposal has the two change outputs. The surplus 50,000 covers the least values: each
change output receives its least value and half of the remaining 10,000. -/
example :
    (requestSearch.runRequest hundredLists).map SearchRun.outcome =
        .ok (.result payIronwood (notesOf [] [] [note 100_000 0]) ironwoodOne
          { changeValues := [zat 50_000], feePaid := zat 10_000 }) ∧
      ListWithSplits [ironwoodOne] [splitTwo, ironwoodOne] ∧
      requestSearch.unsweptProposal payIronwood (notesOf [] [] [note 100_000 0]) ironwoodOne
          { changeValues := [zat 50_000], feePaid := zat 10_000 } (some [splitTwo, ironwoodOne]) =
        .passes splitTwo { changeValues := [zat 25_000, zat 25_000], feePaid := zat 10_000 } := by
  decide

/-- The same result with two change outputs of 30,000 each. The surplus 50,000 does not cover the
least values, so the split fails rule V1, and the unswept proposal has the change mode and the
balance of the result. Without a list from storage, the unswept proposal is the result too. -/
example :
    ListWithSplits [ironwoodOne] [splitOf .ironwood [30_000, 30_000], ironwoodOne] ∧
      requestSearch.unsweptProposal payIronwood (notesOf [] [] [note 100_000 0]) ironwoodOne
          { changeValues := [zat 50_000], feePaid := zat 10_000 }
          (some [splitOf .ironwood [30_000, 30_000], ironwoodOne]) =
        .passes ironwoodOne { changeValues := [zat 50_000], feePaid := zat 10_000 } ∧
      requestSearch.unsweptProposal payIronwood (notesOf [] [] [note 100_000 0]) ironwoodOne
          { changeValues := [zat 50_000], feePaid := zat 10_000 } none =
        .passes ironwoodOne { changeValues := [zat 50_000], feePaid := zat 10_000 } := by
  decide

/-- Two splits of one value pool in decreasing number of change outputs. Three change outputs of
20,000 each fail rule V1: 60,000 exceeds the surplus 50,000. Two change outputs of 20,000 each
pass. -/
example :
    ListWithSplits [ironwoodOne] [splitThree, splitTwo, ironwoodOne] ∧
      requestSearch.balanceCall payIronwood hundredCandidate splitThree =
        .fails (.changeBelowThreshold (zat 50_000)) ∧
      requestSearch.chooseChangeMode payIronwood hundredCandidate
          [splitThree, splitTwo, ironwoodOne] =
        .passes splitTwo { changeValues := [zat 25_000, zat 25_000], feePaid := zat 10_000 } := by
  decide

/-! ## A split whose fee is not available -/

/-- The fixed context `requestSearch` with one payment of 10,000 in Ironwood, the ZIP 317 rule with
the marginal fee `MAX_MONEY / 2 - 10,000` and 2 grace actions, and the limit 3 on the ZIP 218
number of each bundle and on their sum. The layout context `nu8Layout` of `requestSearch` has the
default padding. -/
def maxNoteSearch : SearchContext :=
  { requestSearch with
    payouts := { payments := fun | .ironwood => [10_000] | _ => [], transparentPayments := [],
                 ephemeralOutput := none, zip233Amount := 0 }
    feeRule := .zip317 (MAX_MONEY / 2 - 10_000) 2
    limits := { bundleLimit := fun _ => 3, globalLimit := 3, sizeBound := 320_000 } }

/-- The fixed context `maxNoteSearch` has the guarantees, by `decide`. -/
theorem maxNoteSearch_guarantees : maxNoteSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One Ironwood note worth `MAX_MONEY`. -/
def maxNoteLists : SearchLists :=
  unlockedLists (notesOf [] [] [note MAX_MONEY 0]) (notesOf [] [] [note MAX_MONEY 0])

/-- The candidate of the Ironwood note worth `MAX_MONEY`. -/
def maxNoteCandidate : Candidate := Candidate.ofNotes (notesOf [] [] [note MAX_MONEY 0])

/-- Two change outputs in Ironwood with the least values 5,000 and 5,000. -/
def splitFiveThousand : ChangeMode := splitOf .ironwood [5_000, 5_000]

/-- The split with an unavailable fee. With one change output, the Ironwood bundle has one spend
and two outputs, so two actions; the fee is twice the marginal fee, `MAX_MONEY - 20,000`, and the
change is 10,000. The search has a result and no error. With two change outputs of at least 5,000
each, the bundle has three actions, within the limits; the fee is three times the marginal fee,
above `MAX_MONEY`, so the call ends with the error of the fee rule. The wallet skips the split, and
the unswept proposal has the change mode and the balance of the result. An evaluation over the same
list, which ends at every error of the fee rule, would end with that error. -/
example :
    (maxNoteSearch.runRequest maxNoteLists).map SearchRun.outcome =
        .ok (.result payIronwood (notesOf [] [] [note MAX_MONEY 0]) ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat (MAX_MONEY - 20_000) }) ∧
      ListWithSplits [ironwoodOne] [splitFiveThousand, ironwoodOne] ∧
      maxNoteSearch.PassesLimitTest payIronwood maxNoteCandidate splitFiveThousand ∧
      maxNoteSearch.balanceCall payIronwood maxNoteCandidate splitFiveThousand =
        .ends .feeUnavailable ∧
      maxNoteSearch.SkipsSplit payIronwood maxNoteCandidate splitFiveThousand ∧
      maxNoteSearch.unsweptProposal payIronwood (notesOf [] [] [note MAX_MONEY 0]) ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat (MAX_MONEY - 20_000) }
          (some [splitFiveThousand, ironwoodOne]) =
        .passes ironwoodOne { changeValues := [zat 10_000], feePaid := zat (MAX_MONEY - 20_000) } ∧
      (maxNoteSearch.evaluateFrom payIronwood maxNoteCandidate [splitFiveThousand, ironwoodOne]
        none).outcome = .error .feeUnavailable := by
  decide

/-! ## A split that breaks a limit -/

/-- The fixed context `requestSearch` with the limit 2 on the ZIP 218 number of the Ironwood
bundle. -/
def limitTwoSearch : SearchContext :=
  { requestSearch with
    limits := { requestSearch.limits with
      bundleLimit := fun | .ironwood => 2 | x => requestSearch.limits.bundleLimit x } }

/-- The fixed context `limitTwoSearch` has the guarantees, by `decide`. -/
theorem limitTwoSearch_guarantees : limitTwoSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- A split that breaks a limit. With one change output, the Ironwood bundle has two actions, and
the search has a result. With two change outputs, the bundle has three actions, which breaks the
limit 2. The wallet goes past the split by the limit test, and the unswept proposal has one change
output. -/
example :
    (limitTwoSearch.runRequest hundredLists).map SearchRun.outcome =
        .ok (.result payIronwood (notesOf [] [] [note 100_000 0]) ironwoodOne
          { changeValues := [zat 50_000], feePaid := zat 10_000 }) ∧
      ¬ limitTwoSearch.PassesLimitTest payIronwood hundredCandidate splitTwo ∧
      limitTwoSearch.unsweptProposal payIronwood (notesOf [] [] [note 100_000 0]) ironwoodOne
          { changeValues := [zat 50_000], feePaid := zat 10_000 } (some [splitTwo, ironwoodOne]) =
        .passes ironwoodOne { changeValues := [zat 50_000], feePaid := zat 10_000 } := by
  decide

/-! ## Least values below the policy dust threshold -/

/-- One Ironwood note of 56,000. -/
def smallLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 56_000 0]) (notesOf [] [] [note 56_000 0])

/-- A split whose least values are below the policy dust threshold. The surplus is 6,000, at least
the policy dust threshold 5,000, so one change output passes under `reject`. Two change outputs of
at least 3,000 each do not satisfy the condition for listing a split under `reject`
(`ChangeOutputs.Listable`). A list with splits can still hold them: the list is a list with splits,
and it does not satisfy the hypothesis on listing of
`SearchContext.ProposalSound.dustThreshold_le_of_listable`. The unswept proposal then has two change
outputs of 3,000, each below the policy dust threshold. -/
example :
    (requestSearch.runRequest smallLists).map SearchRun.outcome =
        .ok (.result payIronwood (notesOf [] [] [note 56_000 0]) ironwoodOne
          { changeValues := [zat 6_000], feePaid := zat 10_000 }) ∧
      ¬ ChangeOutputs.Listable requestSearch.settings.dustPolicy (splitOutputs [3_000, 3_000]) ∧
      ListWithSplits [ironwoodOne] [splitOf .ironwood [3_000, 3_000], ironwoodOne] ∧
      requestSearch.unsweptProposal payIronwood (notesOf [] [] [note 56_000 0]) ironwoodOne
          { changeValues := [zat 6_000], feePaid := zat 10_000 }
          (some [splitOf .ironwood [3_000, 3_000], ironwoodOne]) =
        .passes (splitOf .ironwood [3_000, 3_000])
          { changeValues := [zat 3_000, zat 3_000], feePaid := zat 10_000 } := by
  decide

/-! ## Change modes with one change output in another order -/

/-- The fixed context `maxNoteSearch` with the default limits, and a change strategy that lists one
change output in Ironwood for the attempt of the kind `paymentPool`, and one change output in
Ironwood and then one in Sapling for every attempt of the kind `general`. -/
def orderSearch : SearchContext :=
  { maxNoteSearch with
    limits := requestSearch.limits
    changeModes := fun k _ => match k with
      | .paymentPool => [ironwoodOne]
      | .general => [ironwoodOne, saplingOne] }

/-- The fixed context `orderSearch` has the guarantees, by `decide`. -/
theorem orderSearch_guarantees : orderSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The change modes with one change output in another order. In the attempt of the kind `general`
in Ironwood, the evaluation of the candidate of the Ironwood note worth `MAX_MONEY` passes in the
first change mode, one change output in Ironwood, and the wallet makes no call for one change output
in Sapling. With one change output in Sapling, the Sapling bundle adds two logical actions, and the
fee is above `MAX_MONEY`. The list with the two change modes in the other order is not a list with
splits for the list of the attempt, and the choice over it ends with the error of the fee rule. -/
example :
    (orderSearch.evaluate ironwoodAttempt maxNoteCandidate none).outcome =
        .passes ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat (MAX_MONEY - 20_000) } ∧
      ¬ ListWithSplits [ironwoodOne, saplingOne] [saplingOne, ironwoodOne] ∧
      orderSearch.chooseChangeMode ironwoodAttempt maxNoteCandidate [saplingOne, ironwoodOne] =
        .error .feeUnavailable := by
  decide

/-! ## A split in another value pool of the change -/

/-- Two change outputs in Orchard with the least values 10,000 and 10,000. -/
def orchardSplit : ChangeMode := splitOf .orchard [10_000, 10_000]

/-- The fixed context `evalSearch` of the module `Fixtures`, with Orchard in the first stage of
closure and the standard ZIP 317 rule with the marginal fee 5,000, and a change strategy that lists
one change output in Orchard and then one in Ironwood for every attempt of the kind `general` with
Orchard as a source value pool. For every other attempt it lists one change output in Ironwood. -/
def closedOrchardSearch : SearchContext :=
  { evalSearch with
    changeModes := fun k U => match k with
      | .paymentPool => [ironwoodOne]
      | .general => if U .orchard then [orchardOne, ironwoodOne] else [ironwoodOne] }

/-- The fixed context `closedOrchardSearch` has the guarantees, by `decide`. -/
theorem closedOrchardSearch_guarantees : closedOrchardSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The attempt of the kind `general` with the source value pools Orchard and Ironwood and the
unlocked lock class alone. -/
def orchardIronwood : Attempt :=
  { sources := PoolSet.ofBools false true true
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- The candidate of an Orchard note of 30,000 and an Ironwood note of 60,000. -/
def orchardIronwoodCandidate : Candidate :=
  Candidate.ofNotes (notesOf [] [note 30_000 0] [note 60_000 1])

/-- A split in another value pool of the change, for one candidate. With one change output in
Orchard, the transaction has four logical actions and the fee 20,000. Rule V2 fails for Orchard: the
Ironwood input total 60,000 is not less than the payment 40,000 plus the fee 20,000. The evaluation
passes with one change output in Ironwood. With two change outputs in Orchard, the transaction has
five logical actions and the fee 25,000, and rule V2 holds for Orchard: 60,000 is less than 65,000.
The choice returns the split in Orchard. So the change of the choice goes to Orchard, and the change
of the evaluation goes to Ironwood. The Orchard outputs of 25,000 are less than the Orchard input
total of 30,000.

The example compares an evaluation and a choice for one candidate in one attempt. It is not a result
of the search over the attempts: with these two notes alone, the attempt in the value pool of the
payments already has a result in Ironwood. The fixture lists Orchard, a value pool in the first
stage of closure, before Ironwood, an open value pool in which the account can receive change.
The full request after this example has its result in the attempt with both source value pools. -/
example :
    (closedOrchardSearch.evaluate orchardIronwood orchardIronwoodCandidate none).outcome =
        .passes ironwoodOne { changeValues := [zat 30_000], feePaid := zat 20_000 } ∧
      closedOrchardSearch.balanceCall orchardIronwood orchardIronwoodCandidate orchardOne =
        .fails (.closedPoolDeposit .orchard none) ∧
      ListWithSplits [orchardOne, ironwoodOne] [orchardSplit, orchardOne, ironwoodOne] ∧
      closedOrchardSearch.chooseChangeMode orchardIronwood orchardIronwoodCandidate
          [orchardSplit, orchardOne, ironwoodOne] =
        .passes orchardSplit
          { changeValues := [zat 12_500, zat 12_500], feePaid := zat 25_000 } := by
  decide

/-! ## A full request with a split in another value pool of the change -/

/-- The fixed context `requestSearch` of the module `Fixtures`, with the closure states from NU8
(Sapling and Orchard in the first stage of closure, Ironwood open), the dust action `reject` with
the policy dust threshold 11,000, an account that can receive change in Sapling and Orchard only,
and the standard ZIP 317 rule with the marginal fee 5,000. For every attempt, the change strategy
lists one change output in Orchard when Orchard is a source value pool, and then one change output
in Sapling when Sapling is a source value pool. The layout context `nu8Layout` of `requestSearch`
has the default padding, and the limits are the default limits. -/
def closedSourcesSearch : SearchContext :=
  { requestSearch with
    closures := fromNU8
    settings := { rejectSettings with
      dustPolicy := { action := .reject, dustThreshold := 11_000 } }
    canReceiveChange := PoolSet.ofBools true true false
    feeRule := .standard 5_000
    changeModes := fun _ U =>
      (if U .orchard then [orchardOne] else []) ++ (if U .sapling then [saplingOne] else []) }

/-- The fixed context `closedSourcesSearch` has the guarantees, by `decide`. -/
theorem closedSourcesSearch_guarantees : closedSourcesSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 70,000 and one unlocked Orchard note of 30,000. -/
def seventyThirtyLists : SearchLists :=
  unlockedLists (notesOf [note 70_000 0] [note 30_000 0] [])
    (notesOf [note 70_000 0] [note 30_000 0] [])

/-- The attempt of the kind `general` with the source value pools Sapling and Orchard and the
unlocked lock class alone. -/
def saplingOrchardAttempt : Attempt :=
  { sources := PoolSet.ofBools true true false
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- The candidate of the Sapling note of 70,000 and the Orchard note of 30,000. -/
def seventyThirtyCandidate : Candidate :=
  Candidate.ofNotes (notesOf [note 70_000 0] [note 30_000 0] [])

/-- Two change outputs in Orchard with the least values 11,000 and 11,000. -/
def orchardSplitEleven : ChangeMode := splitOf .orchard [11_000, 11_000]

/-- A full request whose unswept proposal has its change in another value pool than its result. In
the attempt in Sapling alone, one change output in Sapling has four logical actions and the fee
20,000, and the change is 10,000, below the policy dust threshold 11,000. In the attempt in Sapling
and Orchard, the candidate of both notes has six logical actions and the fee 30,000 with one change
output. Rule V2 fails for one change output in Orchard: the Sapling input total 70,000 is not less
than the payment 40,000 plus the fee 30,000. One change output in Sapling passes with the change
30,000, and the search has its result there. Two change outputs in Orchard with the least values
11,000 each have seven logical actions and the fee 35,000. Rule V2 holds for Orchard: 70,000 is less
than 75,000. Each least value is at least the policy dust threshold, so the change strategy can list
the split. The unswept proposal has two change outputs of 12,500 in Orchard: 25,000, less than the
Orchard input total 30,000. -/
example :
    (closedSourcesSearch.runRequest seventyThirtyLists).map SearchRun.outcome =
        .ok (.result saplingOrchardAttempt (notesOf [note 70_000 0] [note 30_000 0] [])
          saplingOne { changeValues := [zat 30_000], feePaid := zat 30_000 }) ∧
      closedSourcesSearch.balanceCall saplingOrchardAttempt seventyThirtyCandidate orchardOne =
        .fails (.closedPoolDeposit .orchard none) ∧
      ListWithSplits [orchardOne, saplingOne] [orchardSplitEleven, orchardOne, saplingOne] ∧
      ChangeOutputs.Listable closedSourcesSearch.settings.dustPolicy
        (splitOutputs [11_000, 11_000]) ∧
      closedSourcesSearch.unsweptProposal saplingOrchardAttempt
          (notesOf [note 70_000 0] [note 30_000 0] []) saplingOne
          { changeValues := [zat 30_000], feePaid := zat 30_000 }
          (some [orchardSplitEleven, orchardOne, saplingOne]) =
        .passes orchardSplitEleven
          { changeValues := [zat 12_500, zat 12_500], feePaid := zat 35_000 } := by
  decide

/-- The order of preference, by `SearchContext.chooseChangeMode_passes_split`: the choice of the
full request returns the split in Orchard, so for no change mode before it is the candidate both
within the limits and admissible, and one change output in Orchard comes after it. -/
example :
    ∃ pre post, [orchardSplitEleven, orchardOne, saplingOne] = pre ++ orchardSplitEleven :: post ∧
      (∀ m' ∈ pre, ¬ (closedSourcesSearch.PassesLimitTest saplingOrchardAttempt
          seventyThirtyCandidate m' ∧
        Admissible (closedSourcesSearch.attemptContext saplingOrchardAttempt)
          seventyThirtyCandidate m')) ∧
      ∃ m₀ ∈ post, m₀ ∈ [orchardOne, saplingOne] ∧ m₀.target = orchardSplitEleven.target :=
  SearchContext.chooseChangeMode_passes_split (sc := closedSourcesSearch)
    (a := saplingOrchardAttempt) (c := seventyThirtyCandidate)
    (b := { changeValues := [zat 12_500, zat 12_500], feePaid := zat 35_000 })
    (by decide) (by decide) (by decide)

/-- The change mode with one change output after the split, by
`SearchContext.exists_after_passesLimitTest`: one change output in Orchard passes the limit test,
and its surplus is at least the surplus 25,000 of the split. Rule V2 still fails for one change
output in Orchard, as the previous example shows. -/
example :
    ∃ m₀ ∈ [orchardOne, saplingOne], m₀ ∈ [orchardOne, saplingOne] ∧
      m₀.target = orchardSplitEleven.target ∧
      closedSourcesSearch.PassesLimitTest saplingOrchardAttempt seventyThirtyCandidate m₀ ∧
      (closedSourcesSearch.attemptContext saplingOrchardAttempt).surplus seventyThirtyCandidate
          orchardSplitEleven ≤
        (closedSourcesSearch.attemptContext saplingOrchardAttempt).surplus seventyThirtyCandidate
          m₀ :=
  SearchContext.exists_after_passesLimitTest (pre := [])
    (modes := [orchardSplitEleven, orchardOne, saplingOne]) (by decide) rfl (by decide)
    (partialContext_validEstimate stylesFromNU6_3).monotone (by decide)

/-! ## A list without the change mode of the result -/

/-- A list without the change mode of the result. The list of one change output in Sapling is not
a list with splits for the list of one change output in Ironwood. The candidate of the result fails
rule V3 in it, and the choice over it returns no change mode. -/
example :
    ¬ ListWithSplits [ironwoodOne] [saplingOne] ∧
      requestSearch.chooseChangeMode payIronwood hundredCandidate [saplingOne] =
        .noChangeMode := by
  decide

end InputSelection.Examples.ProposalCases
