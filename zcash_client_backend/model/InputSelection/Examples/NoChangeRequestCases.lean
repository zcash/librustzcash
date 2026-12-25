import InputSelection.NoChangeProposal
import InputSelection.Examples.RequestFixtures
import InputSelection.Examples.SweepFixtures
import InputSelection.Examples.NoChangeFixtures

/-!
# Examples for requests without a change output

Requests with two transparent payments of 25,000 and notes in Ironwood. For most requests, the
change strategy lists a change mode without a change output and then one P2PKH change output. An
Ironwood bundle with one or two spends has two logical actions, so the mode fee is 4,000 without a
change output and 5,000 with one.

The lists of change modes of this module are for tests of the general functions. A change strategy
of the wallet lists no shielded change mode together with a transparent one. Without a change memo,
every list of a change strategy of the wallet starts with a change mode without a change output.

The examples are:

* an exact payment, and a small surplus under each dust action;
* a record of a change mode without a change output before a record of the P2PKH change output, and
  before a result;
* a change mode without a change output as the only change mode;
* the search after an auxiliary fee that is not available;
* a dust note that is no free input;
* a sweep for an unswept proposal without a change output;
* the all-notes calls, and the reason "insufficient funds";
* the theorems about the report and the proposal, instantiated.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.NoChangeRequestCases

open InputSelection
open InputSelection.Examples.Fixtures
  (zat note notesOf unlockedLists saplingOne ironwoodOne defaultLimits)
open InputSelection.Examples.TransparentFixtures (p2pkhMode v7Layout_validEstimate)
open InputSelection.Examples.SweepFixtures (noSplits onePlan)
open InputSelection.Examples.RequestFixtures (generalIronwood oneIronwood)
open InputSelection.Examples.NoChangeFixtures

/-- The proposal without a change output, with the Ironwood notes `notes` and the fee `fee`. -/
def withoutChange (notes : List Note) (fee : Zatoshis) : Proposal :=
  { attempt := generalIronwood, notes := notesOf [] [] notes, changeMode := noChangeThenP2pkh
    balance := { changeValues := [], feePaid := fee } }

/-- One Ironwood note of 54,000 pays the payments and the fee 4,000 exactly. Under every dust
action, the request has a result without a change output. -/
example (action : DustAction) :
    (noChangeSearch action 1_000).proposeRequest (oneIronwood 54_000) noSplits none =
      .ok (.result (withoutChange [note 54_000 0] (zat 4_000))) := by
  cases action <;> decide

/-- One Ironwood note of 54,100 leaves the surplus 100. Under `reject` and under `allowDustChange`,
the request has no result, and the reason is "the surplus has no destination" with the surplus 100.
Under `addDustToFee`, the transaction has no change output and pays 4,100. -/
example :
    (noChangeSearch .reject 1_000).runRequestReport (oneIronwood 54_100) =
        .ok (.failure (some (.surplusHasNoDestination (zat 100)))) ∧
      (noChangeSearch .allowDustChange 1_000).runRequestReport (oneIronwood 54_100) =
        .ok (.failure (some (.surplusHasNoDestination (zat 100)))) ∧
      (noChangeSearch .addDustToFee 1_000).proposeRequest (oneIronwood 54_100) noSplits none =
        .ok (.result (withoutChange [note 54_100 0] (zat 4_100))) := by
  decide

/-- Whether the search over the attempts has no result, and the surpluses of its two records: that
of a change mode with a change output, and that of a change mode without one. The argument `sc` is
the fixed context, and `lists` is the note lists. -/
def recordsOf (sc : SearchContext) (lists : SearchLists) :
    Except RequestError (Bool × Option Zatoshis × Option Zatoshis) :=
  (sc.runRequest lists).map fun run =>
    (decide (run.outcome = .noResult),
      run.records.withChange.map fun rec => rec.record.surplus,
      run.records.withoutChange.map fun rec => rec.record.surplus)

/-- The order of the two records in the search and in the report. Under `reject`, the wallet first
sets the record of the change mode without a change output, for the note of 54,100 alone, with the
surplus 100. With the note of 1,500 too, the P2PKH change output would hold 600, below the policy
dust threshold 1,000, and the wallet then sets the record of the P2PKH change output. The wallet
reports from that record: "change would be dust" with the surplus 600. The proof is
`decide +kernel`, because plain `decide` reaches the maximum recursion depth. -/
example :
    recordsOf (noChangeSearch .reject 1_000) (twoIronwood 54_100 1_500) =
        .ok (true, some (zat 600), some (zat 100)) ∧
      (noChangeSearch .reject 1_000).runRequestReport (twoIronwood 54_100 1_500) =
        .ok (.failure (some (.changeWouldBeDust (zat 600) (some (zat 1_000))))) := by
  decide +kernel

/-- A record of a change mode without a change output, and then a result. With the notes of 54,100
and 2,500, the P2PKH change output holds 1,600. The search has the record with the surplus 100 and a
result, and the wallet reports the result. -/
example :
    recordsOf (noChangeSearch .reject 1_000) (twoIronwood 54_100 2_500) =
        .ok (false, none, some (zat 100)) ∧
      (noChangeSearch .reject 1_000).runRequestReport (twoIronwood 54_100 2_500) =
        .ok (.result
          { attempt := generalIronwood, notes := notesOf [] [] [note 54_100 0, note 2_500 1]
            changeMode := p2pkhMode
            balance := { changeValues := [zat 1_600], feePaid := zat 5_000 } }) := by
  decide

/-- A change mode without a change output as the only change mode of every attempt. A note of 54,000
pays exactly. With a note of 54,001, the request has no result under every dust action, and the
surplus 1 has no destination. -/
example (action : DustAction) :
    let sc := noChangeSearchWith [noChangeLast] action 1_000
    sc.proposeRequest (oneIronwood 54_000) noSplits none =
        .ok (.result
          { withoutChange [note 54_000 0] (zat 4_000) with changeMode := noChangeLast }) ∧
      sc.runRequestReport (oneIronwood 54_001) =
        .ok (.failure (some (.surplusHasNoDestination (zat 1)))) := by
  cases action <;> decide

/-- The fixed context with the marginal fee 450,000,000,000,000, the limit 1 on the Sapling bundle,
and a change strategy that lists a change mode without a change output, its successor with one
change output in Sapling, and one change output in Ironwood. The mode fee is 1,800,000,000,000,000
without a change output and with change in Ironwood. With change in Sapling, the mode fee exceeds
`MAX_MONEY`. -/
def unavailableSearch : SearchContext :=
  { noChangeSearchWith [.noChangeOutput (some (.shielded .sapling)), saplingOne, ironwoodOne]
      .addDustToFee 1_000 with
    feeRule := .standard 450_000_000_000_000 .standardFromNU8
    limits := { defaultLimits with
      bundleLimit := fun
        | .sapling => 1
        | y => defaultLimits.bundleLimit y } }

/-- The search goes on after an auxiliary fee that is not available, for a request without a change
memo. The mode fee of the successor is absent, so the wallet admits no positive surplus without a
change output. Change in Sapling breaks the limit. The note of the first request leaves the surplus
1,000, the policy dust threshold. The candidate passes with one change output of 1,000 in Ironwood,
and no error ends the search. The note of the second request leaves the surplus 100. The wallet does
not admit it with the change in Ironwood either. The report is about the record of that change mode:
the change would be dust. -/
example :
    unavailableSearch.runRequestReport (oneIronwood 1_800_000_000_051_000) =
        .ok (.result
          { attempt := generalIronwood, notes := notesOf [] [] [note 1_800_000_000_051_000 0]
            changeMode := ironwoodOne
            balance :=
              { changeValues := [zat 1_000], feePaid := zat 1_800_000_000_000_000 } }) ∧
      unavailableSearch.runRequestReport (oneIronwood 1_800_000_000_050_100) =
        .ok (.failure (some (.changeWouldBeDust (zat 100) (some (zat 1_000))))) := by
  decide

/-- The note lists with one Ironwood note of 54,100 and one Ironwood dust note of 500. -/
def withDust : SearchLists :=
  unlockedLists (notesOf [] [] [note 54_100 0]) (notesOf [] [] [note 54_100 0, note 500 1])

/-- No free input without a change output. The dust note of 500 would leave the mode fee at 4,000.
Under `addDustToFee`, the transaction without it pays 4,100, and with it the transaction would pay
4,600. The wallet adds no free input. -/
example :
    (noChangeSearch .addDustToFee 1_000).dustIn withDust generalIronwood .ironwood = [note 500 1] ∧
      (noChangeSearch .addDustToFee 1_000).proposeRequest withDust noSplits none =
        .ok (.result (withoutChange [note 54_100 0] (zat 4_100))) := by
  decide

/-- The fixed context `noChangeSearchWith` with a change mode without a change output and then one
change output in Ironwood, under `addDustToFee` with the policy dust threshold 1,000. -/
def shieldedSearch : SearchContext :=
  noChangeSearchWith [noChangeThenIronwood, ironwoodOne] .addDustToFee 1_000

/-- A sweep for an unswept proposal without a change output. The note of 54,000 pays exactly. The
mode fee is 4,000 without a change output and with one in Ironwood, also with the further note of
the sweep.

With a further note of 1,500, the change output in Ironwood would hold 1,500, at least the policy
dust threshold 1,000. The choice returns that change output, the transaction still pays 4,000, and
the wallet keeps the note. With a further note of 500, the choice returns the change mode without a
change output, and the transaction would pay the 500 as fee. The outcome has no change output, and
it pays more above its mode fee than the unswept proposal. So the wallet does not keep the note, and
the proposal is the unswept proposal. -/
example :
    let unswept : Proposal :=
      { withoutChange [note 54_000 0] (zat 4_000) with changeMode := noChangeThenIronwood }
    shieldedSearch.proposeRequest (oneIronwood 54_000) noSplits none = .ok (.result unswept) ∧
      shieldedSearch.proposeRequest (oneIronwood 54_000) noSplits (some (onePlan 1_500)) =
        .ok (.result
          { attempt := generalIronwood, notes := notesOf [] [] [note 54_000 0, note 1_500 1]
            changeMode := ironwoodOne
            balance := { changeValues := [zat 1_500], feePaid := zat 4_000 } }) ∧
      shieldedSearch.chooseChangeMode generalIronwood
          (Candidate.ofNotes (notesOf [] [] [note 54_000 0, note 500 1]))
          [noChangeThenIronwood, ironwoodOne] =
        .passes noChangeThenIronwood { changeValues := [], feePaid := zat 4_500 } ∧
      shieldedSearch.proposeRequest (oneIronwood 54_000) noSplits (some (onePlan 500)) =
        .ok (.result unswept) := by
  decide

/-- The all-notes calls include the call for the change mode without a change output. One Ironwood
note of 53,999 is too low by 1 without a change output and by 1,001 with one, and the wallet has no
record. The reason is "insufficient funds" with the required amount 54,000 of the call without a
change output. Both listed change modes are searched change modes. The attempt has one source value
pool, so the wallet makes no binary search. -/
example :
    (noChangeSearch .reject 1_000).allNotesPairs (oneIronwood 53_999) =
        [(generalIronwood, noChangeThenP2pkh), (generalIronwood, p2pkhMode)] ∧
      (noChangeSearch .reject 1_000).searchedModes generalIronwood =
        [noChangeThenP2pkh, p2pkhMode] ∧
      (noChangeSearch .reject 1_000).runRequestReport (oneIronwood 53_999) =
        .ok (.failure (some (.insufficientFunds (zat 53_999) (some (zat 54_000))))) := by
  decide

/-! ## The theorems about the report and the proposal -/

/-- The reason "the surplus has no destination" has a positive surplus, by
`SearchContext.runRequestReport_surplusHasNoDestination_noChangeOutput`. -/
example {lists : SearchLists} {v : WalletView} {surplus : Zatoshis} (action : DustAction)
    (hagree : lists.AgreesWith v (noChangeSearch action 1_000).params)
    (h : (noChangeSearch action 1_000).runRequestReport lists =
      .ok (.failure (some (.surplusHasNoDestination surplus)))) : 0 < surplus.val :=
  (SearchContext.runRequestReport_surplusHasNoDestination_noChangeOutput
    (noChangeSearch_guarantees action) hagree v7Layout_validEstimate h).1

/-- Every proposal pays at most the cap 20,000 above its mode fee, by
`SearchContext.proposeRequest_feeFacts`. A proposal without a change output has no change value, by
`SearchContext.proposeRequest_noChangeOutput`. -/
example {lists : SearchLists} {v : WalletView} {P : Proposal} (action : DustAction)
    (sweep? : Option SweepPlan) (hagree : lists.AgreesWith v (noChangeSearch action 1_000).params)
    (h : (noChangeSearch action 1_000).proposeRequest lists noSplits sweep? = .ok (.result P)) :
    P.balance.feePaid.val -
        (noChangeSearch action 1_000).layout.modeFeeUnder (noChangeSearch action 1_000).feeRule
            ((noChangeSearch action 1_000).attemptContext P.attempt) P.changeMode
            P.candidate.counts ≤ 20_000 ∧
      (¬ P.changeMode.HasChangeOutput → P.balance.changeValues = []) :=
  ⟨(SearchContext.proposeRequest_feeFacts hagree h).excess_le,
    fun hchange => (SearchContext.proposeRequest_noChangeOutput hagree h hchange).1⟩

/-- A searched change mode with a change output is a lower-bound mode for the attempt, by
`SearchContext.lowerBoundModeFor_of_mem_searchedModes`. -/
example (action : DustAction) (a : Attempt) {m : ChangeMode}
    (h : m ∈ (noChangeSearch action 1_000).searchedModes a) (hchange : m.HasChangeOutput) :
    (noChangeSearch action 1_000).LowerBoundModeFor a m :=
  SearchContext.lowerBoundModeFor_of_mem_searchedModes h hchange

/-- The view: unlocked Ironwood notes of 54,100 and 500, and no note in Sapling and Orchard. -/
def dustView : WalletView where
  notes
    | .ironwood =>
      { notes := fun
          | .unlocked => [note 54_100 0, note 500 1]
          | .admittedLocked => []
        distinctPositions := by decide }
    | _ => { notes := fun _ => [], distinctPositions := by decide }

/-- The lists of the view `dustView` for the fixed context `noChangeSearch .addDustToFee 1_000`. -/
def dustViewLists : SearchLists :=
  dustView.searchLists (noChangeSearch .addDustToFee 1_000).params

/-! The result on the lists of the view, by `#guard`, because `decide` cannot reduce the sorting of
the lists of a view. -/
#guard decide (((noChangeSearch .addDustToFee 1_000).runRequest dustViewLists).map
    SearchRun.outcome =
  .ok (.result generalIronwood (notesOf [] [] [note 54_100 0]) noChangeThenP2pkh
    { changeValues := [], feePaid := zat 4_100 }))

/-- No free input on the lists of the view, by
`SearchContext.runRequest_finishProposal_of_not_hasChangeOutput`. The check above shows that the
request has the result of the hypothesis. The unswept proposal has no change output, so the proposal
is the unswept proposal, without the dust note of 500. -/
example {r : SearchRun}
    (h : (noChangeSearch .addDustToFee 1_000).runRequest dustViewLists = .ok r)
    (hr : r.outcome = .result generalIronwood (notesOf [] [] [note 54_100 0]) noChangeThenP2pkh
      { changeValues := [], feePaid := zat 4_100 }) :
    (noChangeSearch .addDustToFee 1_000).finishProposal dustViewLists noSplits none generalIronwood
        (notesOf [] [] [note 54_100 0]) noChangeThenP2pkh
        { changeValues := [], feePaid := zat 4_100 } =
      withoutChange [note 54_100 0] (zat 4_100) :=
  SearchContext.runRequest_finishProposal_of_not_hasChangeOutput (v := dustView)
    (noChangeSearch_guarantees .addDustToFee) (WalletView.searchLists_agreesWith _ _) h hr
    (by decide) id rfl

end InputSelection.Examples.NoChangeRequestCases
