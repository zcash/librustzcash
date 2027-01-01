import InputSelection.ReportDust
import InputSelection.ReportReasons
import InputSelection.Examples.Fixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples for the claims about the report "change would be dust"

The examples use the fixed context `requestSearch` of the module `Fixtures`, with one payment of
40,000 in Ironwood and the fixed fee 10,000, and fixed contexts that change it. Each fixed context
of the module has the guarantees, by `decide`. Every fixed context of the module has the policy
`exclude`, so no attempt has both lock classes, and the search on note lists written out by hand
reduces under `decide`.

The examples of the module:

* "change would be dust": the same request with the dust action `allowDustChange` has a result; two
  change modes with the same values of the report, of which the change mode of the record is a
  lower-bound mode and the other is not; the theorem about a request with the dust action
  `allowDustChange` instantiated on the lists of a view; and a request with the closure states
  changed as well as the dust action, which has no result;
* the theorem that no report is a failure without a reason, instantiated on the lists of a view.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ReportDustCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne saplingOne zat note unlockedLists notesOf rejectSettings requestSearch payIronwood
    stylesFromNU6_3 partialContext_validEstimate)
open InputSelection.Examples.RequestFixtures
  (generalSaplingIronwood oneSaplingOneIronwood)

/-! ## Change would be dust -/

/-- The fixed context `requestSearch` with the policy `exclude`. Its dust action is `reject`, with
the policy dust threshold 5,000. -/
def dustIronwoodSearch : SearchContext :=
  { requestSearch with policy := .exclude }

/-- The fixed context `dustIronwoodSearch` has the guarantees, by `decide`. -/
theorem dustIronwoodSearch_guarantees : dustIronwoodSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The fixed context `dustIronwoodSearch` with the dust action `allowDustChange`, and every other
field unchanged (`SearchContext.withDustAction`). -/
def dustAllowedSearch : SearchContext :=
  dustIronwoodSearch.withDustAction .allowDustChange

/-- One unlocked Ironwood note of 52,000. -/
def dustLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 52_000 0]) (notesOf [] [] [note 52_000 0])

/-- Change would be dust, and the request with the dust action `allowDustChange` has a result. The
candidate of the note pays the payment and the fee 10,000 with the surplus 2,000, below the policy
dust threshold 5,000, so the wallet sets the record. The report is "change would be dust" with the
surplus 2,000 and the change threshold 5,000. With the dust action `allowDustChange` and nothing
else changed, the same request has a result with one change output of 2,000. -/
example :
    dustIronwoodSearch.runRequestReport dustLists =
        .ok (.failure (some (.changeWouldBeDust (zat 2_000) (some (zat 5_000))))) ∧
      dustAllowedSearch.runRequestReport dustLists =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 52_000 0],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 2_000], feePaid := zat 10_000 } }) := by
  decide

/-- The fixed context `requestSearch` with Ironwood in the first stage of closure, one transparent
payment of 40,000 and no payment in a value pool, the policy `exclude`, and a change strategy that
lists one change output in Sapling and then one in Ironwood for every set of source value pools with
Ironwood, one change output in Sapling for every other set with Sapling, and no change mode for any
other set. -/
def twoModeDustSearch : SearchContext :=
  { requestSearch with
    closures := fun
      | .ironwood => .firstStage
      | _ => .notClosed
    payouts :=
      { payments := fun _ => []
        transparentPayments := [{ value := 40_000, size := p2pkhOutputSize }]
        ephemeralOutput := none
        zip233Amount := 0 }
    policy := .exclude
    listedModes := fun _ src =>
      if src.pools .ironwood then [saplingOne, ironwoodOne]
      else if src.pools .sapling then [saplingOne] else [] }

/-- The fixed context `twoModeDustSearch` has the guarantees, by `decide`. -/
theorem twoModeDustSearch_guarantees : twoModeDustSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 30,000 and one unlocked Ironwood note of 22,000. -/
def twoModeLists : SearchLists := oneSaplingOneIronwood 30_000 22_000

/-- The candidate of the Sapling note of 30,000 and the Ironwood note of 22,000. -/
def twoModeCandidate : Candidate :=
  Candidate.ofNotes (notesOf [note 30_000 0] [] [note 22_000 1])

/-- Two change modes with the same values of the report. The Sapling note alone falls short. In the
attempt with Sapling and Ironwood, the candidate of both notes fails rule V1 with the surplus 2,000
below the policy dust threshold 5,000, with change in Sapling and with change in Ironwood: rule V2
admits change in Ironwood because the Sapling input total 30,000 is less than 50,000. The wallet
records the change mode with change in Sapling, the first in the order of the strategy, and the
report is "change would be dust" with the surplus 2,000 and the change threshold 5,000. Change in
Sapling is a lower-bound mode for the attempt, and change in Ironwood is not: the claim about a
request with the dust action `allowDustChange` has its hypothesis for the change mode of the
record, and for no other change mode with the same values. That request has a result. -/
example :
    twoModeDustSearch.runRequestReport twoModeLists =
        .ok (.failure (some (.changeWouldBeDust (zat 2_000) (some (zat 5_000))))) ∧
      (twoModeDustSearch.runRequest twoModeLists).map
          (fun r : SearchRun => r.records.withChange.map fun rec => rec.record.changeMode) =
        .ok (some saplingOne) ∧
      twoModeDustSearch.balanceCall generalSaplingIronwood twoModeCandidate saplingOne =
        .fails (.changeBelowThreshold (zat 2_000)) ∧
      twoModeDustSearch.balanceCall generalSaplingIronwood twoModeCandidate ironwoodOne =
        .fails (.changeBelowThreshold (zat 2_000)) ∧
      twoModeDustSearch.LowerBoundModeFor generalSaplingIronwood saplingOne ∧
      ¬ twoModeDustSearch.LowerBoundModeFor generalSaplingIronwood ironwoodOne ∧
      (twoModeDustSearch.withDustAction .allowDustChange).runRequestReport twoModeLists =
        .ok (.result
          { attempt := generalSaplingIronwood,
            notes := notesOf [note 30_000 0] [] [note 22_000 1], changeMode := saplingOne,
            balance := { changeValues := [zat 2_000], feePaid := zat 10_000 } }) := by
  decide

/-- The spendable notes of Ironwood in the view: one unlocked note of 52,000. -/
def dustIronwoodNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 52_000 0]
      | .admittedLocked => []
    distinctPositions := by decide }

/-- The view: `dustIronwoodNotes` in Ironwood, and no note in Sapling and Orchard. -/
def dustView : WalletView where
  notes
    | .ironwood => dustIronwoodNotes
    | _ => { notes := fun _ => [], distinctPositions := by decide }

/-- The lists of the view agree with the view. -/
theorem dustView_agreesWith :
    (dustView.searchLists dustIronwoodSearch.params).AgreesWith dustView
      dustIronwoodSearch.params :=
  WalletView.searchLists_agreesWith _ _

/-- The theorem about a request with the dust action `allowDustChange`, instantiated on the lists of
the view. The selection of the note in the attempt `payIronwood` passes the limit test with change
in Ironwood, and is sufficient there with the dust action `allowDustChange`. So the function for a
request for `dustAllowedSearch` on the same lists returns a result or an error that ends the search,
by `SearchContext.runRequest_allowDustChange`. The attempt has one source value pool, and the
hypothesis about a lower-bound mode concerns an attempt with two or more source value pools, so it
holds trivially. -/
example :
    ∃ r, dustAllowedSearch.runRequest (dustView.searchLists dustIronwoodSearch.params) = .ok r ∧
      r.outcome ≠ .noResult :=
  (SearchContext.runRequest_allowDustChange (m := ironwoodOne)
    (s := (dustView.attemptEligible dustIronwoodSearch.params.floor payIronwood.sources
      payIronwood.locks).allNotes)
    dustIronwoodSearch_guarantees (by decide) dustView_agreesWith
    ((SearchContext.passesRange_iff_of_agreesWith dustView_agreesWith).mpr (by decide))
    (partialContext_validEstimate stylesFromNU6_3)
    ((SearchContext.mem_attempts_iff_of_agreesWith dustView_agreesWith payIronwood).mpr
      (.inl (.paymentPool (r := { locks := payIronwood.locks, outputs := [], withNotes := true })
        (by decide) rfl rfl (by decide) (by decide) (by decide))))
    (by decide) (by decide) (by decide) (by decide) (fun h => absurd h (by decide))).1

/-- The fixed context `requestSearch` with one payment of 100 in Sapling, the dust action `reject`
with the policy dust threshold 2, the account able to receive change in Ironwood alone, the policy
`exclude`, the fixed fee 0, and a change strategy that lists one change output in Ironwood for every
set of source value pools with Ironwood, and no change mode for any other set. -/
def tightSearch : SearchContext :=
  { requestSearch with
    payouts :=
      { payments := fun
          | .sapling => [100]
          | _ => []
        transparentPayments := []
        ephemeralOutput := none
        zip233Amount := 0 }
    settings := { rejectSettings with dustPolicy := { action := .reject, dustThreshold := 2 } }
    canReceiveChange := fun
      | .ironwood => true
      | _ => false
    policy := .exclude
    feeRule := .fixed 0
    listedModes := fun _ src => if src.pools .ironwood then [ironwoodOne] else [] }

/-- The fixed context `tightSearch` with the dust action `allowDustChange`, and every other field
unchanged (`SearchContext.withDustAction`). -/
def tightAllowedSearch : SearchContext :=
  tightSearch.withDustAction .allowDustChange

/-- The fixed context `tightAllowedSearch` with Ironwood in the first stage of closure. It differs
from `tightSearch` in the dust action and in the closure states. -/
def tightClosedSearch : SearchContext :=
  { tightAllowedSearch with
    closures := fun
      | .ironwood => .firstStage
      | _ => .notClosed }

/-- The fixed contexts `tightSearch` and `tightClosedSearch` have the guarantees, by `decide`. -/
theorem tightSearch_guarantees : tightSearch.Guarantees ∧ tightClosedSearch.Guarantees :=
  ⟨{ rules := fun k => by cases k <;> decide
     baseLists := fun k => by cases k <;> decide
     paymentPoolChange := by decide
     paymentPoolFallback := by decide },
   { rules := fun k => by cases k <;> decide
     baseLists := fun k => by cases k <;> decide
     paymentPoolChange := by decide
     paymentPoolFallback := by decide }⟩

/-- Only the dust action may change. With the notes of 100 and 1 and the payment of 100, the surplus
is 1, below the change threshold 2, so the wallet sets the record, and the report is "change would
be dust". With the dust action `allowDustChange` alone, the request has a result with one change
output of 1. With Ironwood also in the first stage of closure, the change output in Ironwood is
worth 1, the value of the spend there, so rule V2 fails and the request has no result: the report is
"closed value pool" with Ironwood. -/
example :
    tightSearch.runRequestReport (oneSaplingOneIronwood 100 1) =
        .ok (.failure (some (.changeWouldBeDust (zat 1) (some (zat 2))))) ∧
      tightAllowedSearch.runRequestReport (oneSaplingOneIronwood 100 1) =
        .ok (.result
          { attempt := generalSaplingIronwood, notes := notesOf [note 100 0] [] [note 1 1],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 1], feePaid := zat 0 } }) ∧
      tightClosedSearch.runRequestReport (oneSaplingOneIronwood 100 1) =
        .ok (.failure (some (.closedValuePool .ironwood))) := by
  decide

/-! ## No failure without a reason -/

/-- The theorem that the function for a request with its report never returns a failure without a
reason, instantiated on the lists of the view `dustView`. -/
example :
    dustIronwoodSearch.runRequestReport (dustView.searchLists dustIronwoodSearch.params) ≠
      .ok (.failure none) :=
  SearchContext.runRequestReport_ne_failure_none dustView_agreesWith
    (partialContext_validEstimate stylesFromNU6_3)

end InputSelection.Examples.ReportDustCases
