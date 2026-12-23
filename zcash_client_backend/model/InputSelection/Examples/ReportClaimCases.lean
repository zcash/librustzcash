import InputSelection.ReportDust
import InputSelection.ReportClosed
import InputSelection.ReportFunds
import InputSelection.ReportReasons
import InputSelection.Examples.Fixtures

/-!
# Examples for the claims about the reports of a search without a result

The examples use the fixed context `requestSearch` of the module `Fixtures`, with one payment of
40,000 in Ironwood and the fixed fee 10,000, and fixed contexts that change it. Each fixed context
of the module has the guarantees, by `decide`. Every fixed context of the module has the policy
`exclude`, so no attempt has both lock classes, and the search on note lists written out by hand
reduces under `decide`.

The examples of the module:

* "limit exceeded": every entry covers the payouts and breaks the limit on the Ironwood bundle;
* "closed value pool" with the change in another value pool: a selection with fewer notes that
  passes rule V0 fails rule V2 at the reported value pool, the conclusion of the theorem;
* "closed value pool" with the change in the reported value pool and another source value pool: a
  selection with fewer notes passes rule V2, so the claim of the other two cases does not hold here;
* "insufficient funds": every entry has the error `valueTooLow`, and no selection passes rule V0;
  a request with the report "insufficient funds" and a selection without a note in one source value
  pool that passes rule V0, because the first spend of an empty bundle costs more than the note is
  worth; and a change mode with more change outputs in another value pool, with a lower mode
  fee than a change mode with one change output;
* "change would be dust": the same request with the dust action `allowDustChange` has a result; two
  change modes with the same values of the report, of which the change mode of the record is a
  lower-bound mode and the other is not; the theorem about a request with the dust action
  `allowDustChange` instantiated on the lists of a view; and a request with the closure states
  changed as well as the dust action, which has no result;
* the theorem that no report is a failure without a reason, instantiated on the lists of a view.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ReportClaimCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne saplingOne ironwoodSplit defaultLimits zat note unlockedLists notesOf
    rejectSettings requestSearch payIronwood stylesFromNU6_3 partialContext_validEstimate)

/-! ## Limit exceeded -/

/-- The default limits with the limit 1 on the Ironwood bundle. Every layout with an Ironwood bundle
breaks it, because an Ironwood bundle has at least two actions. -/
def ironwoodLimitOne : Limits :=
  { defaultLimits with
    bundleLimit := fun
      | .ironwood => 1
      | y => defaultLimits.bundleLimit y }

/-- The fixed context `requestSearch` with the limits `ironwoodLimitOne` and the policy
`exclude`. -/
def ironwoodLimitSearch : SearchContext :=
  { requestSearch with limits := ironwoodLimitOne, policy := .exclude }

/-- The fixed context `ironwoodLimitSearch` has the guarantees, by `decide`. -/
theorem ironwoodLimitSearch_guarantees : ironwoodLimitSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of 60,000. -/
def ironwoodLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 60_000 0]) (notesOf [] [] [note 60_000 0])

/-- Limit exceeded. The attempts are `payIronwood` and the attempt of the kind `general` in
Ironwood, and the candidate of the note breaks the limit on the Ironwood bundle in both. The report
is "limit exceeded" with that limit. Each entry covers the payouts, and the first limit that its
layout breaks is the limit on the Ironwood bundle. So every entry that covers the payouts breaks a
limit, the conclusion of `SearchContext.entryLayout_not_withinLimits`, and the first such entry
gives the limit. -/
example :
    ironwoodLimitSearch.runRequestReport ironwoodLists =
        .ok (.failure (some (.limitExceeded (.bundle .ironwood)))) ∧
      (ironwoodLimitSearch.allNotesCalls ironwoodLists).map
          (List.map fun e => (decide e.CoversPayouts,
            ironwoodLimitSearch.limits.firstBreak? ironwoodLimitSearch.layout
              (ironwoodLimitSearch.entryLayout e))) =
        .ok [(true, some (.bundle .ironwood)), (true, some (.bundle .ironwood))] := by
  decide

/-! ## Closed value pool -/

/-- The fixed context `requestSearch` with Ironwood in the first stage of closure, the account able
to receive change in Sapling alone, the policy `exclude`, and a change strategy that lists one
change output in Sapling for every set of source value pools with Sapling, and no change mode for
any other set. -/
def closedPaymentSearch : SearchContext :=
  { requestSearch with
    closures := fun
      | .ironwood => .firstStage
      | _ => .notClosed
    canReceiveChange := fun
      | .sapling => true
      | _ => false
    policy := .exclude
    changeModes := fun _ U => if U .sapling then [saplingOne] else [] }

/-- The fixed context `closedPaymentSearch` has the guarantees, by `decide`. -/
theorem closedPaymentSearch_guarantees : closedPaymentSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Two unlocked Sapling notes, of 30,000 and 60,000. -/
def twoSaplingLists : SearchLists :=
  unlockedLists (notesOf [note 30_000 0, note 60_000 1] [] [])
    (notesOf [note 60_000 1, note 30_000 0] [] [])

/-- The candidate of the Sapling note of 60,000 alone. -/
def bigSaplingNote : Candidate :=
  Candidate.ofNotes (notesOf [note 60_000 1] [] [])

/-- Closed value pool, with the change in Sapling. With the payment of 40,000 in Ironwood, in the
first stage of closure, rule V2 at Ironwood holds only for an Ironwood input total above 40,000, and
the only attempt has Sapling as its source value pool. The report is "closed value pool" with
Ironwood, and the only entry fails rule V2 at Ironwood. No entry covers the payouts. The selection
of the note of 60,000 alone passes rule V0 with change in Sapling, and fails rule V2 at Ironwood:
the conclusion of `SearchContext.closedPoolDeposit_facts_of_mem_allNotesCalls` for a change that
does not go to the reported value pool. -/
example :
    closedPaymentSearch.runRequestReport twoSaplingLists =
        .ok (.failure (some (.closedValuePool .ironwood))) ∧
      (closedPaymentSearch.allNotesCalls twoSaplingLists).map
          (List.map fun e => (decide e.CoversPayouts, e.closedPool?)) =
        .ok [(false, some .ironwood)] ∧
      RuleV0 (closedPaymentSearch.ruleContext .general) bigSaplingNote saplingOne ∧
      ¬ RuleV2At closedPaymentSearch.closures bigSaplingNote.counts bigSaplingNote.totals
        closedPaymentSearch.payouts saplingOne.destination
        ((closedPaymentSearch.ruleContext .general).surplus bigSaplingNote saplingOne)
        .ironwood := by
  decide

/-- The fixed context `requestSearch` with Ironwood in the first stage of closure, one payment of
40,000 in Sapling, the account able to receive change in Ironwood alone, the policy `exclude`, and a
change strategy that lists one change output in Ironwood for every set of source value pools with
Ironwood, and no change mode for any other set. -/
def closedChangeSearch : SearchContext :=
  { requestSearch with
    closures := fun
      | .ironwood => .firstStage
      | _ => .notClosed
    payouts :=
      { payments := fun
          | .sapling => [40_000]
          | _ => []
        transparentPayments := []
        ephemeralOutput := none
        zip233Amount := 0 }
    canReceiveChange := fun
      | .ironwood => true
      | _ => false
    policy := .exclude
    changeModes := fun _ U => if U .ironwood then [ironwoodOne] else [] }

/-- The fixed context `closedChangeSearch` has the guarantees, by `decide`. -/
theorem closedChangeSearch_guarantees : closedChangeSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Two unlocked Sapling notes of 30,000 and one unlocked Ironwood note of 30,000. -/
def saplingIronwoodLists : SearchLists :=
  unlockedLists (notesOf [note 30_000 0, note 30_000 1] [] [note 30_000 2])
    (notesOf [note 30_000 0, note 30_000 1] [] [note 30_000 2])

/-- The candidate of one Sapling note of 30,000 and the Ironwood note of 30,000. -/
def fewerNotes : Candidate :=
  Candidate.ofNotes (notesOf [note 30_000 0] [] [note 30_000 2])

/-- Closed value pool, with the change in the reported value pool and another source value pool.
The only attempt has Sapling and Ironwood as its source value pools, and the change goes to
Ironwood, in the first stage of closure. That change mode is not a lower-bound mode, so the wallet
evaluates no member of a family, and evaluates the candidate of all three notes. Its Sapling notes
are worth 60,000, which is not less than the payment of 40,000 plus the fee of 10,000, so rule V2
fails at Ironwood. The report is "closed value pool" with Ironwood. The selection with one Sapling
note passes rule V0 and rule V2: in this case a selection with fewer notes passes rule V2, and the
claim of the other two cases does not hold. -/
example :
    (closedChangeSearch.runRequest saplingIronwoodLists).map
        (fun r : SearchRun => (r.outcome == .noResult, r.record.isSome)) = .ok (true, false) ∧
      closedChangeSearch.runRequestReport saplingIronwoodLists =
        .ok (.failure (some (.closedValuePool .ironwood))) ∧
      RuleV0 (closedChangeSearch.ruleContext .general) fewerNotes ironwoodOne ∧
      (closedChangeSearch.ruleContext .general).RuleV2Holds fewerNotes ironwoodOne := by
  decide

/-! ## Insufficient funds -/

/-- The fixed context `requestSearch` with the standard ZIP 317 rule with the marginal fee 5,000 and
the policy `exclude`. -/
def fundsSearch : SearchContext :=
  { requestSearch with feeRule := .standard 5_000 .standardBeforeNU8, policy := .exclude }

/-- The fixed context `fundsSearch` has the guarantees, by `decide`. -/
theorem fundsSearch_guarantees : fundsSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Two unlocked Ironwood notes, of 10,000 and 15,000. -/
def twoIronwoodLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 10_000 0, note 15_000 1])
    (notesOf [] [] [note 15_000 1, note 10_000 0])

/-- Insufficient funds. The attempts are `payIronwood` and the attempt of the kind `general` in
Ironwood. Each all-notes call fails rule V0: 25,000 against the required amount 50,000, the payment
plus the mode fee 10,000 of two Ironwood spends. The report holds these two values. No selection of
the two notes passes rule V0 with change in Ironwood: the conclusion of
`SearchContext.runRequestReport_insufficientFunds_facts`. -/
example :
    fundsSearch.runRequestReport twoIronwoodLists =
        .ok (.failure (some (.insufficientFunds (zat 25_000) (some (zat 50_000))))) ∧
      (fundsSearch.allNotesCalls twoIronwoodLists).map
          (List.map fun e => e.shortfall?.isSome) = .ok [true, true] ∧
      ¬ RuleV0 (fundsSearch.ruleContext .general)
        (Candidate.ofNotes (notesOf [] [] [note 10_000 0])) ironwoodOne ∧
      ¬ RuleV0 (fundsSearch.ruleContext .general)
        (Candidate.ofNotes (notesOf [] [] [note 15_000 1])) ironwoodOne := by
  decide

/-- The fixed context `requestSearch` with one payment of 40,000 in Sapling, the standard ZIP 317
rule with the marginal fee 5,000, the policy `exclude`, and a change strategy that lists one change
output in Sapling for every set of source value pools with Ironwood, and no change mode for any
other set. -/
def firstSpendSearch : SearchContext :=
  { requestSearch with
    payouts :=
      { payments := fun
          | .sapling => [40_000]
          | _ => []
        transparentPayments := []
        ephemeralOutput := none
        zip233Amount := 0 }
    feeRule := .standard 5_000 .standardBeforeNU8
    policy := .exclude
    changeModes := fun _ U => if U .ironwood then [saplingOne] else [] }

/-- The fixed context `firstSpendSearch` has the guarantees, by `decide`. -/
theorem firstSpendSearch_guarantees : firstSpendSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 52,000 and one unlocked Ironwood note of 6,000. -/
def firstSpendLists : SearchLists :=
  unlockedLists (notesOf [note 52_000 0] [] [note 6_000 1])
    (notesOf [note 52_000 0] [] [note 6_000 1])

/-- The attempt of the kind `general` with the source value pools Sapling and Ironwood and the
unlocked lock class alone. -/
def generalSaplingIronwood : Attempt :=
  { sources := PoolSet.ofList [.sapling, .ironwood]
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- The condition of a note in each source value pool. The change strategy lists a change mode only
for the attempt with Sapling and Ironwood, so it is the only attempt. The report is "insufficient
funds" with the sum 58,000 and the required amount 60,000: the Ironwood note of 6,000 opens an
Ironwood bundle of two actions, which raises the mode fee from 10,000 to 20,000. The selection of
the Sapling note alone has no note in Ironwood, and passes rule V0 with the mode fee 10,000. So rule
V0 does not extend to a selection with a note in a new source value pool, and without the condition
of a note in each source value pool, the exactness of the reason "insufficient funds" fails. -/
example :
    firstSpendSearch.attempts firstSpendLists = [generalSaplingIronwood] ∧
      firstSpendSearch.runRequestReport firstSpendLists =
        .ok (.failure (some (.insufficientFunds (zat 58_000) (some (zat 60_000))))) ∧
      firstSpendSearch.allNotesCall firstSpendLists generalSaplingIronwood saplingOne =
        .fails (.valueTooLow (some (zat 60_000))) ∧
      RuleV0 (firstSpendSearch.ruleContext .general)
        (Candidate.ofNotes (notesOf [note 52_000 0] [] [])) saplingOne := by
  decide

/-- The candidate of one Ironwood note of 55,000. -/
def oneIronwoodNote : Candidate :=
  Candidate.ofNotes (notesOf [] [] [note 55_000 0])

/-- More change outputs in another value pool. In `fundsSearch`, for one Ironwood note and the
payment in Ironwood, the layout with two change outputs in Ironwood (`ironwoodSplit`) has an
Ironwood bundle of three actions, and the mode fee is 15,000. The layout with one change output in
Sapling has an Ironwood bundle of two actions and a Sapling bundle of two actions, and the mode fee
is 20,000. So a note of 55,000 passes rule V0 with two change outputs in Ironwood, and fails it with
one change output in Sapling. A change mode with more change outputs has a mode fee at least as high
only for the same value pool of the change (`LayoutContext.modeFeeUnder_le_of_count_le`,
`ruleV0_of_target_eq`). -/
example :
    fundsSearch.layout.modeFeeUnder fundsSearch.feeRule (fundsSearch.ruleContext .general)
        ironwoodSplit oneIronwoodNote.counts = 15_000 ∧
      fundsSearch.layout.modeFeeUnder fundsSearch.feeRule (fundsSearch.ruleContext .general)
        saplingOne oneIronwoodNote.counts = 20_000 ∧
      RuleV0 (fundsSearch.ruleContext .general) oneIronwoodNote ironwoodSplit ∧
      ¬ RuleV0 (fundsSearch.ruleContext .general) oneIronwoodNote saplingOne := by
  decide

/-! ## Change would be dust -/

/-- The fixed context `requestSearch` with the policy `exclude`. Its dust action is `reject`, with
the policy dust threshold 5,000. -/
def dustIronwoodSearch : SearchContext :=
  { requestSearch with policy := .exclude }

/-- The fixed context `dustIronwoodSearch` has the guarantees, by `decide`. -/
theorem dustIronwoodSearch_guarantees : dustIronwoodSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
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
    changeModes := fun _ U =>
      if U .ironwood then [saplingOne, ironwoodOne] else if U .sapling then [saplingOne] else [] }

/-- The fixed context `twoModeDustSearch` has the guarantees, by `decide`. -/
theorem twoModeDustSearch_guarantees : twoModeDustSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 30,000 and one unlocked Ironwood note of 22,000. -/
def twoModeLists : SearchLists :=
  unlockedLists (notesOf [note 30_000 0] [] [note 22_000 1])
    (notesOf [note 30_000 0] [] [note 22_000 1])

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
          (fun r : SearchRun => r.record.map fun rec => rec.record.changeMode) =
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
def dustView : WalletView
  | .ironwood => dustIronwoodNotes
  | _ => { notes := fun _ => [], distinctPositions := by decide }

/-- The lists of the view agree with the view. -/
theorem dustView_agreesWith :
    (dustView.searchLists dustIronwoodSearch.params).AgreesWith dustView
      dustIronwoodSearch.params :=
  fun _ _ _ _ => ⟨rfl, rfl⟩

/-- The theorem about a request with the dust action `allowDustChange`, instantiated on the lists of
the view. The selection of the note in the attempt `payIronwood` passes the limit test and rules V3,
V0 and V2 with change in Ironwood. So the function for a request for `dustAllowedSearch` on the same
lists returns a result or an error that ends the search, by
`SearchContext.runRequest_allowDustChange`. The attempt has one source value pool, and the
hypothesis about a lower-bound mode concerns an attempt with two or more source value pools, so it
holds trivially. -/
example :
    ∃ r, dustAllowedSearch.runRequest (dustView.searchLists dustIronwoodSearch.params) = .ok r ∧
      r.outcome ≠ .noResult :=
  (SearchContext.runRequest_allowDustChange (m := ironwoodOne)
    (s := (dustView.attemptEligible dustIronwoodSearch.params.floor payIronwood.sources
      payIronwood.locks).allNotes)
    dustIronwoodSearch_guarantees (by decide) dustView_agreesWith
    ((WalletView.passesRange_iff_of_agreeOn dustView_agreesWith).mpr (by decide))
    (partialContext_validEstimate stylesFromNU6_3)
    ((SearchContext.mem_attempts_iff_of_agreesWith dustView_agreesWith payIronwood).mpr
      (.paymentPool (by decide) (by decide) (by decide) (by decide)))
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (fun h => absurd h (by decide))).1

/-- The fixed context `requestSearch` with one payment of 100 in Ironwood, the dust action `reject`
with the policy dust threshold 2, the account able to receive change in Ironwood alone, the policy
`exclude`, the fixed fee 0, and a change strategy that lists one change output in Ironwood for every
set of source value pools with Ironwood, and no change mode for any other set. -/
def tightSearch : SearchContext :=
  { requestSearch with
    payouts :=
      { payments := fun
          | .ironwood => [100]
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
    changeModes := fun _ U => if U .ironwood then [ironwoodOne] else [] }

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
     oneOutput := fun k => by cases k <;> decide
     paymentPoolChange := by decide
     paymentPoolFallback := by decide },
   { rules := fun k => by cases k <;> decide
     oneOutput := fun k => by cases k <;> decide
     paymentPoolChange := by decide
     paymentPoolFallback := by decide }⟩

/-- One unlocked Ironwood note of 101. -/
def tightLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 101 0]) (notesOf [] [] [note 101 0])

/-- Only the dust action may change. The note of 101 pays the payment of 100 with the surplus 1,
below the change threshold 2, so the wallet sets the record, and the report is "change would be
dust". With the dust action `allowDustChange` alone, the request has a result with one change output
of 1. With Ironwood also in the first stage of closure, the outputs in Ironwood are worth 101, the
value of the spend, so rule V2 fails and the request has no result: the report is "closed value
pool" with Ironwood. -/
example :
    tightSearch.runRequestReport tightLists =
        .ok (.failure (some (.changeWouldBeDust (zat 1) (some (zat 2))))) ∧
      tightAllowedSearch.runRequestReport tightLists =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 101 0], changeMode := ironwoodOne,
            balance := { changeValues := [zat 1], feePaid := zat 0 } }) ∧
      tightClosedSearch.runRequestReport tightLists =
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

end InputSelection.Examples.ReportClaimCases
