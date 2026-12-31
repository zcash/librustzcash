import InputSelection.ReportClosed
import InputSelection.ReportFunds
import InputSelection.ReportReasons
import InputSelection.Examples.Fixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples for the claims about the reports of a search without a result

The examples use the fixed context `requestSearch` of the module `Fixtures`, with one payment of
40,000 in Ironwood and the fixed fee 10,000, and fixed contexts that change it, among them
`closedChangeSearch` of the module `RequestFixtures`. Each fixed context of the module has the
guarantees, by `decide`. Every fixed context of the module has the policy `exclude`, so no attempt
has both lock classes, and the search on note lists written out by hand reduces under `decide`.

The examples of the module:

* "limit exceeded": every entry covers the payouts and breaks the limit on the Ironwood bundle;
* "closed value pool" with the change in the only source value pool: a selection with fewer notes
  passes rule V0 and fails rule V2 at the reported value pool, the conclusion of the theorem;
* "insufficient funds": every entry has the error `valueTooLow`, and no selection passes rule V0;
  a request with the report "insufficient funds" and a selection without a note in one source value
  pool that passes rule V0, because the first spend of an empty bundle costs more than the note is
  worth; and a change mode with more change outputs in another value pool, with a lower mode
  fee than a change mode with one change output.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ReportClaimCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne saplingOne ironwoodSplit defaultLimits zat note unlockedLists notesOf requestSearch
    payIronwood)
open InputSelection.Examples.RequestFixtures
  (generalSaplingIronwood closedChangeSearch)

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
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of 60,000. -/
def ironwoodLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 60_000 0]) (notesOf [] [] [note 60_000 0])

/-- Limit exceeded. The attempts are `payIronwood` and the attempt of the kind `general` in
Ironwood, and the candidate of the note breaks the limit on the Ironwood bundle in both. The report
is "limit exceeded" with that limit. Each entry covers the payouts, and the first limit that its
layout breaks is the limit on the Ironwood bundle. Each entry has a change output, so each breaks a
limit, as `SearchContext.LimitReportFacts` has it, and the first one gives the limit. -/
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

/-- Two unlocked Ironwood notes, of 30,000 and 60,000. -/
def thirtySixtyIronwoodLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 30_000 0, note 60_000 1])
    (notesOf [] [] [note 60_000 1, note 30_000 0])

/-- The candidate of the Ironwood note of 60,000 alone. -/
def bigIronwoodNote : Candidate :=
  Candidate.ofNotes (notesOf [] [] [note 60_000 1])

/-- Closed value pool, with the change in the only source value pool, for the fixed context
`closedChangeSearch` with a payment of the value zero. The payouts and the fee are worth 0 together,
so the change in Ironwood is worth as much as the notes of Ironwood that the transaction spends, and
rule V2 fails at Ironwood. The report is "closed value pool" with Ironwood, and the only entry fails
rule V2 at Ironwood. No entry covers the payouts. The selection of the note of 60,000 alone passes
rule V0 with change in Ironwood, and fails rule V2 at Ironwood: the conclusion of
`SearchContext.closedPoolDeposit_facts_of_mem_allNotesCalls` for an attempt whose only source value
pool is the reported value pool. -/
example :
    (closedChangeSearch 0).runRequestReport thirtySixtyIronwoodLists =
        .ok (.failure (some (.closedValuePool .ironwood))) ∧
      ((closedChangeSearch 0).allNotesCalls thirtySixtyIronwoodLists).map
          (List.map fun e => (decide e.CoversPayouts, e.closedPool?)) =
        .ok [(false, some .ironwood)] ∧
      RuleV0 ((closedChangeSearch 0).ruleContext .general) bigIronwoodNote ironwoodOne ∧
      ¬ RuleV2At (closedChangeSearch 0).closures bigIronwoodNote.counts bigIronwoodNote.totals
        (closedChangeSearch 0).payouts ironwoodOne.destination
        (((closedChangeSearch 0).ruleContext .general).surplus bigIronwoodNote ironwoodOne)
        .ironwood := by
  decide

/-! ## Insufficient funds -/

/-- The fixed context `requestSearch` with the standard ZIP 317 rule with the marginal fee 5,000 and
the policy `exclude`. -/
def fundsSearch : SearchContext :=
  { requestSearch with feeRule := .standard 5_000 .standardBeforeNU8, policy := .exclude }

/-- The fixed context `fundsSearch` has the guarantees, by `decide`. -/
theorem fundsSearch_guarantees : fundsSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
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
    listedModes := fun _ src => if src.pools .ironwood then [saplingOne] else [] }

/-- The fixed context `firstSpendSearch` has the guarantees, by `decide`. -/
theorem firstSpendSearch_guarantees : firstSpendSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 52,000 and one unlocked Ironwood note of 6,000. -/
def firstSpendLists : SearchLists :=
  unlockedLists (notesOf [note 52_000 0] [] [note 6_000 1])
    (notesOf [note 52_000 0] [] [note 6_000 1])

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
`ruleV0_withoutSplit`). -/
example :
    fundsSearch.layout.modeFeeUnder fundsSearch.feeRule (fundsSearch.ruleContext .general)
        ironwoodSplit oneIronwoodNote.counts = 15_000 ∧
      fundsSearch.layout.modeFeeUnder fundsSearch.feeRule (fundsSearch.ruleContext .general)
        saplingOne oneIronwoodNote.counts = 20_000 ∧
      RuleV0 (fundsSearch.ruleContext .general) oneIronwoodNote ironwoodSplit ∧
      ¬ RuleV0 (fundsSearch.ruleContext .general) oneIronwoodNote saplingOne := by
  decide

end InputSelection.Examples.ReportClaimCases
