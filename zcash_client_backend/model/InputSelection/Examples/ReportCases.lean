import InputSelection.FailureReport
import InputSelection.Examples.Fixtures
import InputSelection.Examples.BoundaryFixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples for the reports of a search without a result

The examples use the fixed context `requestSearch` and the attempts `payIronwood`, `generalSapling`
and `ironwoodAttempt` of the module `Fixtures`, and the fixed context `stepSearch`, the attempt
`generalSaplingBoth` and the note lists `boundarySaplingLists` of the module `BoundaryFixtures`. The
example of "closed value pool" is about the fixed context `closedChangeSearch` of the module
`RequestFixtures`. Each fixed context of the module that changes one of these has the guarantees,
and the module proves them by `decide`.

The closure states and the list of change modes of `closedChangeSearch` are for a test of the
general functions under the guarantees. An open Sapling value pool beside an Ironwood value pool in
the first stage of closure is no state of the consensus rules.

An entry of the all-notes calls holds a candidate, which has no decidable equality. The examples
compare the lengths, the pairs or the ranks of the entries, the reasons, and the outcomes of the
function for a request with its report. The search within an attempt with both lock classes uses
`List.merge`, which does not reduce under `decide`. The module runs the function for a request with
`#guard` when the wallet searches such an attempt, and the build fails when the result differs from
the expected value.

The examples of the module:

* the record before the all-notes calls: a search without a result that sets a record, whose report
  is "change would be dust" while the all-notes call of a later pair would end with the error of the
  fee rule; and the same with a note worth 2 less, without a record, whose report is that error;
* one request with no result for each of the reasons "limit exceeded", "closed value pool" and
  "insufficient funds", with the entries of the calls;
* the choice from entries built by hand: the entry of the least rank is the second; two entries of
  equal rank, of which the first is read; an entry with an absent required amount after an entry
  with a present one; a list for which no reason applies; the first entry that covers the payouts
  and breaks a limit after one that covers them within the limits; and the surplus of an entry
  within the limits, after "limit exceeded" and before "closed value pool";
* requests with no attempt: the reason "insufficient funds" with the sum 0 and the least value over
  the potential attempts, and with an absent required amount;
* a request with a result and a request whose search ends with an error, through the function for a
  request with its report.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ReportCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne orchardOne defaultLimits zat note unlockedLists notesOf oneNote
    ironwoodCandidate ironwoodAttempt requestSearch payIronwood generalSapling)
open InputSelection.Examples.BoundaryFixtures (generalSaplingBoth stepSearch boundarySaplingLists)
open InputSelection.Examples.RequestFixtures
  (generalSaplingIronwood oneSaplingOneIronwood closedChangeSearch)

/-! ## The record before the all-notes calls -/

/-- The default limits with the limit 1 on the Orchard bundle. Every layout with an Orchard bundle
breaks it, because an Orchard bundle has at least two actions. -/
def orchardLimitOne : Limits :=
  { defaultLimits with
    bundleLimit := fun
      | .orchard => 1
      | y => defaultLimits.bundleLimit y }

/-- The fixed context `stepSearch` with the dust action `reject`, the policy dust threshold 2, and
the limits `orchardLimitOne`. The change strategy lists one change output in Ironwood and then one
in Orchard for the attempt of the kind `general` in Sapling alone. -/
def dustSearch : SearchContext :=
  { stepSearch with
    settings := { stepSearch.settings with dustPolicy := { action := .reject, dustThreshold := 2 } }
    limits := orchardLimitOne }

/-- The fixed context `dustSearch` has the guarantees, by `decide`. -/
theorem dustSearch_guarantees : dustSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The pairs and the calls for one Sapling note of `4 * (MAX_MONEY / 5) + 1`. The attempts are
`generalSapling` and `generalSaplingBoth`, each with the two listed change modes. The first call,
with change in Ironwood, fails rule V1 with the surplus 1: the mode fee for four logical actions is
`4 * (MAX_MONEY / 5)`. The second call, with change in Orchard, has 6 logical actions in the
shielded bundles, and the mode fee `6 * (MAX_MONEY / 5)` is absent: the call ends with the error of
the fee rule. -/
example :
    dustSearch.allNotesPairs boundarySaplingLists =
        [(generalSapling, ironwoodOne), (generalSapling, orchardOne),
          (generalSaplingBoth, ironwoodOne), (generalSaplingBoth, orchardOne)] ∧
      dustSearch.allNotesCall boundarySaplingLists generalSapling ironwoodOne =
        .fails (.changeBelowThreshold (zat 1)) ∧
      dustSearch.allNotesCall boundarySaplingLists generalSapling orchardOne = .ends .feeUnavailable
          ∧
      (dustSearch.allNotesCalls boundarySaplingLists).map List.length = .error .feeUnavailable := by
  decide

/- The record comes before the calls. In the attempt `generalSapling`, the candidate of the note
passes the limit test with change in Ironwood and fails rule V1 with the surplus 1, below the change
threshold 2, so the wallet sets the record. Change in Orchard breaks the limit on the Orchard
bundle, and the wallet makes no call for it. The search has no result. The report is "change would
be dust" with the surplus 1 and the change threshold 2, and the wallet makes no all-notes call,
although the call for change in Orchard would end with the error of the fee rule. The search of the
attempt with both lock classes uses `List.merge`, so `#guard` runs the function for a request. -/
#guard (dustSearch.runRequest boundarySaplingLists).map
    (fun r : SearchRun =>
        (r.outcome == .noResult, r.records.withChange.map AttemptRecord.attempt)) ==
  .ok (true, some generalSapling)
#guard dustSearch.runRequestReport boundarySaplingLists ==
  .ok (.failure (some (.changeWouldBeDust (zat 1) (some (zat 2)))))

/-- The order of the two records in the report, for records written out. With a record of the kind
`RecordKind.withoutChange` alone, with the surplus 7, the report is the reason "the surplus has no
destination" with the surplus 7. Its value `true` is about the list of `dustSearch` for the attempt
of the record, which has a change output. With a record of the kind `RecordKind.withChange` too,
with the surplus 1, the report is "change would be dust". The wallet makes no all-notes call,
although the call for change in Orchard would end with the error of the fee rule. -/
example :
    let record (m : ChangeMode) (s : Zatoshis) : AttemptRecord :=
      { attempt := generalSapling
        record :=
          { candidate := Candidate.ofNotes (notesOf [note 100 0] [] [])
            changeMode := m, surplus := s } }
    dustSearch.failureReport boundarySaplingLists
        { withChange := none, withoutChange := some (record (.noChangeOutput none) (zat 7)) } =
        .ok (some (.surplusHasNoDestination (zat 7) true)) ∧
      dustSearch.failureReport boundarySaplingLists
          { withChange := some (record ironwoodOne (zat 1))
            withoutChange := some (record (.noChangeOutput none) (zat 7)) } =
        .ok (some (.changeWouldBeDust (zat 1) (some (zat 2)))) := by
  decide

/-- One unlocked Sapling note of `4 * (MAX_MONEY / 5) - 1`. -/
def shortLists : SearchLists :=
  unlockedLists (notesOf [note (4 * (MAX_MONEY / 5) - 1) 0] [] [])
    (notesOf [note (4 * (MAX_MONEY / 5) - 1) 0] [] [])

/-- The calls for the note worth 2 less. The first call, with change in Ironwood, fails rule V0:
the note is short by 1 of the mode fee `4 * (MAX_MONEY / 5)`. The second call ends the reporting
with the error of the fee rule. -/
example :
    dustSearch.allNotesCall shortLists generalSapling ironwoodOne =
        .fails (.valueTooLow (some (zat (4 * (MAX_MONEY / 5))))) ∧
      (dustSearch.allNotesCalls shortLists).map List.length = .error .feeUnavailable := by
  decide

/- Without a record, the error of a call is the report. With change in Ironwood, the candidate fails
rule V0, and with change in Orchard it breaks the limit, so the search has no result and no record.
The all-notes call for change in Orchard ends with the error of the fee rule, and the function for a
request returns that error. -/
#guard (dustSearch.runRequest shortLists).map
    (fun r : SearchRun => (r.outcome == .noResult, r.records.withChange.isSome)) ==
  .ok (true, false)
#guard dustSearch.runRequestReport shortLists == .ok (.error .feeUnavailable)

/-! ## One request for each reason of the calls -/

/-- The fixed context `requestSearch` with the limits `orchardLimitOne` and the policy `exclude`. -/
def limitSearch : SearchContext :=
  { requestSearch with limits := orchardLimitOne, policy := .exclude }

/-- The fixed context `limitSearch` has the guarantees, by `decide`. -/
theorem limitSearch_guarantees : limitSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Orchard note of 60,000. -/
def orchardLists : SearchLists :=
  unlockedLists (notesOf [] [note 60_000 0] []) (notesOf [] [note 60_000 0] [])

/-- Limit exceeded. The cap of Orchard is 1, and the only attempt has the source value pool Orchard.
Its candidate breaks the limit on the Orchard bundle, so the search has no result and no record. The
all-notes call returns a balance: 60,000 pays the payment, the fee 10,000 and the change 10,000. Its
layout breaks the limit on the Orchard bundle, which is the first limit that the wallet tests. -/
example :
    limitSearch.cap .orchard = 1 ∧
      (limitSearch.runRequest orchardLists).map
        (fun r : SearchRun => (r.outcome == .noResult, r.records.withChange.isSome)) =
        .ok (true, false) ∧
      (limitSearch.allNotesCalls orchardLists).map (List.map AllNotesEntry.pair) =
        .ok [({ generalSapling with sources := PoolSet.single .orchard }, ironwoodOne)] ∧
      limitSearch.runRequestReport orchardLists =
        .ok (.failure (some (.limitExceeded (.bundle .orchard)))) := by
  decide

/-- Closed value pool, for the fixed context `closedChangeSearch`, a Sapling note of 60,000 and an
Ironwood note of 20,000. The only ordinary attempt has the source value pools Sapling and Ironwood,
and its change goes to Ironwood, in the first stage of closure. The further attempt with the
Ironwood note alone is short. The Sapling input total 60,000 is not less than the payment of 40,000
plus the fee 10,000, so rule V2 fails at Ironwood: the change output is worth 30,000, and the note
of Ironwood is worth 20,000. The search has no result and no record, and the all-notes call of the
ordinary attempt fails with the error `closedPoolDeposit` for Ironwood. -/
example :
    (closedChangeSearch.runRequest (oneSaplingOneIronwood 60_000 20_000)).map
        (fun r : SearchRun => (r.outcome == .noResult, r.records.withChange.isSome)) =
        .ok (true, false) ∧
      closedChangeSearch.allNotesCall (oneSaplingOneIronwood 60_000 20_000)
          generalSaplingIronwood ironwoodOne =
        .fails (.closedPoolDeposit .ironwood) ∧
      closedChangeSearch.runRequestReport (oneSaplingOneIronwood 60_000 20_000) =
        .ok (.failure (some (.closedValuePool .ironwood))) := by
  decide

/-- The fixed context `requestSearch` with the policy `exclude`. -/
def excludeSearch : SearchContext :=
  { requestSearch with policy := .exclude }

/-- The fixed context `excludeSearch` has the guarantees, by `decide`. -/
theorem excludeSearch_guarantees : excludeSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of 30,000. -/
def smallIronwoodLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 30_000 0]) (notesOf [] [] [note 30_000 0])

/-- Insufficient funds, with two entries of equal rank. The attempts are `payIronwood` and
`ironwoodAttempt`, and each all-notes call fails rule V0: 30,000 against the required amount
50,000. Both entries have the rank 20,000, and the wallet reads the first. -/
example :
    (excludeSearch.runRequest smallIronwoodLists).map
        (fun r : SearchRun => (r.outcome == .noResult, r.records.withChange.isSome)) =
        .ok (true, false) ∧
      (excludeSearch.allNotesCalls smallIronwoodLists).map
          (List.map fun e => (e.pair, e.rank)) =
        .ok [((payIronwood, ironwoodOne), 20_000), ((ironwoodAttempt, ironwoodOne), 20_000)] ∧
      excludeSearch.runRequestReport smallIronwoodLists =
        .ok (.failure (some (.insufficientFunds (zat 30_000) (some (zat 50_000))))) := by
  decide

/-- One unlocked Sapling note of 10,000 and one unlocked Ironwood note of 25,000. -/
def splitLists : SearchLists :=
  unlockedLists (notesOf [note 10_000 0] [] [note 25_000 0])
    (notesOf [note 10_000 0] [] [note 25_000 0])

/-- Insufficient funds, with the least rank at the last entry. The attempts are `payIronwood`,
`generalSapling` and the attempt in Sapling and Ironwood. Their all-notes candidates are worth
25,000, 10,000 and 35,000, so the ranks are 25,000, 40,000 and 15,000. The wallet reads the third
entry. -/
example :
    (excludeSearch.allNotesCalls splitLists).map (List.map AllNotesEntry.rank) =
        .ok [25_000, 40_000, 15_000] ∧
      excludeSearch.runRequestReport splitLists =
        .ok (.failure (some (.insufficientFunds (zat 35_000) (some (zat 50_000))))) := by
  decide

/-- Note lists without a note. -/
def emptyLists : SearchLists :=
  unlockedLists (fun _ => []) (fun _ => [])

/-! ## The choice from entries built by hand -/

/-- An entry built by hand for the attempt `ironwoodAttempt` and one change output in Ironwood, with
the candidate of one Ironwood note worth `v` and the error `.valueTooLow required`. -/
def tooLowEntry (v : Nat) (required : Option Zatoshis) : AllNotesEntry :=
  { attempt := ironwoodAttempt
    changeMode := ironwoodOne
    candidate := oneNote .ironwood v
    result := .error (.valueTooLow required) }

/-- The second entry has the smaller excess. The first entry is short by 40,000 and the second by
20,000, so the wallet reads the second. -/
example :
    requestSearch.chooseReason emptyLists [tooLowEntry 10_000 (some (zat 50_000)),
        tooLowEntry 30_000 (some (zat 50_000))] =
      some (.insufficientFunds (zat 30_000) (some (zat 50_000))) := by
  decide

/-- Two entries of equal excess. Both are short by 30,000, and the wallet reads the first. -/
example :
    requestSearch.chooseReason emptyLists [tooLowEntry 20_000 (some (zat 50_000)),
        tooLowEntry 30_000 (some (zat 60_000))] =
      some (.insufficientFunds (zat 20_000) (some (zat 50_000))) := by
  decide

/-- An entry with an absent required amount comes after an entry with a present one. The first entry
has no required amount, and the second is short by 40,000: the wallet reads the second. -/
example :
    requestSearch.chooseReason emptyLists
      [tooLowEntry 30_000 none, tooLowEntry 10_000 (some (zat 50_000))] =
      some (.insufficientFunds (zat 10_000) (some (zat 50_000))) ∧
      requestSearch.chooseReason emptyLists [tooLowEntry 30_000 none] =
        some (.insufficientFunds (zat 30_000) none) := by
  decide

/-- An entry built by hand with a balance: the candidate of one Ironwood note of 60,000 in the
attempt `payIronwood`, which pays the payment of 40,000, the fee 10,000 and the change 10,000. -/
def passingEntry : AllNotesEntry :=
  { attempt := payIronwood
    changeMode := ironwoodOne
    candidate := oneNote .ironwood 60_000
    result := .ok { changeValues := [zat 10_000], feePaid := zat 10_000 } }

/-- No reason applies. The entry covers the payouts and is within the limits, its result is not the
error `closedPoolDeposit`, and it does not fail rule V0, so the choice is `none`. The list is built
by hand: the all-notes calls of a search without a result do not give such a list, a claim that the
modules imported here do not prove. An entry with the error `valueTooLow` beside it does not change
the choice. -/
example :
    requestSearch.chooseReason emptyLists [passingEntry] = none ∧
      requestSearch.chooseReason emptyLists
        [tooLowEntry 10_000 (some (zat 50_000)), passingEntry] = none := by
  decide

/-- The entry `passingEntry` with 400 Ironwood spends: its layout breaks the limit 330 on the
Ironwood bundle. -/
def manySpendsEntry : AllNotesEntry :=
  { passingEntry with candidate := ironwoodCandidate 400 60_000 }

/-- The first entry that covers the payouts and breaks a limit. The first entry covers the payouts
and is within the limits, and the second covers the payouts and breaks the limit on the Ironwood
bundle: the wallet reports that limit. An entry whose result is the error `changeModeNotPermitted`
gives no reason. -/
example :
    requestSearch.chooseReason emptyLists [passingEntry, manySpendsEntry] =
        some (.limitExceeded (.bundle .ironwood)) ∧
      requestSearch.chooseReason emptyLists
        [{ passingEntry with result := .error .changeModeNotPermitted }] =
        none := by
  decide

/-- An entry built by hand whose surplus of 100 the wallet does not admit without a change output:
the candidate of one Ironwood note of 50,100 in the attempt `payIronwood`. -/
def refusedEntry : AllNotesEntry :=
  { attempt := payIronwood
    changeMode := .noChangeOutput none
    candidate := oneNote .ironwood 50_100
    result := .error (.changeBelowThreshold (zat 100)) }

/-- A surplus from an entry. The entry `refusedEntry` covers the payouts and is within the limits,
so the reason is "the surplus has no destination" with the surplus 100, and with the value `true` as
for every entry. That reason comes after "limit exceeded" (`manySpendsEntry`), and before "closed
value pool" and "insufficient funds", also when the entry comes last. -/
example :
    let closedEntry := { passingEntry with result := .error (.closedPoolDeposit .ironwood) }
    requestSearch.chooseReason emptyLists [refusedEntry] =
        some (.surplusHasNoDestination (zat 100) true) ∧
      requestSearch.chooseReason emptyLists [refusedEntry, manySpendsEntry] =
        some (.limitExceeded (.bundle .ironwood)) ∧
      requestSearch.chooseReason emptyLists
          [closedEntry, tooLowEntry 10_000 (some (zat 50_000)), refusedEntry] =
        some (.surplusHasNoDestination (zat 100) true) := by
  decide

/-! ## Requests with no attempt -/

/-- The fixed context `requestSearch` with the ZIP 317 rule with the marginal fee 5,000 and 2 grace
actions. -/
def zip317Search : SearchContext :=
  { requestSearch with feeRule := .zip317 5_000 2 .standardFromNU8 }

/-- The fixed context `zip317Search` has the guarantees, by `decide`. -/
theorem zip317Search_guarantees : zip317Search.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- No attempt, and the least value over the potential attempts. Without a note, the list of the
attempts and the list of the pairs are empty, and the all-notes calls return no entry. The values of
the eight potential attempts are 50,000 for the two with the only source value pool Ironwood, and
60,000 or 70,000 for the others, which have one or two more bundles. The report is "insufficient
funds" with the sum 0 and the required amount 50,000. -/
example :
    zip317Search.attempts emptyLists = [] ∧ zip317Search.allNotesPairs emptyLists = [] ∧
      zip317Search.potentialValues emptyLists =
        [50_000, 50_000, 60_000, 60_000, 60_000, 60_000, 70_000, 70_000] ∧
      zip317Search.noPairRequired? emptyLists = some (zat 50_000) ∧
      zip317Search.runRequestReport emptyLists =
        .ok (.failure (some (.insufficientFunds (zat 0) (some (zat 50_000))))) := by
  decide

/-- The fixed context `requestSearch` with the ZIP 317 rule with the marginal fee `MAX_MONEY / 5`
and 5 grace actions. The marginal fee and the number of grace actions are not realistic values: they
place the mode fee at the boundary of the range. The mode fee is `MAX_MONEY` for at most five
logical actions, and exceeds `MAX_MONEY` for six. -/
def boundarySearch : SearchContext :=
  { requestSearch with
    feeRule := .zip317 (MAX_MONEY / 5) 5 .standardFromNU8 }

/-- The fixed context `boundarySearch` has the guarantees, by `decide`. -/
theorem boundarySearch_guarantees : boundarySearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- No attempt, and an absent required amount. The mode fee of a potential attempt with one or two
bundles is at most `MAX_MONEY`, and the mode fee of the others is absent, so they have no value.
Each value is the payment of 40,000 plus the mode fee `MAX_MONEY`, and exceeds `MAX_MONEY`. The
report is "insufficient funds" with the sum 0 and no required amount. -/
example :
    boundarySearch.attempts emptyLists = [] ∧
      (boundarySearch.potentialValues emptyLists).length = 6 ∧
      (∀ v ∈ boundarySearch.potentialValues emptyLists, MAX_MONEY < v) ∧
      boundarySearch.noPairRequired? emptyLists = none ∧
      boundarySearch.runRequestReport emptyLists =
        .ok (.failure (some (.insufficientFunds (zat 0) none))) := by
  decide

/-! ## A result and an error of the search -/

/-- A result. In the attempt `generalSapling` of `stepSearch`, the candidate of the note of
`4 * (MAX_MONEY / 5) + 1` passes with change in Ironwood: the mode fee is `4 * (MAX_MONEY / 5)`, and
the change is 1.
The function for a request with its report returns the result. -/
example :
    stepSearch.runRequestReport boundarySaplingLists =
      .ok (.result
        { attempt := generalSapling, notes := notesOf [note (4 * (MAX_MONEY / 5) + 1) 0] [] [],
          changeMode := ironwoodOne,
          balance := { changeValues := [zat 1], feePaid := zat (4 * (MAX_MONEY / 5)) } }) := by
  decide

/-- An error of the search. Under the default limits of `stepSearch`, the candidate of the note of
`4 * (MAX_MONEY / 5) - 1` fails rule V0 with change in Ironwood, and passes the limit test with
change in Orchard. The call of the balance function for change in Orchard ends the search with the
error of the fee rule, in the first attempt. The function for a request with its report returns that
error.
-/
example :
    (stepSearch.runRequest shortLists).map SearchRun.outcome = .ok (.error .feeUnavailable) ∧
      stepSearch.runRequestReport shortLists = .ok (.error .feeUnavailable) := by
  decide

end InputSelection.Examples.ReportCases
