import InputSelection.RequestComplete
import InputSelection.Examples.Fixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples for the function for a request

The examples use the fixed context `requestSearch` of the module `Fixtures`: every value pool open,
one payment of 40,000 in Ironwood, the dust action `reject` with the policy dust threshold 5,000,
every value pool usable and permitted, the account able to receive change in every value pool, the
policy `preferUnlocked`, the note selection `accumulate`, the layout context `nu8Layout`, the fixed
fee 10,000, the default limits, and one change output in Ironwood for every attempt. It has the
guarantees. Some examples change one of its values. The module `Fixtures` also holds the attempts
`payIronwood` and `generalSapling`, and the module `RequestFixtures` holds the attempts
`payIronwoodBoth` and `generalSaplingIronwood`.

The note lists are written out: `unlockedLists` of the module `Fixtures` for unlocked notes alone,
and `twoClassLists` of the module `RequestFixtures` for notes of both lock classes. `decide`
evaluates the function for a request on these lists when the wallet searches no attempt with both
lock classes. The note lists of such an attempt use `List.merge`, which does not reduce under
`decide`, and the module runs those searches with `#guard`. For the values of the function, the
examples compare the outcome of the search (`SearchRun.outcome`) and the attempt of the record: the
record holds a candidate, which has no decidable equality.

The examples of the module:

* requests that each fail one check, for three of the checks: the usable value pools of the
  payments, the change modes, and the closed value pools; requests that fail two checks at once,
  requests with a payment in the first stage of closure, and one that fails the test of the range;
* a search with a result in the first attempt; a search in which the first attempts have no result
  and a later one has; a search with no result and a record, whose record holds its attempt;
* the potential attempts, and a request that passes the check of the change modes and has no
  attempt, with notes and without notes;
* the preference of the order: a result of an attempt of the first group with two source value
  pools, while the attempt of the kind `paymentPool` of the second group would have had a result
  with fewer notes;
* a request under each policy for locked notes;
* the lists of a view, on which `decide` cannot evaluate the search: by the theorem of completeness
  without an error, the function returns a result, and `#guard` runs the function of the wallet.

The module `FeeErrorCases` holds the examples of an error of the fee rule. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.SearchCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne orchardOne stylesFromNU6_3 partialContext_validEstimate zat note unlockedLists
    notesOf ironwoodAttempt zeroPaymentInSapling saplingPayment requestSearch payIronwood
    generalSapling)
open InputSelection.Examples.RequestFixtures
  (twoClassLists payIronwoodBoth generalSaplingIronwood)

/-! ## The fixed context -/

/-- The fixed context `requestSearch` has the guarantees, by `decide`. -/
theorem requestSearch_guarantees : requestSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-! ## The checks of a request and the test of the range -/

/-- One Ironwood note of 60,000. -/
def oneIronwood : SearchLists :=
  unlockedLists (notesOf [] [] [note 60_000 0]) (notesOf [] [] [note 60_000 0])

/-- Three checks of a request, each of which fails on its own. With Ironwood not usable, the value
pool of the payment is not usable. With a change strategy that lists no change mode, no potential
attempt has a change mode. With Ironwood in the second stage of closure, a closed value pool holds
the payment. The set of usable value pools is a field of the fixed context, so the third example has
Ironwood usable in the second stage of closure. -/
example :
    ({ requestSearch with usable := PoolSet.ofBools true true false }.runRequest
        oneIronwood).map SearchRun.outcome = .error (.paymentPoolNotUsable .ironwood) ∧
      ({ requestSearch with listedModes := fun _ _ => [] }.runRequest oneIronwood).map
        SearchRun.outcome = .error .noPotentialChangeMode ∧
      ({ requestSearch with
          closures := fun | .ironwood => .secondStage | _ => .notClosed }.runRequest
        oneIronwood).map SearchRun.outcome = .error (.closedPoolPayment .ironwood) := by
  decide

/-- The fixed context `requestSearch` with a payment of the value zero in Sapling and one of 40,000
in Ironwood, and Sapling in the second stage of closure. -/
def secondStageSearch : SearchContext :=
  { requestSearch with
    payouts := zeroPaymentInSapling
    closures := fun | .sapling => .secondStage | _ => .notClosed }

/-- Two checks fail at once, and the error is that of the check of the closed value pools, which the
wallet makes before the other two. With Sapling not usable, the payment of the value zero in Sapling
also fails the check of the usable value pools. With Sapling usable and a change strategy that lists
no change mode, it also fails the check of the change modes. -/
example :
    ¬ { secondStageSearch with usable := PoolSet.ofBools false true true }.PaymentPoolsUsable ∧
      ({ secondStageSearch with usable := PoolSet.ofBools false true true }.runRequest
        oneIronwood).map SearchRun.outcome = .error (.closedPoolPayment .sapling) ∧
      ¬ { secondStageSearch with listedModes := fun _ _ => [] }.HasPotentialChangeMode ∧
      ({ secondStageSearch with listedModes := fun _ _ => [] }.runRequest oneIronwood).map
        SearchRun.outcome = .error (.closedPoolPayment .sapling) := by
  decide

/-- The fixed context `requestSearch` with one payment in Sapling and no other payment, and Sapling
in the first stage of closure. The argument `value` is the value of the payment. -/
def firstStageSearch (value : Nat) : SearchContext :=
  { requestSearch with
    payouts := { saplingPayment with payments := fun | .sapling => [value] | _ => [] }
    closures := fun | .sapling => .firstStage | _ => .notClosed }

/-- A request with a payment in the first stage of closure fails the check of the closed value
pools, for a payment of 40,000 and for a payment of the value zero. The error is the same when the
request also fails another check: with Sapling not usable, the check of the usable value pools, and
with a change strategy that lists no change mode, the check of the change modes. -/
example :
    (∀ value ∈ [40_000, 0],
      ((firstStageSearch value).runRequest oneIronwood).map SearchRun.outcome =
        .error (.closedPoolPayment .sapling)) ∧
      ¬ { firstStageSearch 0 with usable := PoolSet.ofBools false true true }.PaymentPoolsUsable ∧
      { firstStageSearch 0 with usable := PoolSet.ofBools false true true }.checkError? =
        some (.closedPoolPayment .sapling) ∧
      ¬ { firstStageSearch 0 with listedModes := fun _ _ => [] }.HasPotentialChangeMode ∧
      { firstStageSearch 0 with listedModes := fun _ _ => [] }.checkError? =
        some (.closedPoolPayment .sapling) := by
  decide

/-- Two Sapling notes of 2,000,000,000,000,000: worth more than `MAX_MONEY` in all. -/
def overflowLists : SearchLists :=
  unlockedLists (notesOf [note 2_000_000_000_000_000 0, note 2_000_000_000_000_000 1] [] [])
    (notesOf [note 2_000_000_000_000_000 0, note 2_000_000_000_000_000 1] [] [])

/-- The checks pass, and the lists fail the test of the range: the eligible notes are worth more
than `MAX_MONEY` in all. The error of the request comes before the search. -/
example :
    requestSearch.PassesChecks ∧ overflowLists.passesRange requestSearch.params = false ∧
      (requestSearch.runRequest overflowLists).map SearchRun.outcome =
        .error .inputsOutOfRange := by
  decide

/-! ## Results, no result and the record -/

/-- A result in the first attempt. The list of the attempts is the attempt in Ironwood and the
attempt of the kind `general` in Ironwood, for each group. In the first attempt, the candidate of
the Ironwood note passes: 60,000 pays the payment, the fee 10,000 and the change 10,000. The wallet
searches the first attempt alone. -/
example :
    requestSearch.attempts oneIronwood =
        [payIronwood, ironwoodAttempt, payIronwoodBoth,
          { ironwoodAttempt with locks := { preferred := .unlocked, both := true } }] ∧
      (requestSearch.runRequest oneIronwood).map SearchRun.outcome =
        .ok (.result payIronwood (notesOf [] [] [note 60_000 0]) ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat 10_000 }) ∧
      requestSearch.searched oneIronwood = [payIronwood] := by
  decide

/-- One Sapling note of 30,000 and one Ironwood note of 25,000. -/
def saplingIronwoodLists : SearchLists :=
  unlockedLists (notesOf [note 30_000 0] [] [note 25_000 0])
    (notesOf [note 30_000 0] [] [note 25_000 0])

/-- A result in a later attempt. Neither note alone pays the payment and the fee. The attempt in
Ironwood and the attempt in Sapling have no result. In the attempt in Sapling and Ironwood, the
candidate of both notes passes: 55,000 pays the payment, the fee 10,000 and the change 5,000. The
wallet searches the three attempts of the first group, and no attempt of the second group. -/
example :
    (requestSearch.runRequest saplingIronwoodLists).map SearchRun.outcome =
        .ok (.result generalSaplingIronwood (notesOf [note 30_000 0] [] [note 25_000 0])
          ironwoodOne { changeValues := [zat 5_000], feePaid := zat 10_000 }) ∧
      requestSearch.searched saplingIronwoodLists =
        [payIronwood, generalSapling, generalSaplingIronwood] := by
  decide

/-- One Ironwood note of 52,000. -/
def dustLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 52_000 0]) (notesOf [] [] [note 52_000 0])

/-- No result, and a record, under the policy `exclude`: the list has the attempts of the first
group alone. The note pays the payment and the fee with the surplus 2,000, below the change
threshold 5,000. The wallet sets the record in the first attempt, and no attempt has a result. The
record of the search holds the first attempt. In the second attempt, the wallet evaluates the same
candidate and sets a record too, which does not replace the first. The wallet searches every
attempt. -/
example :
    ({ requestSearch with policy := .exclude }.runRequest dustLists).map SearchRun.outcome =
        .ok .noResult ∧
      ({ requestSearch with policy := .exclude }.runRequest dustLists).map
        (fun r : SearchRun => r.records.withChange.map AttemptRecord.attempt) =
        .ok (some payIronwood) ∧
      { requestSearch with policy := .exclude }.searched dustLists =
        [payIronwood, ironwoodAttempt] ∧
      ({ requestSearch with policy := .exclude }.attemptSearch dustLists ironwoodAttempt
        .empty).records.withChange.isSome := by
  decide

/-! ## The potential attempts -/

/-- The potential attempts of `requestSearch`: the attempt of the kind `paymentPool` in Ironwood,
and the attempt of the kind `general` with each of the seven non-empty sets of value pools. -/
example :
    requestSearch.potentialAttempts.length = 8 ∧
      requestSearch.toPotential payIronwood ∈ requestSearch.potentialAttempts ∧
      ({ kind := .general, sources := PoolSet.ofBools false true false } : PotentialAttempt) ∈
        requestSearch.potentialAttempts ∧
      ({ kind := .paymentPool, sources := PoolSet.single .sapling } : PotentialAttempt) ∉
        requestSearch.potentialAttempts := by
  decide

/-- The check of the change modes does not ask for an eligible note. Without notes, the checks and
the test of the range pass, the list of the attempts is empty, and the search has no result. -/
example :
    requestSearch.PassesChecks ∧ requestSearch.attempts (unlockedLists (fun _ => [])
        (fun _ => [])) = [] ∧
      (requestSearch.runRequest (unlockedLists (fun _ => []) (fun _ => []))).map SearchRun.outcome =
        .ok .noResult := by
  decide

/-- The fixed context `requestSearch` with a change strategy that lists one change output in Orchard
for the attempt of the kind `general` in Orchard alone, and no change mode otherwise. -/
def orchardOnlySearch : SearchContext :=
  { requestSearch with
    listedModes := fun k src =>
      if k = .general ∧ src.pools = PoolSet.ofBools false true false then [orchardOne] else [] }

/-- One Sapling note of 30,000 and one Orchard note of 60,000. -/
def saplingOrchardLists : SearchLists :=
  unlockedLists (notesOf [note 30_000 0] [note 60_000 0] [])
    (notesOf [note 30_000 0] [note 60_000 0] [])

/-- A potential attempt with a change mode and no attempt, with eligible notes. The change strategy
lists a change mode for Orchard alone. The attempts of the group would have the source value pools
Sapling, and Sapling and Orchard, for which the strategy lists no change mode. So the check of the
change modes passes, the list of the attempts is empty, and the search has no result. -/
example :
    orchardOnlySearch.PassesChecks ∧ orchardOnlySearch.attempts saplingOrchardLists = [] ∧
      (orchardOnlySearch.runRequest saplingOrchardLists).map SearchRun.outcome = .ok .noResult := by
  decide

/-! ## The preference of the order -/

/-- One unlocked Sapling note of 30,000, one unlocked Ironwood note of 25,000, and one
admitted-locked Ironwood note of 60,000. -/
def preferenceLists : SearchLists :=
  twoClassLists (notesOf [note 30_000 0] [] [note 25_000 0]) (notesOf [] [] [note 60_000 1])

/-- The lock class before the value pool and before the number of notes. Under the note selection
`preferFewest`, the attempt of the first group in Sapling and Ironwood has a result with two notes.
The attempt of the kind `paymentPool` in Ironwood of the second group comes after it in the list. -/
example :
    ({ requestSearch with noteSelection := .preferFewest }.runRequest preferenceLists).map
        SearchRun.outcome =
        .ok (.result generalSaplingIronwood (notesOf [note 30_000 0] [] [note 25_000 0])
          ironwoodOne { changeValues := [zat 5_000], feePaid := zat 10_000 }) ∧
      { requestSearch with noteSelection := .preferFewest }.attempts preferenceLists =
        [payIronwood, generalSapling, generalSaplingIronwood, payIronwoodBoth,
          { generalSapling with locks := { preferred := .unlocked, both := true } },
          { generalSaplingIronwood with locks := { preferred := .unlocked, both := true } }] := by
  decide

/- `List.merge` does not reduce under `decide`. `#guard` runs the search within the attempt of the
kind `paymentPool` in Ironwood with both lock classes: it would have had a result with the locked
note alone, one note against the two notes of the result. -/
#guard { requestSearch with noteSelection := .preferFewest }.attemptOutcome preferenceLists
    payIronwoodBoth ==
  .result (notesOf [] [] [note 60_000 1]) ironwoodOne
    { changeValues := [zat 10_000], feePaid := zat 10_000 }

/-! ## The policies for locked notes -/

/-- One unlocked Ironwood note of 30,000 and one admitted-locked Ironwood note of 60,000. -/
def policyLists : SearchLists :=
  twoClassLists (notesOf [] [] [note 30_000 0]) (notesOf [] [] [note 60_000 1])

/-- A request under the policies `exclude` and `preferLocked`. Under `exclude`, the wallet uses the
unlocked note alone, which does not pay the payment and the fee, and the search has no result. Under
`preferLocked`, the candidate of the locked note passes in the attempt in Ironwood with the
admitted-locked lock class alone. -/
example :
    ({ requestSearch with policy := .exclude }.runRequest policyLists).map SearchRun.outcome =
        .ok .noResult ∧
      ({ requestSearch with policy := .preferLocked }.runRequest policyLists).map
        SearchRun.outcome =
        .ok (.result { payIronwood with locks := { preferred := .admittedLocked, both := false } }
          (notesOf [] [] [note 60_000 1]) ironwoodOne
          { changeValues := [zat 10_000], feePaid := zat 10_000 }) := by
  decide

/- A request under the policy `preferUnlocked`. `List.merge` does not reduce under `decide`, and the
result comes from an attempt with both lock classes, so `#guard` runs the function. The attempts
with the unlocked note alone have no result. In the attempt in Ironwood with both lock classes, the
candidate of both notes passes, the unlocked note first. -/
#guard (requestSearch.runRequest policyLists).map SearchRun.outcome ==
  .ok (.result payIronwoodBoth (notesOf [] [] [note 30_000 0, note 60_000 1]) ironwoodOne
    { changeValues := [zat 40_000], feePaid := zat 10_000 })

/-! ## The lists of a view -/

/-- The spendable notes of Ironwood: the unlocked notes worth 30,000 and 25,000, and one
admitted-locked note worth 60,000. -/
def ironwoodView : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 30_000 0, note 25_000 2]
      | .admittedLocked => [note 60_000 1]
    distinctPositions := by decide }

/-- The view: `ironwoodView` in Ironwood, and no note in Sapling and Orchard. -/
def view : WalletView where
  notes
    | .ironwood => ironwoodView
    | _ => { notes := fun _ => [], distinctPositions := by decide }

/-- The lists of the view agree with the view. -/
theorem view_agreesWith :
    (view.searchLists requestSearch.params).AgreesWith view requestSearch.params :=
  WalletView.searchLists_agreesWith _ _

/-- Completeness without an error of the fee rule, on the lists of the view. The selection of both
unlocked notes in the attempt in Ironwood is sufficient: 55,000 pays the payment, the fee 10,000 and
the change 5,000. Under the fixed fee, the checked mode fee is present at the caps. So the function
for a request returns a result, by `SearchContext.runRequest_result`. -/
example :
    ∃ r, requestSearch.runRequest (view.searchLists requestSearch.params) = .ok r ∧
      ∃ a notes m b, r.outcome = .result a notes m b :=
  SearchContext.runRequest_result (m := ironwoodOne)
    (s := (view.attemptEligible requestSearch.params.floor payIronwood.sources
      payIronwood.locks).allNotes) requestSearch_guarantees (by decide) view_agreesWith
    ((SearchContext.passesRange_iff_of_agreesWith view_agreesWith).mpr (by decide))
    (partialContext_validEstimate stylesFromNU6_3)
    ((requestSearch.mem_attempts_iff_of_agreesWith view_agreesWith _).mpr
      (.inl (.paymentPool (r := { locks := payIronwood.locks, outputs := [], withNotes := true })
        (by decide) rfl rfl (by decide) (by decide) (by decide)))) (by decide) (by decide)
    (fun h => absurd h (by decide)) (by decide) (by decide) (fun _ _ _ _ => rfl)

/- The results of the queries of the view use `List.mergeSort`, which does not reduce under
`decide`. `#guard` runs the function of the wallet on the lists of the view when the module is
built, and the build fails when the result differs from the expected value. In the attempt in
Ironwood, the wallet evaluates one note and then both notes by age, and the candidate of both notes
passes. -/
#guard (requestSearch.runRequest (view.searchLists requestSearch.params)).map SearchRun.outcome ==
  .ok (.result payIronwood (notesOf [] [] [note 30_000 0, note 25_000 2]) ironwoodOne
    { changeValues := [zat 5_000], feePaid := zat 10_000 })

end InputSelection.Examples.SearchCases
