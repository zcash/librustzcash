import InputSelection.RequestComplete
import InputSelection.Examples.Fixtures

/-!
# Examples for the function for a request

The examples use the fixed context `requestSearch`: every value pool open, one payment of 40,000 in
Ironwood, the dust action `reject` with the policy dust threshold 5,000, every value pool usable and
permitted, the account able to receive change in every value pool, the policy `preferUnlocked`, the
note selection `accumulate`, the layout context `nu8Layout`, the fixed fee 10,000, the default
limits, and one change output in Ironwood for every attempt. It has the guarantees. Some examples
change one of its values.

The note lists are written out: `unlockedLists` of the module `Fixtures` for unlocked notes alone,
and `twoClassLists` for notes of both lock classes. `decide` evaluates the function for a request on
these lists when the wallet searches no attempt with both lock classes. The merged lists of such an
attempt use `List.merge`, which does not reduce under `decide`, and the module runs those searches
with `#guard`. For the values of the function, the examples compare the outcome of the search
(`SearchRun.outcome`) and the attempt of the record: the record holds a candidate, which has no
decidable equality.

The examples of the module:

* a request that fails each check of the request, two requests that fail two checks at once, and
  one that fails the test of the range;
* a search with a result in the first attempt; a search in which the first attempts have no result
  and a later one has; a search with no result and a record, whose record holds its attempt;
* a search that ends with an error of the fee rule in an attempt before one that would have had a
  result; the same lists with the lock classes exchanged, for which no call of the searched attempts
  returns the error of the fee rule while a call of a later attempt does; and an attempt with one
  source value pool whose search has a result, while a search for a least count of the same
  attempt, which the wallet never runs, would end with the error of the fee rule;
* the potential attempts, and a request that passes the check of the change modes and has no
  attempt, with notes and without notes;
* the preference of the order: a result of an attempt of the first group with two source value
  pools, while the attempt of the kind `paymentPool` of the second group would have had a result
  with fewer notes;
* a request under each policy for locked notes;
* the lists of a view, on which `decide` cannot evaluate the search: by the theorem of completeness
  without an error, the function returns a result, and `#guard` runs the function of the wallet.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SearchCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodPayment rejectSettings allPools ironwoodOne orchardOne nu8Layout stylesFromNU6_3
    partialContext_validEstimate defaultLimits zat note listWith unlockedLists notesOf
    ironwoodAttempt zeroPaymentInSapling countsOf)

/-! ## The fixed context, note lists and attempts -/

/-- The fixed context with every value pool open, one payment of 40,000 in Ironwood, the settings
`rejectSettings`, every value pool usable and permitted, the account able to receive change in every
value pool, the policy `preferUnlocked`, the note selection `accumulate`, the layout context
`nu8Layout`, the fixed fee 10,000, the default limits, and one change output in Ironwood for every
attempt. -/
def requestSearch : SearchContext :=
  { closures := fun _ => .notClosed
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    permitted := allPools
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := nu8Layout
    feeRule := .fixed 10_000
    limits := defaultLimits
    changeModes := fun _ _ => [ironwoodOne] }

/-- The fixed context `requestSearch` has the guarantees, by `decide`. -/
theorem requestSearch_guarantees : requestSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Note lists with notes of both lock classes. The argument `unlocked` holds the unlocked notes of
each value pool, and `locked` holds its admitted-locked notes. Each list is both the oldest-first
list and the most-valuable list of its value pool and lock class, so each list of the examples has
its notes in both orders. -/
def twoClassLists (unlocked locked : Pool → List Note) : SearchLists :=
  { oldestFirst := fun y c => match c with
      | .unlocked => listWith (unlocked y)
      | .admittedLocked => listWith (locked y)
    mostValuable := fun y c => match c with
      | .unlocked => listWith (unlocked y)
      | .admittedLocked => listWith (locked y) }

/-- The attempt of the kind `paymentPool` in Ironwood with the unlocked lock class alone. -/
def payIronwood : Attempt :=
  { sources := PoolSet.single .ironwood
    locks := { preferred := .unlocked, both := false }
    kind := .paymentPool }

/-- The attempt of the kind `paymentPool` in Ironwood with both lock classes, the unlocked lock
class first. -/
def payIronwoodBoth : Attempt :=
  { payIronwood with locks := { preferred := .unlocked, both := true } }

/-- The attempt of the kind `general` with the source value pool Sapling and the unlocked lock class
alone. -/
def generalSapling : Attempt :=
  { sources := PoolSet.single .sapling
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- The attempt of the kind `general` with the source value pools Sapling and Ironwood and the
unlocked lock class alone. -/
def generalSaplingIronwood : Attempt :=
  { generalSapling with sources := PoolSet.ofBools true false true }

/-- The attempt of the kind `general` with the source value pool Sapling and both lock classes, the
unlocked lock class first. -/
def generalSaplingBoth : Attempt :=
  { generalSapling with locks := { preferred := .unlocked, both := true } }

/-! ## The checks of a request and the test of the range -/

/-- One Ironwood note of 60,000. -/
def oneIronwood : SearchLists :=
  unlockedLists (notesOf [] [] [note 60_000 0]) (notesOf [] [] [note 60_000 0])

/-- Each check of a request fails on its own. With Ironwood not usable, the value pool of the
payment is not usable. With a change strategy that lists no change mode, no potential attempt has a
change mode. With Ironwood in the second stage of closure, a value pool in the second stage holds
the payment. The set of usable value pools is a field of the fixed context, so the third example has
Ironwood usable in the second stage of closure. -/
example :
    ({ requestSearch with usable := PoolSet.ofBools true true false }.runRequest
        oneIronwood).map SearchRun.outcome = .error .paymentPoolNotUsable ∧
      ({ requestSearch with changeModes := fun _ _ => [] }.runRequest oneIronwood).map
        SearchRun.outcome = .error .noPotentialChangeMode ∧
      ({ requestSearch with
          closures := fun | .ironwood => .secondStage | _ => .notClosed }.runRequest
        oneIronwood).map SearchRun.outcome = .error .secondStagePayment := by
  decide

/-- The fixed context `requestSearch` with a payment of the value zero in Sapling and one of 40,000
in Ironwood, and Sapling in the second stage of closure. -/
def secondStageSearch : SearchContext :=
  { requestSearch with
    payouts := zeroPaymentInSapling
    closures := fun | .sapling => .secondStage | _ => .notClosed }

/-- Two checks fail at once, and the error is that of the check of the second stage of closure,
which the wallet makes first. With Sapling not usable, the payment of the value zero in Sapling also
fails the check of the usable value pools. With Sapling usable and a change strategy that lists no
change mode, it also fails the check of the change modes. -/
example :
    ¬ { secondStageSearch with usable := PoolSet.ofBools false true true }.PaymentPoolsUsable ∧
      ({ secondStageSearch with usable := PoolSet.ofBools false true true }.runRequest
        oneIronwood).map SearchRun.outcome = .error .secondStagePayment ∧
      ¬ { secondStageSearch with changeModes := fun _ _ => [] }.HasPotentialChangeMode ∧
      ({ secondStageSearch with changeModes := fun _ _ => [] }.runRequest oneIronwood).map
        SearchRun.outcome = .error .secondStagePayment := by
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
        (fun r : SearchRun => r.record.map AttemptRecord.attempt) = .ok (some payIronwood) ∧
      { requestSearch with policy := .exclude }.searched dustLists =
        [payIronwood, ironwoodAttempt] ∧
      ({ requestSearch with policy := .exclude }.attemptSearch dustLists ironwoodAttempt
        none).record.isSome := by
  decide

/-! ## An error before an attempt with a result -/

/-- The fixed context `requestSearch` with one payment of the value zero in Ironwood, the dust
action `allowDustChange`, the ZIP 317 rule with the marginal fee 1 and 2 grace actions, and
`MAX_MONEY - 5` logical actions outside the shielded bundles. The number of logical actions outside
the shielded bundles is not a realistic value: it places the mode fee at the boundary of the
range. The change strategy lists one change
output in Orchard for the attempt of the kind `general` in Sapling alone, and one change output in
Ironwood for every other attempt. -/
def errorSearch : SearchContext :=
  { requestSearch with
    payouts := { payments := fun | .ironwood => [0] | _ => [], transparentPayments := [],
                 ephemeralOutput := none, zip233Amount := 0 }
    settings := { rejectSettings with
      dustPolicy := { action := .allowDustChange, dustThreshold := 5_000 } }
    feeRule := .zip317 1 2
    layout := { nu8Layout with transparentActions := MAX_MONEY - 5 }
    changeModes := fun k U => match k with
      | .general => if U = PoolSet.single .sapling then [orchardOne] else [ironwoodOne]
      | .paymentPool => [ironwoodOne] }

/-- The fixed context `errorSearch` has the guarantees, by `decide`. -/
theorem errorSearch_guarantees : errorSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 2, and one admitted-locked Ironwood note of `MAX_MONEY - 3`. -/
def errorLists : SearchLists :=
  twoClassLists (notesOf [note 2 0] [] []) (notesOf [] [] [note (MAX_MONEY - 3) 0])

/-- An error before an attempt with a result. The first group has the attempt in Sapling alone, and
the second group has the attempt in Ironwood. In the attempt in Sapling, with change in Orchard, the
transaction has 6 logical actions in the shielded bundles, and the mode fee `MAX_MONEY + 1` is
absent: the search ends with the error of the fee rule, and the wallet searches no attempt after
it. The attempt in Ironwood with both lock classes is an attempt of the list. The locked note alone
is sufficient and within the limits there, with one change output in Ironwood, a lower-bound mode:
its surplus 0 meets the change threshold 0 of `allowDustChange`. So the hypotheses of completeness
hold, and the function returns an error. The condition on the fee rule cannot be dropped from
completeness without an error. -/
example :
    errorSearch.attempts errorLists =
        [generalSapling, payIronwoodBoth,
          { generalSapling with locks := { preferred := .unlocked, both := true } },
          { generalSaplingIronwood with locks := { preferred := .unlocked, both := true } }] ∧
      (errorSearch.runRequest errorLists).map SearchRun.outcome = .ok (.error .feeUnavailable) ∧
      errorSearch.searched errorLists = [generalSapling] ∧
      Sufficient (errorSearch.attemptContext payIronwoodBoth)
        (Candidate.ofNotes (notesOf [] [] [note (MAX_MONEY - 3) 0])) ironwoodOne ∧
      errorSearch.PassesLimitTest payIronwoodBoth
        (Candidate.ofNotes (notesOf [] [] [note (MAX_MONEY - 3) 0])) ironwoodOne ∧
      errorSearch.LowerBoundModeFor payIronwoodBoth ironwoodOne ∧
      ¬ errorSearch.FeeAtCaps errorLists := by
  decide

/- The merged lists of an attempt with both lock classes use `List.merge`, which does not reduce
under `decide`. `#guard` runs the search within the attempt in Ironwood with both lock classes,
which comes after the error in the list: with 2 logical actions in the shielded bundles, the locked
note pays the mode fee `MAX_MONEY - 3` with the change 0. -/
#guard errorSearch.attemptOutcome errorLists payIronwoodBoth ==
  .result (notesOf [] [] [note (MAX_MONEY - 3) 0]) ironwoodOne
    { changeValues := [zat 0], feePaid := zat (MAX_MONEY - 3) }

/-- One unlocked Ironwood note of `MAX_MONEY - 3`, and one admitted-locked Sapling note of 2: the
lock classes of `errorLists` exchanged. -/
def swappedErrorLists : SearchLists :=
  twoClassLists (notesOf [] [] [note (MAX_MONEY - 3) 0]) (notesOf [note 2 0] [] [])

/-- With the lock classes exchanged, the first attempt is the attempt in Ironwood with the unlocked
lock class alone, and its candidate of the unlocked note passes with the change 0. The wallet
searches that attempt alone. The attempt in Sapling with both lock classes is later in the list. -/
example :
    errorSearch.attempts swappedErrorLists =
        [payIronwood, ironwoodAttempt, payIronwoodBoth, generalSaplingBoth,
          { generalSaplingIronwood with locks := { preferred := .unlocked, both := true } }] ∧
      (errorSearch.runRequest swappedErrorLists).map SearchRun.outcome =
        .ok (.result payIronwood (notesOf [] [] [note (MAX_MONEY - 3) 0]) ironwoodOne
          { changeValues := [zat 0], feePaid := zat (MAX_MONEY - 3) }) ∧
      errorSearch.searched swappedErrorLists = [payIronwood] := by
  decide

/-- The hypothesis over the attempts that the wallet searches holds for `swappedErrorLists`: the
search within the attempt in Ironwood has a result, so by the converse
`SearchContext.FeeErrorCall.attemptSearch_outcome`, no call of it returns the error of the fee
rule. -/
theorem swapped_searched_not_feeErrorCall :
    ∀ a ∈ errorSearch.searched swappedErrorLists,
      ¬ errorSearch.FeeErrorCall swappedErrorLists a := by
  have hs : errorSearch.searched swappedErrorLists = [payIronwood] := by decide
  have hres : errorSearch.attemptOutcome swappedErrorLists payIronwood =
      .result (notesOf [] [] [note (MAX_MONEY - 3) 0]) ironwoodOne
        { changeValues := [zat 0], feePaid := zat (MAX_MONEY - 3) } := by
    decide
  intro a ha h
  rw [hs, List.mem_singleton] at ha
  rw [ha] at h
  exact absurd (hres.symm.trans (h.attemptSearch_outcome none)) (fun h' => nomatch h')

/-- The hypothesis over every attempt of the list fails for `swappedErrorLists`. In the attempt in
Sapling with both lock classes, which the wallet does not search, the wallet would evaluate the
locked note, and the call of the balance function with change in Orchard returns the error of the
fee rule. -/
example :
    generalSaplingBoth ∈ errorSearch.attempts swappedErrorLists ∧
      errorSearch.FeeErrorCall swappedErrorLists generalSaplingBoth :=
  ⟨by decide, .evaluation (notes := notesOf [note 2 0] [] []) (m := orchardOne) (by decide)
    (by decide) (by decide) (by decide) (by decide)⟩

/-- The fixed context `errorSearch` with one change output in Ironwood and then one in Orchard for
the attempt of the kind `general` in Sapling alone, and one change output in Ironwood for every
other attempt. -/
def stepSearch : SearchContext :=
  { errorSearch with
    changeModes := fun k U => match k with
      | .general => if U = PoolSet.single .sapling then [ironwoodOne, orchardOne] else [ironwoodOne]
      | .paymentPool => [ironwoodOne] }

/-- One unlocked Sapling note of `MAX_MONEY`. -/
def maxSaplingLists : SearchLists :=
  unlockedLists (notesOf [note MAX_MONEY 0] [] []) (notesOf [note MAX_MONEY 0] [] [])

/-- A step of a search for a least count belongs to an attempt with two or more source value pools.
In the attempt in Sapling alone, the candidate of the note passes with change in Ironwood: the mode
fee is `MAX_MONEY - 1`, and the change is 1. So no call of the search returns the error of the fee
rule, by the converse `SearchContext.FeeErrorCall.attemptSearch_outcome`. -/
theorem maxSapling_not_feeErrorCall :
    ¬ stepSearch.FeeErrorCall maxSaplingLists generalSapling := fun h => by
  have hres : stepSearch.attemptOutcome maxSaplingLists generalSapling =
      .result (notesOf [note MAX_MONEY 0] [] []) ironwoodOne
        { changeValues := [zat 1], feePaid := zat (MAX_MONEY - 1) } := by
    decide
  exact absurd (hres.symm.trans (h.attemptSearch_outcome none)) (fun h' => nomatch h')

/-- The family of the choice of no earlier note is a pair of the attempt in Sapling alone, and the
searches for its least counts end with the error of the fee rule: the search for change in Orchard,
with 6 logical actions in the shielded bundles, has an absent mode fee at the count 1. The wallet
runs no such search in an attempt with one source value pool, which has no earlier value pool. A
call of such a search is a call that returns the error of the fee rule only in an attempt with an
earlier value pool. -/
example :
    generalSapling.earlierPools = [] ∧
      (countsOf 0 0 0, FamilyOrder.byValue) ∈
        stepSearch.familyPairs maxSaplingLists generalSapling .sapling ∧
      stepSearch.familyLeastCounts maxSaplingLists generalSapling (countsOf 0 0 0) .sapling
        .byValue = .error .feeUnavailable := by
  decide

/-! ## The potential attempts -/

/-- The potential attempts of `requestSearch`: the attempt of the kind `paymentPool` in Ironwood,
and the attempt of the kind `general` with each of the seven non-empty sets of value pools. -/
example :
    requestSearch.potentialAttempts.length = 8 ∧
      payIronwood.toPotential ∈ requestSearch.potentialAttempts ∧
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
    changeModes := fun k U =>
      if k = .general ∧ U = PoolSet.ofBools false true false then [orchardOne] else [] }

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
def view : WalletView
  | .ironwood => ironwoodView
  | _ => { notes := fun _ => [], distinctPositions := by decide }

/-- The lists of the view agree with the view. -/
theorem view_agreesWith :
    (view.searchLists requestSearch.params).AgreesWith view requestSearch.params :=
  fun _ _ _ _ => ⟨rfl, rfl⟩

/-- Completeness without an error of the fee rule, on the lists of the view. The selection of both
unlocked notes in the attempt in Ironwood is sufficient: 55,000 pays the payment, the fee 10,000 and
the change 5,000. Under the fixed fee, the checked mode fee is present at the caps. So the function
for a request returns a result, by `SearchContext.runRequest_result`. -/
example :
    ∃ r, requestSearch.runRequest (view.searchLists requestSearch.params) = .ok r ∧
      ∃ a notes m b, r.outcome = .result a notes m b :=
  SearchContext.runRequest_result (m := ironwoodOne)
    (s := (view.attemptEligible requestSearch.params.floor payIronwood.sources
      payIronwood.locks).allNotes) requestSearch_guarantees view_agreesWith
    ((WalletView.passesRange_iff_of_agreeOn view_agreesWith).mpr (by decide))
    (partialContext_validEstimate stylesFromNU6_3)
    (.paymentPool (by decide) (by decide) (by decide) (by decide)) (by decide) (by decide)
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
