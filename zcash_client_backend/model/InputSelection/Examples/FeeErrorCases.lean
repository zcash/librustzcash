import InputSelection.RequestComplete
import InputSelection.Examples.Fixtures
import InputSelection.Examples.BoundaryFixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples for the error of the fee rule in the function for a request

The examples use the attempts `payIronwood` and `generalSapling` of the module `Fixtures`; the
fixed contexts `errorSearch` and `stepSearch`, the attempt `generalSaplingBoth` and the note lists
`boundarySaplingLists` of the module `BoundaryFixtures`; and the note lists `twoClassLists` and the
attempts `payIronwoodBoth` and `generalSaplingIronwood` of the module `RequestFixtures`. The note
lists of an attempt with both lock classes use `List.merge`, which does not reduce under `decide`,
and the module runs those searches with `#guard`.

The examples of the module: a search that ends with an error of the fee rule in an attempt before
one that would have had a result; the same lists with the lock classes exchanged, for which no call
of the searched attempts returns the error of the fee rule while a call of a later attempt does;
and an attempt with one source value pool whose search has a result, while a search for a least
count of the same attempt, which the wallet never runs, would end with the error of the fee rule.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FeeErrorCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne orchardOne zat note notesOf ironwoodAttempt noteCountsOf payIronwood generalSapling)
open InputSelection.Examples.BoundaryFixtures
  (generalSaplingBoth errorSearch stepSearch boundarySaplingLists)
open InputSelection.Examples.RequestFixtures
  (twoClassLists payIronwoodBoth generalSaplingIronwood)

/-! ## An error before an attempt with a result -/

/-- The fixed context `errorSearch` has the guarantees, by `decide`. -/
theorem errorSearch_guarantees : errorSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of `MAX_MONEY / 5 + 1`, and one admitted-locked Ironwood note of
`2 * (MAX_MONEY / 5)`. Both notes are worth more than the floor `MAX_MONEY / 5` of `errorSearch`. -/
def errorLists : SearchLists :=
  twoClassLists (notesOf [note (MAX_MONEY / 5 + 1) 0] [] [])
    (notesOf [] [] [note (2 * (MAX_MONEY / 5)) 0])

/-- The spendable notes of `errorLists`: the unlocked Sapling note of `MAX_MONEY / 5 + 1` and the
admitted-locked Ironwood note of `2 * (MAX_MONEY / 5)`. -/
def errorView : WalletView where
  notes
    | .sapling =>
      { notes := (fun | .unlocked => [note (MAX_MONEY / 5 + 1) 0] | .admittedLocked => [])
        distinctPositions := by decide }
    | .orchard => { notes := fun _ => [], distinctPositions := by decide }
    | .ironwood =>
      { notes := (fun | .unlocked => [] | .admittedLocked => [note (2 * (MAX_MONEY / 5)) 0])
        distinctPositions := by decide }

/- The lists `errorLists` agree with the view `errorView`: storage returns these lists for these
spendable notes, for the value pools with queries and the lock classes of the policy of
`errorSearch`. The lists also pass the test of the range. The answers of storage sort the spendable
notes, and the sort does not reduce under `decide`, so `#guard` checks the agreement and the
test. -/
#guard decide (∀ x, errorSearch.params.queried x = true →
  ∀ L ∈ errorSearch.params.policy.attemptLocks,
    errorLists.oldestFirst x L = (errorView.searchLists errorSearch.params).oldestFirst x L ∧
      errorLists.mostValuable x L = (errorView.searchLists errorSearch.params).mostValuable x L)
#guard errorLists.passesRange errorSearch.params

/-- An error before an attempt with a result. The first group has the attempt in Sapling alone, and
the second group has the attempt in Ironwood. In the attempt in Sapling, with change in Orchard, the
transaction has 6 logical actions in the shielded bundles, and the mode fee `6 * (MAX_MONEY / 5)` is
absent: the search ends with the error of the fee rule, and the wallet searches no attempt after
it. The attempt in Ironwood with both lock classes is an attempt of the list. The locked note alone
is sufficient and within the limits there, with one change output in Ironwood, a lower-bound mode:
its surplus 0 meets the change threshold 0 of `allowDustChange`. The lists agree with the view
`errorView` and pass the test of the range, by `#guard` above. So the hypotheses of
`SearchContext.runRequest_ne_noResult` hold, and the function returns an error. The condition on the
fee rule cannot be dropped from completeness without an error. -/
example :
    errorSearch.attempts errorLists =
        [generalSapling, payIronwoodBoth,
          { generalSapling with locks := { preferred := .unlocked, both := true } },
          { generalSaplingIronwood with locks := { preferred := .unlocked, both := true } }] ∧
      (errorSearch.runRequest errorLists).map SearchRun.outcome = .ok (.error .feeUnavailable) ∧
      errorSearch.searched errorLists = [generalSapling] ∧
      Sufficient (errorSearch.attemptContext payIronwoodBoth)
        (Candidate.ofNotes (notesOf [] [] [note (2 * (MAX_MONEY / 5)) 0])) ironwoodOne ∧
      errorSearch.PassesLimitTest payIronwoodBoth
        (Candidate.ofNotes (notesOf [] [] [note (2 * (MAX_MONEY / 5)) 0])) ironwoodOne ∧
      errorSearch.LowerBoundModeFor payIronwoodBoth ironwoodOne ∧
      ¬ errorSearch.FeeAtCaps errorLists := by
  decide

/- The note lists of an attempt with both lock classes use `List.merge`, which does not reduce
under `decide`. `#guard` runs the search within the attempt in Ironwood with both lock classes,
which comes after the error in the list: with 2 logical actions in the shielded bundles, the locked
note pays the mode fee `2 * (MAX_MONEY / 5)` with the change 0. -/
#guard errorSearch.attemptOutcome errorLists payIronwoodBoth ==
  .result (notesOf [] [] [note (2 * (MAX_MONEY / 5)) 0]) ironwoodOne
    { changeValues := [zat 0], feePaid := zat (2 * (MAX_MONEY / 5)) }

/-- One unlocked Ironwood note of `2 * (MAX_MONEY / 5)`, and one admitted-locked Sapling note of
`MAX_MONEY / 5 + 1`: the lock classes of `errorLists` exchanged. -/
def swappedErrorLists : SearchLists :=
  twoClassLists (notesOf [] [] [note (2 * (MAX_MONEY / 5)) 0])
    (notesOf [note (MAX_MONEY / 5 + 1) 0] [] [])

/-- The spendable notes of `swappedErrorLists`: `errorView` with the lock classes exchanged. -/
def swappedErrorView : WalletView where
  notes
    | .sapling =>
      { notes := (fun | .unlocked => [] | .admittedLocked => [note (MAX_MONEY / 5 + 1) 0])
        distinctPositions := by decide }
    | .orchard => { notes := fun _ => [], distinctPositions := by decide }
    | .ironwood =>
      { notes := (fun | .unlocked => [note (2 * (MAX_MONEY / 5)) 0] | .admittedLocked => [])
        distinctPositions := by decide }

/- The lists `swappedErrorLists` agree with the view `swappedErrorView`, checked by `#guard` as for
`errorLists`. -/
#guard decide (∀ x, errorSearch.params.queried x = true →
  ∀ L ∈ errorSearch.params.policy.attemptLocks,
    swappedErrorLists.oldestFirst x L =
        (swappedErrorView.searchLists errorSearch.params).oldestFirst x L ∧
      swappedErrorLists.mostValuable x L =
        (swappedErrorView.searchLists errorSearch.params).mostValuable x L)

/-- With the lock classes exchanged, the first attempt is the attempt in Ironwood with the unlocked
lock class alone, and its candidate of the unlocked note passes with the change 0. The wallet
searches that attempt alone. The attempt in Sapling with both lock classes is later in the list. -/
example :
    errorSearch.attempts swappedErrorLists =
        [payIronwood, ironwoodAttempt, payIronwoodBoth, generalSaplingBoth,
          { generalSaplingIronwood with locks := { preferred := .unlocked, both := true } }] ∧
      (errorSearch.runRequest swappedErrorLists).map SearchRun.outcome =
        .ok (.result payIronwood (notesOf [] [] [note (2 * (MAX_MONEY / 5)) 0]) ironwoodOne
          { changeValues := [zat 0], feePaid := zat (2 * (MAX_MONEY / 5)) }) ∧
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
      .result (notesOf [] [] [note (2 * (MAX_MONEY / 5)) 0]) ironwoodOne
        { changeValues := [zat 0], feePaid := zat (2 * (MAX_MONEY / 5)) } := by
    decide
  intro a ha h
  rw [hs, List.mem_singleton] at ha
  rw [ha] at h
  exact absurd (hres.symm.trans (h.attemptSearch_outcome .empty)) (fun h' => nomatch h')

/-- The hypothesis over every attempt of the list fails for `swappedErrorLists`. In the attempt in
Sapling with both lock classes, which the wallet does not search, the wallet would evaluate the
locked note, and the call of the balance function with change in Orchard returns the error of the
fee rule. -/
example :
    generalSaplingBoth ∈ errorSearch.attempts swappedErrorLists ∧
      errorSearch.FeeErrorCall swappedErrorLists generalSaplingBoth :=
  ⟨by decide, .evaluation (notes := notesOf [note (MAX_MONEY / 5 + 1) 0] [] []) (m := orchardOne)
    (by decide) (by decide) (by decide) (by decide) (by decide)⟩

/-- A step of a search for a least count belongs to an attempt with two or more source value pools.
In the attempt in Sapling alone, the candidate of the note passes with change in Ironwood: the mode
fee is `4 * (MAX_MONEY / 5)`, and the change is 1. So no call of the search returns the error of the
fee rule, by the converse `SearchContext.FeeErrorCall.attemptSearch_outcome`. -/
theorem boundarySapling_not_feeErrorCall :
    ¬ stepSearch.FeeErrorCall boundarySaplingLists generalSapling := fun h => by
  have hres : stepSearch.attemptOutcome boundarySaplingLists generalSapling =
      .result (notesOf [note (4 * (MAX_MONEY / 5) + 1) 0] [] []) ironwoodOne
        { changeValues := [zat 1], feePaid := zat (4 * (MAX_MONEY / 5)) } := by
    decide
  exact absurd (hres.symm.trans (h.attemptSearch_outcome .empty)) (fun h' => nomatch h')

/-- The family of the choice of no earlier note is a pair of the attempt in Sapling alone, and the
searches for its least counts end with the error of the fee rule: the search for change in Orchard,
with 6 logical actions in the shielded bundles, has an absent mode fee at the count 1. The wallet
runs no such search in an attempt with one source value pool, which has no earlier value pool. A
call of such a search is a call that returns the error of the fee rule only in an attempt with an
earlier value pool. -/
example :
    generalSapling.earlierPools = [] ∧
      (noteCountsOf 0 0 0, FamilyOrder.byValue) ∈
        stepSearch.familyPairs boundarySaplingLists generalSapling .sapling ∧
      stepSearch.familyLeastCounts boundarySaplingLists generalSapling (noteCountsOf 0 0 0) .sapling
        .byValue = .error .feeUnavailable := by
  decide

end InputSelection.Examples.FeeErrorCases
