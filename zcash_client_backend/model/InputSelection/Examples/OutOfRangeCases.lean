import InputSelection.RequestComplete
import InputSelection.Examples.Fixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for a change threshold above the range of amounts

A policy dust threshold above `MAX_MONEY` under the dust action `reject`. The wallet makes no binary
search for a change mode with such a change threshold, and the change mode stays in the list of each
evaluation. The fixed context of the module has the guarantees, by `decide`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OutOfRangeCases

open InputSelection
open InputSelection.Examples.Fixtures
  (requestSearch rejectSettings defaultLimits orchardOne saplingOne noteCountsOf unlockedLists note
    notesOf zat)
open InputSelection.Examples.TransparentFixtures (p2pkhMode)

/-- The settings `rejectSettings` with the policy dust threshold `MAX_MONEY + 1`. -/
def outOfRangeSettings : ChangeSettings :=
  { rejectSettings with dustPolicy := { action := .reject, dustThreshold := MAX_MONEY + 1 } }

/-- The fixed context `requestSearch` with two payments of 50,000,000,000,000 in Sapling, the
settings `outOfRangeSettings`, a ZIP 317 rule with the marginal fee 450,000,000,000,000 and 2 grace
actions, the limit 3 on the Sapling bundle, and a change strategy that lists one change output in
Orchard and then one in Sapling for every attempt other than the attempt in the value pool of the
payments, and one in Sapling for that attempt. -/
def outOfRangeSearch : SearchContext :=
  { requestSearch with
    payouts :=
      { payments := fun
          | .sapling => [50_000_000_000_000, 50_000_000_000_000]
          | _ => []
        transparentPayments := []
        ephemeralOutput := none
        zip233Amount := 0 }
    settings := outOfRangeSettings
    feeRule := .zip317 450_000_000_000_000 2 .standardFromNU8
    limits := { defaultLimits with
      bundleLimit := fun
        | .sapling => 3
        | y => defaultLimits.bundleLimit y }
    listedModes := fun k _ => match k with
      | .paymentPool => [saplingOne]
      | .general => [orchardOne, saplingOne] }

/-- The fixed context `outOfRangeSearch` has the guarantees, by `decide`. -/
theorem outOfRangeSearch_guarantees : outOfRangeSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The attempt of the kind `general` in Sapling and Orchard with the unlocked lock class alone. -/
def saplingOrchard : Attempt :=
  { sources := PoolSet.ofBools true true false
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- One Sapling note and one Orchard note of 950,000,000,000,000 each. -/
def bigLists : SearchLists :=
  unlockedLists (notesOf [note 950_000_000_000_000 0] [note 950_000_000_000_000 0] [])
    (notesOf [note 950_000_000_000_000 0] [note 950_000_000_000_000 0] [])

/-- No binary search for a change threshold above `MAX_MONEY`. Both listed change modes are
lower-bound modes for the attempt, and neither has a change threshold that is an amount. A binary
search for change in Sapling would end with the error of the fee rule, because the fee exceeds
`MAX_MONEY`. The wallet makes no such search, and evaluates the all-notes candidate: the two notes
pay the payments and the fee 1,800,000,000,000,000 exactly, and the evaluation passes with change in
Orchard and the surplus 0, below the change threshold. The change output is worth 0 and carries the
change memo. -/
example :
    let sc := outOfRangeSearch.withMemo true
    sc.LowerBoundModeFor saplingOrchard orchardOne ∧
      sc.LowerBoundModeFor saplingOrchard saplingOne ∧
      orchardOne.changeThreshold? sc.settings = none ∧
      sc.searchedModes saplingOrchard = [] ∧
      bigLists.familyLeastCountErr sc.params saplingOrchard.sources
        saplingOrchard.locks [] (noteCountsOf 1 0 0) .orchard .byAge sc.layout
        sc.feeRule (sc.attemptContext saplingOrchard) saplingOne =
        .error .feeUnavailable ∧
      (sc.severalSourceSearch bigLists saplingOrchard .orchard .empty).outcome =
        .result (notesOf [note 950_000_000_000_000 0] [note 950_000_000_000_000 0] []) orchardOne
          { changeValues := [zat 0], feePaid := zat 1_800_000_000_000_000 } := by
  decide

/-- The change modes with a binary search, for transparent change. Transparent change is always a
lower-bound mode, and the wallet makes no binary search for it when its change threshold exceeds
`MAX_MONEY`. Under the dust action `allowDustChange` its change threshold is the relay dust
threshold, and it is a searched change mode. The example checks only the list of these change modes,
and no outcome of a search: an exact payment cannot pass with transparent change. -/
example :
    let sc := { outOfRangeSearch with listedModes := fun _ _ => [p2pkhMode] }
    sc.LowerBoundModeFor saplingOrchard p2pkhMode ∧ sc.searchedModes saplingOrchard = [] ∧
      (sc.withDustAction .allowDustChange).searchedModes saplingOrchard = [p2pkhMode] := by
  decide

/-- A change mode without a change output is a searched change mode, also when no shielded change
threshold is an amount. The list has that change mode, and then the two change modes of
`outOfRangeSearch`. The first one is the only searched change mode. -/
example :
    let sc := { outOfRangeSearch with listedModes := fun _ _ =>
      [.noChangeOutput (some (.shielded .orchard)), orchardOne, saplingOne] }
    orchardOne.changeThreshold? sc.settings = none ∧
      saplingOne.changeThreshold? sc.settings = none ∧
      sc.searchedModes saplingOrchard = [.noChangeOutput (some (.shielded .orchard))] := by
  decide

/-- A change mode with a sufficient candidate has a change threshold that is an amount, by
`changeThreshold?_isSome_of_sufficient`. So every listed lower-bound mode in which some candidate is
sufficient is a searched change mode. -/
example (a : Attempt) (c : Candidate) (m : ChangeMode)
    (hm : m ∈ outOfRangeSearch.listedModes a.kind a.sourceSummary)
    (hlb : outOfRangeSearch.LowerBoundModeFor a m)
    (h : Sufficient (outOfRangeSearch.attemptContext a) c m) :
    m ∈ outOfRangeSearch.searchedModes a :=
  (SearchContext.mem_searchedModes_iff ..).mpr
    ⟨hm, .inr ⟨hlb, changeThreshold?_isSome_of_sufficient h⟩⟩

end InputSelection.Examples.OutOfRangeCases
