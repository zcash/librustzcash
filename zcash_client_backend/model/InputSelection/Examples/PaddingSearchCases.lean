import InputSelection.FailureReport
import InputSelection.Examples.Fixtures
import InputSelection.Examples.PaddingFixtures

/-!
# Examples for a request with another padding

A search of a request whose result differs with another padding, and a request with a bundle of
dummy actions in a value pool that is not active, which fails the check of the required bundles.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.PaddingSearchCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne orchardOne countsOf stylesUntilNU6_3 partialContext zat note unlockedLists notesOf
    requestSearch payIronwood)
open InputSelection.Examples.PaddingFixtures
  (requiredOf numbers ironwoodFourLayout)

/-! ## A search with another padding -/

/-- The fixed context `requestSearch` with the standard ZIP 317 rule with the marginal fee
5,000. -/
def zip317Search : SearchContext :=
  { requestSearch with feeRule := .standard 5_000 .standardBeforeNU8 }

/-- The fixed context `zip317Search` with the minimum 4 for Ironwood. -/
def paddedSearch : SearchContext :=
  { zip317Search with layout := ironwoodFourLayout }

/-- The fixed context `zip317Search` has the guarantees, by `decide`. -/
theorem zip317Search_guarantees : zip317Search.Guarantees where
  rules := fun k => by cases k <;> decide
  noListedSplit := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The fixed context `paddedSearch` has the guarantees, by `decide`. -/
theorem paddedSearch_guarantees : paddedSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  noListedSplit := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Two unlocked Ironwood notes: 62,000 at the position 0 and 30,000 at the position 1. -/
def ironwoodLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 62_000 0, note 30_000 1])
    (notesOf [] [] [note 62_000 0, note 30_000 1])

/-- The function for a request with its report, under the default padding and under the
minimum 4 for Ironwood. Under the default padding, the note of 62,000 covers the payment of
40,000, the fee 10,000 for 2 actions, and the change 12,000. Under the minimum 4, the fee for 4
actions is 20,000, and the note alone leaves the surplus 2,000, below the policy dust threshold
5,000. The search then takes both notes: the fee is 20,000, and the change is 32,000. -/
example :
    zip317Search.runRequestReport ironwoodLists =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 62_000 0],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 12_000], feePaid := zat 10_000 } }) ∧
      paddedSearch.runRequestReport ironwoodLists =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 62_000 0, note 30_000 1],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 32_000], feePaid := zat 20_000 } }) := by
  decide

/-! ## A required bundle in a value pool that is not active -/

/-- The value pools other than Ironwood. -/
def notIronwood : PoolSet := fun p => decide (p ≠ .ironwood)

/-- Payouts: one payment of 40,000 in Orchard. -/
def orchardPayment : Payouts :=
  { payments := fun
      | .orchard => [40_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- The fixed context `requestSearch` with Ironwood not active, the styles of the bundles from
NU5 until NU6.3, one payment of 40,000 in Orchard, Sapling and Orchard usable and permitted, the
account able to receive change in Sapling and in Orchard, the standard ZIP 317 rule with the
marginal fee 5,000, and one change output in Orchard for every attempt. -/
def notActiveSearch : SearchContext :=
  { requestSearch with
    closures := fun
      | .ironwood => .notActive
      | _ => .notClosed
    payouts := orchardPayment
    usable := notIronwood
    canReceiveChange := notIronwood
    permitted := notIronwood
    layout := partialContext stylesUntilNU6_3
    feeRule := .standard 5_000 .standardBeforeNU8
    changeModes := fun _ _ => [orchardOne] }

/-- The fixed context `notActiveSearch` with a padding that requires the Ironwood bundle, with
the minimum 2. -/
def requiredNotActiveSearch : SearchContext :=
  { notActiveSearch with
    layout := { partialContext stylesUntilNU6_3 with padding := fun
      | .ironwood => requiredOf 2
      | _ => .default } }

/-- The fixed context `notActiveSearch` has the guarantees, by `decide`. -/
theorem notActiveSearch_guarantees : notActiveSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  noListedSplit := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The fixed context `requiredNotActiveSearch` has the guarantees, by `decide`. -/
theorem requiredNotActiveSearch_guarantees : requiredNotActiveSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  noListedSplit := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The attempt of the kind `paymentPool` in Orchard with the unlocked lock class alone. -/
def payOrchard : Attempt := { payIronwood with sources := PoolSet.single .orchard }

/-- One unlocked Orchard note of 70,000. -/
def orchardLists : SearchLists :=
  unlockedLists (notesOf [] [note 70_000 0] []) (notesOf [] [note 70_000 0] [])

/-- A required bundle in a value pool that is not active. Under the default padding, the note of
70,000 covers the payment of 40,000, the fee 10,000 for the 2 Orchard actions, and the change
20,000. With the padding that requires the Ironwood bundle, the layout of the transaction would have
2 Ironwood actions, although Ironwood is not active and not usable. The check of the required
bundles fails for Ironwood, and the function for a request returns the error
`.requiredBundleNotUsable .ironwood`. -/
example :
    notActiveSearch.runRequestReport orchardLists =
        .ok (.result
          { attempt := payOrchard, notes := notesOf [] [note 70_000 0] [], changeMode := orchardOne,
            balance := { changeValues := [zat 20_000], feePaid := zat 10_000 } }) ∧
      numbers ((requiredNotActiveSearch.layout.layout
        (requiredNotActiveSearch.ruleContext .paymentPool) orchardOne (countsOf 0 1 0)).shielded
          .ironwood) = [0, 0, 2, 2, 2] ∧
      ¬ requiredNotActiveSearch.RequiredBundlesUsable ∧
      requiredNotActiveSearch.runRequestReport orchardLists =
        .error (.requiredBundleNotUsable .ironwood) := by
  decide

end InputSelection.Examples.PaddingSearchCases
