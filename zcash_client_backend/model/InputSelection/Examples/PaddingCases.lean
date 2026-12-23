import InputSelection.FailureReport
import InputSelection.PaddingFacts
import InputSelection.Examples.Fixtures

/-!
# Examples for the padding of an action bundle

The layout of an action bundle for the default padding and for the minimums 1, 4 and 0; an empty
bundle that the padding requires, with the fee and the ZIP 218 numbers of a transaction that has it;
the logical actions that the first spend adds for each padding; an action bundle in a value pool in
the second stage of closure; the cap of a value pool under two paddings with the same limits; one
counterexample for each theorem whose statement has a hypothesis on the padding; the grace theorem
with the minimum 0 and 1 grace action; the first spend of a bundle that the padding requires, under
every fee rule; a search of a request whose result differs with another padding; and a request with
a bundle of dummy actions in a value pool that is not active, which fails the check of the required
bundles. The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.PaddingCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 fromNU8 rejectSettings allPools ironwoodOne orchardOne countsOf
    ironwoodCounts nu8Context stylesUntilNU6_3 partialContext nu8Layout defaultLimits zat note
    unlockedLists notesOf requestSearch payIronwood)

/-! ## Paddings -/

/-- The padding that does not require the bundle, with the minimum `k`. -/
def minimumOf (k : Nat) : BundlePadding := { bundleRequired := false, minimum := k }

/-- The padding that requires the bundle, with the minimum `k`. -/
def requiredOf (k : Nat) : BundlePadding := { bundleRequired := true, minimum := k }

/-- The five numbers of a bundle layout `b`, in the order of the fields of `BundleLayout`:
spends, real outputs, dummy outputs, logical actions, and the ZIP 218 number. -/
def numbers (b : BundleLayout) : List Nat :=
  [b.spends, b.realOutputs, b.dummyOutputs, b.logicalActions, b.zip218Count]

/-- The pairs of a number of spends and a number of real outputs in the examples: no spend and
no real output, one spend and no real output, one spend and one real output, and three spends
and one real output. -/
def countPairs : List (Nat × Nat) :=
  [(0, 0), (1, 0), (1, 1), (3, 1)]

/-- The numbers of the layout of a bundle with the style `style` and the padding `padding`, in
an open value pool, for each pair of `countPairs`. -/
def numbersFor (style : BundleStyle) (padding : BundlePadding) : List (List Nat) :=
  countPairs.map fun (s, o) => numbers (BundleLayout.ofCounts style .notClosed padding s o)

/-! ## The layout of one bundle for each padding -/

/-- The default padding, in a bundle with shared actions: an empty bundle has no action, and a
non-empty bundle has at least 2 actions. -/
example :
    numbersFor .sharedActions .default =
      [[0, 0, 0, 0, 0], [1, 0, 2, 2, 2], [1, 1, 1, 2, 2], [3, 1, 2, 3, 3]] := by
  decide

/-- The minimum 1, in a bundle with shared actions: the bundle has exactly the requested
actions, `max s o`, and one spend without a real output has one action. -/
example :
    numbersFor .sharedActions (minimumOf 1) =
      [[0, 0, 0, 0, 0], [1, 0, 1, 1, 1], [1, 1, 0, 1, 1], [3, 1, 2, 3, 3]] := by
  decide

/-- The minimum 4, in a bundle with shared actions: a non-empty bundle has at least 4
actions. -/
example :
    numbersFor .sharedActions (minimumOf 4) =
      [[0, 0, 0, 0, 0], [1, 0, 4, 4, 4], [1, 1, 3, 4, 4], [3, 1, 3, 4, 4]] := by
  decide

/-- The layouts for the minimum 0 equal the layouts for the minimum 1: a non-empty bundle has
at least one requested action, and an empty bundle that the padding does not require has
none. -/
example : numbersFor .sharedActions (minimumOf 0) = numbersFor .sharedActions (minimumOf 1) := by
  decide

/-- A bundle with separate actions, for the default padding and for the minimums 1 and 4: the
requested actions are `s + o`. -/
example :
    numbersFor .separateActions .default =
        [[0, 0, 0, 0, 0], [1, 0, 2, 2, 2], [1, 1, 1, 2, 2], [3, 1, 3, 4, 4]] ∧
      numbersFor .separateActions (minimumOf 1) =
        [[0, 0, 0, 0, 0], [1, 0, 1, 1, 1], [1, 1, 1, 2, 2], [3, 1, 3, 4, 4]] ∧
      numbersFor .separateActions (minimumOf 4) =
        [[0, 0, 0, 0, 0], [1, 0, 4, 4, 4], [1, 1, 3, 4, 4], [3, 1, 3, 4, 4]] := by
  decide

/-- A builder takes no padding argument for a bundle with separate spends and outputs: its
layout is the same for every padding. -/
example :
    numbersFor .spendsAndOutputs (minimumOf 4) = numbersFor .spendsAndOutputs .default ∧
      numbersFor .spendsAndOutputs (requiredOf 4) = numbersFor .spendsAndOutputs .default := by
  decide

/-! ## An empty bundle that the padding requires -/

/-- An empty action bundle that the padding requires has `max k 1` actions for the minimum
`k`: 2 for the minimum 2, 1 for the minimums 0 and 1, and 4 for the minimum 4. Each action holds
a dummy spend and a dummy output. -/
example :
    numbers (BundleLayout.ofCounts .sharedActions .notClosed (requiredOf 2) 0 0) =
        [0, 0, 2, 2, 2] ∧
      numbers (BundleLayout.ofCounts .sharedActions .notClosed (requiredOf 0) 0 0) =
        [0, 0, 1, 1, 1] ∧
      numbers (BundleLayout.ofCounts .separateActions .notClosed (requiredOf 1) 0 0) =
        [0, 0, 1, 1, 1] ∧
      numbers (BundleLayout.ofCounts .separateActions .notClosed (requiredOf 4) 0 0) =
        [0, 0, 4, 4, 4] := by
  decide

/-- The layout context `nu8Layout` with a padding that requires the Orchard bundle, with the
minimum 2. -/
def orchardRequiredLayout : LayoutContext :=
  { nu8Layout with padding := fun
      | .orchard => requiredOf 2
      | _ => .default }

/-- A transaction with one Ironwood spend, the payment of 40,000 in Ironwood and one change
output in Ironwood. The transaction has no spend and no real output in Orchard. With the
default padding, the transaction has 2 logical actions, the sum of the ZIP 218 numbers is 2,
and the mode fee under the standard rule with the marginal fee 5,000 is 10,000. With the padding
that requires the Orchard bundle, the Orchard bundle has 2 dummy actions. The transaction then
has 4 logical actions, the sum of the ZIP 218 numbers is 4, and the mode fee is 20,000. -/
example :
    let L := nu8Layout.layout nu8Context ironwoodOne (ironwoodCounts 1)
    let L' := orchardRequiredLayout.layout nu8Context ironwoodOne (ironwoodCounts 1)
    numbers (L'.shielded .orchard) = [0, 0, 2, 2, 2] ∧
      L.logicalActions = 2 ∧ L.zip218Total = 2 ∧
      L'.logicalActions = 4 ∧ L'.zip218Total = 4 ∧
      nu8Layout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
          (ironwoodCounts 1) =
        10_000 ∧
      orchardRequiredLayout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
        (ironwoodCounts 1) = 20_000 := by
  decide

/-! ## The first spend -/

/-- The logical actions that the first spend adds to an empty bundle with shared actions: 2 for
the default padding, 4 for the minimum 4, and 1 for the minimum 1. A padding that requires the
bundle gives the bundle its 2 actions before the first spend, and the first spend adds
none. -/
example :
    BundleLayout.firstSpendActions .sharedActions .notClosed .default = 2 ∧
      BundleLayout.firstSpendActions .sharedActions .notClosed (minimumOf 4) = 4 ∧
      BundleLayout.firstSpendActions .sharedActions .notClosed (minimumOf 1) = 1 ∧
      BundleLayout.firstSpendActions .sharedActions .notClosed (requiredOf 2) = 0 := by
  decide

/-- The first Orchard spend of the transaction of `nu8Context` with one change output in
Ironwood. With the minimum 4 for Orchard, the Orchard bundle gets 4 actions, and the mode fee
under the standard rule with the marginal fee 5,000 grows from 10,000 to 30,000: by 4 times the
floor. With the padding that requires the Orchard bundle, the bundle has its 2 actions before
the spend, and the mode fee stays 20,000. -/
example :
    let lctx : LayoutContext :=
      { nu8Layout with padding := fun
          | .orchard => minimumOf 4
          | _ => .default }
    lctx.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne (ironwoodCounts
        1) = 10_000 ∧
      lctx.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
        ((ironwoodCounts 1).addOne (.notes .orchard)) = 30_000 ∧
      orchardRequiredLayout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
        ((ironwoodCounts 1).addOne (.notes .orchard)) = 20_000 := by
  decide

/-! ## The second stage of closure -/

/-- An action bundle in a value pool in the second stage of closure, with its outputs disabled,
has no real output. With one spend, it has 4 actions for the minimum 4, and 1 action for the
minimum 1: each action holds a dummy output. -/
example :
    numbers (BundleLayout.ofCounts .sharedActions .secondStage (minimumOf 4) 1 0) =
        [1, 0, 4, 4, 4] ∧
      numbers (BundleLayout.ofCounts .separateActions .secondStage (minimumOf 1) 1 0) =
        [1, 0, 1, 1, 1] := by
  decide

/-! ## The cap -/

/-- The default limits with the limit 3 on the Ironwood bundle. -/
def ironwoodLimitThree : Limits :=
  { defaultLimits with bundleLimit := fun
      | .ironwood => 3
      | y => defaultLimits.bundleLimit y }

/-- The layout context `nu8Layout` with the minimum 4 for Ironwood. -/
def ironwoodFourLayout : LayoutContext :=
  { nu8Layout with padding := fun
      | .ironwood => minimumOf 4
      | _ => .default }

/-- The cap of Ironwood is 3 under the default padding and under the minimum 4, for the same
limits. A candidate at the cap, with 3 Ironwood spends, the payment in Ironwood and one change
output in Ironwood, is within the limits under the default padding: its Ironwood bundle has 3
actions. Under the minimum 4 its Ironwood bundle has 4 actions, and the candidate breaks the
limit on the Ironwood bundle. -/
example :
    ironwoodLimitThree.cap nu8Layout fromNU8 .ironwood = 3 ∧
      ironwoodLimitThree.cap ironwoodFourLayout fromNU8 .ironwood = 3 ∧
      ironwoodLimitThree.WithinLimits nu8Layout
        (nu8Layout.layout nu8Context ironwoodOne (ironwoodCounts 3)) ∧
      ironwoodLimitThree.firstBreak? ironwoodFourLayout
        (ironwoodFourLayout.layout nu8Context ironwoodOne (ironwoodCounts 3)) =
        some (.bundle .ironwood) := by
  decide

/-! ## Counterexamples without the hypothesis on the padding -/

/-- `BundleLayout.ofCounts_empty` has the hypothesis that the padding does not require the
bundle. With a padding that requires it, a bundle with no spend and no real output is not
`empty`. -/
example : BundleLayout.ofCounts .sharedActions .notClosed (requiredOf 2) 0 0 ≠ .empty := by
  decide

/-- `BundleLayout.logicalActions_ofCounts_one_zero_le` and
`BundleLayout.zip218Count_ofCounts_one_zero_le` have a hypothesis that bounds the minimum of the
padding. With the minimum 4, a bundle with one spend and no real output has 4 logical actions and
the ZIP 218 number 4: more than `defaultPaddingMinimum` and more than `1 + defaultPaddingMinimum`.
-/
example :
    defaultPaddingMinimum <
        (BundleLayout.ofCounts .sharedActions .notClosed (minimumOf 4) 1 0).logicalActions ∧
      1 + defaultPaddingMinimum <
        (BundleLayout.ofCounts .sharedActions .notClosed (minimumOf 4) 1 0).zip218Count := by
  decide

/-- `BundleLayout.logicalActions_ofCounts_succ_le_padding` and
`BundleLayout.zip218Count_ofCounts_succ_le_padding` have a hypothesis that bounds
`BundleLayout.firstSpendActions`. With the minimum 4, the first spend adds 4 logical actions and
4 to the ZIP 218 number. -/
example :
    (BundleLayout.ofCounts .separateActions .notClosed (minimumOf 4) 0 0).logicalActions +
          defaultPaddingMinimum <
        (BundleLayout.ofCounts .separateActions .notClosed (minimumOf 4) 1 0).logicalActions ∧
      (BundleLayout.ofCounts .separateActions .notClosed (minimumOf 4) 0 0).zip218Count +
          (1 + defaultPaddingMinimum) <
        (BundleLayout.ofCounts .separateActions .notClosed (minimumOf 4) 1 0).zip218Count := by
  decide

/-- The layout context `nu8Layout` with the minimum 4 for Orchard. -/
def orchardFourLayout : LayoutContext :=
  { nu8Layout with padding := fun
      | .orchard => minimumOf 4
      | _ => .default }

/-- `LayoutContext.logicalActions_layout_addOne_le_padding`,
`LayoutContext.totalLogicalActions_layout_addOne_le_padding`,
`LayoutContext.zip218Total_layout_addOne_le_padding` and
`LayoutContext.modeFeeUnder_addOne_le_padding` have a hypothesis that bounds
`LayoutContext.firstSpendActions`. With the minimum 4 for Orchard, the first Orchard spend adds 4
logical actions, 4 to the sum of the ZIP 218 numbers, and 20,000 to the mode fee under the standard
rule with the marginal fee 5,000. The last is more than `defaultPaddingMinimum` times the floor
5,000. -/
example :
    let L := orchardFourLayout.layout nu8Context ironwoodOne (ironwoodCounts 1)
    let L' := orchardFourLayout.layout nu8Context ironwoodOne
        ((ironwoodCounts 1).addOne (.notes .orchard))
    L.logicalActions + defaultPaddingMinimum < L'.logicalActions ∧
      L.totalLogicalActions (.standard 5_000 .standardBeforeNU8) + defaultPaddingMinimum <
        L'.totalLogicalActions (.standard 5_000 .standardBeforeNU8) ∧
      L.zip218Total + (1 + defaultPaddingMinimum) < L'.zip218Total ∧
      orchardFourLayout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
          (ironwoodCounts 1) + defaultPaddingMinimum * 5_000 <
        orchardFourLayout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
          ((ironwoodCounts 1).addOne (.notes .orchard)) := by
  decide

/-- Payouts with no payment. -/
def noPayment : Payouts :=
  { payments := fun _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- A context of the rules with the closure states from NU5 until NU6.3 and no payment. Sapling
and Orchard are usable, and the account can receive change in them. Ironwood is not active and
not usable. The mode fee is 10,000, and the change strategy lists one change output in
Orchard. -/
def untilNU6_3Context : RuleContext :=
  { closures := fromNU5UntilNU6_3
    payouts := noPayment
    settings := rejectSettings
    usable := fun p => decide (p ≠ .ironwood)
    canReceiveChange := fun p => decide (p ≠ .ironwood)
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [orchardOne] }

/-- A candidate with 3 notes in Orchard, worth 90,000 in all. -/
def orchardCandidate : Candidate :=
  { counts := countsOf 0 3 0
    totals := countsOf 0 90_000 0 }

/-- `LayoutContext.layout_notActive` has the hypothesis that the padding of the value pool that is
not active does not require its bundle. The context `untilNU6_3Context` satisfies its guarantees,
the source value pools of `orchardCandidate` are usable, and rule V3 holds with change in Orchard.
With a padding that requires the Ironwood bundle, the bundle of Ironwood, which is not active, has 2
dummy actions. -/
example :
    let lctx : LayoutContext :=
      { partialContext stylesUntilNU6_3 with padding := fun
          | .ironwood => requiredOf 2
          | _ => .default }
    untilNU6_3Context.Guarantees ∧ untilNU6_3Context.SourcesUsable orchardCandidate ∧
      RuleV3 untilNU6_3Context orchardCandidate orchardOne ∧
      untilNU6_3Context.closures .ironwood = .notActive ∧
      numbers ((lctx.layout untilNU6_3Context orchardOne orchardCandidate.counts).shielded
        .ironwood) = [0, 0, 2, 2, 2] := by
  decide

/-- `LayoutContext.modeFeeUnder_zip317_of_graceActions_le` has the hypothesis that the grace actions
are at most the larger of 1 and the minimum of the padding of the bundle of the change. With the
minimum 1 for Ironwood and no payment, a transaction with one change output in Ironwood and no
spend has 1 logical action, less than the 2 grace actions. Its mode fee under the standard rule
with the marginal fee 1,000 is 2,000, not 1,000 times its total logical actions. -/
example :
    let lctx : LayoutContext :=
      { nu8Layout with padding := fun
          | .ironwood => minimumOf 1
          | _ => .default }
    let ctx : RuleContext := { nu8Context with payouts := noPayment }
    (lctx.layout ctx ironwoodOne (countsOf 0 0 0)).totalLogicalActions
        (.standard 1_000 .standardFromNU8) = 1 ∧
      lctx.modeFeeUnder (.standard 1_000 .standardFromNU8) ctx ironwoodOne (countsOf 0 0 0) =
          2_000 := by
  decide

/-- The layout context `nu8Layout` with the minimum 0 for Ironwood. -/
def ironwoodZeroLayout : LayoutContext :=
  { nu8Layout with padding := fun
      | .ironwood => minimumOf 0
      | _ => .default }

/-- The context `nu8Context` with no payment. -/
def noPaymentContext : RuleContext := { nu8Context with payouts := noPayment }

/-- The grace theorem `LayoutContext.modeFeeUnder_zip317_of_graceActions_le` with the minimum 0
for Ironwood and 1 grace action. A premise `graceActions ≤ minimum` fails: 1 is more than 0. The
premise `graceActions ≤ max 1 minimum` holds, and the theorem gives, for all spend counts, the
mode fee under the ZIP 317 rule with the marginal fee 1,000 and 1 grace action as 1,000 times the
total logical actions, with one change output in Ironwood and no payment. Without a spend the
transaction has 1 logical action and the mode fee 1,000. -/
example (counts : SpendCounts) :
    ¬ 1 ≤ (minimumOf 0).minimum ∧
      ironwoodZeroLayout.modeFeeUnder (.zip317 1_000 1 .standardFromNU8) noPaymentContext
          ironwoodOne counts =
        1_000 *
          (ironwoodZeroLayout.layout noPaymentContext ironwoodOne counts).totalLogicalActions
            (.zip317 1_000 1 .standardFromNU8) ∧
      ironwoodZeroLayout.modeFeeUnder (.zip317 1_000 1 .standardFromNU8) noPaymentContext
          ironwoodOne
        (countsOf 0 0 0) = 1_000 :=
  ⟨by decide,
    LayoutContext.modeFeeUnder_zip317_of_graceActions_le .standardFromNU8 (y := .ironwood)
      (fun _ => by decide) (fun h => absurd h (by decide)) (by decide) .one counts,
    by decide⟩

/-- The first spend of a bundle that the padding requires, in a value pool where the transaction
has no spend and no real output, changes the mode fee under no fee rule
(`LayoutContext.modeFeeUnder_addOne_of_required`). With the padding that requires the Orchard
bundle, the first Orchard spend of the transaction of `nu8Context` with one Ironwood spend and
one change output in Ironwood leaves the mode fee unchanged under every fee rule. -/
example (rule : FeeRule) :
    orchardRequiredLayout.modeFeeUnder rule nu8Context ironwoodOne
        ((ironwoodCounts 1).addOne (.notes .orchard)) =
      orchardRequiredLayout.modeFeeUnder rule nu8Context ironwoodOne (ironwoodCounts 1) :=
  LayoutContext.modeFeeUnder_addOne_of_required (x := .orchard) rfl rfl (by decide) rule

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
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The fixed context `paddedSearch` has the guarantees, by `decide`. -/
theorem paddedSearch_guarantees : paddedSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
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
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The fixed context `requiredNotActiveSearch` has the guarantees, by `decide`. -/
theorem requiredNotActiveSearch_guarantees : requiredNotActiveSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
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

end InputSelection.Examples.PaddingCases
