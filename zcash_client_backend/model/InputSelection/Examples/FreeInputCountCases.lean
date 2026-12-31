import InputSelection.FreeInputValue
import InputSelection.Examples.Fixtures

/-!
# Examples for the number of free inputs of a value pool

The fixed contexts of this module change some values of the fixed context `requestSearch` of the
module `Fixtures`: every value pool open, the dust action `reject` with the policy dust threshold
5,000, every value pool usable and permitted, the policy `preferUnlocked`, the layout context
`nu8Layout` with the default padding (Sapling with separate spends and outputs, Orchard with
separate actions, Ironwood with shared actions), and the default limits. They have the ZIP 317 rule
with the marginal fee 1,000, so the floor is 1,000. Each fixed context has the guarantees (the
theorems `..._guarantees`). `decide` evaluates the function for a request, the procedure with free
inputs and its parts on these values.

The examples of the module:

* a bundle with separate actions with one spend and one change output (`orchardSearch`): with the
  default padding and two grace actions no further spend has the mode fee of the unswept proposal;
  with five grace actions the free input is added; with a padding of the caller whose minimum is
  three, the bundle has three actions with and without the free input, and the free input is added;
* the hypothesis on 0 further spends of `SearchContext.sameModeFee_iff_le_freeCount`, which a mode
  fee other than that of the result violates;
* the fee test at each count, for mode fees that fall and rise again, and for a search of the model;
* one more spend in a bundle of each style, by the theorems of the module `BundleGrowth`, and a
  bundle with separate actions with one real output and no spend, which has room for a spend;
* two value pools in which the wallet looks for free inputs, which share the grace actions, so that
  the order of the value pools matters (`twoPoolSearch`), with the procedure in the other order.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeInputCountCases

open InputSelection
open InputSelection.Examples.Fixtures
  (orchardOne saplingOne zat note unlockedLists notesOf requestSearch generalSapling paySearch)

/-! ## A bundle with separate actions -/

/-- The fixed context `requestSearch` with one transparent payment of 40,000 with an output of 34
bytes and no payment in a value pool, the ZIP 317 rule with the marginal fee 1,000, 2 grace actions
and the standard rates from NU8, under which the output of the payment is one logical action of the
transparent part, and a change strategy that lists one change output in Orchard for every attempt.
Orchard has separate actions. -/
def orchardSearch : SearchContext :=
  { requestSearch with
    payouts :=
      { payments := fun _ => [],
        transparentPayments := [{ value := 40_000, size := p2pkhOutputSize }],
        ephemeralOutput := none, zip233Amount := 0 }
    feeRule := .zip317 1_000 2 .standardFromNU8
    listedModes := fun _ _ => [orchardOne] }

/-- The fixed context `orchardSearch` has the guarantees, by `decide`. -/
theorem orchardSearch_guarantees : orchardSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Orchard note of 60,000, and one unlocked Orchard dust note of 500. -/
def orchardLists : SearchLists :=
  unlockedLists (notesOf [] [note 60_000 0] []) (notesOf [] [note 60_000 0, note 500 1] [])

/-- The attempt of the kind `general` with the only source value pool Orchard and the unlocked lock
class alone. -/
def generalOrchard : Attempt :=
  { sources := PoolSet.single .orchard
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- The notes of the result: the Orchard note of 60,000. -/
def orchardNotes : Pool → List Note := notesOf [] [note 60_000 0] []

/-- Two grace actions. The Orchard bundle has one spend and one change output, so two actions; with
the logical action of the transparent part the transaction has three, and the fee is 3,000. One more
spend makes three actions of two, the fee rises to 4,000, and the greatest number of further spends
is 0. The proposal is the unswept proposal. -/
example :
    (orchardSearch.runRequest orchardLists).map SearchRun.outcome =
        .ok (.result generalOrchard orchardNotes orchardOne
          { changeValues := [zat 17_000], feePaid := zat 3_000 }) ∧
      orchardSearch.sameModeFee generalOrchard orchardOne 3_000
        (Candidate.ofNotes orchardNotes).counts (.notes .orchard) 1 = false ∧
      orchardSearch.freeCount generalOrchard orchardOne 3_000
        (Candidate.ofNotes orchardNotes).counts (.notes .orchard) 1 = 0 ∧
      orchardSearch.addFreeInputs orchardLists none generalOrchard orchardNotes orchardOne
          { changeValues := [zat 17_000], feePaid := zat 3_000 } =
        { attempt := generalOrchard, notes := orchardNotes, changeMode := orchardOne,
          balance := { changeValues := [zat 17_000], feePaid := zat 3_000 } } := by
  decide

/-- The hypothesis of `SearchContext.sameModeFee_iff_le_freeCount` on 0 further spends is needed.
With 2,000 in place of the mode fee 3,000 of the result, the mode fee with 0 further spends is not
2,000, and the greatest number of further spends is 0: the count 0 is at most that number, but the
mode fee with it is not 2,000. -/
example :
    orchardSearch.sameModeFee generalOrchard orchardOne 2_000
        (Candidate.ofNotes orchardNotes).counts (.notes .orchard) 0 = false ∧
      orchardSearch.freeCount generalOrchard orchardOne 2_000
        (Candidate.ofNotes orchardNotes).counts (.notes .orchard) 1 = 0 := by
  decide

/-- The fee test at each count (`AdmitsFee`), for a function `fee` from the number of free inputs to
the mode fee: 4, 3, 3 and 4 for 0 to 3 free inputs. No mode fee of the model has these values. The
greatest number that passes the fee test is 3. Let a further test pass for 1 and 2 free inputs
alone. A search from 3 downward without the fee test at each count returns 2, with the mode fee 3.
With the fee test at each count, it returns no number. -/
example :
    let fee : Nat → Nat := fun j => if j = 1 ∨ j = 2 then 3 else 4
    let test : Nat → Option Nat := fun j => if j ≤ 2 then some j else none
    DownwardSearch.greatest (fun j => decide (AdmitsFee 4 (fee j))) 3 = 3 ∧
      DownwardSearch.firstSome test 3 = some (2, 2) ∧
      DownwardSearch.firstSome (fun j => if AdmitsFee 4 (fee j) then test j else none) 3 =
        none := by
  decide

/-- The search of a step of the model without the fee test at each count is the same, by
`SearchContext.keptSearch_eq_firstSome`: for the unswept proposal of a result of `orchardSearch`,
the inputs `s` of any step, and any test of a new candidate. -/
example (test : CandidateTest) (s : ClassInputs) (b : TransactionBalance) :
    let P : Proposal :=
      { attempt := generalOrchard, notes := orchardNotes, changeMode := orchardOne, balance := b }
    orchardSearch.keptSearch test generalOrchard orchardOne 3_000 P s =
      DownwardSearch.firstSome (fun j => test ((s.take j).addNotes orchardNotes)
          ((s.take j).addOutputs generalOrchard.outputs))
        (orchardSearch.freeCount generalOrchard orchardOne 3_000 P.candidate.counts s.cls
          s.length) :=
  have hF : orchardSearch.layout.modeFeeUnder orchardSearch.feeRule
      (orchardSearch.attemptContext generalOrchard) orchardOne
      (Candidate.ofNotes orchardNotes generalOrchard.outputs).counts = 3_000 := by decide
  SearchContext.keptSearch_eq_firstSome hF test s

/-- One more spend in a bundle with separate actions, by
`BundleLayout.logicalActions_succ_separateActions_iff`: with one spend and one real output, the
spends plus the real outputs equal the two actions with the default padding, so one more spend adds
an action. -/
example :
    (BundleLayout.ofCounts .separateActions .notClosed .default 2 1).logicalActions =
      (BundleLayout.ofCounts .separateActions .notClosed .default 1 1).logicalActions + 1 :=
  (BundleLayout.logicalActions_succ_separateActions_iff .notClosed .default (by decide)).mpr
    (by decide)

/-- With the minimum three, the spends plus the real outputs are below the three actions, so one
more spend adds no action, by `BundleLayout.logicalActions_ofCounts_succ_eq_or`. -/
example :
    (BundleLayout.ofCounts .separateActions .notClosed
        { bundleRequired := false, minimum := 3 } 2 1).logicalActions =
      (BundleLayout.ofCounts .separateActions .notClosed
        { bundleRequired := false, minimum := 3 } 1 1).logicalActions := by
  rcases BundleLayout.logicalActions_ofCounts_succ_eq_or .separateActions .notClosed
      { bundleRequired := false, minimum := 3 } (s := 1) (o := 1) (by decide) with h | h
  · exact h
  · exact absurd ((BundleLayout.logicalActions_succ_separateActions_iff .notClosed
      { bundleRequired := false, minimum := 3 } (by decide)).mp h) (by decide)

/-- A bundle with separate actions with one real output and no spend has room for a spend. With
the default padding, it has two actions, and with one spend it still has two: no spend plus one real
output is not the two actions (`BundleLayout.logicalActions_succ_separateActions_iff`). -/
example :
    (BundleLayout.ofCounts .separateActions .notClosed .default 1 1).logicalActions =
      (BundleLayout.ofCounts .separateActions .notClosed .default 0 1).logicalActions := by
  rcases BundleLayout.logicalActions_ofCounts_succ_eq_or .separateActions .notClosed .default
      (s := 0) (o := 1) (by decide) with h | h
  · exact h
  · exact absurd ((BundleLayout.logicalActions_succ_separateActions_iff .notClosed .default
      (by decide)).mp h) (by decide)

/-- One more spend in a bundle with shared actions, by
`BundleLayout.logicalActions_succ_sharedActions_iff`: a bundle with no spend and one real output has
two actions with the default padding, and one spend is not two, so the bundle with one spend has two
actions too. -/
example :
    (BundleLayout.ofCounts .sharedActions .notClosed .default 1 1).logicalActions =
      (BundleLayout.ofCounts .sharedActions .notClosed .default 0 1).logicalActions := by
  rcases BundleLayout.logicalActions_ofCounts_succ_eq_or .sharedActions .notClosed .default
      (s := 0) (o := 1) (by decide) with h | h
  · exact h
  · exact absurd ((BundleLayout.logicalActions_succ_sharedActions_iff .notClosed .default
      (by decide)).mp h) (by decide)

/-- One more spend in a bundle with separate spends and outputs, by
`BundleLayout.logicalActions_succ_spendsAndOutputs_iff` and
`BundleLayout.zip218Count_succ_spendsAndOutputs`: a bundle with one spend and one real output has
two outputs with the padding, more than its one spend, so one more spend adds no logical action. The
ZIP 218 number grows by 1 all the same, so a free input in such a bundle can fail the limit test
although the fee stays the same. -/
example :
    (BundleLayout.ofCounts .spendsAndOutputs .notClosed .default 2 1).logicalActions =
        (BundleLayout.ofCounts .spendsAndOutputs .notClosed .default 1 1).logicalActions ∧
      (BundleLayout.ofCounts .spendsAndOutputs .notClosed .default 2 1).zip218Count =
        (BundleLayout.ofCounts .spendsAndOutputs .notClosed .default 1 1).zip218Count + 1 := by
  refine ⟨?_, BundleLayout.zip218Count_succ_spendsAndOutputs .notClosed .default (by decide)⟩
  rcases BundleLayout.logicalActions_ofCounts_succ_eq_or .spendsAndOutputs .notClosed .default
      (s := 1) (o := 1) (by decide) with h | h
  · exact h
  · exact absurd ((BundleLayout.logicalActions_succ_spendsAndOutputs_iff .notClosed .default
      (by decide)).mp h) (by decide)

/-- The fixed context `orchardSearch` with five grace actions. -/
def orchardGraceSearch : SearchContext := { orchardSearch with
    feeRule := .zip317 1_000 5 .standardFromNU8 }

/-- The fixed context `orchardGraceSearch` has the guarantees, by `decide`. -/
theorem orchardGraceSearch_guarantees : orchardGraceSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Five grace actions. The transaction has three logical actions and pays the fee 5,000, and with
one more spend it has four and pays the same fee. The greatest number of further spends is 1, and
the wallet keeps the free input: the change is 15,500. -/
example :
    (orchardGraceSearch.runRequest orchardLists).map SearchRun.outcome =
        .ok (.result generalOrchard orchardNotes orchardOne
          { changeValues := [zat 15_000], feePaid := zat 5_000 }) ∧
      orchardGraceSearch.addFreeInputs orchardLists none generalOrchard orchardNotes orchardOne
          { changeValues := [zat 15_000], feePaid := zat 5_000 } =
        { attempt := generalOrchard, notes := notesOf [] [note 60_000 0, note 500 1] [],
          changeMode := orchardOne,
          balance := { changeValues := [zat 15_500], feePaid := zat 5_000 } } := by
  decide

/-- The mode fee with the free input, by `LayoutContext.modeFeeUnder_zip317_eq_iff`: the transaction
with the free input has four logical actions, at most the five grace actions, so the mode fee is the
mode fee of the unswept proposal. -/
example :
    orchardGraceSearch.layout.modeFeeUnder orchardGraceSearch.feeRule
        (orchardGraceSearch.attemptContext generalOrchard) orchardOne
        (Candidate.ofNotes (notesOf [] [note 60_000 0, note 500 1] [])).counts =
      orchardGraceSearch.layout.modeFeeUnder orchardGraceSearch.feeRule
        (orchardGraceSearch.attemptContext generalOrchard) orchardOne
        (Candidate.ofNotes orchardNotes).counts :=
  (LayoutContext.modeFeeUnder_zip317_eq_iff (by decide) 5 _ (by decide) _ _ _).mpr
    (Or.inr (by decide))

/-- The fixed context `orchardSearch` with the padding of the caller with the minimum three for
every value pool. The padding does not require a bundle. -/
def orchardPadSearch : SearchContext :=
  { orchardSearch with
    layout := { orchardSearch.layout with
      padding := fun _ => { bundleRequired := false, minimum := 3 } } }

/-- The fixed context `orchardPadSearch` has the guarantees, by `decide`. -/
theorem orchardPadSearch_guarantees : orchardPadSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- A padding of the caller with the minimum three. The Orchard bundle with one spend and one change
output has three actions, one of them a dummy action, so the transaction has four logical actions
and pays the fee 4,000. With the free input, the bundle has two spends, one change output and still
three actions: the fee stays 4,000, and the wallet keeps the free input. -/
example :
    (orchardPadSearch.runRequest orchardLists).map SearchRun.outcome =
        .ok (.result generalOrchard orchardNotes orchardOne
          { changeValues := [zat 16_000], feePaid := zat 4_000 }) ∧
      orchardPadSearch.addFreeInputs orchardLists none generalOrchard orchardNotes orchardOne
          { changeValues := [zat 16_000], feePaid := zat 4_000 } =
        { attempt := generalOrchard, notes := notesOf [] [note 60_000 0, note 500 1] [],
          changeMode := orchardOne,
          balance := { changeValues := [zat 16_500], feePaid := zat 4_000 } } := by
  decide

/-! ## Two value pools share the grace actions -/

/-- The fixed context `paySearch` with five grace actions. -/
def twoPoolSearch : SearchContext := { paySearch with feeRule := .zip317 1_000 5 .standardFromNU8 }

/-- The fixed context `twoPoolSearch` has the guarantees, by `decide`. -/
theorem twoPoolSearch_guarantees : twoPoolSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 60,000 with two Sapling dust notes of 900 and 800, and three
Ironwood dust notes of 700, 600 and 500. -/
def twoPoolLists : SearchLists :=
  unlockedLists (notesOf [note 60_000 0] [] [])
    (notesOf [note 60_000 0, note 900 1, note 800 2] [] [note 700 0, note 600 1, note 500 2])

/-- The notes of the result: the Sapling note of 60,000. -/
def twoPoolNotes : Pool → List Note := notesOf [note 60_000 0] [] []

/-- The grace actions are shared. The transaction of the result has four logical actions, two in
each bundle, and pays the fee 5,000. Sapling comes first: two more Sapling spends make five logical
actions, and the wallet keeps both Sapling dust notes. Ironwood then has room for two more spends
within the grace actions, not three, so the greatest number of further spends is 2 for Ironwood.
Without the Sapling free inputs, it would be 3 for Ironwood. The free inputs are worth 3,000, and
the change is 18,000. -/
example :
    (twoPoolSearch.runRequest twoPoolLists).map SearchRun.outcome =
        .ok (.result generalSapling twoPoolNotes saplingOne
          { changeValues := [zat 15_000], feePaid := zat 5_000 }) ∧
      twoPoolSearch.freeCount generalSapling saplingOne 5_000
        (Candidate.ofNotes twoPoolNotes).counts (.notes .ironwood) 3 = 3 ∧
      twoPoolSearch.freeCount generalSapling saplingOne 5_000
        (Candidate.ofNotes (notesOf [note 60_000 0, note 900 1, note 800 2] []
            [])).counts (.notes .ironwood) 3 = 2 ∧
      twoPoolSearch.addFreeInputs twoPoolLists none generalSapling twoPoolNotes saplingOne
          { changeValues := [zat 15_000], feePaid := zat 5_000 } =
        { attempt :=
            { sources := PoolSet.ofBools true false true
              locks := { preferred := .unlocked, both := false }
              kind := .general }
          notes := notesOf [note 60_000 0, note 900 1, note 800 2] [] [note 700 0, note 600 1]
          changeMode := saplingOne
          balance := { changeValues := [zat 18_000], feePaid := zat 5_000 } } := by
  decide

/-- The order of the value pools matters. The steps of the procedure in the other order, Ironwood
first: the greatest number of further spends is 3 for Ironwood, and then 1 for Sapling, so the
wallet spends the dust notes of 700, 600, 500 and 900 instead of 900, 800, 700 and 600. The free
inputs are worth 2,700, and the change is 17,700. -/
example :
    ([Pool.ironwood, .sapling].map fun x =>
        ClassInputs.notes x (twoPoolSearch.dustIn twoPoolLists generalSapling x)).foldl
        (twoPoolSearch.freeInputStep
          (twoPoolSearch.freeInputBalance? none generalSapling saplingOne (zat 5_000))
          generalSapling saplingOne 5_000)
        { attempt := generalSapling, notes := twoPoolNotes, changeMode := saplingOne,
          balance := { changeValues := [zat 15_000], feePaid := zat 5_000 } } =
      { attempt :=
          { sources := PoolSet.ofBools true false true
            locks := { preferred := .unlocked, both := false }
            kind := .general }
        notes := notesOf [note 60_000 0, note 900 1] [] [note 700 0, note 600 1, note 500 2]
        changeMode := saplingOne
        balance := { changeValues := [zat 17_700], feePaid := zat 5_000 } } := by
  decide

end InputSelection.Examples.FreeInputCountCases
