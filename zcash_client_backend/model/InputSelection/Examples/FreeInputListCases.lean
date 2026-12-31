import InputSelection.FreeInputValue
import InputSelection.Examples.Fixtures
import InputSelection.Examples.SplitFixtures

/-!
# Examples for the lists of the free inputs

The fixed contexts of this module change some values of the fixed context `requestSearch` of the
module `Fixtures`: every value pool open, one payment of 40,000 in Ironwood, the dust action
`reject`, every value pool usable and permitted, the policy `preferUnlocked`, the layout context
`nu8Layout` with the default padding (Sapling with separate spends and outputs, Orchard with
separate actions, Ironwood with shared actions), and the default limits. Most of them have the ZIP
317 rule with the marginal fee 1,000 (`paySearch`), so the floor is 1,000. Each fixed context has
the guarantees (the theorems `..._guarantees`). `decide` evaluates the function for a request, the
procedure with free inputs and its parts on these values; `#guard` evaluates the merge of two note
lists, which `decide` cannot reduce.

The examples of the module:

* a payment in a value pool that is no source, whose bundle has an output and no spend: a dust note
  of that value pool becomes a free input, the fee is unchanged, the value pool becomes a source,
  and the attempt of the proposal has the kind `general` (`paySearch`), with the net values of the
  value pools; and the same where the change strategy does not list the change mode for the larger
  set of source value pools (`otherListSearch`);
* the dust notes of two lock classes from the one most-valuable list for both lock classes: no
  dust note where the eligible notes fill the list, and dust notes of both lock classes, of equal
  value, with the dust note of the preferred lock class first; and the dust notes of lists that
  agree with a view, from the greatest value;
* a value pool whose bundle only the padding requires, in which the wallet does not look for free
  inputs (`requiredSearch`);
* lists with splits for every kind and source summary, with which free inputs are added as without
  them, also on the lists of a view, by `SearchContext.FreeInputsSound.feeSaved_eq_of_split`
  (`splitView`), and lists with splits for which rule V3 holds for a split and the test of the list
  fails (`splitSearch`);
* a fixed fee rule, whose floor is 0, with no dust note and no free input.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeInputListCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne saplingOne zat note unlockedLists notesOf requestSearch payIronwood generalSapling
    rejectSettings paySearch)
open InputSelection.Examples.SplitFixtures
  (splitOutputs splitOf)

/-! ## A payment in a value pool that is no source -/

/-- One unlocked Sapling note of 50,000, and one unlocked Ironwood dust note of 500. The Ironwood
note is in the most-valuable list alone. -/
def payLists : SearchLists :=
  unlockedLists (notesOf [note 50_000 0] [] []) (notesOf [note 50_000 0] [] [note 500 0])

/-- The notes of the result: the Sapling note of 50,000. -/
def payNotes : Pool → List Note := notesOf [note 50_000 0] [] []

/-- The balance of the result: the change 6,000 and the fee 4,000. -/
def payBalance : TransactionBalance := { changeValues := [zat 6_000], feePaid := zat 4_000 }

/-- The result of the request. No Ironwood note is eligible, so the wallet makes no attempt in the
value pool of the payments, and the result is in the attempt in Sapling alone. The Sapling bundle
has one spend and one change output, so two logical actions with the padding of its outputs. The
Ironwood bundle has one output and no spend, and two actions with the default padding. The fee is
4,000, and the change is 6,000. Without an answer from storage, the unswept proposal is the result.
-/
example :
    (paySearch.runRequest payLists).map SearchRun.outcome =
        .ok (.result generalSapling payNotes saplingOne payBalance) ∧
      paySearch.unsweptProposal generalSapling payNotes saplingOne payBalance none =
        .passes saplingOne payBalance := by
  decide

/-- The free input in Ironwood. The wallet looks for free inputs in Ironwood, because it holds the
payment. With one more Ironwood spend, the Ironwood bundle still has two actions, so the mode fee
stays 4,000 and the greatest number of further spends is 1. The candidate with the dust note has the
source value pools Sapling and Ironwood, and the change strategy lists one change output in Sapling
for them. The wallet keeps it: the attempt of the proposal has the kind `general`, the fee is 4,000,
and the change is 6,500. -/
example :
    paySearch.searchesFreeNotes generalSapling saplingOne .ironwood = true ∧
      paySearch.freeNoteLists payLists generalSapling saplingOne .ironwood = [note 500 0] ∧
      paySearch.freeCount generalSapling saplingOne 4_000
        (Candidate.ofNotes payNotes).counts (.notes .ironwood) 1 = 1 ∧
      paySearch.addFreeInputs payLists none generalSapling payNotes saplingOne payBalance =
        { attempt :=
            { sources := PoolSet.ofBools true false true
              locks := { preferred := .unlocked, both := false }
              kind := .general }
          notes := notesOf [note 50_000 0] [] [note 500 0]
          changeMode := saplingOne
          balance := { changeValues := [zat 6_500], feePaid := zat 4_000 } } := by
  decide

/-- The net value of Ironwood, by `Candidate.netValue_addsNote_of_changePool_ne`. The candidate with
the free input has one more Ironwood note worth 500, the fee stays 4,000, and the change goes to
Sapling. In Ironwood, the outputs are worth the payment 40,000 and the spends the free input 500, so
the net value of Ironwood is 39,500 with the free input and 40,000 without it. -/
example :
    (paySearch.payouts.outputValueIn saplingOne.destination 6_500 .ironwood : Int) -
        (Candidate.ofNotes (notesOf [note 50_000 0] [] [note 500 0])).totals (.notes .ironwood) =
      (paySearch.payouts.outputValueIn saplingOne.destination 6_000 .ironwood : Int) -
        (Candidate.ofNotes payNotes).totals (.notes .ironwood) - 500 :=
  Candidate.netValue_addsNote_of_changePool_ne (fee := 4_000)
    ⟨by decide, by decide, by decide⟩ (by decide) (by decide) (by decide)

/-- The net value of Sapling, by `Candidate.netValue_addsNote_of_ne`: the change goes to Sapling, so
its net value grows by the value 500 of the free input in Ironwood. -/
example :
    (paySearch.payouts.outputValueIn saplingOne.destination 6_500 .sapling : Int) -
        (Candidate.ofNotes (notesOf [note 50_000 0] [] [note 500 0])).totals (.notes .sapling) =
      (paySearch.payouts.outputValueIn saplingOne.destination 6_000 .sapling : Int) -
          (Candidate.ofNotes payNotes).totals (.notes .sapling) +
        (if changePool saplingOne.destination = some .sapling then (500 : Int) else 0) :=
  Candidate.netValue_addsNote_of_ne (fee := 4_000) (p := .ironwood)
    ⟨by decide, by decide, by decide⟩
    (by decide) (by decide) saplingOne.destination (by decide)

/-- The net value of the value pool of the change, by
`Candidate.netValue_addsNote_of_changePool_eq`. A candidate with one more Sapling note worth 500,
with the same fee 4,000, has the change 6,500 in Sapling. The net value of Sapling is the same with
the further note and without it: the change grows by 500, and so do the spends. -/
example :
    (paySearch.payouts.outputValueIn saplingOne.destination 6_500 .sapling : Int) -
        (Candidate.ofNotes (notesOf [note 50_000 0, note 500 1] [] [])).totals (.notes .sapling) =
      (paySearch.payouts.outputValueIn saplingOne.destination 6_000 .sapling : Int) -
        (Candidate.ofNotes payNotes).totals (.notes .sapling) :=
  Candidate.netValue_addsNote_of_changePool_eq (fee := 4_000) (p := .sapling) (d := 500)
    ⟨by decide, by decide, by decide⟩ (by decide) (by decide) (by decide)

/-- The fixed context `paySearch`, with a change strategy that lists one change output in Ironwood
for every set of source value pools with Ironwood. -/
def otherListSearch : SearchContext :=
  { paySearch with
    listedModes := fun _ src =>
      if src.pools .sapling && !src.pools .ironwood then [saplingOne] else [ironwoodOne] }

/-- The fixed context `otherListSearch` has the guarantees, by `decide`. -/
theorem otherListSearch_guarantees : otherListSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The list for the larger set of source value pools does not have the change mode. The result is
the same, but the change strategy lists one change output in Ironwood for the source value pools
Sapling and Ironwood. The candidate with the free input fails the test of the list, and the proposal
is the unswept proposal. -/
example :
    (otherListSearch.runRequest payLists).map SearchRun.outcome =
        .ok (.result generalSapling payNotes saplingOne payBalance) ∧
      ¬ otherListSearch.ListsForSources none generalSapling (PoolSet.ofBools true false true)
        saplingOne ∧
      otherListSearch.addFreeInputs payLists none generalSapling payNotes saplingOne payBalance =
        { attempt := generalSapling, notes := payNotes, changeMode := saplingOne,
          balance := payBalance } := by
  decide

/-! ## The dust notes of two lock classes -/

/-- The spendable notes of one value pool: two unlocked notes of 5,000 and 4,000, and one
admitted-locked dust note of 500. -/
def twoClassNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 5_000 0, note 4_000 1]
      | .admittedLocked => [note 500 2]
    distinctPositions := by decide }

/-- The parameters of a search with the floor 1,000, the cap 2 in every value pool, every value pool
with queries, and the policy `preferUnlocked`. -/
def capTwoParams : SearchParams :=
  { floor := 1_000, cap := fun _ => 2, queried := fun _ => true, policy := .preferUnlocked }

/-- The lock classes of an attempt with both lock classes, the unlocked lock class first. -/
def bothLocks : AttemptLocks := { preferred := .unlocked, both := true }

/-- The view with the spendable notes `twoClassNotes` in every value pool. -/
def twoClassView : WalletView := { notes := fun _ => twoClassNotes }

/-! The dust notes of two lock classes, by `#guard`, because `decide` cannot reduce the merge and
the sorting of the lists of a view. The wallet takes the dust notes from the one most-valuable list
for both lock classes, which the cap 2 bounds. The two unlocked eligible notes fill the list, so the
admitted-locked dust note of 500 is in its remainder, and the value pool has no dust note. A wallet
that took the dust notes of the most-valuable list of each lock class, each list bounded by the cap
by itself, would have the dust note of 500. -/
#guard (WalletView.searchLists twoClassView capTwoParams).dustNotes 1_000 bothLocks .ironwood ==
  []

/-- The value pool Ironwood of `twoClassView` has no dust note for both lock classes, by
`WalletView.lt_cap_of_mem_dustNotes_searchLists`: a dust note needs fewer eligible notes of the
two lock classes together than the cap, and the two unlocked eligible notes are as many as the
cap 2. -/
example (n : Note) :
    n ∉ (WalletView.searchLists twoClassView capTwoParams).dustNotes capTwoParams.floor bothLocks
      .ironwood :=
  fun h => absurd (WalletView.lt_cap_of_mem_dustNotes_searchLists h) (by decide)

/-- The spendable notes of one value pool with two dust notes of equal value: the unlocked dust note
of 500 at the position 3 and the admitted-locked dust note of 500 at the position 1, with the
unlocked note of 5,000 at the position 0. -/
def equalDustNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 5_000 0, note 500 3]
      | .admittedLocked => [note 500 1]
    distinctPositions := by decide }

/-- The parameters of a search with the floor 1,000, the cap 3 in every value pool, every value
pool with queries, and the policy `preferUnlocked`. -/
def capThreeParams : SearchParams :=
  { capTwoParams with cap := fun _ => 3 }

/-! The dust notes of both lock classes in the one list, by `#guard`. With the cap 3 and one
eligible note, the most-valuable list for both lock classes holds two dust notes, one of each lock
class. With the unlocked lock class first, the unlocked dust note at the position 3 comes before
the admitted-locked dust note of the same value at the position 1. With the cap 2, the list holds
the unlocked dust note alone. -/
#guard (WalletView.searchLists { notes := fun _ => equalDustNotes } capThreeParams).dustNotes 1_000
    bothLocks .ironwood == [note 500 3, note 500 1]
#guard (WalletView.searchLists { notes := fun _ => equalDustNotes } capTwoParams).dustNotes 1_000
    bothLocks .ironwood == [note 500 3]

/-! The dust notes are the dust notes of the most-valuable list for both lock classes, by `#guard`:
the list bounded by the cap 2 holds the two eligible notes of the unlocked lock class, and no dust
note. -/
#guard ((WalletView.searchLists twoClassView capTwoParams).byValueWithDust bothLocks
    .ironwood).filter (fun note => decide (0 < note.value) && decide (note.value ≤ 1_000)) == []

/-- For lists that agree with a view for one set `L` of lock classes, the dust notes of a value pool
with queries come from the greatest value, by `WalletView.ordered_dustNotes`. -/
example {lists : SearchLists} {v : WalletView} {params : SearchParams} {L : AttemptLocks} {x : Pool}
    (hagree : lists.AgreesFor v params [L]) (hx : params.queried x = true) :
    (lists.dustNotes params.floor L x).Pairwise fun a b => b.value ≤ a.value := by
  refine (WalletView.ordered_dustNotes hagree hx (List.mem_singleton_self L)).imp fun h => ?_
  simp only [NoteOrder.listsBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
  omega

/-! ## A bundle that only the padding requires -/

/-- The fixed context `paySearch` with a padding that requires the Orchard bundle, with the minimum
two. -/
def requiredSearch : SearchContext :=
  { paySearch with
    layout := { paySearch.layout with
      padding := fun
        | .orchard => { bundleRequired := true, minimum := 2 }
        | _ => .default } }

/-- The fixed context `requiredSearch` has the guarantees, by `decide`. -/
theorem requiredSearch_guarantees : requiredSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 52,000, one unlocked Orchard dust note of 500, and one unlocked
Ironwood dust note of 500. -/
def requiredLists : SearchLists :=
  unlockedLists (notesOf [note 52_000 0] [] [])
    (notesOf [note 52_000 0] [note 500 0] [note 500 0])

/-- The notes of the result: the Sapling note of 52,000. -/
def requiredNotes : Pool → List Note := notesOf [note 52_000 0] [] []

/-- A value pool whose bundle only the padding requires. The required Orchard bundle has two dummy
actions, so the transaction has six logical actions and pays the fee 6,000. With one Orchard spend,
the Orchard bundle would still have two actions, and the mode fee with it is the mode fee of the
unswept proposal. But Orchard is no source and holds no payment, and the change does not go to
Orchard, so the wallet does not look for free inputs in Orchard, and its list of free inputs is
empty. The wallet adds the Ironwood free input alone. -/
example :
    (requiredSearch.runRequest requiredLists).map SearchRun.outcome =
        .ok (.result generalSapling requiredNotes saplingOne
          { changeValues := [zat 6_000], feePaid := zat 6_000 }) ∧
      requiredSearch.sameModeFee generalSapling saplingOne 6_000
        (Candidate.ofNotes requiredNotes).counts (.notes .orchard) 1 = true ∧
      requiredSearch.searchesFreeNotes generalSapling saplingOne .orchard = false ∧
      requiredSearch.freeNoteLists requiredLists generalSapling saplingOne .orchard = [] ∧
      requiredSearch.addFreeInputs requiredLists none generalSapling requiredNotes saplingOne
          { changeValues := [zat 6_000], feePaid := zat 6_000 } =
        { attempt :=
            { sources := PoolSet.ofBools true false true
              locks := { preferred := .unlocked, both := false }
              kind := .general }
          notes := notesOf [note 52_000 0] [] [note 500 0]
          changeMode := saplingOne
          balance := { changeValues := [zat 6_500], feePaid := zat 6_000 } } := by
  decide

/-! ## Lists with splits -/

/-- The fixed context `paySearch` with the dust action `reject` with the policy dust threshold
1,000, so that the change strategy can list a split with the least values 1,000 and 1,000. -/
def splitSearch : SearchContext :=
  { paySearch with
    settings := { rejectSettings with
      dustPolicy := { action := .reject, dustThreshold := 1_000 } } }

/-- The fixed context `splitSearch` has the guarantees, by `decide`. -/
theorem splitSearch_guarantees : splitSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Two change outputs in Sapling with the least values 1,000 and 1,000. -/
def saplingSplit : ChangeMode := splitOf .sapling [1_000, 1_000]

/-- Lists with splits for every kind and source summary: `saplingSplit` and then one change output
in Sapling, for every source summary with the value pool Sapling, and one change output in Ironwood
otherwise. -/
def paySplits : AttemptKind → SourceSummary → List ChangeMode := fun _ src =>
  if src.pools .sapling then [saplingSplit, saplingOne] else [ironwoodOne]

/-- The lists with splits are lists with splits for the lists of `splitSearch`, for each kind and
each source summary (the hypothesis `SearchContext.SplitsFor`), and the change strategy can list the
split: each least value is at least the policy dust threshold (`ChangeOutputs.Listable`). The result
is the result of `paySearch`. With the lists with splits, the unswept proposal has the split: with
two change outputs, the Sapling bundle still has two outputs, the fee stays 4,000, and each output
receives its least value and half of the remaining 4,000. The wallet adds the Ironwood free input,
as without the lists with splits, and its value goes to the two change outputs in equal parts. -/
example :
    (∀ src, ListWithSplits (splitSearch.listedModes .paymentPool src)
      (paySplits .paymentPool src)) ∧
      (∀ src, ListWithSplits (splitSearch.listedModes .general src) (paySplits .general src)) ∧
      ChangeOutputs.Listable splitSearch.settings.dustPolicy (splitOutputs [1_000, 1_000]) ∧
      (splitSearch.runRequest payLists).map SearchRun.outcome =
        .ok (.result generalSapling payNotes saplingOne payBalance) ∧
      splitSearch.unsweptProposal generalSapling payNotes saplingOne payBalance
          (some (paySplits generalSapling.kind generalSapling.sourceSummary)) =
        .passes saplingSplit { changeValues := [zat 3_000, zat 3_000], feePaid := zat 4_000 } ∧
      splitSearch.addFreeInputs payLists (some paySplits) generalSapling payNotes saplingSplit
          { changeValues := [zat 3_000, zat 3_000], feePaid := zat 4_000 } =
        { attempt :=
            { sources := PoolSet.ofBools true false true
              locks := { preferred := .unlocked, both := false }
              kind := .general }
          notes := notesOf [note 50_000 0] [] [note 500 0]
          changeMode := saplingSplit
          balance := { changeValues := [zat 3_250, zat 3_250], feePaid := zat 4_000 } } := by
  decide

/-- The view: an unlocked Sapling note of 50,000, an unlocked Ironwood note of 500, and no note in
Orchard. -/
def splitView : WalletView where
  notes := fun x =>
    { notes := fun
        | .unlocked => notesOf [note 50_000 0] [] [note 500 0] x
        | .admittedLocked => []
      distinctPositions := by cases x <;> decide }

/-! The values on the lists of the view, by `#guard`, because `decide` cannot reduce the sorting of
the lists of a view: the result, the unswept proposal with the split, and the proposal with the free
input. Both proposals pay 4,000. -/
#guard decide ((splitSearch.runRequest (splitView.searchLists splitSearch.params)).map
    SearchRun.outcome = .ok (.result generalSapling payNotes saplingOne payBalance))

#guard decide (splitSearch.unsweptProposal generalSapling payNotes saplingOne payBalance
    (some (paySplits generalSapling.kind generalSapling.sourceSummary)) =
  .passes saplingSplit { changeValues := [zat 3_000, zat 3_000], feePaid := zat 4_000 })

#guard decide ((splitSearch.addFreeInputs (splitView.searchLists splitSearch.params)
    (some paySplits) generalSapling payNotes saplingSplit
    { changeValues := [zat 3_000, zat 3_000], feePaid := zat 4_000 }).balance =
  { changeValues := [zat 3_250, zat 3_250], feePaid := zat 4_000 })

/-- The fee saved with a split, on the lists of the view, by
`SearchContext.FreeInputsSound.feeSaved_eq_of_split` with the guarantees of `splitSearch`. For every
result of the function for a request on these lists whose unswept proposal has the split
`saplingSplit`, the fee saved is the mode fee of the unswept proposal less that of the proposal with
free inputs. The two mode fees are equal (`SearchContext.KeepsModeAndFee.modeFee_eq`), so the fee
saved is 0. The checks above show that such a result exists. -/
example (r : SearchRun) (a : Attempt) (notes : Pool → List Note) (m₀ : ChangeMode)
    (b₀ b : TransactionBalance)
    (h : splitSearch.runRequest (splitView.searchLists splitSearch.params) = .ok r)
    (hr : r.outcome = .result a notes m₀ b₀)
    (hp : splitSearch.unsweptProposal a notes m₀ b₀ (some (paySplits a.kind a.sourceSummary)) =
      .passes saplingSplit b) :
    (splitSearch.addFreeInputs (splitView.searchLists splitSearch.params) (some paySplits) a notes
      saplingSplit b).feeSaved b = 0 := by
  have hs := SearchContext.runRequest_addFreeInputs_sound (splits? := some paySplits)
    splitSearch_guarantees (WalletView.searchLists_agreesWith _ _) h hr hp
  rw [hs.feeSaved_eq_of_split rfl, hs.kept.modeFee_eq, Nat.sub_self]

/-- Lists with splits that list no split for the source value pools Sapling and Ironwood. -/
def noSplitWithIronwood : AttemptKind → SourceSummary → List ChangeMode := fun _ src =>
  if src.pools .sapling then
    (if src.pools .ironwood then [saplingOne] else [saplingSplit, saplingOne])
  else [ironwoodOne]

/-- Rule V3 and the test of the list for a split. With `noSplitWithIronwood`, the unswept proposal
has the split, and the list for the source value pools Sapling and Ironwood has one change output in
Sapling and no split. Rule V3 of the model holds for the split and the candidate with the free
input, because the list for those source value pools has one change output in Sapling. The test of
the list fails, because the list does not have the split itself, and the wallet adds no free input.
-/
example :
    (∀ src, ListWithSplits (splitSearch.listedModes .paymentPool src)
        (noSplitWithIronwood .paymentPool src)) ∧
      (∀ src, ListWithSplits (splitSearch.listedModes .general src)
        (noSplitWithIronwood .general src)) ∧
      splitSearch.unsweptProposal generalSapling payNotes saplingOne payBalance
          (some (noSplitWithIronwood generalSapling.kind generalSapling.sourceSummary)) =
        .passes saplingSplit { changeValues := [zat 3_000, zat 3_000], feePaid := zat 4_000 } ∧
      RuleV3 (splitSearch.ruleContext .general)
        (Candidate.ofNotes (notesOf [note 50_000 0] [] [note 500 0])) saplingSplit ∧
      ¬ splitSearch.ListsForSources (some noSplitWithIronwood) generalSapling
        (PoolSet.ofBools true false true) saplingSplit ∧
      splitSearch.addFreeInputs payLists (some noSplitWithIronwood) generalSapling payNotes
          saplingSplit { changeValues := [zat 3_000, zat 3_000], feePaid := zat 4_000 } =
        { attempt := generalSapling, notes := payNotes, changeMode := saplingSplit,
          balance := { changeValues := [zat 3_000, zat 3_000], feePaid := zat 4_000 } } := by
  decide

/-! ## A fixed fee rule -/

/-- One unlocked Ironwood note of 50,000 and one unlocked Ironwood note of 500. -/
def fixedLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 50_000 0, note 500 1])
    (notesOf [] [] [note 50_000 0, note 500 1])

/-- A fixed fee rule. The floor of the fixed rule of `requestSearch` is 0, so the note of 500 is an
eligible note, no note is a dust note, and the wallet adds no free input. The
request has a change memo, and the change output is worth 0. -/
example :
    let sc := requestSearch.withMemo true
    (sc.runRequest fixedLists).map SearchRun.outcome =
        .ok (.result payIronwood (notesOf [] [] [note 50_000 0]) ironwoodOne
          { changeValues := [zat 0], feePaid := zat 10_000 }) ∧
      sc.freeNoteLists fixedLists payIronwood ironwoodOne .ironwood = [] ∧
      sc.addFreeInputs fixedLists none payIronwood (notesOf [] [] [note 50_000 0])
          ironwoodOne { changeValues := [zat 0], feePaid := zat 10_000 } =
        { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0],
          changeMode := ironwoodOne,
          balance := { changeValues := [zat 0], feePaid := zat 10_000 } } := by
  decide

end InputSelection.Examples.FreeInputListCases
