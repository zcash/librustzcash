import InputSelection.AgreeingLists
import InputSelection.Examples.AttemptListFixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for the transparent outputs of the view

A view with transparent outputs in both lock classes: the order of the outputs of a class for the
lock classes of an attempt, the lists of a search with a cap, the total value of the eligible
outputs, and lists that agree with the view, also for given lock classes alone. The module also has
the theorems about the sort of a list of outputs, instantiated.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OutputViewCases

open InputSelection
open InputSelection.Examples.Fixtures (unlockedAlone unlockedFirst)
open InputSelection.Examples.AttemptListFixtures (noNotes)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase output)

/-- A view without a note. It has unlocked P2PKH outputs of 4,000, 9,000 and 9,000, an unlocked
P2PKH coinbase output of 50,000, and admitted-locked P2PKH outputs of 9,000 and 12,000. -/
def outputView : WalletView where
  notes := fun _ => noNotes
  outputs
    | .unlocked =>
      [output p2pkh 4_000 5, output p2pkh 9_000 4, output p2pkhCoinbase 50_000 1,
        output p2pkh 9_000 3]
    | .admittedLocked => [output p2pkh 9_000 2, output p2pkh 12_000 6]

/-! ## The order of the outputs of a class -/

/-- The P2PKH outputs for the unlocked class alone, and for both lock classes. The greatest value
comes first. Among the outputs of 9,000, the unlocked ones come before the admitted-locked one,
although its outpoint is the first of the three. The two unlocked outputs of 9,000 come by
outpoint. The coinbase output is in another class. -/
example :
    (outputView.outputsFor unlockedAlone p2pkh).map SpendableOutput.outpoint = [3, 4, 5] ∧
      (outputView.outputsFor unlockedFirst p2pkh).map SpendableOutput.outpoint =
        [6, 3, 4, 2, 5] := by
  decide

/-- The outputs of a class for both lock classes are the outputs of the view in that class, by
`WalletView.outputsFor_perm`, and the most valuable come first, by
`WalletView.outputsFor_pairwise_value`. -/
example :
    (∀ o, o ∈ outputView.outputsFor unlockedFirst p2pkhCoinbase ↔
        o ∈ (unlockedFirst.classes.flatMap outputView.outputs).filter
          fun o => decide (o.cls = p2pkhCoinbase)) ∧
      (outputView.outputsFor unlockedFirst p2pkh).Pairwise fun o p => p.value ≤ o.value :=
  ⟨fun _ => (outputView.outputsFor_perm _ _).mem_iff, outputView.outputsFor_pairwise_value _ _⟩

/-! ## The lists of a search -/

/-- The parameters of a search for P2PKH outputs alone, with the floor 5,000 and the cap 2 of that
class, no value pool with queries, and the policy `preferUnlocked`. -/
def outputParams : SearchParams :=
  { floor := 0, cap := fun _ => 0, queried := fun _ => false, policy := .preferUnlocked
    sourceClasses := fun t => decide (t = p2pkh)
    outputFloor := fun _ => 5_000
    outputCap := fun _ => 2 }

/-- The lists hold the two most valuable outputs. The total and the number are over every
eligible output of both lock classes, also those that are not in a list: 12,000 and three times
9,000, without the output of 4,000. -/
example :
    let lists := outputView.searchLists outputParams
    (lists.outputs unlockedAlone p2pkh).map SpendableOutput.outpoint = [3, 4] ∧
      (lists.outputs unlockedFirst p2pkh).map SpendableOutput.outpoint = [6, 3] ∧
      lists.outputTotal? p2pkh = some 39_000 ∧ lists.outputCount p2pkh = 4 := by
  decide

/-- Lists with another entry for P2PKH coinbase outputs agree with the view too: that class is no
source class of `outputParams`, so the wallet makes no query for it. -/
example :
    { outputView.searchLists outputParams with
      outputs := fun L t =>
        if t = p2pkh then (outputView.searchLists outputParams).outputs L t else [] }.AgreesWith
      outputView outputParams where
  notes := (outputView.searchLists_agreesWith outputParams).notes
  outputs := fun _ _ _ ht => ite_eq_left (of_decide_eq_true ht)
  totals := (outputView.searchLists_agreesWith outputParams).totals
  counts := (outputView.searchLists_agreesWith outputParams).counts

/-- Agreement for both lock classes alone. These lists have no output in the list for the unlocked
class alone, which is not the list of the view. They agree with the view for the lock classes
`unlockedFirst`, and not for the lock classes of every attempt of the policy. No wallet has such
lists after the call of a search: the example shows only the difference of the two propositions. -/
example :
    let lists := { outputView.searchLists outputParams with
      outputs := fun L t =>
        if L = unlockedFirst then (outputView.searchLists outputParams).outputs L t else [] }
    lists.AgreesFor outputView outputParams [unlockedFirst] ∧
      ¬ lists.AgreesWith outputView outputParams := by
  have hview := outputView.searchLists_agreesFor outputParams [unlockedFirst]
  refine ⟨{ hview with outputs := fun _ hL _ _ => ite_eq_left (List.mem_singleton.mp hL) },
    fun h => ?_⟩
  exact absurd (h.outputs unlockedAlone (by decide) p2pkh (by decide)) (by decide)

/-! ## The sort -/

/-- The comparison by value alone, the greatest first. -/
def byValue (o p : SpendableOutput) : Bool := decide (p.value ≤ o.value)

/-- In the sorted list, no output is worth less than an output after it, by
`InsertionSort.pairwise_sort`. -/
example (l : List SpendableOutput) :
    (InsertionSort.sort byValue l).Pairwise fun o p => byValue o p = true :=
  InsertionSort.pairwise_sort (before := byValue)
    (fun o p => (Nat.le_total p.value o.value).imp decide_eq_true decide_eq_true)
    (fun _ _ _ h h' => decide_eq_true
      (Nat.le_trans (of_decide_eq_true h') (of_decide_eq_true h))) l

/-- Of two outputs of equal value, the one earlier in the list stays earlier, by
`InsertionSort.pair_sublist_sort`. -/
example (l : List SpendableOutput) (o p : SpendableOutput) (h : o.value = p.value)
    (hl : [o, p].Sublist l) : [o, p].Sublist (InsertionSort.sort byValue l) :=
  InsertionSort.pair_sublist_sort (before := byValue)
    (decide_eq_true (Nat.le_of_eq h.symm)) hl

/-- The sorted list has the outputs of the list, by `InsertionSort.sort_perm`. With one more
output, it has that output too, by `InsertionSort.insertSorted_perm`. -/
example (l : List SpendableOutput) (o : SpendableOutput) :
    (InsertionSort.sort byValue l).length = l.length ∧
      o ∈ InsertionSort.insertSorted byValue o l :=
  ⟨(InsertionSort.sort_perm byValue l).length_eq,
    (InsertionSort.insertSorted_perm byValue o l).mem_iff.mpr List.mem_cons_self⟩

end InputSelection.Examples.OutputViewCases
