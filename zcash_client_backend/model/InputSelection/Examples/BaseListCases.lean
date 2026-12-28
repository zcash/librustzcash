import InputSelection.BaseList
import InputSelection.Examples.NoChangeFixtures

/-!
# Examples for the list with given change modes with one change output

The change mode of a successor; the list `baseListOf` with a change mode without a change output and
without one, for one shielded and one transparent change output, for two shielded change outputs,
and for no change mode with a change output; its elements; the value pool of its shielded change;
and its transparent change output. The module also has lists with and without a change mode with a
change output.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.BaseListCases

open InputSelection
open InputSelection.Examples.Fixtures (ironwoodOne saplingOne)
open InputSelection.Examples.TransparentFixtures (p2pkhChange p2pkhMode)
open InputSelection.Examples.NoChangeFixtures (noChangeThenP2pkh noChangeThenIronwood noChangeLast)

/-- The change mode of the successor with the P2PKH change output is not a split and has a change
output, and its change goes to no value pool, by the theorems about `Successor.toMode`. -/
example :
    ¬ (Successor.transparent p2pkhChange).toMode.IsSplit ∧
      (Successor.transparent p2pkhChange).toMode.HasChangeOutput ∧
      ∀ x, changePool (Successor.transparent p2pkhChange).toMode.destination ≠ some x :=
  ⟨Successor.not_isSplit_toMode _, Successor.hasChangeOutput_toMode _,
    fun x h => nomatch (Successor.changePool_destination_toMode_iff _ x).mp h⟩

/-- With a change mode without a change output first: its successor is the first change mode with a
change output, and it has none when there is no such change mode. -/
example :
    baseListOf true [.shielded .ironwood, .shielded .sapling] =
        [noChangeThenIronwood, ironwoodOne, saplingOne] ∧
      baseListOf true [.transparent p2pkhChange] = [noChangeThenP2pkh, p2pkhMode] ∧
      baseListOf true [] = [noChangeLast] := by
  decide

/-- The change modes with one change output alone. -/
example :
    baseListOf false [.shielded .ironwood, .shielded .sapling] = [ironwoodOne, saplingOne] ∧
      baseListOf false [] = [] := by
  decide

/-- The two values of `baseListOf` for a list `outputs`, by `baseListOf_true` and
`baseListOf_false`. -/
example (outputs : List Successor) :
    baseListOf true outputs = .noChangeOutput outputs.head? :: baseListOf false outputs := by
  rw [baseListOf_true, baseListOf_false]

/-- The list with two shielded change outputs after a change mode without a change output is a list
without splits, with its successors, by `baseList_baseListOf`. -/
example : BaseList (baseListOf true [.shielded .ironwood, .shielded .sapling]) :=
  baseList_baseListOf _ _

/-- In a list of two change modes with a change output, the successors follow, by
`successorsFollow_map_toMode`. -/
example : SuccessorsFollow [ironwoodOne, p2pkhMode] :=
  successorsFollow_map_toMode [.shielded .ironwood, .transparent p2pkhChange]

/-- Every element of the list with one change output in Ironwood after a change mode without a
change output is one of these two change modes, by `mem_baseListOf_iff`. -/
example (m : ChangeMode) (hm : m ∈ baseListOf true [.shielded .ironwood]) :
    m = noChangeThenIronwood ∨ m = ironwoodOne := by
  rcases mem_baseListOf_iff.mp hm with ⟨_, h⟩ | ⟨s, hs, h⟩
  · exact Or.inl h
  · rw [List.mem_singleton.mp hs] at h
    exact Or.inr h.symm

/-- The shielded change of an element of the list with one change output in Ironwood goes to
Ironwood, by `shielded_mem_of_mem_baseListOf`. -/
example (m : ChangeMode) (x : Pool) (hm : m ∈ baseListOf true [.shielded .ironwood])
    (hx : changePool m.destination = some x) : x = .ironwood :=
  Successor.shielded.inj (List.mem_singleton.mp (shielded_mem_of_mem_baseListOf hm hx))

/-- The only transparent change output of the list with the P2PKH change output after a change mode
without a change output is that output, by `transparent_mem_of_mem_baseListOf` and
`Successor.toMode_eq_transparent_iff`. -/
example (o : TransparentChange)
    (hm : .transparent o ∈ baseListOf true [.transparent p2pkhChange]) :
    (Successor.transparent p2pkhChange).toMode = .transparent o :=
  (Successor.toMode_eq_transparent_iff _ o).mpr
    (List.mem_singleton.mp (transparent_mem_of_mem_baseListOf hm)).symm

/-- Whether a list has a change mode with a change output. The list `[noChangeLast]` has none. In
the list `[ironwoodOne, noChangeLast]`, the change mode without a change output comes last and has
no successor, and the list has a change mode with a change output. -/
example :
    ListsChangeOutput [noChangeThenIronwood, ironwoodOne] ∧ ¬ ListsChangeOutput [noChangeLast] ∧
      BaseList [ironwoodOne, noChangeLast] ∧ ListsChangeOutput [ironwoodOne, noChangeLast] := by
  decide

/-- A list without splits that is not empty has a change mode with a change output, or it is the
change mode without a change output alone, by
`SuccessorsFollow.eq_noChangeOutput_of_not_listsChangeOutput`. The list `baseListOf true outputs`
has one exactly when `outputs` is not empty, by `listsChangeOutput_baseListOf_iff`. -/
example (l : List ChangeMode) (h : BaseList l) (hne : l ≠ []) (outputs : List Successor) :
    (ListsChangeOutput l ∨ l = [noChangeLast]) ∧
      (ListsChangeOutput (baseListOf true outputs) ↔ outputs ≠ []) :=
  ⟨Decidable.or_iff_not_imp_left.mpr
      (h.successorsFollow.eq_noChangeOutput_of_not_listsChangeOutput hne),
    listsChangeOutput_baseListOf_iff true outputs⟩

end InputSelection.Examples.BaseListCases
