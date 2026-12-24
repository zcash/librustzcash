import InputSelection.Mode

/-!
# Lists of change modes without splits

This module defines the facts about a list of change modes that a change strategy lists when it is
asked for one change output (`BaseList`): no change mode of the list is a split, and each change
mode without a change output has as its successor the change mode directly after it in the list, or
no successor at the end of the list (`SuccessorsFollow`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The successors of a list of change modes. The argument is the list. The proposition is that, for
each change mode of the list without a change output, its successor (`ChangeMode.successor?`) is the
change mode directly after it in the list, and that it has no successor when it is the last of the
list. -/
def SuccessorsFollow : List ChangeMode → Prop
  | [] => True
  | m :: rest =>
    (m.HasChangeOutput ∨ m.successor?.map Successor.toMode = rest.head?) ∧ SuccessorsFollow rest

/-- `SuccessorsFollow` is decidable. -/
instance instDecidableSuccessorsFollow : (l : List ChangeMode) → Decidable (SuccessorsFollow l)
  | [] => instDecidableTrue
  | m :: rest =>
    haveI := instDecidableSuccessorsFollow rest
    inferInstanceAs (Decidable
      ((m.HasChangeOutput ∨ m.successor?.map Successor.toMode = rest.head?) ∧
        SuccessorsFollow rest))

/-- A list of change modes without splits, with the successors of the list. The argument `l` is the
list. The structure holds two facts: no change mode of `l` is a split, and `SuccessorsFollow l`
holds. -/
structure BaseList (l : List ChangeMode) : Prop where
  /-- No change mode of the list is a split. -/
  noSplit : ∀ m ∈ l, ¬ m.IsSplit
  /-- The successor of a change mode without a change output is the change mode directly after it,
  and the last change mode of the list has none. -/
  successorsFollow : SuccessorsFollow l

/-- The successor of a change mode of a list is directly after it. Let `SuccessorsFollow l` hold,
let `l` be `pre ++ m :: post`, and let `m` have the successor `s`. Then `post` starts with
`s.toMode`. -/
theorem SuccessorsFollow.head?_eq {l pre post : List ChangeMode} {m : ChangeMode} {s : Successor}
    (h : SuccessorsFollow l) (hl : l = pre ++ m :: post) (hs : m.successor? = some s) :
    post.head? = some s.toMode := by
  subst hl
  induction pre with
  | nil =>
    rcases h.1 with hchange | heq
    · exact absurd hchange (ChangeMode.not_hasChangeOutput_of_successor? hs)
    · rw [hs] at heq
      exact heq.symm
  | cons _ _ ih => exact ih h.2

/-- `BaseList` is decidable. -/
instance (l : List ChangeMode) : Decidable (BaseList l) :=
  decidable_of_iff ((∀ m ∈ l, ¬ m.IsSplit) ∧ SuccessorsFollow l)
    ⟨fun ⟨h, h'⟩ => ⟨h, h'⟩, fun h => ⟨h.noSplit, h.successorsFollow⟩⟩

end InputSelection
