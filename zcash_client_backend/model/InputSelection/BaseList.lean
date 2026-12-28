import InputSelection.Mode

/-!
# Lists of change modes without splits

This module defines the facts about a list of change modes that a change strategy lists when it is
asked for one change output (`BaseList`): no change mode of the list is a split, and each change
mode without a change output has as its successor the change mode directly after it in the list, or
no successor at the end of the list (`SuccessorsFollow`). It also defines whether a list has a
change mode with a change output (`ListsChangeOutput`). When such a list is not empty and has none,
it is one change mode without a change output and without a successor
(`SuccessorsFollow.eq_noChangeOutput_of_not_listsChangeOutput`). The module also defines the list
with given change modes with one change output, after a change mode without a change output or alone
(`baseListOf`), and holds these theorems about it: its two values (`baseListOf_true`,
`baseListOf_false`), its elements (`mem_baseListOf_iff`), that it satisfies `BaseList`
(`baseList_baseListOf`), when it has a change mode with a change output
(`listsChangeOutput_baseListOf_iff`), and the value pools of its shielded change and its transparent
change outputs (`shielded_mem_of_mem_baseListOf`, `transparent_mem_of_mem_baseListOf`).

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

/-! ## A change output in the list -/

/-- A list of change modes has a change mode with a change output. The argument `l` is the list. The
proposition is that `m.HasChangeOutput` holds for some change mode `m` of `l`. -/
def ListsChangeOutput (l : List ChangeMode) : Prop :=
  ∃ m ∈ l, m.HasChangeOutput

/-- `ListsChangeOutput` is decidable. -/
instance (l : List ChangeMode) : Decidable (ListsChangeOutput l) :=
  inferInstanceAs (Decidable (∃ m ∈ l, m.HasChangeOutput))

/-- A list without a change output. Let `SuccessorsFollow l` hold, and let `l` have a change mode
and no change mode with a change output. Then `l` is `[.noChangeOutput none]`: one change mode
without a change output and without a successor. -/
theorem SuccessorsFollow.eq_noChangeOutput_of_not_listsChangeOutput {l : List ChangeMode}
    (h : SuccessorsFollow l) (hne : l ≠ []) (hno : ¬ ListsChangeOutput l) :
    l = [.noChangeOutput none] := by
  cases l with
  | nil => exact absurd rfl hne
  | cons m rest =>
    have hm : ¬ m.HasChangeOutput := fun hm => hno ⟨m, List.mem_cons_self, hm⟩
    obtain ⟨successor?, rfl⟩ := ChangeMode.exists_eq_of_not_hasChangeOutput hm
    have hhead := h.1.resolve_left hm
    cases successor? with
    | none =>
      cases rest with
      | nil => rfl
      | cons _ _ => nomatch hhead
    | some s =>
      cases rest with
      | nil => nomatch hhead
      | cons m' _ =>
        refine absurd ⟨m', List.mem_cons_of_mem _ List.mem_cons_self, ?_⟩ hno
        rw [← Option.some.inj hhead]
        exact s.hasChangeOutput_toMode

/-! ## The list with given change modes with one change output -/

/-- The list with given change modes with one change output. The argument `outputs` holds these
change modes, in order, and `startsWithoutChange` is `true` when a change mode without a change
output comes before them. If `startsWithoutChange` is `true`, the first change mode of the result
has no change output, and its successor is the first element of `outputs`, or `none` when `outputs`
is empty. The change modes `s.toMode` of the elements `s` of `outputs` follow. If
`startsWithoutChange` is `false`, the result has these change modes alone. -/
def baseListOf (startsWithoutChange : Bool) (outputs : List Successor) : List ChangeMode :=
  (if startsWithoutChange then [.noChangeOutput outputs.head?] else []) ++
    outputs.map Successor.toMode

/-- `baseListOf true outputs` is a change mode without a change output, with the successor
`outputs.head?`, followed by the change modes of the elements of `outputs`. -/
theorem baseListOf_true (outputs : List Successor) :
    baseListOf true outputs = .noChangeOutput outputs.head? :: outputs.map Successor.toMode :=
  rfl

/-- `baseListOf false outputs` is the list of the change modes of the elements of `outputs`. -/
theorem baseListOf_false (outputs : List Successor) :
    baseListOf false outputs = outputs.map Successor.toMode :=
  rfl

/-- The elements of `baseListOf startsWithoutChange outputs`. The change mode `m` is an element
exactly when one of two cases holds: `startsWithoutChange = true`, and `m` has no change output and
has the successor `outputs.head?`; or `m = s.toMode` for an element `s` of `outputs`. -/
theorem mem_baseListOf_iff {startsWithoutChange : Bool} {outputs : List Successor}
    {m : ChangeMode} :
    m ∈ baseListOf startsWithoutChange outputs ↔
      (startsWithoutChange = true ∧ m = .noChangeOutput outputs.head?) ∨
        ∃ s ∈ outputs, s.toMode = m := by
  cases startsWithoutChange with
  | true =>
    rw [baseListOf_true, List.mem_cons, List.mem_map]
    exact or_congr ⟨fun h => ⟨rfl, h⟩, fun h => h.2⟩ Iff.rfl
  | false =>
    rw [baseListOf_false, List.mem_map]
    exact ⟨Or.inr, fun h => h.resolve_left fun h' => Bool.false_ne_true h'.1⟩

/-- In a list of change modes that each have a change output, the successors follow:
`SuccessorsFollow (outputs.map Successor.toMode)` holds for every list `outputs`. -/
theorem successorsFollow_map_toMode (outputs : List Successor) :
    SuccessorsFollow (outputs.map Successor.toMode) := by
  induction outputs with
  | nil => exact trivial
  | cons s _ ih => exact ⟨Or.inl s.hasChangeOutput_toMode, ih⟩

/-- `baseListOf startsWithoutChange outputs` is a list without splits, with its successors:
`BaseList` holds for it, for every `startsWithoutChange` and every list `outputs`. -/
theorem baseList_baseListOf (startsWithoutChange : Bool) (outputs : List Successor) :
    BaseList (baseListOf startsWithoutChange outputs) where
  noSplit := fun m hm => by
    rcases mem_baseListOf_iff.mp hm with ⟨_, rfl⟩ | ⟨s, _, rfl⟩
    · exact id
    · exact s.not_isSplit_toMode
  successorsFollow := by
    cases startsWithoutChange with
    | false => exact successorsFollow_map_toMode outputs
    | true => exact ⟨Or.inr List.head?_map.symm, successorsFollow_map_toMode outputs⟩

/-- The value pool of the shielded change of an element of `baseListOf startsWithoutChange outputs`.
If the change of the element `m` goes to the value pool `x`, then one shielded change output in `x`
is an element of `outputs`. -/
theorem shielded_mem_of_mem_baseListOf {startsWithoutChange : Bool} {outputs : List Successor}
    {m : ChangeMode} {x : Pool} (hm : m ∈ baseListOf startsWithoutChange outputs)
    (hx : changePool m.destination = some x) : .shielded x ∈ outputs := by
  rcases mem_baseListOf_iff.mp hm with ⟨_, rfl⟩ | ⟨s, hs, rfl⟩
  · nomatch hx
  · rw [← (s.changePool_destination_toMode_iff x).mp hx]
    exact hs

/-- The transparent change output of an element of `baseListOf startsWithoutChange outputs`. If the
change mode with the transparent change output `o` is an element, then `o` is an element of
`outputs`. -/
theorem transparent_mem_of_mem_baseListOf {startsWithoutChange : Bool} {outputs : List Successor}
    {o : TransparentChange} (hm : .transparent o ∈ baseListOf startsWithoutChange outputs) :
    .transparent o ∈ outputs := by
  rcases mem_baseListOf_iff.mp hm with ⟨_, h⟩ | ⟨s, hs, h⟩
  · nomatch h
  · rw [← (s.toMode_eq_transparent_iff o).mp h]
    exact hs

/-- The list `baseListOf startsWithoutChange outputs` has a change mode with a change output exactly
when `outputs` is not empty. -/
theorem listsChangeOutput_baseListOf_iff (startsWithoutChange : Bool) (outputs : List Successor) :
    ListsChangeOutput (baseListOf startsWithoutChange outputs) ↔ outputs ≠ [] := by
  constructor
  · intro ⟨m, hm, hchange⟩ hnil
    rcases mem_baseListOf_iff.mp hm with ⟨_, rfl⟩ | ⟨s, hs, _⟩
    · exact hchange
    · rw [hnil] at hs
      nomatch hs
  · intro hne
    obtain ⟨s, hs⟩ := List.exists_mem_of_ne_nil _ hne
    exact ⟨s.toMode, mem_baseListOf_iff.mpr (.inr ⟨s, hs, rfl⟩), s.hasChangeOutput_toMode⟩

end InputSelection
