/-!
# The first element of a list with the least or the greatest value of a function

This module holds the first element of a list with the least value of a function (`List.minOn?` of
core Lean) as a decomposition of the list, for values in any linear preorder. In core Lean, the
result is proved to be an element of least value, and the first-element property is proved only
through the index `List.minIdxOn`. Core Lean has no such decomposition. The first element with the
greatest value (`List.maxOn?`) has the same decomposition.
-/

namespace InputSelection.ListMinOn

/-- The first element of a list with the least value of `f`. The values of `f` are elements of a
type with a linear preorder, for example the natural numbers. `l.minOn? f` returns `x` exactly when
`l` is `pre ++ x :: post`, the value of `f` at `x` is at most its value at every element of `l`, and
the value of `f` at `x` is less than its value at every element of `pre`. -/
theorem minOn?_eq_some_iff {α β : Type} [LE β] [DecidableLE β] [LT β] [Std.IsLinearPreorder β]
    [Std.LawfulOrderLT β] {f : α → β} {l : List α} {x : α} :
    l.minOn? f = some x ↔
      ∃ pre post, l = pre ++ x :: post ∧ (∀ y ∈ l, f x ≤ f y) ∧ ∀ y ∈ pre, f x < f y := by
  constructor
  · intro h
    have hne : l ≠ [] := List.isSome_minOn?_iff.mp (Option.isSome_of_eq_some h)
    have hx : l.minOn f hne = x := List.minOn_eq_of_minOn?_eq_some h
    have hlt := List.minIdxOn_lt_length (f := f) hne
    refine ⟨l.take (l.minIdxOn f hne), l.drop (l.minIdxOn f hne + 1), ?_, ?_, ?_⟩
    · rw [← hx, ← List.getElem_minIdxOn hne, List.getElem_cons_drop hlt, List.take_append_drop]
    · intro y hy
      rw [← hx]
      exact List.apply_minOn_le_of_mem hy
    · intro y hy
      obtain ⟨j, hj, hjy⟩ := List.mem_take_iff_getElem.mp hy
      rw [← hx, ← hjy]
      exact List.apply_minOn_lt_apply_getElem_of_lt_minIdxOn hne (Nat.lt_of_lt_of_le hj
        (Nat.min_le_left _ _))
  · intro ⟨pre, post, hl, hle, hlt⟩
    subst hl
    induction pre with
    | nil =>
      rw [List.nil_append, List.minOn?_cons]
      cases hp : post.minOn? f with
      | none => rfl
      | some y =>
        have hy : y ∈ post := List.minOn?_mem hp
        rw [Option.elim_some, minOn_eq_left (hle y (List.mem_cons_of_mem x hy))]
    | cons z pre ih =>
      rw [List.cons_append, List.minOn?_cons,
        ih (fun y hy => hlt y (List.mem_cons_of_mem z hy))
          (fun y hy => hle y (List.mem_cons_of_mem z hy)),
        Option.elim_some, minOn_eq_right_of_lt (hlt z List.mem_cons_self)]

/-- The first element of a list with the greatest value of `f`. `l.maxOn? f` returns `x` exactly
when `l` is `pre ++ x :: post`, the value of `f` at `x` is at least its value at every element of
`l`, and the value of `f` at every element of `pre` is less than its value at `x`. -/
theorem maxOn?_eq_some_iff {α β : Type} [LE β] [DecidableLE β] [LT β] [Std.IsLinearPreorder β]
    [Std.LawfulOrderLT β] {f : α → β} {l : List α} {x : α} :
    l.maxOn? f = some x ↔
      ∃ pre post, l = pre ++ x :: post ∧ (∀ y ∈ l, f y ≤ f x) ∧ ∀ y ∈ pre, f y < f x := by
  open scoped Std.OppositeOrderInstances in
  have h := @minOn?_eq_some_iff α β (LE.opposite inferInstance) inferInstance
    (LT.opposite inferInstance) inferInstance inferInstance f l x
  rw [List.maxOn?_eq_minOn?]
  simpa only [LE.le_opposite_iff, LT.lt_opposite_iff] using h

end InputSelection.ListMinOn
