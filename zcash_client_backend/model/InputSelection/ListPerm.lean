/-!
# A list without duplicates and the elements of a larger list

This module holds two facts about a list `s` without duplicates whose elements are elements of a
list `l` without duplicates. First, `s` followed by the elements of `l` that are not elements of
`s`, in the order of `l`, is a permutation of `l` (`ListPerm.append_filter_not_mem_perm`). Second,
when `s` has the length of `l`, `s` is a permutation of `l`
(`ListPerm.perm_of_subset_of_length_eq`). Core Lean has `List.filter_append_perm`, which splits one
list by a predicate, and neither of these facts.
-/

namespace InputSelection.ListPerm

/-- A list followed by the rest of a larger list. Let the lists `s` and `l` have no duplicates, and
let every element of `s` be an element of `l`. Then `s` followed by the elements of `l` that are not
elements of `s`, in the order of `l`, is a permutation of `l`. -/
theorem append_filter_not_mem_perm {α : Type} [DecidableEq α] {s l : List α} (hs : s.Nodup)
    (hl : l.Nodup) (hsub : ∀ a ∈ s, a ∈ l) :
    (s ++ l.filter fun a => decide (a ∉ s)).Perm l := by
  have hnodup : (s ++ l.filter fun a => decide (a ∉ s)).Nodup := by
    rw [List.nodup_append]
    refine ⟨hs, List.Pairwise.filter _ hl, fun a ha b hb hab => ?_⟩
    rw [List.mem_filter, decide_eq_true_iff] at hb
    rw [hab] at ha
    exact hb.2 ha
  refine (List.perm_ext_iff_of_nodup hnodup hl).mpr fun a => ?_
  rw [List.mem_append, List.mem_filter, decide_eq_true_iff]
  constructor
  · intro h
    rcases h with h | ⟨h, _⟩
    · exact hsub a h
    · exact h
  · intro h
    by_cases has : a ∈ s
    · exact Or.inl has
    · exact Or.inr ⟨h, has⟩

/-- A list with the length of a larger list. Let the lists `s` and `l` have no duplicates, let every
element of `s` be an element of `l`, and let `s` have the length of `l`. Then `s` is a permutation
of `l`. -/
theorem perm_of_subset_of_length_eq {α : Type} [DecidableEq α] {s l : List α} (hs : s.Nodup)
    (hl : l.Nodup) (hsub : ∀ a ∈ s, a ∈ l) (hlen : s.length = l.length) : s.Perm l := by
  have hperm := append_filter_not_mem_perm hs hl hsub
  have hlen' := hperm.length_eq
  rw [List.length_append, hlen] at hlen'
  have hnil : (l.filter fun a => decide (a ∉ s)) = [] :=
    List.eq_nil_of_length_eq_zero (by omega)
  rw [hnil, List.append_nil] at hperm
  exact hperm

end InputSelection.ListPerm
