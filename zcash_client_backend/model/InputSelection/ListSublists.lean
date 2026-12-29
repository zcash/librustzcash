/-!
# The sublists of a list

This module defines the list of all sublists of a list (`ListSublists.sublists`): each list with
some elements of the list in the order of the list. It holds two theorems: a list is in the result
exactly when it is a sublist (`ListSublists.mem_sublists_iff`), and the number of the sublists is
two to the power of the length of the list (`ListSublists.length_sublists`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace ListSublists

/-- All sublists of a list. The argument is the list. The result holds each choice of elements of
the list, in the order of the list. The empty list comes first. A list with `n` elements has
`2 ^ n` choices. -/
def sublists {α : Type} : List α → List (List α)
  | [] => [[]]
  | a :: rest => sublists rest ++ (sublists rest).map (List.cons a)

/-- A list is in `sublists l` exactly when it is a sublist of `l`. -/
theorem mem_sublists_iff {α : Type} : ∀ {l s : List α}, s ∈ sublists l ↔ s.Sublist l
  | [], s => by
    rw [sublists, List.mem_singleton]
    exact ⟨fun h => h ▸ List.Sublist.slnil, fun h => List.sublist_nil.mp h⟩
  | a :: rest, s => by
    rw [sublists, List.mem_append, List.mem_map]
    constructor
    · intro h
      rcases h with h | ⟨s', h, rfl⟩
      · exact (mem_sublists_iff.mp h).cons a
      · exact (mem_sublists_iff.mp h).cons_cons a
    · intro h
      cases h with
      | cons _ h => exact .inl (mem_sublists_iff.mpr h)
      | cons_cons _ h => exact .inr ⟨_, mem_sublists_iff.mpr h, rfl⟩

/-- A list has two to the power of its length sublists, counted by position. -/
theorem length_sublists {α : Type} : ∀ l : List α, (sublists l).length = 2 ^ l.length
  | [] => rfl
  | a :: rest => by
    rw [sublists, List.length_append, List.length_map, length_sublists rest, List.length_cons,
      Nat.pow_succ, Nat.mul_two]

end ListSublists

end InputSelection
