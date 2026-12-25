import InputSelection.SpendableOutput

/-!
# The order of a list of transparent outputs

This module defines the sort of a list of spendable transparent outputs by a comparison
(`SpendableOutput.sort`). A comparison `before` is a function of two outputs, and `before o p` is
`true` when `o` may come before `p`. Each of two outputs may come before the other: the sort then
keeps their order in the list.

The module holds these theorems:

* the sorted list is a permutation of the list (`SpendableOutput.sort_perm`);
* for a comparison that is total and transitive, each output of the sorted list may come before
  every output after it (`SpendableOutput.pairwise_sort`);
* two outputs of the list, of which the first may come before the second, keep their order
  (`SpendableOutput.pair_sublist_sort`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SpendableOutput

/-- A sorted list with one more output. The argument `before` is the comparison, `o` is the output,
and the list is the sorted list. The result holds `o` before the first output `p` of the list with
`before o p = true`, and at the end when there is no such output. -/
def insertSorted (before : SpendableOutput → SpendableOutput → Bool) (o : SpendableOutput) :
    List SpendableOutput → List SpendableOutput
  | [] => [o]
  | p :: rest => if before o p then o :: p :: rest else p :: insertSorted before o rest

/-- A list of outputs in the order of a comparison. The argument `before` is the comparison, and the
list holds the outputs. The result holds the same outputs. When the comparison is total and
transitive, each output of the result may come before every output after it. Two outputs that may
each come before the other keep the order of the list. The function recurses on the list, so
`decide` can evaluate it. -/
def sort (before : SpendableOutput → SpendableOutput → Bool) :
    List SpendableOutput → List SpendableOutput
  | [] => []
  | o :: rest => insertSorted before o (sort before rest)

variable {before : SpendableOutput → SpendableOutput → Bool}

/-- The list `insertSorted before o l` is a permutation of `o :: l`. -/
theorem insertSorted_perm (before : SpendableOutput → SpendableOutput → Bool)
    (o : SpendableOutput) : ∀ l, (insertSorted before o l).Perm (o :: l)
  | [] => List.Perm.refl _
  | p :: rest => by
    unfold insertSorted
    split
    · exact List.Perm.refl _
    · exact ((insertSorted_perm before o rest).cons p).trans (List.Perm.swap o p rest)

/-- The sorted list is a permutation of the list. -/
theorem sort_perm (before : SpendableOutput → SpendableOutput → Bool) :
    ∀ l, (sort before l).Perm l
  | [] => List.Perm.refl _
  | o :: rest => (insertSorted_perm before o _).trans ((sort_perm before rest).cons o)

/-- The order of the sorted list. Let the comparison be total: of each two outputs, one may come
before the other. Let it be transitive. Then each output of the sorted list may come before every
output after it. -/
theorem pairwise_sort (htotal : ∀ o p, before o p = true ∨ before p o = true)
    (htrans : ∀ o p q, before o p = true → before p q = true → before o q = true) :
    ∀ l, (sort before l).Pairwise fun o p => before o p = true := by
  have hinsert : ∀ o l, List.Pairwise (fun o p => before o p = true) l →
      (insertSorted before o l).Pairwise fun o p => before o p = true := by
    intro o l
    induction l with
    | nil => exact fun _ => List.pairwise_singleton _ _
    | cons p rest ih =>
      intro h
      obtain ⟨hp, hrest⟩ := List.pairwise_cons.mp h
      unfold insertSorted
      split
      next hop =>
        refine List.pairwise_cons.mpr ⟨fun q hq => ?_, h⟩
        cases List.mem_cons.mp hq with
        | inl heq => exact heq ▸ hop
        | inr hq => exact htrans o p q hop (hp q hq)
      next hop =>
        refine List.pairwise_cons.mpr ⟨fun q hq => ?_, ih hrest⟩
        cases List.mem_cons.mp ((insertSorted_perm before o rest).mem_iff.mp hq) with
        | inl heq => exact heq ▸ (htotal o p).resolve_left hop
        | inr hq => exact hp q hq
  intro l
  induction l with
  | nil => exact List.Pairwise.nil
  | cons o rest ih => exact hinsert o _ ih

/-- The sort keeps the order of two outputs of the list when the first may come before the second.
So two outputs that may each come before the other have the order of the list. -/
theorem pair_sublist_sort {o p : SpendableOutput} (hop : before o p = true) :
    ∀ {l : List SpendableOutput}, [o, p].Sublist l → [o, p].Sublist (sort before l) := by
  have hskip : ∀ (q : SpendableOutput) (l : List SpendableOutput),
      l.Sublist (insertSorted before q l) := by
    intro q l
    induction l with
    | nil => exact List.nil_sublist _
    | cons r rest ih =>
      unfold insertSorted
      split
      · exact (List.Sublist.refl _).cons q
      · exact ih.cons_cons r
  have hinsert : ∀ l, p ∈ l → [o, p].Sublist (insertSorted before o l) := by
    intro l
    induction l with
    | nil => exact fun h => absurd h List.not_mem_nil
    | cons r rest ih =>
      intro hp
      unfold insertSorted
      split
      · exact List.Sublist.cons_cons o (List.singleton_sublist.mpr hp)
      next hor =>
        refine (ih ((List.mem_cons.mp hp).resolve_left fun heq => ?_)).cons r
        exact hor (heq ▸ hop)
  intro l
  induction l with
  | nil => exact fun h => h
  | cons q rest ih =>
    intro h
    cases h with
    | cons _ h => exact (ih h).trans (hskip q _)
    | cons_cons _ h =>
      exact hinsert _ ((sort_perm before rest).mem_iff.mpr (List.singleton_sublist.mp h))

end SpendableOutput

end InputSelection
