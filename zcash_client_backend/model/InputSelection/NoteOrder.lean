import InputSelection.MostValuable

/-!
# The orders of a note list

This module defines the orders of a note list (`NoteOrder`), the comparison of each order
(`NoteOrder.before`, with `Note.leastValuableBefore`), and a list of notes in an order
(`NoteOrder.Ordered`).

The module holds these theorems:

* the comparison of every order is transitive and total, and two notes that each can come before
  the other have the same position (`NoteOrder.before_trans`, `NoteOrder.before_total`,
  `NoteOrder.position_eq_of_before_of_before`);
* two lists of notes with distinct positions that are permutations of each other and are both in
  one order are equal (`NoteOrder.eq_of_perm_of_ordered`);
* a list in the order `mostValuableFirst` is ordered most valuable first
  (`NoteOrder.Ordered.mostValuableFirst`);
* a list sorted by `List.mergeSort` in an order is the only list in that order with its notes
  (`NoteOrder.ordered_mergeSort`, `NoteOrder.mergeSort_eq_of_perm_of_ordered`), and the merge of
  two sorted lists whose notes have distinct positions is their concatenation sorted
  (`NoteOrder.merge_mergeSort`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Orders -/

/-- The orders of a note list. Under `oldestFirst`, the notes are in increasing order of
position. Under `mostValuableFirst`, the notes are in decreasing order of value, and notes of
equal value are in increasing order of position. Under `leastValuableFirst`, the notes are in
increasing order of value, and notes of equal value are in increasing order of position. -/
inductive NoteOrder where
  /-- Increasing order of position. -/
  | oldestFirst
  /-- Decreasing order of value, and increasing order of position among notes of equal
  value. -/
  | mostValuableFirst
  /-- Increasing order of value, and increasing order of position among notes of equal
  value. -/
  | leastValuableFirst
  deriving DecidableEq, Repr

namespace Note

/-- The comparison of the order least valuable first. The arguments `a` and `b` are notes of
one value pool. The result is `true` when `a` is worth less than `b`, or when the two notes
have the same value and the position of `a` is at most the position of `b`. -/
def leastValuableBefore (a b : Note) : Bool :=
  decide (a.value < b.value) || (decide (a.value = b.value) && decide (a.position ≤ b.position))

end Note

namespace NoteOrder

/-- The comparison of an order. The argument `o` is the order, and `a` and `b` are notes of one
value pool. The result is `true` when `a` can come before `b` in a list in the order `o`. For
`oldestFirst`, the result is `true` when the position of `a` is at most the position of `b`.
For `mostValuableFirst`, the result is `Note.mostValuableBefore a b`: `true` when `a` is worth more
than `b`, or the two notes have the same value and the position of `a` is at most the position
of `b`. For `leastValuableFirst`, the result is `Note.leastValuableBefore a b`: `true` when `a`
is worth less than `b`, or the two notes have the same value and the position of `a` is at most
the position of `b`. -/
def before : NoteOrder → Note → Note → Bool
  | oldestFirst => fun a b => decide (a.position ≤ b.position)
  | mostValuableFirst => Note.mostValuableBefore
  | leastValuableFirst => Note.leastValuableBefore

/-- A list of notes in an order. The argument `o` is the order, and `notes` is the list. The
proposition is that `o.before a b` is `true` whenever the note `a` comes before the note `b`
in the list. -/
def Ordered (o : NoteOrder) (notes : List Note) : Prop :=
  notes.Pairwise fun a b => o.before a b = true

/-- `Ordered` is decidable. -/
instance (o : NoteOrder) (notes : List Note) : Decidable (o.Ordered notes) :=
  inferInstanceAs (Decidable (notes.Pairwise fun a b => o.before a b = true))

/-- The comparison of every order is transitive. -/
theorem before_trans {o : NoteOrder} {a b c : Note} (hab : o.before a b = true)
    (hbc : o.before b c = true) : o.before a c = true := by
  cases o <;>
    simp only [before, Note.mostValuableBefore, Note.leastValuableBefore, Bool.or_eq_true,
      Bool.and_eq_true, decide_eq_true_eq] at hab hbc ⊢ <;>
    omega

/-- The comparison of every order is total: for every two notes `a` and `b`, `o.before a b` or
`o.before b a` is `true`. -/
theorem before_total (o : NoteOrder) (a b : Note) : (o.before a b || o.before b a) = true := by
  cases o <;>
    simp only [before, Note.mostValuableBefore, Note.leastValuableBefore, Bool.or_eq_true,
      Bool.and_eq_true, decide_eq_true_eq] <;>
    omega

/-- Two notes that each can come before the other in an order have the same position: if
`o.before a b` and `o.before b a` are `true`, then `a.position = b.position`. -/
theorem position_eq_of_before_of_before {o : NoteOrder} {a b : Note}
    (hab : o.before a b = true) (hba : o.before b a = true) : a.position = b.position := by
  cases o <;>
    simp only [before, Note.mostValuableBefore, Note.leastValuableBefore, Bool.or_eq_true,
      Bool.and_eq_true, decide_eq_true_eq] at hab hba <;>
    omega

/-- Uniqueness of a list in an order. Let `l` be a list of notes with distinct positions, let
`l'` be a permutation of `l`, and let both lists be in the order `o`. Then `l = l'`. -/
theorem eq_of_perm_of_ordered {o : NoteOrder} {l l' : List Note}
    (hdistinct : Note.DistinctPositions l) (hperm : l.Perm l') (hl : o.Ordered l)
    (hl' : o.Ordered l') : l = l' :=
  List.Perm.eq_of_pairwise (le := fun a b => o.before a b = true)
    (fun _ _ ha hb hab hba =>
      hdistinct.eq_of_position_eq ha (hperm.mem_iff.mpr hb)
        (position_eq_of_before_of_before hab hba))
    hl hl' hperm

/-- A list in the order `mostValuableFirst` is ordered most valuable first. -/
theorem Ordered.mostValuableFirst {notes : List Note}
    (h : NoteOrder.mostValuableFirst.Ordered notes) :
    MostValuableFirst notes :=
  List.Pairwise.imp Note.value_le_of_mostValuableBefore h

/-- A list sorted by `List.mergeSort` in an order is in that order. -/
theorem ordered_mergeSort (o : NoteOrder) (l : List Note) : o.Ordered (l.mergeSort o.before) :=
  List.pairwise_mergeSort (le := o.before) (fun _ _ _ => before_trans) o.before_total l

/-- The sorted list of notes with distinct positions. Let the list `l` have distinct positions,
let `l'` be a permutation of `l`, and let `l'` be in the order `o`. Then `l` sorted by
`o.before` with `List.mergeSort` is `l'`. -/
theorem mergeSort_eq_of_perm_of_ordered {o : NoteOrder} {l l' : List Note}
    (hdistinct : Note.DistinctPositions l) (hperm : l'.Perm l) (hord : o.Ordered l') :
    l.mergeSort o.before = l' :=
  eq_of_perm_of_ordered
    (Note.DistinctPositions.perm (List.mergeSort_perm l o.before).symm hdistinct)
    ((List.mergeSort_perm l o.before).trans hperm.symm) (ordered_mergeSort o l) hord

/-- The merge of two sorted lists. Let `l ++ l'` have distinct positions. Then the merge by
`o.before` of `l` sorted by `o.before` and `l'` sorted by `o.before` is `l ++ l'` sorted by
`o.before`. -/
theorem merge_mergeSort {l l' : List Note} (hdistinct : Note.DistinctPositions (l ++ l'))
    (o : NoteOrder) :
    (l.mergeSort o.before).merge (l'.mergeSort o.before) o.before = (l ++ l').mergeSort o.before :=
  (mergeSort_eq_of_perm_of_ordered hdistinct
    ((List.merge_perm_append o.before).trans
      ((List.mergeSort_perm l o.before).append (List.mergeSort_perm l' o.before)))
    (List.pairwise_merge (le := o.before) (fun _ _ _ => before_trans) o.before_total _ _
      (ordered_mergeSort o l) (ordered_mergeSort o l'))).symm

end NoteOrder

end InputSelection
