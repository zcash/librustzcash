import InputSelection.MostValuable

/-!
# The orders of a note list, and the merge of two note lists

This module defines the orders of a note list (`NoteOrder`), the comparison of each order
(`NoteOrder.before`, with `Note.leastValuableBefore`), and a list of notes in an order
(`NoteOrder.Ordered`). It also defines the merge of two note lists in an order
(`NoteOrder.mergeLists`, with the comparison `NoteOrder.mergeBefore`): for `oldestFirst`, the first
list followed by the second; for the two orders by value, the stable merge of the two lists by
value alone, in which a note of the first list comes before a note of the second list of the same
value. The comparison `NoteOrder.listsBefore` describes the order of such a merge: by value for the
two orders by value, then the notes of the first list before those of the second, then by
position. The rank `Note.listRank` of a note is 0 for a note of the first list, and 1 otherwise.

The module holds these theorems:

* the comparison of every order is transitive and total, and two notes that each can come before
  the other have the same position (`NoteOrder.before_trans`, `NoteOrder.before_total`,
  `NoteOrder.position_eq_of_before_of_before`), and the same holds for `NoteOrder.listsBefore`
  (`NoteOrder.listsBefore_trans`, `NoteOrder.listsBefore_total`,
  `NoteOrder.position_eq_of_listsBefore_of_listsBefore`);
* two lists of notes with distinct positions that are permutations of each other and are both in
  a comparison that holds both ways only for notes at one position are equal
  (`Note.eq_of_perm_of_pairwise`), in particular for one order
  (`NoteOrder.eq_of_perm_of_ordered`);
* a list in the order `mostValuableFirst` is ordered most valuable first
  (`NoteOrder.Ordered.mostValuableFirst`);
* a list sorted by `List.mergeSort` in an order is the only list in that order with its notes
  (`NoteOrder.ordered_mergeSort`, `NoteOrder.mergeSort_eq_of_perm_of_ordered`);
* the merge of two note lists is a permutation of their concatenation, is their concatenation for
  `oldestFirst`, and its first `k` notes depend only on the first `k` notes of each list
  (`NoteOrder.mergeLists_perm`, `NoteOrder.mergeLists_oldestFirst`,
  `NoteOrder.take_mergeLists_take`);
* within one of the two lists, `NoteOrder.listsBefore` is the comparison of the order, and across
  them it is the comparison of the merge (`NoteOrder.listsBefore_eq_before`,
  `NoteOrder.listsBefore_eq_mergeBefore`); so a list in an order whose notes are all in one of the
  two lists is in `NoteOrder.listsBefore` (`NoteOrder.Ordered.pairwise_listsBefore`), and the merge
  of two lists in an order, the first of the notes of the first list and the second of the other
  notes, is in `NoteOrder.listsBefore` (`NoteOrder.pairwise_mergeLists`).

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

/-- Uniqueness of a list of notes in a comparison. Let `r` be a comparison of notes such that
`r a b = true` and `r b a = true` together give `a.position = b.position`. Let `l` have distinct
positions, and let `l'` be a permutation of `l`. Let `r a b = true` hold whenever the note `a`
comes before the note `b` in `l`, and also in `l'`. Then `l = l'`. -/
theorem eq_of_perm_of_pairwise {r : Note → Note → Bool}
    (hpos : ∀ {a b : Note}, r a b = true → r b a = true → a.position = b.position)
    {l l' : List Note} (hdistinct : DistinctPositions l) (hperm : l.Perm l')
    (hl : l.Pairwise fun a b => r a b = true) (hl' : l'.Pairwise fun a b => r a b = true) :
    l = l' :=
  List.Perm.eq_of_pairwise (le := fun a b => r a b = true)
    (fun _ _ ha hb hab hba => hdistinct.eq_of_position_eq ha (hperm.mem_iff.mpr hb) (hpos hab hba))
    hl hl' hperm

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
  Note.eq_of_perm_of_pairwise position_eq_of_before_of_before hdistinct hperm hl hl'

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

/-! ## The merge of two note lists -/

/-- The comparison of the merge of two note lists in an order. The argument `o` is the order,
`a` is a note of the first list, and `b` is a note of the second list. The result is `true` when
the merge takes `a` before `b`. For `oldestFirst`, the result is `true`. For
`mostValuableFirst`, the result is `true` when `b` is worth at most `a`. For
`leastValuableFirst`, the result is `true` when `a` is worth at most `b`. -/
def mergeBefore : NoteOrder → Note → Note → Bool
  | oldestFirst => fun _ _ => true
  | mostValuableFirst => fun a b => decide (b.value ≤ a.value)
  | leastValuableFirst => fun a b => decide (a.value ≤ b.value)

/-- The merge of two note lists in an order. The argument `o` is the order, `first` is the first
list, and `second` is the second list. The result is `first.merge second o.mergeBefore`. For
`oldestFirst`, the result is the notes of `first` followed by the notes of `second`. For the two
orders by value, the result is the stable merge of the two lists by value alone: a note of
`first` comes before a note of `second` of the same value, and the notes of each list keep their
order. -/
def mergeLists (o : NoteOrder) (first second : List Note) : List Note :=
  first.merge second o.mergeBefore

/-- With `oldestFirst`, the merge of two note lists is their concatenation. -/
theorem mergeLists_oldestFirst (first second : List Note) :
    oldestFirst.mergeLists first second = first ++ second :=
  List.merge_of_le fun _ _ _ _ => rfl

/-- The merge of two note lists is a permutation of their concatenation. -/
theorem mergeLists_perm (o : NoteOrder) (first second : List Note) :
    (o.mergeLists first second).Perm (first ++ second) :=
  List.merge_perm_append o.mergeBefore

/-- The first `k` notes of the merge of two note lists are the first `k` notes of the merge of
the first `k` notes of each list. -/
theorem take_mergeLists_take (o : NoteOrder) (first second : List Note) (k : Nat) :
    (o.mergeLists (first.take k) (second.take k)).take k = (o.mergeLists first second).take k :=
  ListMerge.take_merge_take_take o.mergeBefore k k k first second (Nat.le_refl k) (Nat.le_refl k)

end NoteOrder

namespace Note

/-- The rank of a note in the merge of two note lists. The argument `inFirst` is `true` for the
notes of the first list, and `note` is the note. The result is 0 when `inFirst note` is `true`,
and 1 otherwise. -/
def listRank (inFirst : Note → Bool) (note : Note) : Nat :=
  if inFirst note then 0 else 1

/-- The rank of a note of the first list is 0. -/
theorem listRank_of_true {inFirst : Note → Bool} {note : Note} (h : inFirst note = true) :
    listRank inFirst note = 0 :=
  ite_eq_left h

/-- The rank of a note outside the first list is 1. -/
theorem listRank_of_false {inFirst : Note → Bool} {note : Note} (h : inFirst note = false) :
    listRank inFirst note = 1 :=
  ite_eq_right (by rw [h]; exact Bool.false_ne_true)

end Note

namespace NoteOrder

/-- The comparison of an order for the notes of two note lists. The argument `o` is the order,
`inFirst` is `true` for the notes of the first list, and `a` and `b` are notes of one value pool.
The result is `true` when `a` can come before `b` in the merge of the two lists in the order `o`.
Let the rank of a note be 0 for a note of the first list and 1 otherwise (`Note.listRank`). For
`oldestFirst`, the result is `true` when `a` has the lesser rank, or the same rank and a position
at most the position of `b`. For `mostValuableFirst`, the result is `true` when `a` is worth more
than `b`, or the two notes have the same value and the result for `oldestFirst` is `true`. For
`leastValuableFirst`, the result is `true` when `a` is worth less than `b`, or the two notes have
the same value and the result for `oldestFirst` is `true`. -/
def listsBefore (o : NoteOrder) (inFirst : Note → Bool) (a b : Note) : Bool :=
  match o with
  | oldestFirst =>
    decide (Note.listRank inFirst a < Note.listRank inFirst b) ||
      (decide (Note.listRank inFirst a = Note.listRank inFirst b) &&
        decide (a.position ≤ b.position))
  | mostValuableFirst =>
    decide (b.value < a.value) || (decide (b.value = a.value) &&
      (decide (Note.listRank inFirst a < Note.listRank inFirst b) ||
        (decide (Note.listRank inFirst a = Note.listRank inFirst b) &&
          decide (a.position ≤ b.position))))
  | leastValuableFirst =>
    decide (a.value < b.value) || (decide (a.value = b.value) &&
      (decide (Note.listRank inFirst a < Note.listRank inFirst b) ||
        (decide (Note.listRank inFirst a = Note.listRank inFirst b) &&
          decide (a.position ≤ b.position))))

/-- The comparison of an order for the notes of two note lists is transitive. -/
theorem listsBefore_trans {o : NoteOrder} {inFirst : Note → Bool} {a b c : Note}
    (hab : o.listsBefore inFirst a b = true) (hbc : o.listsBefore inFirst b c = true) :
    o.listsBefore inFirst a c = true := by
  cases o <;>
    simp only [listsBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hab hbc ⊢ <;>
    omega

/-- The comparison of an order for the notes of two note lists is total. -/
theorem listsBefore_total (o : NoteOrder) (inFirst : Note → Bool) (a b : Note) :
    (o.listsBefore inFirst a b || o.listsBefore inFirst b a) = true := by
  cases o <;>
    simp only [listsBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] <;>
    omega

/-- Two notes that each can come before the other in the comparison of an order for the notes of
two note lists have the same position. -/
theorem position_eq_of_listsBefore_of_listsBefore {o : NoteOrder} {inFirst : Note → Bool}
    {a b : Note} (hab : o.listsBefore inFirst a b = true) (hba : o.listsBefore inFirst b a = true) :
    a.position = b.position := by
  cases o <;>
    simp only [listsBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hab hba <;>
    omega

/-- Within one of the two note lists, the comparison of an order for the notes of two note lists
is the comparison of the order: if `inFirst a = inFirst b`, then
`o.listsBefore inFirst a b = o.before a b`. -/
theorem listsBefore_eq_before {o : NoteOrder} {inFirst : Note → Bool} {a b : Note}
    (h : inFirst a = inFirst b) : o.listsBefore inFirst a b = o.before a b := by
  have hrank : Note.listRank inFirst a = Note.listRank inFirst b := by
    unfold Note.listRank
    rw [h]
  rw [Bool.eq_iff_iff]
  cases o <;>
    simp only [listsBefore, before, Note.mostValuableBefore, Note.leastValuableBefore,
      Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] <;>
    omega

/-- Across the two note lists, the comparison of an order for the notes of two note lists is the
comparison of the merge: if `inFirst a = true` and `inFirst b = false`, then
`o.listsBefore inFirst a b = o.mergeBefore a b`. -/
theorem listsBefore_eq_mergeBefore {o : NoteOrder} {inFirst : Note → Bool} {a b : Note}
    (ha : inFirst a = true) (hb : inFirst b = false) :
    o.listsBefore inFirst a b = o.mergeBefore a b := by
  have hra := Note.listRank_of_true ha
  have hrb := Note.listRank_of_false hb
  cases o with
  | oldestFirst =>
    simp only [listsBefore, mergeBefore, hra, hrb]
    rfl
  | mostValuableFirst | leastValuableFirst =>
    rw [Bool.eq_iff_iff]
    simp only [listsBefore, mergeBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
    omega

/-- A list in an order whose notes all have the same value of `inFirst` is in the comparison of
the order for the notes of two note lists. -/
theorem Ordered.pairwise_listsBefore {o : NoteOrder} {inFirst : Note → Bool} {b : Bool}
    {l : List Note} (hord : o.Ordered l) (hin : ∀ note ∈ l, inFirst note = b) :
    l.Pairwise fun x y => o.listsBefore inFirst x y = true :=
  hord.imp_of_mem fun hx hy hxy => by
    rw [listsBefore_eq_before ((hin _ hx).trans (hin _ hy).symm)]
    exact hxy

/-- The merge of two sorted note lists is in the comparison of the order for the notes of two
note lists. Let `first` and `second` be in the order `o`, let `inFirst` be `true` for every note
of `first` and `false` for every note of `second`. Then
`(o.mergeLists first second).Pairwise (fun a b => o.listsBefore inFirst a b = true)`. -/
theorem pairwise_mergeLists {o : NoteOrder} {inFirst : Note → Bool} {first second : List Note}
    (hfirst : o.Ordered first) (hsecond : o.Ordered second)
    (hin : ∀ note ∈ first, inFirst note = true) (hout : ∀ note ∈ second, inFirst note = false) :
    (o.mergeLists first second).Pairwise fun a b => o.listsBefore inFirst a b = true := by
  have heq : o.mergeLists first second = first.merge second (o.listsBefore inFirst) := by
    have h := List.map_merge (f := id) (r := o.mergeBefore) (s := o.listsBefore inFirst)
      (l := first) (l' := second)
      fun a ha b hb => (listsBefore_eq_mergeBefore (hin a ha) (hout b hb)).symm
    rw [List.map_id, List.map_id, List.map_id] at h
    exact h
  rw [heq]
  exact List.pairwise_merge (le := o.listsBefore inFirst) (fun _ _ _ => listsBefore_trans)
    (listsBefore_total o inFirst) _ _ (hfirst.pairwise_listsBefore hin)
    (hsecond.pairwise_listsBefore hout)

end NoteOrder

end InputSelection
