import InputSelection.NoteOrder

/-!
# The note list that storage returns and its remainder

This module defines the note list that storage returns for a query (`NoteList`): the notes of the
list and the remainder (`Remainder`), which holds the number of the qualifying notes that are not
in the list and their total value as an amount, absent when that total exceeds `MAX_MONEY`. It also
defines the checked total of a note list (`NoteList.qualifyingTotal?`), which is absent exactly
when the total value of its remainder is absent (`NoteList.qualifyingTotal?_eq_none_iff`).

It defines the note list of the first notes of a list (`NoteList.ofSorted`), and the note list for
both lock classes from the note lists for each lock class (`NoteList.mergeLockClasses`): the first
notes, up to the bound, of the merge of the two lists in the order of the query, and the remainder
from the two remainders and the notes that the bound cuts off. A backend can answer a query for both
lock classes with this function. For the note lists of the first notes of two lists, the function
returns the note list of the first notes of their merge (`NoteList.mergeLockClasses_ofSorted`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The note list of a query -/

/-- The remainder of a query: the number of the qualifying notes that are not in the result,
and their total value as an amount. The total value is absent when it exceeds `MAX_MONEY`. -/
structure Remainder where
  /-- The number of the qualifying notes that are not in the result. -/
  count : Nat
  /-- The total value of the qualifying notes that are not in the result, and `none` when that
  total exceeds `MAX_MONEY`. -/
  totalValue : Option Zatoshis
  deriving DecidableEq, Repr

/-- A note list that storage returns for a query: the notes of the list and the remainder. -/
structure NoteList where
  /-- The notes of the list. -/
  notes : List Note
  /-- The number and the total value of the qualifying notes that are not in the list. -/
  remainder : Remainder
  deriving DecidableEq, Repr

/-- The checked total of a note list. The argument `l` is the note list. The result is the
total value of the notes of `l` plus the value of the total value of its remainder, when that
total value is present, and `none` when it is absent. For the result of a query, a present
value is the total value of the qualifying set. The value is a natural number, and can itself
exceed `MAX_MONEY`. The wallet computes this value for each list in its test of the range, and
compares the sum over the lists with `MAX_MONEY`. -/
def NoteList.qualifyingTotal? (l : NoteList) : Option Nat :=
  l.remainder.totalValue.map fun z => Note.valueSum l.notes + z.val

/-- The checked total of a note list is absent exactly when the total value of its remainder is
absent. -/
theorem NoteList.qualifyingTotal?_eq_none_iff (l : NoteList) :
    l.qualifyingTotal? = none ↔ l.remainder.totalValue = none :=
  Option.map_eq_none_iff

/-! ## The note list of the first notes of a list -/

/-- The note list of the first notes of a list. The argument `sorted` is a list of notes, and
`bound` is the greatest length of the note list. The notes of the result are the first `bound`
notes of `sorted`. The remainder holds the number of the other notes of `sorted`, and their total
value as an amount, `none` when that total exceeds `MAX_MONEY`. -/
def NoteList.ofSorted (sorted : List Note) (bound : Nat) : NoteList :=
  { notes := sorted.take bound
    remainder :=
      { count := (sorted.drop bound).length
        totalValue := Zatoshis.ofNat? (Note.valueSum (sorted.drop bound)) } }

/-! ## The note list for both lock classes -/

/-- The note list for both lock classes, from the note lists for each lock class. The argument `o`
is the order of the query, `bound` is its bound `maxNotes`, `first` is the note list for the
preferred lock class, and `second` is the note list for the other lock class. The merge is
`o.mergeLists first.notes second.notes`: for `oldestFirst`, the notes of `first` followed by the
notes of `second`; for the two orders by value, the stable merge by value alone, with the notes of
`first` first among notes of equal value. The notes of the result are the first `bound` notes of
the merge. The count of its remainder is the count of the remainder of `first`, plus the count of
the remainder of `second`, plus the number of the notes of the merge after the first `bound`. The
total value of its remainder is absent when the total value of the remainder of `first` or of
`second` is absent. Otherwise it is the sum of these two total values and of the total value of
the notes of the merge after the first `bound`, as an amount, and absent when that sum exceeds
`MAX_MONEY`. -/
def NoteList.mergeLockClasses (o : NoteOrder) (bound : Nat) (first second : NoteList) :
    NoteList :=
  { notes := (o.mergeLists first.notes second.notes).take bound
    remainder :=
      { count := first.remainder.count + second.remainder.count +
          ((o.mergeLists first.notes second.notes).drop bound).length
        totalValue := first.remainder.totalValue.bind fun a =>
          second.remainder.totalValue.bind fun b =>
            Zatoshis.ofNat? (a.val + b.val +
              Note.valueSum ((o.mergeLists first.notes second.notes).drop bound)) } }

/-- The note list for both lock classes of the note lists of the first notes of two lists is the
note list of the first notes of their merge. For every order `o`, bound `bound` and lists `first`
and `second`, the note list
`NoteList.mergeLockClasses o bound (NoteList.ofSorted first bound) (NoteList.ofSorted second bound)`
is `NoteList.ofSorted (o.mergeLists first second) bound`. -/
theorem NoteList.mergeLockClasses_ofSorted (o : NoteOrder) (bound : Nat)
    (first second : List Note) :
    NoteList.mergeLockClasses o bound (NoteList.ofSorted first bound)
        (NoteList.ofSorted second bound) =
      NoteList.ofSorted (o.mergeLists first second) bound := by
  have htake := o.take_mergeLists_take first second bound
  have hsplit : ∀ l : List Note,
      Note.valueSum (l.take bound) + Note.valueSum (l.drop bound) = Note.valueSum l := fun l => by
    rw [← Note.valueSum_append, List.take_append_drop]
  have hmerged : ∀ l l' : List Note,
      Note.valueSum (o.mergeLists l l') = Note.valueSum l + Note.valueSum l' := fun l l' => by
    rw [Note.valueSum_eq_of_perm (o.mergeLists_perm l l'), Note.valueSum_append]
  have hlen : ∀ l l' : List Note, (o.mergeLists l l').length = l.length + l'.length :=
    fun l l' => List.length_merge _ l l'
  have hcount : (first.drop bound).length + (second.drop bound).length +
      ((o.mergeLists (first.take bound) (second.take bound)).drop bound).length =
        ((o.mergeLists first second).drop bound).length := by
    rw [List.length_drop, List.length_drop, List.length_drop, List.length_drop, hlen, hlen,
      List.length_take, List.length_take]
    omega
  have hsum : Note.valueSum (first.drop bound) + Note.valueSum (second.drop bound) +
      Note.valueSum ((o.mergeLists (first.take bound) (second.take bound)).drop bound) =
        Note.valueSum ((o.mergeLists first second).drop bound) := by
    have h1 := hsplit first
    have h2 := hsplit second
    have h3 := hsplit (o.mergeLists (first.take bound) (second.take bound))
    have h4 := hsplit (o.mergeLists first second)
    have h5 := hmerged first second
    have h6 := hmerged (first.take bound) (second.take bound)
    rw [htake] at h3
    omega
  have htotal : ((Zatoshis.ofNat? (Note.valueSum (first.drop bound))).bind fun a =>
      (Zatoshis.ofNat? (Note.valueSum (second.drop bound))).bind fun b =>
        Zatoshis.ofNat? (a.val + b.val +
          Note.valueSum ((o.mergeLists (first.take bound) (second.take bound)).drop bound))) =
      Zatoshis.ofNat? (Note.valueSum ((o.mergeLists first second).drop bound)) := by
    cases h1 : Zatoshis.ofNat? (Note.valueSum (first.drop bound)) with
    | none =>
      have hlt := (Zatoshis.ofNat?_eq_none_iff _).mp h1
      rw [Option.bind_none, eq_comm, Zatoshis.ofNat?_eq_none_iff]
      omega
    | some a =>
      rw [Option.bind_some]
      cases h2 : Zatoshis.ofNat? (Note.valueSum (second.drop bound)) with
      | none =>
        have hlt := (Zatoshis.ofNat?_eq_none_iff _).mp h2
        rw [Option.bind_none, eq_comm, Zatoshis.ofNat?_eq_none_iff]
        omega
      | some b =>
        rw [Option.bind_some, Zatoshis.val_of_ofNat?_eq_some h1, Zatoshis.val_of_ofNat?_eq_some h2,
          hsum]
  simp only [NoteList.mergeLockClasses, NoteList.ofSorted, NoteList.mk.injEq, Remainder.mk.injEq]
  exact ⟨htake, hcount, htotal⟩

end InputSelection
