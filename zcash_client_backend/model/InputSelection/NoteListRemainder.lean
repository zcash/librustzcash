import InputSelection.NoteOrder

/-!
# The note list that storage returns and its remainder

This module defines the note list that storage returns for a query (`NoteList`): the notes of the
list and the remainder (`Remainder`), which holds the number of the qualifying notes that are not
in the list and their total value as an amount, absent when that total exceeds `MAX_MONEY`. It also
defines the checked total of a note list (`NoteList.qualifyingTotal?`), which is absent exactly
when the total value of its remainder is absent (`NoteList.qualifyingTotal?_eq_none_iff`).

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

end InputSelection
