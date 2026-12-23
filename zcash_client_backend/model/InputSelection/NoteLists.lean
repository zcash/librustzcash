import InputSelection.NoteListRemainder
import InputSelection.LockClasses

/-!
# The note lists that storage returns for one value pool

This module covers one value pool. It defines a query for a note list (`NoteListQuery`), the
qualifying set of a query (`SpendableNotes.qualifying`), the qualifying set in the order of the
query (`SpendableNotes.sorted`), and the note list that storage returns for a query
(`SpendableNotes.answer`): the first `maxNotes` notes of the sorted qualifying set, and the
remainder. The lock classes and the spendable notes are in the module `LockClasses`, the
orders of a note list are in the module `NoteOrder`, and the note list with its remainder
(`NoteList`, `Remainder`, `NoteList.qualifyingTotal?`) is in the module `NoteListRemainder`.

The qualifying set of a query holds the spendable notes of its lock class that are within its
bounds on the value. The remainder of a query is the number of the qualifying notes that are not
in the result, and their total value as an amount, absent when that total exceeds `MAX_MONEY`.

The module holds these theorems:

* each order is total on notes with distinct positions: the sorted qualifying set is a
  permutation of the qualifying set (`SpendableNotes.sorted_perm`) and is in the order of the
  query (`SpendableNotes.ordered_sorted`), and every list with these two properties is the
  sorted qualifying set (`SpendableNotes.sorted_eq_of_perm_of_ordered`); the qualifying set and
  the order determine the sorted qualifying set, and with the bound `maxNotes` they determine the
  result (`SpendableNotes.answer_eq_of_ordered`);
* the result of a query does not depend on the order of the list of a lock class
  (`SpendableNotes.answer_eq_of_perm`);
* the result holds qualifying notes only, at most `maxNotes` of them, exactly `maxNotes` when
  the qualifying set has at least that many, at distinct positions, and in the order of the
  query (`SpendableNotes.mem_qualifying_of_mem_answer`, `SpendableNotes.length_answer`,
  `SpendableNotes.distinctPositions_answer`, `SpendableNotes.ordered_answer`); with the bound
  `maxNotes` equal to 0, the result is empty (`SpendableNotes.answer_of_maxNotes_eq_zero`).

The theorems about the remainder of a result are in the module `NoteListAnswerFacts`.

The module `NoteListRelations` defines a call, and holds the theorems about two queries of one
call.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Queries -/

/-- A query for a note list of one value pool. The structure holds the lock class of the
notes, the order of the list, the bound `minValue`, the optional bound `maxValue`, and the
greatest length `maxNotes` of the list. A note qualifies for the query when it is worth more
than `minValue`, and at most `maxValue` if the query has one. The excluded positions belong to
the call, not to the query. -/
structure NoteListQuery where
  /-- The lock class of the notes of the list. -/
  lockClass : LockClass
  /-- The order of the list. -/
  order : NoteOrder
  /-- Every note of the list is worth more than `minValue`. -/
  minValue : Nat
  /-- If present, every note of the list is worth at most `maxValue`. -/
  maxValue : Option Nat
  /-- The greatest length of the list. The argument of the storage API is a positive bound, and
  the wallet makes no query with the bound 0. The model permits the bound 0, and the result is
  then empty. -/
  maxNotes : Nat

namespace NoteListQuery

/-- The upper bound of a query on the value of a note. The argument `q` is the query, and `v`
is a value. The result is `true` when `q.maxValue` is `none`, and `decide (v ≤ m)` when
`q.maxValue` is `some m`. -/
def withinMaxValue (q : NoteListQuery) (v : Nat) : Bool :=
  match q.maxValue with
  | none => true
  | some m => decide (v ≤ m)

/-- The qualifying condition of a query. The argument `q` is the query, and `note` is a note
of the lock class of the query. The result is `true` when the note is worth more than
`q.minValue`, and at most `q.maxValue` if the query has one. -/
def qualifies (q : NoteListQuery) (note : Note) : Bool :=
  decide (q.minValue < note.value) && q.withinMaxValue note.value

/-- `q.withinMaxValue v` is `true` exactly when `v ≤ m` for each `m` with
`q.maxValue = some m`. -/
theorem withinMaxValue_eq_true_iff (q : NoteListQuery) (v : Nat) :
    q.withinMaxValue v = true ↔ ∀ m, q.maxValue = some m → v ≤ m := by
  unfold withinMaxValue
  generalize q.maxValue = maxValue
  cases maxValue with
  | none => exact ⟨fun _ _ h => (by cases h), fun _ => rfl⟩
  | some m =>
    constructor
    · intro h m' hm
      cases hm
      exact of_decide_eq_true h
    · intro h
      exact decide_eq_true (h m rfl)

/-- A note qualifies for a query exactly when it is worth more than `q.minValue`, and at most
`m` for each `m` with `q.maxValue = some m`. -/
theorem qualifies_eq_true_iff (q : NoteListQuery) (note : Note) :
    q.qualifies note = true ↔ q.minValue < note.value ∧
      (∀ m, q.maxValue = some m → note.value ≤ m) := by
  rw [qualifies, Bool.and_eq_true, decide_eq_true_eq, withinMaxValue_eq_true_iff]

end NoteListQuery

/-! ## The qualifying set, the sorted qualifying set and the result -/

namespace SpendableNotes

/-- The qualifying set of a query. The argument `s` is the spendable notes of the value pool,
and `q` is the query. The result is the list of the spendable notes of the lock class of `q`
that qualify for `q`, in the order of `s.notes q.lockClass`. -/
def qualifying (s : SpendableNotes) (q : NoteListQuery) : List Note :=
  (s.notes q.lockClass).filter q.qualifies

/-- The qualifying set of a query in the order of the query. The argument `s` is the
spendable notes of the value pool, and `q` is the query. The result is the qualifying set of
`q` sorted by `q.order.before` with `List.mergeSort`. -/
def sorted (s : SpendableNotes) (q : NoteListQuery) : List Note :=
  (s.qualifying q).mergeSort q.order.before

/-- The notes of the remainder of a query: the qualifying notes that are not in the result. The
argument `s` is the spendable notes of the value pool, and `q` is the query. The result is the
sorted qualifying set of `q` without its first `q.maxNotes` notes. -/
def remainderNotes (s : SpendableNotes) (q : NoteListQuery) : List Note :=
  (s.sorted q).drop q.maxNotes

/-- The note list that storage returns for a query. The argument `s` is the spendable notes of
the value pool, and `q` is the query. The notes of the result are the first `q.maxNotes` notes
of the qualifying set of `q` in the order of `q`. The remainder holds the number of the other
notes of the qualifying set, and their total value as an amount, `none` when that total exceeds
`MAX_MONEY`. -/
def answer (s : SpendableNotes) (q : NoteListQuery) : NoteList :=
  { notes := (s.sorted q).take q.maxNotes
    remainder :=
      { count := (s.remainderNotes q).length
        totalValue := Zatoshis.ofNat? (Note.valueSum (s.remainderNotes q)) } }

/-! ### The qualifying set -/

/-- A note is in the qualifying set of `q` exactly when it is a spendable note of the lock
class of `q` and qualifies for `q`. -/
theorem mem_qualifying_iff (s : SpendableNotes) (q : NoteListQuery) (note : Note) :
    note ∈ s.qualifying q ↔ note ∈ s.notes q.lockClass ∧ q.qualifies note = true :=
  List.mem_filter

/-- Every note of the qualifying set of `q` is a spendable note of the lock class of `q`. -/
theorem mem_notes_of_mem_qualifying {s : SpendableNotes} {q : NoteListQuery} {note : Note}
    (h : note ∈ s.qualifying q) : note ∈ s.notes q.lockClass := by
  obtain ⟨hmem, _⟩ := (s.mem_qualifying_iff q note).mp h
  exact hmem

/-- No two notes of a qualifying set have the same position. -/
theorem distinctPositions_qualifying (s : SpendableNotes) (q : NoteListQuery) :
    Note.DistinctPositions (s.qualifying q) :=
  Note.DistinctPositions.sublist List.filter_sublist (s.distinctPositions_notes q.lockClass)

/-- Every note of a qualifying set is worth more than the bound `minValue` of the query, so
more than 0. -/
theorem minValue_lt_value_of_mem_qualifying {s : SpendableNotes} {q : NoteListQuery}
    {note : Note} (h : note ∈ s.qualifying q) : q.minValue < note.value := by
  obtain ⟨_, hq⟩ := (s.mem_qualifying_iff q note).mp h
  obtain ⟨hmin, _⟩ := (q.qualifies_eq_true_iff note).mp hq
  exact hmin

/-- Every note of a qualifying set is worth more than 0. -/
theorem value_pos_of_mem_qualifying {s : SpendableNotes} {q : NoteListQuery} {note : Note}
    (h : note ∈ s.qualifying q) : 0 < note.value :=
  Nat.lt_of_le_of_lt (Nat.zero_le q.minValue) (minValue_lt_value_of_mem_qualifying h)

/-! ### The sorted qualifying set -/

/-- The sorted qualifying set is a permutation of the qualifying set. -/
theorem sorted_perm (s : SpendableNotes) (q : NoteListQuery) :
    (s.sorted q).Perm (s.qualifying q) :=
  List.mergeSort_perm (s.qualifying q) q.order.before

/-- The sorted qualifying set is in the order of the query. -/
theorem ordered_sorted (s : SpendableNotes) (q : NoteListQuery) :
    q.order.Ordered (s.sorted q) :=
  List.pairwise_mergeSort (le := q.order.before) (fun _ _ _ => NoteOrder.before_trans)
    q.order.before_total (s.qualifying q)

/-- No two notes of the sorted qualifying set have the same position. -/
theorem distinctPositions_sorted (s : SpendableNotes) (q : NoteListQuery) :
    Note.DistinctPositions (s.sorted q) :=
  Note.DistinctPositions.perm (s.sorted_perm q).symm (s.distinctPositions_qualifying q)

/-- Uniqueness of the sorted qualifying set. Let the list `l` be a permutation of the
qualifying set of `q`, and let `l` be in the order of `q`. Then `l` is the sorted qualifying
set of `q`. -/
theorem sorted_eq_of_perm_of_ordered {s : SpendableNotes} {q : NoteListQuery} {l : List Note}
    (hperm : l.Perm (s.qualifying q)) (hord : q.order.Ordered l) : l = s.sorted q :=
  NoteOrder.eq_of_perm_of_ordered
    (Note.DistinctPositions.perm hperm.symm (s.distinctPositions_qualifying q))
    (hperm.trans (s.sorted_perm q).symm) hord (s.ordered_sorted q)

/-! ### The result -/

/-- The notes of the result of `q` are the first `q.maxNotes` notes of the sorted qualifying
set of `q`. -/
theorem answer_notes (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).notes = (s.sorted q).take q.maxNotes :=
  rfl

/-- The remainder of `q` holds the number of the notes of `s.remainderNotes q`, and their total
value checked by `Zatoshis.ofNat?`. -/
theorem answer_remainder (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).remainder =
      { count := (s.remainderNotes q).length
        totalValue := Zatoshis.ofNat? (Note.valueSum (s.remainderNotes q)) } :=
  rfl

/-- The result of a query from any list in its order. Let the list `l` be a permutation of the
qualifying set of `q`, and let `l` be in the order of `q`. Then the result of `q` holds the
first `q.maxNotes` notes of `l`, and the remainder holds the number of the other notes of `l`
and their total value checked by `Zatoshis.ofNat?`. -/
theorem answer_eq_of_ordered {s : SpendableNotes} {q : NoteListQuery} {l : List Note}
    (hperm : l.Perm (s.qualifying q)) (hord : q.order.Ordered l) :
    s.answer q =
      { notes := l.take q.maxNotes
        remainder :=
          { count := (l.drop q.maxNotes).length
            totalValue := Zatoshis.ofNat? (Note.valueSum (l.drop q.maxNotes)) } } := by
  rw [sorted_eq_of_perm_of_ordered hperm hord]
  rfl

/-- The result of a query does not depend on the order of the list of a lock class. Let
`s.notes c` be a permutation of `s'.notes c` for each lock class `c`. Then `s` and `s'` have the
same result for every query. -/
theorem answer_eq_of_perm {s s' : SpendableNotes} (hperm : ∀ c, (s.notes c).Perm (s'.notes c))
    (q : NoteListQuery) : s.answer q = s'.answer q := by
  have hsorted : s'.sorted q = s.sorted q :=
    sorted_eq_of_perm_of_ordered
      ((s'.sorted_perm q).trans ((hperm q.lockClass).filter q.qualifies).symm)
      (s'.ordered_sorted q)
  unfold answer remainderNotes
  rw [hsorted]

/-- Every note of the result of `q` is in the qualifying set of `q`. -/
theorem mem_qualifying_of_mem_answer {s : SpendableNotes} {q : NoteListQuery} {note : Note}
    (h : note ∈ (s.answer q).notes) : note ∈ s.qualifying q :=
  (s.sorted_perm q).mem_iff.mp (List.mem_of_mem_take h)

/-- The result of `q` has `min q.maxNotes n` notes, where `n` is the number of notes of the
qualifying set of `q`. -/
theorem length_answer (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).notes.length = min q.maxNotes (s.qualifying q).length := by
  rw [answer_notes, List.length_take, (s.sorted_perm q).length_eq]

/-- The result of `q` has at most `q.maxNotes` notes. -/
theorem length_answer_le (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).notes.length ≤ q.maxNotes := by
  rw [length_answer]
  exact Nat.min_le_left _ _

/-- With the bound `maxNotes` equal to 0, the result of `q` is empty, the count of its remainder
is the number of qualifying notes, and the total value of its remainder is the total value of
the qualifying notes checked by `Zatoshis.ofNat?`. -/
theorem answer_of_maxNotes_eq_zero {s : SpendableNotes} {q : NoteListQuery}
    (h : q.maxNotes = 0) :
    (s.answer q).notes = [] ∧ (s.answer q).remainder.count = (s.qualifying q).length ∧
      (s.answer q).remainder.totalValue = Zatoshis.ofNat? (Note.valueSum (s.qualifying q)) := by
  have hrem : s.remainderNotes q = s.sorted q := by
    rw [remainderNotes, h, List.drop_zero]
  refine ⟨?_, ?_, ?_⟩
  · rw [answer_notes, h, List.take_zero]
  · rw [answer_remainder, hrem, (s.sorted_perm q).length_eq]
  · rw [answer_remainder, hrem, Note.valueSum_eq_of_perm (s.sorted_perm q)]

/-- Let the qualifying set of `q` have at least `q.maxNotes` notes. Then the result of `q` has
exactly `q.maxNotes` notes. -/
theorem length_answer_eq_of_le {s : SpendableNotes} {q : NoteListQuery}
    (h : q.maxNotes ≤ (s.qualifying q).length) : (s.answer q).notes.length = q.maxNotes := by
  rw [length_answer]
  exact Nat.min_eq_left h

/-- No two notes of the result of a query have the same position. -/
theorem distinctPositions_answer (s : SpendableNotes) (q : NoteListQuery) :
    Note.DistinctPositions (s.answer q).notes :=
  Note.DistinctPositions.sublist (List.take_sublist _ _) (s.distinctPositions_sorted q)

/-- The result of a query is in the order of the query. -/
theorem ordered_answer (s : SpendableNotes) (q : NoteListQuery) :
    q.order.Ordered (s.answer q).notes :=
  (s.ordered_sorted q).sublist (List.take_sublist _ _)

/-- `q.order.before a b` is `true` for every note `a` of the result of `q` and every note `b`
of the remainder of `q`. -/
theorem before_of_mem_answer_of_mem_remainderNotes {s : SpendableNotes} {q : NoteListQuery}
    {a b : Note} (ha : a ∈ (s.answer q).notes) (hb : b ∈ s.remainderNotes q) :
    q.order.before a b = true :=
  List.Pairwise.rel_of_mem_take_of_mem_drop (R := fun a b => q.order.before a b = true)
    (s.ordered_sorted q) ha hb

end SpendableNotes

end InputSelection
