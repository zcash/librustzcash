import InputSelection.NoteListRemainder
import InputSelection.LockClasses

/-!
# The note lists that storage returns for one value pool

This module covers one value pool. It defines a query for a note list (`NoteListQuery`), which
names its lock classes: one lock class, or both with the preferred one named. It defines the query
that differs from a query only in that it names one lock class (`NoteListQuery.forClass`), the
qualifying set of a query (`SpendableNotes.qualifying`), the qualifying set in the order of the
query (`SpendableNotes.sorted`), the note list that storage returns for one lock class
(`SpendableNotes.classAnswer`), and the note list that storage returns for a query
(`SpendableNotes.answer`). For a query for one lock class, the result is the first `maxNotes` notes
of the sorted qualifying set, and the remainder. For a query for both lock classes, the result is
defined as `NoteList.mergeLockClasses` of the answers for each lock class, with the order and the
bound of the query (`SpendableNotes.answer_of_both`). The lock classes and the spendable notes are
in the module `LockClasses`, the orders of a note list are in the module `NoteOrder`, and the note
list with its remainder (`NoteList`, `Remainder`, `NoteList.qualifyingTotal?`,
`NoteList.mergeLockClasses`) is in the module `NoteListRemainder`.

The qualifying set of a query holds the spendable notes of its lock classes that are within its
bounds on the value. The remainder of a query is the number of the qualifying notes that are not
in the result, and their total value as an amount, absent when that total exceeds `MAX_MONEY`.

The module holds these theorems:

* for one lock class and for both, the result is the first `maxNotes` notes of the sorted
  qualifying set, with the other notes of the sorted qualifying set as its remainder
  (`SpendableNotes.answer_eq_ofSorted`, `SpendableNotes.answer_notes`,
  `SpendableNotes.answer_remainder`); with both lock classes, the sorted qualifying set is the merge
  of the sorted qualifying sets of the queries for each lock class
  (`SpendableNotes.sorted_of_both`);
* each order is total on notes with distinct positions: the sorted qualifying set is a
  permutation of the qualifying set (`SpendableNotes.sorted_perm`) and is in the order of the
  query (`SpendableNotes.ordered_sorted`): for the two orders by value, by value, then the notes of
  the preferred lock class, then by position; for `oldestFirst`, the notes of the preferred lock
  class first, each lock class by position; every list with these two properties is the sorted
  qualifying set (`SpendableNotes.sorted_eq_of_perm_of_ordered`); the qualifying set and the order
  determine the sorted qualifying set, and with the bound `maxNotes` they determine the result
  (`SpendableNotes.answer_eq_of_ordered`);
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

/-- A query for a note list of one value pool. The structure holds the lock classes of the
notes, the order of the list, the bound `minValue`, the optional bound `maxValue`, and the
greatest length `maxNotes` of the list. The lock classes are one lock class, with the flag
`both` equal to `false`, or both lock classes with the preferred one named. A note qualifies for
the query when it is worth more than `minValue`, and at most `maxValue` if the query has one. The
excluded positions belong to the call, not to the query. -/
structure NoteListQuery where
  /-- The lock classes of the notes of the list: one lock class, or both with the preferred one
  named. -/
  lockClasses : AttemptLocks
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
of a lock class of the query. The result is `true` when the note is worth more than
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

/-- The query that differs from a query only in that it names one lock class. The argument `q`
is the query, and `c` is the lock class. The result is `q` with the lock classes
`AttemptLocks.alone c`. -/
def forClass (q : NoteListQuery) (c : LockClass) : NoteListQuery :=
  { q with lockClasses := AttemptLocks.alone c }

/-- A query for one lock class is the query for its preferred lock class: if
`q.lockClasses.both = false`, then `q.forClass q.lockClasses.preferred = q`. -/
theorem forClass_eq_self {q : NoteListQuery} (h : q.lockClasses.both = false) :
    q.forClass q.lockClasses.preferred = q := by
  obtain ⟨⟨c, b⟩, o, m, mv, n⟩ := q
  cases h
  rfl

end NoteListQuery

/-! ## The qualifying set, the sorted qualifying set and the result -/

namespace SpendableNotes

/-- The qualifying set of a query. The argument `s` is the spendable notes of the value pool,
and `q` is the query. The result is the list of the spendable notes of the lock classes of `q`
that qualify for `q`: `s.notesWhere q.lockClasses q.qualifies`, the notes of the preferred lock
class followed by those of the other lock class when the query names both. -/
def qualifying (s : SpendableNotes) (q : NoteListQuery) : List Note :=
  s.notesWhere q.lockClasses q.qualifies

/-- The qualifying set of a query in the order of the query. The argument `s` is the
spendable notes of the value pool, and `q` is the query. The result is
`s.orderWhere q.order q.lockClasses q.qualifies`: the qualifying notes of each lock class sorted
by `q.order.before` with `List.mergeSort`, and for a query for both lock classes the merge
`q.order.mergeLists` of those of the preferred lock class and those of the other. -/
def sorted (s : SpendableNotes) (q : NoteListQuery) : List Note :=
  s.orderWhere q.order q.lockClasses q.qualifies

/-- The notes of the remainder of a query: the qualifying notes that are not in the result. The
argument `s` is the spendable notes of the value pool, and `q` is the query. The result is the
sorted qualifying set of `q` without its first `q.maxNotes` notes. -/
def remainderNotes (s : SpendableNotes) (q : NoteListQuery) : List Note :=
  (s.sorted q).drop q.maxNotes

/-- The note list that storage returns for one lock class. The argument `s` is the spendable
notes of the value pool, `q` is the query, and `c` is the lock class. The result is
`NoteList.ofSorted (s.sorted (q.forClass c)) q.maxNotes`: the first `q.maxNotes` qualifying notes
of `c` in the order of `q`, and the remainder of the other qualifying notes of `c`. -/
def classAnswer (s : SpendableNotes) (q : NoteListQuery) (c : LockClass) : NoteList :=
  NoteList.ofSorted (s.sorted (q.forClass c)) q.maxNotes

/-- The note list that storage returns for a query. The argument `s` is the spendable notes of
the value pool, and `q` is the query. For a query for one lock class, the notes of the result are
the first `q.maxNotes` notes of the qualifying set of `q` in the order of `q`, and the remainder
holds the number of the other notes of the qualifying set, and their total value as an amount,
`none` when that total exceeds `MAX_MONEY`. For a query for both lock classes, the result is
`NoteList.mergeLockClasses` with the order and the bound of `q`, of the note list for the
preferred lock class and the note list for the other lock class. -/
def answer (s : SpendableNotes) (q : NoteListQuery) : NoteList :=
  if q.lockClasses.both then
    NoteList.mergeLockClasses q.order q.maxNotes (s.classAnswer q q.lockClasses.preferred)
      (s.classAnswer q q.lockClasses.preferred.other)
  else s.classAnswer q q.lockClasses.preferred

/-- The note list for one lock class is the note list for the query that names that lock class
alone: `s.answer (q.forClass c) = s.classAnswer q c`. -/
theorem answer_forClass (s : SpendableNotes) (q : NoteListQuery) (c : LockClass) :
    s.answer (q.forClass c) = s.classAnswer q c :=
  rfl

/-- The answer for both lock classes is the function `NoteList.mergeLockClasses` of the answers
for one lock class each, with the order and the bound of the query. -/
theorem answer_of_both {q : NoteListQuery} (h : q.lockClasses.both = true) (s : SpendableNotes) :
    s.answer q =
      NoteList.mergeLockClasses q.order q.maxNotes (s.answer (q.forClass q.lockClasses.preferred))
        (s.answer (q.forClass q.lockClasses.preferred.other)) :=
  ite_eq_left h

/-- With both lock classes, the sorted qualifying set is the merge `q.order.mergeLists` of the
sorted qualifying sets of the queries for each lock class. -/
theorem sorted_of_both {q : NoteListQuery} (h : q.lockClasses.both = true) (s : SpendableNotes) :
    s.sorted q =
      q.order.mergeLists (s.sorted (q.forClass q.lockClasses.preferred))
        (s.sorted (q.forClass q.lockClasses.preferred.other)) :=
  s.orderWhere_of_both h _ _

/-- The note list that storage returns for a query is the note list of the first `q.maxNotes`
notes of its sorted qualifying set: `s.answer q = NoteList.ofSorted (s.sorted q) q.maxNotes`, for
one lock class and for both. -/
theorem answer_eq_ofSorted (s : SpendableNotes) (q : NoteListQuery) :
    s.answer q = NoteList.ofSorted (s.sorted q) q.maxNotes := by
  cases h : q.lockClasses.both with
  | false =>
    rw [answer, ite_eq_right (by rw [h]; exact Bool.false_ne_true), classAnswer]
    congr 1
    rw [sorted, sorted, orderWhere_of_not_both h]
    rfl
  | true =>
    rw [answer_of_both h, answer_forClass, answer_forClass, classAnswer, classAnswer,
      NoteList.mergeLockClasses_ofSorted, sorted_of_both h]

/-! ### The qualifying set -/

/-- A note is in the qualifying set of `q` exactly when it is a spendable note of a lock class
of `q` and qualifies for `q`. -/
theorem mem_qualifying_iff (s : SpendableNotes) (q : NoteListQuery) (note : Note) :
    note ∈ s.qualifying q ↔
      ∃ c, c ∈ q.lockClasses.classes ∧ note ∈ s.notes c ∧ q.qualifies note = true :=
  s.mem_notesWhere_iff _ _ note

/-- Every note of the qualifying set of `q` is a spendable note of a lock class of `q`. -/
theorem mem_notes_of_mem_qualifying {s : SpendableNotes} {q : NoteListQuery} {note : Note}
    (h : note ∈ s.qualifying q) : ∃ c, c ∈ q.lockClasses.classes ∧ note ∈ s.notes c := by
  obtain ⟨c, hc, hmem, _⟩ := (s.mem_qualifying_iff q note).mp h
  exact ⟨c, hc, hmem⟩

/-- No two notes of a qualifying set have the same position. -/
theorem distinctPositions_qualifying (s : SpendableNotes) (q : NoteListQuery) :
    Note.DistinctPositions (s.qualifying q) :=
  s.distinctPositions_notesWhere _ _

/-- Every note of a qualifying set is worth more than the bound `minValue` of the query, so
more than 0. -/
theorem minValue_lt_value_of_mem_qualifying {s : SpendableNotes} {q : NoteListQuery}
    {note : Note} (h : note ∈ s.qualifying q) : q.minValue < note.value := by
  obtain ⟨_, _, _, hq⟩ := (s.mem_qualifying_iff q note).mp h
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
  s.orderWhere_perm _ _ _

/-- The sorted qualifying set is in the order of the query: every note `a` before a note `b`
satisfies `q.order.listsBefore (s.inClass q.lockClasses.preferred) a b = true`. For the two
orders by value, the notes are by value first, then the notes of the preferred lock class before
those of the other lock class, then by position. For `oldestFirst`, the notes of the preferred
lock class come first, each lock class by position. For a query for one lock class, every
qualifying note is a note of the preferred lock class, and the comparison is `q.order.before`
(`NoteOrder.listsBefore_eq_before`). -/
theorem ordered_sorted (s : SpendableNotes) (q : NoteListQuery) :
    (s.sorted q).Pairwise fun a b =>
      q.order.listsBefore (s.inClass q.lockClasses.preferred) a b = true :=
  s.pairwise_orderWhere _ _ _

/-- No two notes of the sorted qualifying set have the same position. -/
theorem distinctPositions_sorted (s : SpendableNotes) (q : NoteListQuery) :
    Note.DistinctPositions (s.sorted q) :=
  Note.DistinctPositions.perm (s.sorted_perm q).symm (s.distinctPositions_qualifying q)

/-- Uniqueness of the sorted qualifying set. Let the list `l` be a permutation of the
qualifying set of `q`, and let every note `a` before a note `b` of `l` satisfy
`q.order.listsBefore (s.inClass q.lockClasses.preferred) a b = true`. Then `l` is the sorted
qualifying set of `q`. -/
theorem sorted_eq_of_perm_of_ordered {s : SpendableNotes} {q : NoteListQuery} {l : List Note}
    (hperm : l.Perm (s.qualifying q))
    (hord : l.Pairwise fun a b => q.order.listsBefore (s.inClass q.lockClasses.preferred) a b) :
    l = s.sorted q :=
  s.eq_orderWhere_of_perm_of_pairwise hperm hord

/-! ### The result -/

/-- The notes of the result of `q` are the first `q.maxNotes` notes of the sorted qualifying
set of `q`. -/
theorem answer_notes (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).notes = (s.sorted q).take q.maxNotes := by
  rw [answer_eq_ofSorted]
  rfl

/-- The remainder of `q` holds the number of the notes of `s.remainderNotes q`, and their total
value checked by `Zatoshis.ofNat?`. -/
theorem answer_remainder (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).remainder =
      { count := (s.remainderNotes q).length
        totalValue := Zatoshis.ofNat? (Note.valueSum (s.remainderNotes q)) } := by
  rw [answer_eq_ofSorted]
  rfl

/-- The result of a query from any list in its order. Let the list `l` be a permutation of the
qualifying set of `q`, and let `l` be in the order of `q` (`SpendableNotes.ordered_sorted`). Then
the result of `q` holds the first `q.maxNotes` notes of `l`, and the remainder holds the number of
the other notes of `l` and their total value checked by `Zatoshis.ofNat?`. -/
theorem answer_eq_of_ordered {s : SpendableNotes} {q : NoteListQuery} {l : List Note}
    (hperm : l.Perm (s.qualifying q))
    (hord : l.Pairwise fun a b => q.order.listsBefore (s.inClass q.lockClasses.preferred) a b) :
    s.answer q =
      { notes := l.take q.maxNotes
        remainder :=
          { count := (l.drop q.maxNotes).length
            totalValue := Zatoshis.ofNat? (Note.valueSum (l.drop q.maxNotes)) } } := by
  rw [answer_eq_ofSorted, sorted_eq_of_perm_of_ordered hperm hord]
  rfl

/-- The result of a query does not depend on the order of the list of a lock class. Let
`s.notes c` be a permutation of `s'.notes c` for each lock class `c`. Then `s` and `s'` have the
same result for every query. -/
theorem answer_eq_of_perm {s s' : SpendableNotes} (hperm : ∀ c, (s.notes c).Perm (s'.notes c))
    (q : NoteListQuery) : s.answer q = s'.answer q := by
  have hqual : (s'.qualifying q).Perm (s.qualifying q) := by
    cases h : q.lockClasses.both with
    | false =>
      rw [qualifying, qualifying, notesWhere_of_not_both h, notesWhere_of_not_both h]
      exact ((hperm _).filter _).symm
    | true =>
      rw [qualifying, qualifying, notesWhere_of_both h, notesWhere_of_both h]
      exact (((hperm _).filter _).append ((hperm _).filter _)).symm
  have hin : s'.inClass q.lockClasses.preferred = s.inClass q.lockClasses.preferred := by
    funext note
    exact decide_eq_decide.mpr (hperm _).mem_iff.symm
  have hord := s'.ordered_sorted q
  rw [hin] at hord
  rw [answer_eq_ofSorted, answer_eq_ofSorted,
    sorted_eq_of_perm_of_ordered ((s'.sorted_perm q).trans hqual) hord]

/-- Every note of the result of `q` is in the qualifying set of `q`. -/
theorem mem_qualifying_of_mem_answer {s : SpendableNotes} {q : NoteListQuery} {note : Note}
    (h : note ∈ (s.answer q).notes) : note ∈ s.qualifying q := by
  rw [answer_notes] at h
  exact (s.sorted_perm q).mem_iff.mp (List.mem_of_mem_take h)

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
    Note.DistinctPositions (s.answer q).notes := by
  rw [answer_notes]
  exact Note.DistinctPositions.sublist (List.take_sublist _ _) (s.distinctPositions_sorted q)

/-- The result of a query is in the order of the query: every note `a` before a note `b` of the
result satisfies `q.order.listsBefore (s.inClass q.lockClasses.preferred) a b = true`. -/
theorem ordered_answer (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).notes.Pairwise fun a b =>
      q.order.listsBefore (s.inClass q.lockClasses.preferred) a b = true := by
  rw [answer_notes]
  exact (s.ordered_sorted q).sublist (List.take_sublist _ _)

/-- `q.order.listsBefore (s.inClass q.lockClasses.preferred) a b` is `true` for every note `a` of
the result of `q` and every note `b` of the remainder of `q`. -/
theorem before_of_mem_answer_of_mem_remainderNotes {s : SpendableNotes} {q : NoteListQuery}
    {a b : Note} (ha : a ∈ (s.answer q).notes) (hb : b ∈ s.remainderNotes q) :
    q.order.listsBefore (s.inClass q.lockClasses.preferred) a b = true := by
  rw [answer_notes] at ha
  exact List.Pairwise.rel_of_mem_take_of_mem_drop
    (R := fun a b => q.order.listsBefore (s.inClass q.lockClasses.preferred) a b = true)
    (s.ordered_sorted q) ha hb

end SpendableNotes

end InputSelection
