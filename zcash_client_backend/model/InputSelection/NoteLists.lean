import InputSelection.MostValuable

/-!
# The note lists that storage returns for one value pool

This module covers one value pool. It defines the lock classes of a note (`LockClass`) and the
other lock class (`LockClass.other`), the spendable notes of the value pool in one view of the
wallet (`SpendableNotes`), the orders of a
note list (`NoteOrder`), a query for a note list (`NoteListQuery`), the qualifying set of a query
(`SpendableNotes.qualifying`), the qualifying set in the order of the query
(`SpendableNotes.sorted`), and the note list that storage returns for a query
(`SpendableNotes.answer`): the first `maxNotes` notes of the sorted qualifying set, and the
remainder.

A spendable note of the value pool in a call is a note that the account received there, that is
unspent, whose nullifier and position storage knows, for which storage can produce a witness at
the anchor height, and that satisfies the confirmations rule. The structure `SpendableNotes`
holds the spendable notes that have a lock class. In the model, these notes are given. The
qualifying set of a query holds the spendable notes of its lock class that are within its bounds
on the value. The remainder of a query is the number of the qualifying notes that are not in the
result, and their total value as an amount, absent when that total exceeds `MAX_MONEY`.

The module holds these theorems:

* each order is total on notes with distinct positions: the sorted qualifying set is a
  permutation of the qualifying set (`SpendableNotes.sorted_perm`) and is in the order of the
  query (`SpendableNotes.ordered_sorted`), and every list with these two properties is the
  sorted qualifying set (`NoteOrder.eq_of_perm_of_ordered`,
  `SpendableNotes.sorted_eq_of_perm_of_ordered`); the qualifying set and the order determine the
  sorted qualifying set, and with the bound `maxNotes` they determine the result
  (`SpendableNotes.answer_eq_of_ordered`);
* a list sorted by `List.mergeSort` in an order is the only list in that order with its notes
  (`NoteOrder.ordered_mergeSort`, `NoteOrder.mergeSort_eq_of_perm_of_ordered`), and the merge of
  two sorted lists whose notes have distinct positions is their concatenation sorted
  (`NoteOrder.merge_mergeSort`);
* the spendable notes of a lock class and of the other lock class together have distinct
  positions (`SpendableNotes.distinctPositions_notes_append_other`);
* the result of a query does not depend on the order of the list of a lock class
  (`SpendableNotes.answer_eq_of_perm`);
* the result holds qualifying notes only, at most `maxNotes` of them, exactly `maxNotes` when
  the qualifying set has at least that many, at distinct positions, and in the order of the
  query (`SpendableNotes.mem_qualifying_of_mem_answer`, `SpendableNotes.length_answer`,
  `SpendableNotes.distinctPositions_answer`, `SpendableNotes.ordered_answer`); with the bound
  `maxNotes` equal to 0, the result is empty (`SpendableNotes.answer_of_maxNotes_eq_zero`);
* the length of the result plus the count of the remainder is the number of qualifying notes,
  and the total value of the result plus the total value of the notes of the remainder is the
  total value of the qualifying notes (`SpendableNotes.length_answer_add_count`,
  `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes`);
* the total value of the remainder is absent exactly when the total value of the notes of the
  remainder exceeds `MAX_MONEY`, and otherwise has that total as its value
  (`SpendableNotes.totalValue_eq_none_iff`, `SpendableNotes.val_of_totalValue_eq_some`,
  `SpendableNotes.valueSum_answer_add_val_of_totalValue_eq_some`);
* the checked total of a note list (`NoteList.qualifyingTotal?`) is absent exactly when the total
  value of its remainder is absent (`NoteList.qualifyingTotal?_eq_none_iff`); the checked total
  of a result is the total value of the qualifying set when the total value of the remainder is
  present, and is absent exactly when that total value is absent
  (`SpendableNotes.qualifyingTotal?_answer_of_totalValue_eq_some`,
  `SpendableNotes.qualifyingTotal?_answer_eq_none_iff`,
  `SpendableNotes.eq_of_qualifyingTotal?_answer_eq_some`);
* the remainder is empty, with the count 0 and the total value 0, exactly when the qualifying
  set has at most `maxNotes` notes (`SpendableNotes.remainder_eq_empty_iff`).

The module `NoteListRelations` defines a call, and holds the theorems about two queries of one
call.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Lock classes -/

/-- The lock class of a spendable note. A note is unlocked when it carries no lock, or when the
expiry height of its lock is below the target height. A note is admitted-locked when it carries a
lock that has not expired and the wallet admits the owner of the lock under its policy for locked
notes. No note has both lock classes. A spendable note whose lock has not expired and belongs to
an owner that the wallet does not admit has no lock class. A note whose lock has expired is
unlocked, whoever owns the lock. In the model, the lock class of each note is given. -/
inductive LockClass where
  /-- The note carries no lock, or the expiry height of its lock is below the target height. -/
  | unlocked
  /-- The note carries a lock that has not expired, and the wallet admits the owner of the
  lock under its policy for locked notes. -/
  | admittedLocked
  deriving DecidableEq, Repr

/-- The other lock class. The argument is a lock class. The result is `admittedLocked` for
`unlocked`, and `unlocked` for `admittedLocked`. -/
def LockClass.other : LockClass → LockClass
  | .unlocked => .admittedLocked
  | .admittedLocked => .unlocked

/-! ## The spendable notes of a value pool in one view -/

/-- The spendable notes of one value pool in one view of the wallet that have a lock class. A
spendable note of the value pool is a note that the account received in the value pool, that is
unspent, whose nullifier and position storage knows, for which storage can produce a witness at
the anchor height, and that satisfies the confirmations rule. The structure holds, for each lock
class, the list of the spendable notes of that lock class. A spendable note whose lock has not
expired and belongs to an owner that the wallet does not admit is in neither list. No two notes
of the two lists together have the same position. A note can have any value, also the value 0.
The notes of a wallet are worth at most `MAX_MONEY` each. The model does not assume this bound:
a value of this structure can hold a note worth more, and a result then holds that note. No
theorem of the model has the bound as a hypothesis. Storage answers every query of one call from
one value of this structure. -/
structure SpendableNotes where
  /-- For each lock class, the spendable notes of that lock class. -/
  notes : LockClass → List Note
  /-- No two notes of the two lists together have the same position. -/
  distinctPositions : Note.DistinctPositions (notes .unlocked ++ notes .admittedLocked)

namespace SpendableNotes

/-- No two spendable notes of one lock class have the same position. -/
theorem distinctPositions_notes (s : SpendableNotes) (c : LockClass) :
    Note.DistinctPositions (s.notes c) := by
  cases c
  · exact Note.DistinctPositions.sublist (List.sublist_append_left _ _) s.distinctPositions
  · exact Note.DistinctPositions.sublist (List.sublist_append_right _ _) s.distinctPositions

/-- Spendable notes of two different lock classes have different positions. The hypotheses are
`c ≠ c'`, `a ∈ s.notes c` and `b ∈ s.notes c'`. The conclusion is
`a.position ≠ b.position`. -/
theorem position_ne_of_mem_of_ne {s : SpendableNotes} {c c' : LockClass} (hne : c ≠ c')
    {a b : Note} (ha : a ∈ s.notes c) (hb : b ∈ s.notes c') : a.position ≠ b.position := by
  have hd : ((s.notes .unlocked).map Note.position ++
      (s.notes .admittedLocked).map Note.position).Nodup := by
    rw [← List.map_append]
    exact s.distinctPositions
  obtain ⟨_, _, hdisj⟩ := List.nodup_append.mp hd
  cases c with
  | unlocked =>
    cases c' with
    | unlocked => exact absurd rfl hne
    | admittedLocked => exact hdisj _ (List.mem_map_of_mem ha) _ (List.mem_map_of_mem hb)
  | admittedLocked =>
    cases c' with
    | unlocked =>
      exact fun h => hdisj _ (List.mem_map_of_mem hb) _ (List.mem_map_of_mem ha) h.symm
    | admittedLocked => exact absurd rfl hne

/-- The spendable notes of a lock class and of the other lock class together have distinct
positions. -/
theorem distinctPositions_notes_append_other (s : SpendableNotes) (c : LockClass) :
    Note.DistinctPositions (s.notes c ++ s.notes c.other) := by
  cases c with
  | unlocked => exact s.distinctPositions
  | admittedLocked => exact Note.DistinctPositions.perm List.perm_append_comm s.distinctPositions

end SpendableNotes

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

/-! ### The remainder -/

/-- A note is a note of the remainder of `q` exactly when it is in the qualifying set of `q`
and not in the result of `q`. -/
theorem mem_remainderNotes_iff (s : SpendableNotes) (q : NoteListQuery) (note : Note) :
    note ∈ s.remainderNotes q ↔ note ∈ s.qualifying q ∧ note ∉ (s.answer q).notes := by
  have hnodup : ((s.sorted q).take q.maxNotes ++ (s.sorted q).drop q.maxNotes).Nodup := by
    rw [List.take_append_drop]
    exact (s.distinctPositions_sorted q).nodup
  obtain ⟨_, _, hdisj⟩ := List.nodup_append.mp hnodup
  constructor
  · intro h
    exact ⟨(s.sorted_perm q).mem_iff.mp (List.mem_of_mem_drop h),
      fun h' => hdisj note h' note h rfl⟩
  · intro ⟨hq, hn⟩
    have hs : note ∈ (s.sorted q).take q.maxNotes ++ (s.sorted q).drop q.maxNotes := by
      rw [List.take_append_drop]
      exact (s.sorted_perm q).mem_iff.mpr hq
    cases List.mem_append.mp hs with
    | inl h => exact absurd h hn
    | inr h => exact h

/-- A note is in the result of `q` or in its remainder exactly when it is in the qualifying set
of `q`. -/
theorem mem_answer_or_mem_remainderNotes_iff (s : SpendableNotes) (q : NoteListQuery)
    (note : Note) :
    note ∈ (s.answer q).notes ∨ note ∈ s.remainderNotes q ↔ note ∈ s.qualifying q := by
  rw [answer_notes, remainderNotes, ← List.mem_append, List.take_append_drop]
  exact (s.sorted_perm q).mem_iff

/-- The number of notes of the result of `q` plus the count of its remainder is the number of
notes of the qualifying set of `q`. -/
theorem length_answer_add_count (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).notes.length + (s.answer q).remainder.count = (s.qualifying q).length := by
  rw [answer_notes, answer_remainder, remainderNotes, ← List.length_append,
    List.take_append_drop, (s.sorted_perm q).length_eq]

/-- The total value of the result of `q` plus the total value of the notes of its remainder is
the total value of the qualifying set of `q`. -/
theorem valueSum_answer_add_valueSum_remainderNotes (s : SpendableNotes) (q : NoteListQuery) :
    Note.valueSum (s.answer q).notes + Note.valueSum (s.remainderNotes q) =
      Note.valueSum (s.qualifying q) := by
  rw [answer_notes, remainderNotes, ← Note.valueSum_append, List.take_append_drop,
    Note.valueSum_eq_of_perm (s.sorted_perm q)]

/-- The total value of the remainder of `q` is absent exactly when the total value of the notes
of the remainder exceeds `MAX_MONEY`. -/
theorem totalValue_eq_none_iff (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).remainder.totalValue = none ↔ MAX_MONEY < Note.valueSum (s.remainderNotes q) :=
  Zatoshis.ofNat?_eq_none_iff _

/-- A total value of the remainder of `q` that is present has the total value of the notes of
the remainder as its value. -/
theorem val_of_totalValue_eq_some {s : SpendableNotes} {q : NoteListQuery} {z : Zatoshis}
    (h : (s.answer q).remainder.totalValue = some z) :
    z.val = Note.valueSum (s.remainderNotes q) :=
  Zatoshis.val_of_ofNat?_eq_some h

/-- Let the total value of the remainder of `q` be present, with the amount `z`. Then the total
value of the result of `q` plus the value of `z` is the total value of the qualifying set of
`q`. The sum can exceed `MAX_MONEY`. -/
theorem valueSum_answer_add_val_of_totalValue_eq_some {s : SpendableNotes} {q : NoteListQuery}
    {z : Zatoshis} (h : (s.answer q).remainder.totalValue = some z) :
    Note.valueSum (s.answer q).notes + z.val = Note.valueSum (s.qualifying q) := by
  rw [val_of_totalValue_eq_some h]
  exact s.valueSum_answer_add_valueSum_remainderNotes q

/-- The count of the remainder of `q` is the number of notes of the qualifying set of `q`
minus `q.maxNotes`, and 0 when this difference is negative. -/
theorem count_answer (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).remainder.count = (s.qualifying q).length - q.maxNotes := by
  rw [answer_remainder, remainderNotes, List.length_drop, (s.sorted_perm q).length_eq]

/-- Let the total value of the remainder of `q` be present. Then the checked total of the result
of `q` is the total value of the qualifying set of `q`. -/
theorem qualifyingTotal?_answer_of_totalValue_eq_some {s : SpendableNotes} {q : NoteListQuery}
    {z : Zatoshis} (h : (s.answer q).remainder.totalValue = some z) :
    (s.answer q).qualifyingTotal? = some (Note.valueSum (s.qualifying q)) := by
  unfold NoteList.qualifyingTotal?
  rw [h, Option.map_some, valueSum_answer_add_val_of_totalValue_eq_some h]

/-- The checked total of the result of `q` is absent exactly when the total value of the
remainder of `q` is absent, that is, when the total value of the notes of the remainder exceeds
`MAX_MONEY`. -/
theorem qualifyingTotal?_answer_eq_none_iff (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).qualifyingTotal? = none ↔ MAX_MONEY < Note.valueSum (s.remainderNotes q) := by
  unfold NoteList.qualifyingTotal?
  rw [Option.map_eq_none_iff, totalValue_eq_none_iff]

/-- A checked total of the result of `q` that is present is the total value of the qualifying
set of `q`. -/
theorem eq_of_qualifyingTotal?_answer_eq_some {s : SpendableNotes} {q : NoteListQuery} {n : Nat}
    (h : (s.answer q).qualifyingTotal? = some n) : n = Note.valueSum (s.qualifying q) := by
  cases ht : (s.answer q).remainder.totalValue with
  | none =>
    have hnone : (s.answer q).qualifyingTotal? = none := by
      unfold NoteList.qualifyingTotal?
      rw [ht, Option.map_none]
    rw [hnone] at h
    cases h
  | some z =>
    rw [qualifyingTotal?_answer_of_totalValue_eq_some ht] at h
    exact (Option.some.inj h).symm

/-- The remainder of `q` is empty, with the count 0 and the total value `some 0`, exactly when
the qualifying set of `q` has at most `q.maxNotes` notes. -/
theorem remainder_eq_empty_iff (s : SpendableNotes) (q : NoteListQuery) :
    (s.answer q).remainder = { count := 0, totalValue := some ⟨0, Nat.zero_le MAX_MONEY⟩ } ↔
      (s.qualifying q).length ≤ q.maxNotes := by
  constructor
  · intro h
    have hc : (s.answer q).remainder.count = 0 := by rw [h]
    rw [count_answer] at hc
    omega
  · intro h
    have hnil : s.remainderNotes q = [] :=
      List.drop_eq_nil_of_le (by rw [(s.sorted_perm q).length_eq]; exact h)
    rw [answer_remainder, hnil]
    rfl

end SpendableNotes

end InputSelection
