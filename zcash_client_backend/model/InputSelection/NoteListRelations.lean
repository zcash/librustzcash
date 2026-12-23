import InputSelection.NoteListAnswerFacts

/-!
# The queries of one call

This module covers one value pool, and the queries of one call, which storage answers from the
same spendable notes (`SpendableNotes`). It defines the spendable notes without the notes at
given positions (`SpendableNotes.excluding`), and the note lists of a call
(`SpendableNotes.noteLists`): one result for each query, in the order of the queries, from the
spendable notes without the excluded positions of the call.

The module holds these theorems:

* a query and the same query in another order have the same qualifying set
  (`SpendableNotes.qualifying_withOrder`), so a note is in the result or the remainder of one
  exactly when it is in the result or the remainder of the other
  (`SpendableNotes.mem_answer_or_mem_remainderNotes_withOrder_iff`), and their remainders have
  the same count (`SpendableNotes.count_withOrder`); the length of one result plus the counts of
  both remainders exceeds the number of qualifying notes by the count of one remainder
  (`SpendableNotes.length_answer_add_count_add_count_withOrder`);
* queries for different lock classes have qualifying sets with no common position
  (`SpendableNotes.position_ne_of_lockClass_ne`);
* the qualifying set of a query without the notes at given positions is the qualifying set of
  the query, minus the notes at those positions (`SpendableNotes.qualifying_excluding`), and
  `s.excluding []` is `s` (`SpendableNotes.excluding_nil`);
* without the positions of the result of a query, the qualifying set of the query holds the
  notes of its remainder (`SpendableNotes.mem_qualifying_excluding_answer_iff`,
  `SpendableNotes.perm_qualifying_excluding_answer`); without the same positions, the qualifying
  set of a query for the other lock class does not change
  (`SpendableNotes.qualifying_excluding_answer_of_lockClass_ne`);
* a call has one note list for each query, and the note list at each index is the result of the
  query at that index (`SpendableNotes.length_noteLists`, `SpendableNotes.getElem_noteLists`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SpendableNotes

/-! ## Queries that differ only in the order -/

/-- A query and the same query in another order have the same qualifying set. -/
theorem qualifying_withOrder (s : SpendableNotes) (q : NoteListQuery) (o : NoteOrder) :
    s.qualifying { q with order := o } = s.qualifying q :=
  rfl

/-- A query and the same query in another order: a note is in the result or in the remainder of
one exactly when it is in the result or in the remainder of the other. -/
theorem mem_answer_or_mem_remainderNotes_withOrder_iff (s : SpendableNotes) (q : NoteListQuery)
    (o : NoteOrder) (note : Note) :
    (note ∈ (s.answer { q with order := o }).notes ∨
        note ∈ s.remainderNotes { q with order := o }) ↔
      (note ∈ (s.answer q).notes ∨ note ∈ s.remainderNotes q) := by
  rw [mem_answer_or_mem_remainderNotes_iff, mem_answer_or_mem_remainderNotes_iff,
    qualifying_withOrder]

/-- A query and the same query in another order have remainders with the same count. -/
theorem count_withOrder (s : SpendableNotes) (q : NoteListQuery) (o : NoteOrder) :
    (s.answer { q with order := o }).remainder.count = (s.answer q).remainder.count := by
  rw [count_answer, count_answer, qualifying_withOrder]

/-- The remainders of a query and of the same query in another order hold notes of one
qualifying set. The number of notes of the result of `q`, plus the count of its remainder,
plus the count of the remainder of the other query, is the number of qualifying notes plus the
count of the remainder of `q`. -/
theorem length_answer_add_count_add_count_withOrder (s : SpendableNotes) (q : NoteListQuery)
    (o : NoteOrder) :
    (s.answer q).notes.length + (s.answer q).remainder.count +
        (s.answer { q with order := o }).remainder.count =
      (s.qualifying q).length + (s.answer q).remainder.count := by
  rw [length_answer_add_count, count_withOrder]

/-! ## Queries for different lock classes -/

/-- Queries for different lock classes have qualifying sets with no common position. The
hypotheses are `q.lockClass ≠ q'.lockClass`, `a ∈ s.qualifying q` and
`b ∈ s.qualifying q'`. The conclusion is `a.position ≠ b.position`. -/
theorem position_ne_of_lockClass_ne {s : SpendableNotes} {q q' : NoteListQuery}
    (hne : q.lockClass ≠ q'.lockClass) {a b : Note} (ha : a ∈ s.qualifying q)
    (hb : b ∈ s.qualifying q') : a.position ≠ b.position :=
  position_ne_of_mem_of_ne hne (mem_notes_of_mem_qualifying ha)
    (mem_notes_of_mem_qualifying hb)

/-! ## Exclusion -/

/-- The spendable notes of a view without the notes at given positions. The argument `s` is the
spendable notes of the value pool, and `positions` is the list of the excluded positions. The
result holds, for each lock class, the notes of `s` of that lock class whose position is not in
`positions`, in the order of `s`. Within one value pool and one view, no two notes have the same
position. -/
def excluding (s : SpendableNotes) (positions : List Nat) : SpendableNotes :=
  { notes := fun c => (s.notes c).filter fun note => !positions.contains note.position
    distinctPositions :=
      Note.DistinctPositions.sublist (List.filter_sublist.append List.filter_sublist)
        s.distinctPositions }

/-- A note is a note of the lock class `c` in `s.excluding positions` exactly when it is a note
of `c` in `s` and its position is not in `positions`. -/
theorem mem_notes_excluding_iff (s : SpendableNotes) (positions : List Nat) (c : LockClass)
    (note : Note) :
    note ∈ (s.excluding positions).notes c ↔ note ∈ s.notes c ∧ note.position ∉ positions := by
  show note ∈ (s.notes c).filter _ ↔ _
  rw [List.mem_filter, Bool.not_eq_true', ← Bool.not_eq_true, List.contains_iff_mem]

/-- The exclusion of no position leaves the spendable notes unchanged: `s.excluding [] = s`. -/
theorem excluding_nil (s : SpendableNotes) : s.excluding [] = s := by
  cases s with
  | mk notes distinctPositions =>
    show SpendableNotes.mk (fun c => (notes c).filter fun _ => true) _ = _
    congr
    funext c
    exact List.filter_eq_self.mpr fun _ _ => rfl

/-- The qualifying set of a query in `s.excluding positions` is the qualifying set of the query
in `s`, without the notes whose position is in `positions`. -/
theorem qualifying_excluding (s : SpendableNotes) (positions : List Nat) (q : NoteListQuery) :
    (s.excluding positions).qualifying q =
      (s.qualifying q).filter fun note => !positions.contains note.position := by
  show ((s.notes q.lockClass).filter _).filter q.qualifies =
    ((s.notes q.lockClass).filter q.qualifies).filter _
  rw [List.filter_filter, List.filter_filter]
  apply List.filter_congr
  intro note _
  exact Bool.and_comm _ _

/-- A note is in the qualifying set of `q` in `s.excluding positions` exactly when it is in the
qualifying set of `q` in `s` and its position is not in `positions`. -/
theorem mem_qualifying_excluding_iff (s : SpendableNotes) (positions : List Nat)
    (q : NoteListQuery) (note : Note) :
    note ∈ (s.excluding positions).qualifying q ↔
      note ∈ s.qualifying q ∧ note.position ∉ positions := by
  rw [qualifying_excluding, List.mem_filter, Bool.not_eq_true', ← Bool.not_eq_true,
    List.contains_iff_mem]

/-- Let no spendable note of the lock class of `q` have its position in `positions`. Then the
qualifying set of `q` in `s.excluding positions` is the qualifying set of `q` in `s`. -/
theorem qualifying_excluding_of_forall {s : SpendableNotes} {positions : List Nat}
    {q : NoteListQuery} (h : ∀ note ∈ s.notes q.lockClass, note.position ∉ positions) :
    (s.excluding positions).qualifying q = s.qualifying q := by
  rw [qualifying_excluding]
  apply List.filter_eq_self.mpr
  intro note hq
  have hc : positions.contains note.position = false :=
    Bool.eq_false_iff.mpr fun hmem =>
      h note (mem_notes_of_mem_qualifying hq) (List.contains_iff_mem.mp hmem)
  rw [hc]
  rfl

/-- A note is in the qualifying set of `q` in `s` without the positions of the result of `q`
exactly when it is a note of the remainder of `q`. -/
theorem mem_qualifying_excluding_answer_iff (s : SpendableNotes) (q : NoteListQuery)
    (note : Note) :
    note ∈ (s.excluding ((s.answer q).notes.map Note.position)).qualifying q ↔
      note ∈ s.remainderNotes q := by
  rw [mem_qualifying_excluding_iff, mem_remainderNotes_iff]
  constructor
  · intro ⟨hq, hpos⟩
    exact ⟨hq, fun hans => hpos (List.mem_map_of_mem hans)⟩
  · intro ⟨hq, hnot⟩
    refine ⟨hq, fun hin => ?_⟩
    obtain ⟨b, hb, hpos⟩ := List.mem_map.mp hin
    have hbn : b = note :=
      (s.distinctPositions_qualifying q).eq_of_position_eq (mem_qualifying_of_mem_answer hb) hq
        hpos
    exact hnot (hbn ▸ hb)

/-- The qualifying set of `q` in `s` without the positions of the result of `q` is a
permutation of the notes of the remainder of `q`. -/
theorem perm_qualifying_excluding_answer (s : SpendableNotes) (q : NoteListQuery) :
    ((s.excluding ((s.answer q).notes.map Note.position)).qualifying q).Perm
      (s.remainderNotes q) :=
  (List.perm_ext_iff_of_nodup (SpendableNotes.distinctPositions_qualifying _ q).nodup
    (Note.DistinctPositions.sublist (List.drop_sublist _ _)
      (s.distinctPositions_sorted q)).nodup).mpr
    (s.mem_qualifying_excluding_answer_iff q)

/-- The qualifying set of `q` in `s` without the positions of the result of `q` has as many
notes as the count of the remainder of `q`. -/
theorem length_qualifying_excluding_answer (s : SpendableNotes) (q : NoteListQuery) :
    ((s.excluding ((s.answer q).notes.map Note.position)).qualifying q).length =
      (s.answer q).remainder.count :=
  (s.perm_qualifying_excluding_answer q).length_eq

/-- The qualifying set of `q` in `s` without the positions of the result of `q` has the total
value of the notes of the remainder of `q`. -/
theorem valueSum_qualifying_excluding_answer (s : SpendableNotes) (q : NoteListQuery) :
    Note.valueSum ((s.excluding ((s.answer q).notes.map Note.position)).qualifying q) =
      Note.valueSum (s.remainderNotes q) :=
  Note.valueSum_eq_of_perm (s.perm_qualifying_excluding_answer q)

/-- The exclusion of the positions of the result of a query for the other lock class. Let `q`
and `q'` be queries for different lock classes. Then the qualifying set of `q` in `s` without
the positions of the result of `q'` is the qualifying set of `q` in `s`. -/
theorem qualifying_excluding_answer_of_lockClass_ne (s : SpendableNotes) {q q' : NoteListQuery}
    (hne : q.lockClass ≠ q'.lockClass) :
    (s.excluding ((s.answer q').notes.map Note.position)).qualifying q = s.qualifying q := by
  apply qualifying_excluding_of_forall
  intro note hmem hin
  obtain ⟨b, hb, hpos⟩ := List.mem_map.mp hin
  exact position_ne_of_mem_of_ne hne hmem
    (mem_notes_of_mem_qualifying (mem_qualifying_of_mem_answer hb)) hpos.symm

/-! ## A call -/

/-- The note lists of one call. The argument `s` is the spendable notes of the value pool,
`positions` is the list of the excluded positions of the call, and `queries` is the list of the
queries of the call. The result holds one note list for each query, in the order of the queries:
the result of the query in `s.excluding positions`. A query that occurs twice has two equal note
lists. -/
def noteLists (s : SpendableNotes) (positions : List Nat) (queries : List NoteListQuery) :
    List NoteList :=
  queries.map (s.excluding positions).answer

/-- A call has one note list for each query. -/
theorem length_noteLists (s : SpendableNotes) (positions : List Nat)
    (queries : List NoteListQuery) : (s.noteLists positions queries).length = queries.length :=
  List.length_map _

/-- The note list at the index `i` of a call is the result of the query at the index `i` in the
spendable notes without the excluded positions of the call. -/
theorem getElem_noteLists (s : SpendableNotes) (positions : List Nat)
    (queries : List NoteListQuery) (i : Nat) (h : i < (s.noteLists positions queries).length) :
    (s.noteLists positions queries)[i] =
      (s.excluding positions).answer
        (queries[i]'(by rw [← length_noteLists s positions]; exact h)) :=
  List.getElem_map _

end SpendableNotes

end InputSelection
