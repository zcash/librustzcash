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
* queries for disjoint sets of lock classes have qualifying sets with no common position
  (`SpendableNotes.position_ne_of_classes_disjoint`);
* the qualifying set of a query for one lock class of a query is part of the qualifying set of
  that query (`SpendableNotes.qualifying_forClass_sublist`), so the wallet adds no remainder of a
  query for one lock class to the remainder of the query for both; with both lock classes, the
  notes of the result are the first notes of the merge of the sorted qualifying sets of the
  queries for each lock class (`SpendableNotes.answer_notes_of_both`), and a note of the result is
  a note of the result of the query for one of its lock classes
  (`SpendableNotes.mem_answer_forClass_of_mem_answer`);
* the qualifying set of a query without the notes at given positions is the qualifying set of
  the query, minus the notes at those positions (`SpendableNotes.qualifying_excluding`), and
  `s.excluding []` is `s` (`SpendableNotes.excluding_nil`);
* without the positions of the result of a query, the qualifying set of the query holds the
  notes of its remainder (`SpendableNotes.mem_qualifying_excluding_answer_iff`,
  `SpendableNotes.perm_qualifying_excluding_answer`); without the same positions, the qualifying
  set of a query for other lock classes does not change
  (`SpendableNotes.qualifying_excluding_answer_of_classes_disjoint`);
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

/-! ## Queries for disjoint lock classes -/

/-- Queries for disjoint sets of lock classes have qualifying sets with no common position. The
hypotheses are that no lock class of `q` is a lock class of `q'`, `a ∈ s.qualifying q` and
`b ∈ s.qualifying q'`. The conclusion is `a.position ≠ b.position`. -/
theorem position_ne_of_classes_disjoint {s : SpendableNotes} {q q' : NoteListQuery}
    (hdisj : ∀ c, c ∈ q.lockClasses.classes → c ∉ q'.lockClasses.classes) {a b : Note}
    (ha : a ∈ s.qualifying q) (hb : b ∈ s.qualifying q') : a.position ≠ b.position := by
  obtain ⟨c, hc, ha'⟩ := mem_notes_of_mem_qualifying ha
  obtain ⟨c', hc', hb'⟩ := mem_notes_of_mem_qualifying hb
  exact position_ne_of_mem_of_ne (fun heq : c = c' => hdisj c hc (heq ▸ hc')) ha' hb'

/-! ## A query for both lock classes and the queries for each lock class -/

/-- The qualifying set of a query for one lock class of a query is part of the qualifying set of
that query: for `c ∈ q.lockClasses.classes`, `s.qualifying (q.forClass c)` is a sublist of
`s.qualifying q`. -/
theorem qualifying_forClass_sublist (s : SpendableNotes) (q : NoteListQuery) {c : LockClass}
    (hc : c ∈ q.lockClasses.classes) : (s.qualifying (q.forClass c)).Sublist (s.qualifying q) := by
  have hone : s.qualifying (q.forClass c) = (s.notes c).filter q.qualifies :=
    s.notesWhere_of_not_both (L := AttemptLocks.alone c) rfl q.qualifies
  rw [hone, qualifying, notesWhere, List.flatMap_def]
  exact List.sublist_flatten_of_mem (List.mem_map_of_mem hc)

/-- With both lock classes, the notes of the result are the first `q.maxNotes` notes of the merge
`q.order.mergeLists` of the sorted qualifying sets of the queries for each lock class. -/
theorem answer_notes_of_both {q : NoteListQuery} (h : q.lockClasses.both = true)
    (s : SpendableNotes) :
    (s.answer q).notes =
      (q.order.mergeLists (s.sorted (q.forClass q.lockClasses.preferred))
        (s.sorted (q.forClass q.lockClasses.preferred.other))).take q.maxNotes := by
  rw [answer_notes, sorted_of_both h]

/-- The two answers for one lock class each are enough: a note of the result of `q` is a note of
the result of the query for one of its lock classes, with the same bound. -/
theorem mem_answer_forClass_of_mem_answer {s : SpendableNotes} {q : NoteListQuery} {note : Note}
    (hn : note ∈ (s.answer q).notes) :
    ∃ c, c ∈ q.lockClasses.classes ∧ note ∈ (s.answer (q.forClass c)).notes := by
  cases h : q.lockClasses.both with
  | false =>
    refine ⟨q.lockClasses.preferred, AttemptLocks.preferred_mem_classes _, ?_⟩
    rw [NoteListQuery.forClass_eq_self h]
    exact hn
  | true =>
    rw [answer_of_both h] at hn
    have hm := List.mem_of_mem_take hn
    rw [NoteOrder.mergeLists, List.mem_merge] at hm
    rw [AttemptLocks.classes_of_both h]
    cases hm with
    | inl hp => exact ⟨q.lockClasses.preferred, List.mem_cons_self, hp⟩
    | inr ho => exact ⟨q.lockClasses.preferred.other, List.mem_cons_of_mem _ List.mem_cons_self, ho⟩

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
  have hcomm : ∀ c, ((s.excluding positions).notes c).filter q.qualifies =
      ((s.notes c).filter q.qualifies).filter fun note => !positions.contains note.position := by
    intro c
    show ((s.notes c).filter _).filter _ = _
    rw [List.filter_filter, List.filter_filter]
    exact List.filter_congr fun _ _ => Bool.and_comm _ _
  show (s.excluding positions).notesWhere q.lockClasses q.qualifies =
    (s.notesWhere q.lockClasses q.qualifies).filter _
  cases h : q.lockClasses.both with
  | false =>
    rw [notesWhere_of_not_both h, notesWhere_of_not_both h]
    exact hcomm _
  | true =>
    rw [notesWhere_of_both h, notesWhere_of_both h, List.filter_append, hcomm, hcomm]

/-- A note is in the qualifying set of `q` in `s.excluding positions` exactly when it is in the
qualifying set of `q` in `s` and its position is not in `positions`. -/
theorem mem_qualifying_excluding_iff (s : SpendableNotes) (positions : List Nat)
    (q : NoteListQuery) (note : Note) :
    note ∈ (s.excluding positions).qualifying q ↔
      note ∈ s.qualifying q ∧ note.position ∉ positions := by
  rw [qualifying_excluding, List.mem_filter, Bool.not_eq_true', ← Bool.not_eq_true,
    List.contains_iff_mem]

/-- Let no spendable note of a lock class of `q` have its position in `positions`. Then the
qualifying set of `q` in `s.excluding positions` is the qualifying set of `q` in `s`. -/
theorem qualifying_excluding_of_forall {s : SpendableNotes} {positions : List Nat}
    {q : NoteListQuery}
    (h : ∀ c, c ∈ q.lockClasses.classes → ∀ note ∈ s.notes c, note.position ∉ positions) :
    (s.excluding positions).qualifying q = s.qualifying q := by
  rw [qualifying_excluding]
  apply List.filter_eq_self.mpr
  intro note hq
  obtain ⟨c, hc, hmem⟩ := mem_notes_of_mem_qualifying hq
  have hc : positions.contains note.position = false :=
    Bool.eq_false_iff.mpr fun hin => h c hc note hmem (List.contains_iff_mem.mp hin)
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
      (s.answer q).remainder.count := by
  rw [answer_remainder]
  exact (s.perm_qualifying_excluding_answer q).length_eq

/-- The qualifying set of `q` in `s` without the positions of the result of `q` has the total
value of the notes of the remainder of `q`. -/
theorem valueSum_qualifying_excluding_answer (s : SpendableNotes) (q : NoteListQuery) :
    Note.valueSum ((s.excluding ((s.answer q).notes.map Note.position)).qualifying q) =
      Note.valueSum (s.remainderNotes q) :=
  Note.valueSum_eq_of_perm (s.perm_qualifying_excluding_answer q)

/-- The exclusion of the positions of the result of a query for other lock classes. Let no lock
class of `q` be a lock class of `q'`. Then the qualifying set of `q` in `s` without the positions
of the result of `q'` is the qualifying set of `q` in `s`. -/
theorem qualifying_excluding_answer_of_classes_disjoint (s : SpendableNotes)
    {q q' : NoteListQuery} (hdisj : ∀ c, c ∈ q.lockClasses.classes → c ∉ q'.lockClasses.classes) :
    (s.excluding ((s.answer q').notes.map Note.position)).qualifying q = s.qualifying q := by
  apply qualifying_excluding_of_forall
  intro c hc note hmem hin
  obtain ⟨b, hb, hpos⟩ := List.mem_map.mp hin
  obtain ⟨c', hc', hb'⟩ := mem_notes_of_mem_qualifying (mem_qualifying_of_mem_answer hb)
  exact position_ne_of_mem_of_ne (fun heq : c = c' => hdisj c hc (heq ▸ hc')) hmem hb' hpos.symm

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
