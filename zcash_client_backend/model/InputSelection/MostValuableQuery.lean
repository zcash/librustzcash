import InputSelection.SearchLists

/-!
# The most-valuable query of a search

This module covers one value pool and the most-valuable query of a search for the lock classes of
an attempt (`NoteListQuery.mostValuableQuery`), with the bound `minValue` equal to 0. Its qualifying
set holds the eligible notes and the dust notes of those lock classes.

The module holds these theorems:

* the qualifying set of the most-valuable query is a permutation of the eligible notes and the
  dust notes of its lock classes (`SpendableNotes.perm_qualifying_mostValuableQuery`); its sorted
  qualifying set is the sorted eligible notes followed by the dust notes in the same order
  (`SpendableNotes.sorted_mostValuableQuery`), so every eligible note of its result comes before
  every dust note (`SpendableNotes.eligible_before_dust_answer_mostValuableQuery`);
* the eligible notes of the result of the most-valuable query are the result of the same query
  with the bound `minValue` equal to the floor
  (`SpendableNotes.filter_answer_mostValuableQuery`);
* the result of the most-valuable query holds a dust note exactly when the lock classes of the
  query together have fewer eligible notes than the cap and have a dust note
  (`SpendableNotes.exists_dust_mem_answer_mostValuableQuery_iff`): with both lock classes, the one
  list holds a dust note only when the two lock classes together have fewer eligible notes than
  the cap;
* the length of the result of the most-valuable query plus the count of its remainder is the
  number of eligible notes plus the number of dust notes, and the same holds for the total values
  of the result and of the notes of the remainder
  (`SpendableNotes.length_answer_add_count_mostValuableQuery`,
  `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes_mostValuableQuery`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

open NoteListQuery (forSearch mostValuableQuery)

namespace SpendableNotes

/-! ## The most-valuable query -/

/-- The qualifying set of the most-valuable query of a search is a permutation of the eligible
notes of its lock classes followed by the dust notes of its lock classes, for every floor. -/
theorem perm_qualifying_mostValuableQuery (s : SpendableNotes) (L : AttemptLocks)
    (floor cap : Nat) :
    (s.qualifying (mostValuableQuery L cap)).Perm (s.eligibleFor L floor ++ s.dustFor L floor) := by
  have h := s.notesWhere_perm_split L (fun note => decide (0 < note.value))
    (fun note => decide (floor < note.value))
  have he : (fun note : Note => decide (0 < note.value) && decide (floor < note.value)) =
      fun note => decide (floor < note.value) := by
    funext note
    rw [Bool.eq_iff_iff, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq]
    omega
  have hd : (fun note : Note => decide (0 < note.value) && !decide (floor < note.value)) =
      Note.isDust floor := by
    funext note
    rw [Note.isDust, Bool.eq_iff_iff, Bool.and_eq_true, Bool.and_eq_true, Bool.not_eq_true',
      decide_eq_false_iff_not, decide_eq_true_eq, decide_eq_true_eq]
    omega
  rw [he, hd] at h
  rw [mostValuableQuery, qualifying_forSearch]
  exact h

/-- A note is in the qualifying set of the most-valuable query of a search exactly when it is
an eligible note or a dust note of its lock classes. -/
theorem mem_qualifying_mostValuableQuery_iff (s : SpendableNotes) (L : AttemptLocks)
    (floor cap : Nat) (note : Note) :
    note ∈ s.qualifying (mostValuableQuery L cap) ↔
      note ∈ s.eligibleFor L floor ∨ note ∈ s.dustFor L floor := by
  rw [(s.perm_qualifying_mostValuableQuery L floor cap).mem_iff, List.mem_append]

/-- Every note of `s.orderWhere .mostValuableFirst L (Note.isDust floor)` is a dust note of the lock
classes `L`. -/
theorem mem_dustFor_of_mem_orderWhere_isDust {s : SpendableNotes} {L : AttemptLocks}
    {floor : Nat} {note : Note} (h : note ∈ s.orderWhere .mostValuableFirst L (Note.isDust floor)) :
    note ∈ s.dustFor L floor :=
  (s.orderWhere_perm _ L _).mem_iff.mp h

/-- The sorted qualifying set of the most-valuable query of a search is the sorted qualifying set
of the same query with the bound `minValue` equal to the floor, followed by the dust notes of its
lock classes in the order `s.orderWhere .mostValuableFirst L`. -/
theorem sorted_mostValuableQuery (s : SpendableNotes) (L : AttemptLocks) (floor cap : Nat) :
    s.sorted (mostValuableQuery L cap) =
      s.sorted (forSearch L .mostValuableFirst floor cap) ++
        s.orderWhere .mostValuableFirst L (Note.isDust floor) := by
  symm
  apply s.sorted_eq_of_perm_of_ordered
  · refine ((s.sorted_perm _).append (s.orderWhere_perm _ _ _)).trans ?_
    rw [qualifying_forSearch_floor]
    exact (s.perm_qualifying_mostValuableQuery L floor cap).symm
  · rw [List.pairwise_append]
    refine ⟨s.ordered_sorted (forSearch L .mostValuableFirst floor cap),
      s.pairwise_orderWhere _ L _, ?_⟩
    intro a ha b hb
    have ha' : a ∈ s.eligibleFor L floor := by
      rw [← qualifying_forSearch_floor s L .mostValuableFirst floor cap]
      exact (s.sorted_perm _).mem_iff.mp ha
    have hfa := floor_lt_value_of_mem_eligibleFor ha'
    have hfb := value_le_of_mem_dustFor (mem_dustFor_of_mem_orderWhere_isDust hb)
    show NoteOrder.mostValuableFirst.listsBefore _ a b = true
    simp only [NoteOrder.listsBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
    omega

/-- The notes of the result of the most-valuable query of a search are the notes of the result
of the same query with the bound `minValue` equal to the floor, followed by the first `cap - n`
dust notes of its lock classes in the order `s.orderWhere .mostValuableFirst L`, where `n` is the
number of eligible notes of the lock classes. -/
theorem answer_mostValuableQuery_notes (s : SpendableNotes) (L : AttemptLocks) (floor cap : Nat) :
    (s.answer (mostValuableQuery L cap)).notes =
      (s.answer (forSearch L .mostValuableFirst floor cap)).notes ++
        (s.orderWhere .mostValuableFirst L (Note.isDust floor)).take
          (cap - (s.eligibleFor L floor).length) := by
  have hlen : (s.sorted (forSearch L .mostValuableFirst floor cap)).length =
      (s.eligibleFor L floor).length := by
    rw [(s.sorted_perm _).length_eq, qualifying_forSearch_floor]
  rw [answer_notes, sorted_mostValuableQuery s L floor cap, List.take_append, answer_notes,
    hlen]
  rfl

/-- In the result of the most-valuable query of a search, every eligible note comes before every
dust note: for two notes `a` before `b` in the result, if `b` is worth more than the floor, then
`a` is worth more than the floor. -/
theorem eligible_before_dust_answer_mostValuableQuery (s : SpendableNotes) (L : AttemptLocks)
    (floor cap : Nat) :
    (s.answer (mostValuableQuery L cap)).notes.Pairwise
      fun a b => floor < b.value → floor < a.value :=
  (s.ordered_answer (mostValuableQuery L cap)).imp fun hab hfb => by
    simp only [mostValuableQuery, forSearch, NoteOrder.listsBefore, Bool.or_eq_true,
      Bool.and_eq_true, decide_eq_true_eq] at hab
    omega

/-- The eligible notes of the result of the most-valuable query of a search are the notes of the
result of the same query with the bound `minValue` equal to the floor. -/
theorem filter_answer_mostValuableQuery (s : SpendableNotes) (L : AttemptLocks) (floor cap : Nat) :
    (s.answer (mostValuableQuery L cap)).notes.filter
        (fun note => decide (floor < note.value)) =
      (s.answer (forSearch L .mostValuableFirst floor cap)).notes := by
  rw [answer_mostValuableQuery_notes s L floor cap, List.filter_append]
  have hself : (s.answer (forSearch L .mostValuableFirst floor cap)).notes.filter
      (fun note => decide (floor < note.value)) =
      (s.answer (forSearch L .mostValuableFirst floor cap)).notes := by
    apply List.filter_eq_self.mpr
    intro note h
    have hq := mem_qualifying_of_mem_answer h
    rw [qualifying_forSearch_floor] at hq
    exact decide_eq_true (floor_lt_value_of_mem_eligibleFor hq)
  have hnil : ((s.orderWhere .mostValuableFirst L (Note.isDust floor)).take
      (cap - (s.eligibleFor L floor).length)).filter (fun note => decide (floor < note.value)) =
      [] := by
    apply List.filter_eq_nil_iff.mpr
    intro note h hlt
    have hle := value_le_of_mem_dustFor
      (mem_dustFor_of_mem_orderWhere_isDust (List.mem_of_mem_take h))
    have hlt' : floor < note.value := of_decide_eq_true hlt
    omega
  rw [hself, hnil, List.append_nil]

/-- The result of the most-valuable query of a search holds a note worth at most the floor
exactly when the lock classes of the query together have fewer eligible notes than the cap and
have a dust note. -/
theorem exists_dust_mem_answer_mostValuableQuery_iff (s : SpendableNotes) (L : AttemptLocks)
    (floor cap : Nat) :
    (∃ note ∈ (s.answer (mostValuableQuery L cap)).notes, note.value ≤ floor) ↔
      (s.eligibleFor L floor).length < cap ∧ s.dustFor L floor ≠ [] := by
  rw [answer_mostValuableQuery_notes s L floor cap]
  have hlen := (s.orderWhere_perm .mostValuableFirst L (Note.isDust floor)).length_eq
  constructor
  · intro ⟨note, hmem, hle⟩
    cases List.mem_append.mp hmem with
    | inl h =>
      have hq := mem_qualifying_of_mem_answer h
      rw [qualifying_forSearch_floor] at hq
      have hlt := floor_lt_value_of_mem_eligibleFor hq
      omega
    | inr h =>
      have hne := List.ne_nil_of_mem h
      rw [ne_eq, List.take_eq_nil_iff, not_or] at hne
      obtain ⟨hk, hsorted⟩ := hne
      refine ⟨by omega, fun hnil => hsorted ?_⟩
      apply List.eq_nil_of_length_eq_zero
      rw [hlen, ← dustFor, hnil, List.length_nil]
  · intro ⟨hlt, hne⟩
    have hsorted : s.orderWhere .mostValuableFirst L (Note.isDust floor) ≠ [] := by
      intro hnil
      rw [hnil, List.length_nil] at hlen
      exact hne (List.eq_nil_of_length_eq_zero hlen.symm)
    have htake : (s.orderWhere .mostValuableFirst L (Note.isDust floor)).take
        (cap - (s.eligibleFor L floor).length) ≠ [] := by
      rw [ne_eq, List.take_eq_nil_iff, not_or]
      exact ⟨by omega, hsorted⟩
    obtain ⟨note, hmem⟩ := List.exists_mem_of_ne_nil _ htake
    exact ⟨note, List.mem_append_right _ hmem, value_le_of_mem_dustFor
      (mem_dustFor_of_mem_orderWhere_isDust (List.mem_of_mem_take hmem))⟩

/-- The result of the most-valuable query of a search holds a note worth at most the floor only
if the lock classes of the query together have fewer eligible notes than the cap. -/
theorem lt_cap_of_mem_answer_mostValuableQuery {s : SpendableNotes} {L : AttemptLocks}
    {floor cap : Nat} {note : Note}
    (hmem : note ∈ (s.answer (mostValuableQuery L cap)).notes) (hle : note.value ≤ floor) :
    (s.eligibleFor L floor).length < cap := by
  obtain ⟨hlt, _⟩ :=
    (s.exists_dust_mem_answer_mostValuableQuery_iff L floor cap).mp ⟨note, hmem, hle⟩
  exact hlt

/-- The number of notes of the result of the most-valuable query of a search plus the count of
its remainder is the number of eligible notes plus the number of dust notes of its lock
classes. -/
theorem length_answer_add_count_mostValuableQuery (s : SpendableNotes) (L : AttemptLocks)
    (floor cap : Nat) :
    (s.answer (mostValuableQuery L cap)).notes.length +
        (s.answer (mostValuableQuery L cap)).remainder.count =
      (s.eligibleFor L floor).length + (s.dustFor L floor).length := by
  rw [length_answer_add_count, (s.perm_qualifying_mostValuableQuery L floor cap).length_eq,
    List.length_append]

/-- The total value of the result of the most-valuable query of a search plus the total value
of the notes of its remainder is the total value of the eligible notes plus the total value of
the dust notes of its lock classes. -/
theorem valueSum_answer_add_valueSum_remainderNotes_mostValuableQuery (s : SpendableNotes)
    (L : AttemptLocks) (floor cap : Nat) :
    Note.valueSum (s.answer (mostValuableQuery L cap)).notes +
        Note.valueSum (s.remainderNotes (mostValuableQuery L cap)) =
      Note.valueSum (s.eligibleFor L floor) + Note.valueSum (s.dustFor L floor) := by
  rw [valueSum_answer_add_valueSum_remainderNotes,
    Note.valueSum_eq_of_perm (s.perm_qualifying_mostValuableQuery L floor cap),
    Note.valueSum_append]

end SpendableNotes

end InputSelection
