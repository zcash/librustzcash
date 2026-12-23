import InputSelection.SearchLists

/-!
# The most-valuable query of a search

This module covers one value pool and the most-valuable query of a search
(`NoteListQuery.mostValuableQuery`), with the bound `minValue` equal to 0. Its qualifying set holds
the eligible notes and the dust notes.

The module holds these theorems:

* the qualifying set of the most-valuable query is a permutation of the eligible notes and the
  dust notes of the lock class (`SpendableNotes.perm_qualifying_mostValuableQuery`); its sorted
  qualifying set is the sorted eligible notes followed by the sorted dust notes
  (`SpendableNotes.sorted_mostValuableQuery`), so every eligible note of its result comes before
  every dust note (`SpendableNotes.eligible_before_dust_answer_mostValuableQuery`);
* the eligible notes of the result of the most-valuable query are the result of the same query
  with the bound `minValue` equal to the floor
  (`SpendableNotes.filter_answer_mostValuableQuery`);
* the result of the most-valuable query holds a dust note exactly when the lock class has fewer
  eligible notes than the cap and has a dust note
  (`SpendableNotes.exists_dust_mem_answer_mostValuableQuery_iff`);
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
notes of its lock class followed by the dust notes of its lock class, for every floor. -/
theorem perm_qualifying_mostValuableQuery (s : SpendableNotes) (c : LockClass)
    (floor cap : Nat) :
    (s.qualifying (mostValuableQuery c cap)).Perm (s.eligible c floor ++ s.dust c floor) := by
  have h := List.filter_append_perm (fun note : Note => decide (floor < note.value))
    ((s.notes c).filter fun note => decide (0 < note.value))
  rw [List.filter_filter, List.filter_filter] at h
  have he : ((s.notes c).filter fun note =>
      decide (floor < note.value) && decide (0 < note.value)) = s.eligible c floor :=
    List.filter_congr fun note _ => by
      rw [Bool.eq_iff_iff, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq]
      omega
  have hd : ((s.notes c).filter fun note =>
      (!decide (floor < note.value)) && decide (0 < note.value)) = s.dust c floor :=
    List.filter_congr fun note _ => by
      rw [Bool.eq_iff_iff, Bool.and_eq_true, Bool.and_eq_true, Bool.not_eq_true',
        decide_eq_false_iff_not, decide_eq_true_eq, decide_eq_true_eq]
      omega
  rw [he, hd] at h
  rw [mostValuableQuery, qualifying_forSearch]
  exact h.symm

/-- A note is in the qualifying set of the most-valuable query of a search exactly when it is
an eligible note or a dust note of its lock class. -/
theorem mem_qualifying_mostValuableQuery_iff (s : SpendableNotes) (c : LockClass)
    (floor cap : Nat) (note : Note) :
    note ∈ s.qualifying (mostValuableQuery c cap) ↔
      note ∈ s.eligible c floor ∨ note ∈ s.dust c floor := by
  rw [(s.perm_qualifying_mostValuableQuery c floor cap).mem_iff, List.mem_append]

/-- The sorted qualifying set of the most-valuable query of a search is the sorted qualifying set
of the same query with the bound `minValue` equal to the floor, followed by the dust notes of its
lock class sorted by `Note.mostValuableBefore`. -/
theorem sorted_mostValuableQuery (s : SpendableNotes) (c : LockClass) (floor cap : Nat) :
    s.sorted (mostValuableQuery c cap) =
      s.sorted (forSearch c .mostValuableFirst floor cap) ++
        (s.dust c floor).mergeSort Note.mostValuableBefore := by
  symm
  apply s.sorted_eq_of_perm_of_ordered
  · refine ((s.sorted_perm _).append (List.mergeSort_perm _ _)).trans ?_
    rw [qualifying_forSearch_floor]
    exact (s.perm_qualifying_mostValuableQuery c floor cap).symm
  · show NoteOrder.mostValuableFirst.Ordered (_ ++ _)
    unfold NoteOrder.Ordered
    rw [List.pairwise_append]
    refine ⟨s.ordered_sorted (forSearch c .mostValuableFirst floor cap),
      List.pairwise_mergeSort (le := Note.mostValuableBefore)
        (fun _ _ _ => Note.mostValuableBefore_trans)
        Note.mostValuableBefore_total _, ?_⟩
    intro a ha b hb
    have ha' : a ∈ s.eligible c floor := by
      rw [← qualifying_forSearch_floor s c .mostValuableFirst floor cap]
      exact (s.sorted_perm _).mem_iff.mp ha
    have hfa := floor_lt_value_of_mem_eligible ha'
    have hfb := value_le_of_mem_dust (List.mem_mergeSort.mp hb)
    show Note.mostValuableBefore a b = true
    simp only [Note.mostValuableBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
    omega

/-- The notes of the result of the most-valuable query of a search are the notes of the result
of the same query with the bound `minValue` equal to the floor, followed by the first `cap - n`
dust notes of its lock class sorted by `Note.mostValuableBefore`, where `n` is the number of
eligible notes of the lock class. -/
theorem answer_mostValuableQuery_notes (s : SpendableNotes) (c : LockClass) (floor cap : Nat) :
    (s.answer (mostValuableQuery c cap)).notes =
      (s.answer (forSearch c .mostValuableFirst floor cap)).notes ++
        ((s.dust c floor).mergeSort Note.mostValuableBefore).take
          (cap - (s.eligible c floor).length) := by
  have hlen : (s.sorted (forSearch c .mostValuableFirst floor cap)).length =
      (s.eligible c floor).length := by
    rw [(s.sorted_perm _).length_eq, qualifying_forSearch_floor]
  rw [answer_notes, sorted_mostValuableQuery s c floor cap, List.take_append, answer_notes,
    hlen]
  rfl

/-- In the result of the most-valuable query of a search, every eligible note comes before every
dust note: for two notes `a` before `b` in the result, if `b` is worth more than the floor, then
`a` is worth more than the floor. -/
theorem eligible_before_dust_answer_mostValuableQuery (s : SpendableNotes) (c : LockClass)
    (floor cap : Nat) :
    (s.answer (mostValuableQuery c cap)).notes.Pairwise
      fun a b => floor < b.value → floor < a.value :=
  (s.ordered_answer (mostValuableQuery c cap)).imp fun hab hfb =>
    Nat.lt_of_lt_of_le hfb (Note.value_le_of_mostValuableBefore hab)

/-- The eligible notes of the result of the most-valuable query of a search are the notes of the
result of the same query with the bound `minValue` equal to the floor. -/
theorem filter_answer_mostValuableQuery (s : SpendableNotes) (c : LockClass) (floor cap : Nat) :
    (s.answer (mostValuableQuery c cap)).notes.filter
        (fun note => decide (floor < note.value)) =
      (s.answer (forSearch c .mostValuableFirst floor cap)).notes := by
  rw [answer_mostValuableQuery_notes s c floor cap, List.filter_append]
  have hself : (s.answer (forSearch c .mostValuableFirst floor cap)).notes.filter
      (fun note => decide (floor < note.value)) =
      (s.answer (forSearch c .mostValuableFirst floor cap)).notes := by
    apply List.filter_eq_self.mpr
    intro note h
    have hq := mem_qualifying_of_mem_answer h
    rw [qualifying_forSearch_floor] at hq
    exact decide_eq_true (floor_lt_value_of_mem_eligible hq)
  have hnil : (((s.dust c floor).mergeSort Note.mostValuableBefore).take
      (cap - (s.eligible c floor).length)).filter (fun note => decide (floor < note.value)) =
      [] := by
    apply List.filter_eq_nil_iff.mpr
    intro note h hlt
    have hle := value_le_of_mem_dust (List.mem_mergeSort.mp (List.mem_of_mem_take h))
    have hlt' : floor < note.value := of_decide_eq_true hlt
    omega
  rw [hself, hnil, List.append_nil]

/-- The result of the most-valuable query of a search holds a note worth at most the floor
exactly when the lock class has fewer eligible notes than the cap and has a dust note. -/
theorem exists_dust_mem_answer_mostValuableQuery_iff (s : SpendableNotes) (c : LockClass)
    (floor cap : Nat) :
    (∃ note ∈ (s.answer (mostValuableQuery c cap)).notes, note.value ≤ floor) ↔
      (s.eligible c floor).length < cap ∧ s.dust c floor ≠ [] := by
  rw [answer_mostValuableQuery_notes s c floor cap]
  constructor
  · intro ⟨note, hmem, hle⟩
    cases List.mem_append.mp hmem with
    | inl h =>
      have hq := mem_qualifying_of_mem_answer h
      rw [qualifying_forSearch_floor] at hq
      have hlt := floor_lt_value_of_mem_eligible hq
      omega
    | inr h =>
      have hne := List.ne_nil_of_mem h
      rw [ne_eq, List.take_eq_nil_iff, not_or] at hne
      obtain ⟨hk, hsorted⟩ := hne
      refine ⟨by omega, fun hnil => hsorted ?_⟩
      rw [hnil, List.mergeSort_nil]
  · intro ⟨hlt, hne⟩
    have hsorted : (s.dust c floor).mergeSort Note.mostValuableBefore ≠ [] := by
      intro hnil
      have hlen := List.length_mergeSort (le := Note.mostValuableBefore) (s.dust c floor)
      rw [hnil, List.length_nil] at hlen
      exact hne (List.eq_nil_of_length_eq_zero hlen.symm)
    have htake : ((s.dust c floor).mergeSort Note.mostValuableBefore).take
        (cap - (s.eligible c floor).length) ≠ [] := by
      rw [ne_eq, List.take_eq_nil_iff, not_or]
      exact ⟨by omega, hsorted⟩
    obtain ⟨note, hmem⟩ := List.exists_mem_of_ne_nil _ htake
    exact ⟨note, List.mem_append_right _ hmem,
      value_le_of_mem_dust (List.mem_mergeSort.mp (List.mem_of_mem_take hmem))⟩

/-- The result of the most-valuable query of a search holds a note worth at most the floor only
if the lock class has fewer eligible notes than the cap. -/
theorem lt_cap_of_mem_answer_mostValuableQuery {s : SpendableNotes} {c : LockClass}
    {floor cap : Nat} {note : Note}
    (hmem : note ∈ (s.answer (mostValuableQuery c cap)).notes) (hle : note.value ≤ floor) :
    (s.eligible c floor).length < cap := by
  obtain ⟨hlt, _⟩ :=
    (s.exists_dust_mem_answer_mostValuableQuery_iff c floor cap).mp ⟨note, hmem, hle⟩
  exact hlt

/-- The number of notes of the result of the most-valuable query of a search plus the count of
its remainder is the number of eligible notes plus the number of dust notes of its lock
class. -/
theorem length_answer_add_count_mostValuableQuery (s : SpendableNotes) (c : LockClass)
    (floor cap : Nat) :
    (s.answer (mostValuableQuery c cap)).notes.length +
        (s.answer (mostValuableQuery c cap)).remainder.count =
      (s.eligible c floor).length + (s.dust c floor).length := by
  rw [length_answer_add_count, (s.perm_qualifying_mostValuableQuery c floor cap).length_eq,
    List.length_append]

/-- The total value of the result of the most-valuable query of a search plus the total value
of the notes of its remainder is the total value of the eligible notes plus the total value of
the dust notes of its lock class. -/
theorem valueSum_answer_add_valueSum_remainderNotes_mostValuableQuery (s : SpendableNotes)
    (c : LockClass) (floor cap : Nat) :
    Note.valueSum (s.answer (mostValuableQuery c cap)).notes +
        Note.valueSum (s.remainderNotes (mostValuableQuery c cap)) =
      Note.valueSum (s.eligible c floor) + Note.valueSum (s.dust c floor) := by
  rw [valueSum_answer_add_valueSum_remainderNotes,
    Note.valueSum_eq_of_perm (s.perm_qualifying_mostValuableQuery c floor cap),
    Note.valueSum_append]

end SpendableNotes

end InputSelection
