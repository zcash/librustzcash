import InputSelection.NoteLists

/-!
# The remainder of the note list that storage returns for one value pool

This module covers one value pool. It holds the theorems about the remainder of the note list that
storage returns for a query (`SpendableNotes.answer`, `SpendableNotes.remainderNotes` of the module
`NoteLists`):

* a note is a note of the remainder exactly when it is a qualifying note that is not in the result
  (`SpendableNotes.mem_remainderNotes_iff`, `SpendableNotes.mem_answer_or_mem_remainderNotes_iff`),
  and the count of the remainder is the number of qualifying notes minus `maxNotes`, and 0 when
  this difference is negative (`SpendableNotes.count_answer`);
* the length of the result plus the count of the remainder is the number of qualifying notes,
  and the total value of the result plus the total value of the notes of the remainder is the
  total value of the qualifying notes (`SpendableNotes.length_answer_add_count`,
  `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes`);
* the total value of the remainder is absent exactly when the total value of the notes of the
  remainder exceeds `MAX_MONEY`, and otherwise has that total as its value
  (`SpendableNotes.totalValue_eq_none_iff`, `SpendableNotes.val_of_totalValue_eq_some`,
  `SpendableNotes.valueSum_answer_add_val_of_totalValue_eq_some`);
* the checked total of a result is the total value of the qualifying set when the total value of
  the remainder is present, and is absent exactly when that total value is absent
  (`SpendableNotes.qualifyingTotal?_answer_of_totalValue_eq_some`,
  `SpendableNotes.qualifyingTotal?_answer_eq_none_iff`,
  `SpendableNotes.eq_of_qualifyingTotal?_answer_eq_some`);
* the remainder is empty, with the count 0 and the total value 0, exactly when the qualifying
  set has at most `maxNotes` notes (`SpendableNotes.remainder_eq_empty_iff`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SpendableNotes

/-! ### The remainder -/

/-- A note is a note of the remainder of `q` exactly when it is in the qualifying set of `q`
and not in the result of `q`. -/
theorem mem_remainderNotes_iff (s : SpendableNotes) (q : NoteListQuery) (note : Note) :
    note ∈ s.remainderNotes q ↔ note ∈ s.qualifying q ∧ note ∉ (s.answer q).notes := by
  rw [answer_notes]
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
    (s.answer q).remainder.totalValue = none ↔ MAX_MONEY < Note.valueSum (s.remainderNotes q) := by
  rw [answer_remainder]
  exact Zatoshis.ofNat?_eq_none_iff _

/-- A total value of the remainder of `q` that is present has the total value of the notes of
the remainder as its value. -/
theorem val_of_totalValue_eq_some {s : SpendableNotes} {q : NoteListQuery} {z : Zatoshis}
    (h : (s.answer q).remainder.totalValue = some z) :
    z.val = Note.valueSum (s.remainderNotes q) := by
  rw [answer_remainder] at h
  exact Zatoshis.val_of_ofNat?_eq_some h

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
