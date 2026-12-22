import InputSelection.NoteLists

/-!
# The two note lists of a search for one value pool and one lock class

For a search, the wallet makes two queries for each value pool and each lock class: one oldest
first with the bound `minValue` equal to the floor, and one most valuable first with the bound
`minValue` equal to 0 (`NoteListQuery.oldestFirstQuery`, `NoteListQuery.mostValuableQuery`).
Both have `maxNotes` equal to the cap of the value pool and no `maxValue`, and the call of a
search has no excluded position. The wallet makes no query for a value pool with the cap 0.
This module covers one value pool and one lock class. It defines the eligible notes of a lock
class, which are worth more than the floor (`SpendableNotes.eligible`), and the dust notes of a
lock class, which are worth more than 0 and at most the floor (`SpendableNotes.dust`). A note
worth 0 is neither an eligible note nor a dust note.

The module holds these theorems:

* the qualifying set of the oldest-first query is the list of the eligible notes of the lock
  class (`SpendableNotes.qualifying_oldestFirstQuery`); its result holds eligible notes only,
  the number of eligible notes is the length of its result plus the count of its remainder, and
  the total value of the eligible notes is the total value of its result plus the total value of
  the notes of its remainder (`SpendableNotes.length_answer_add_count_oldestFirstQuery`,
  `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes_oldestFirstQuery`), which is the
  value of the total value of the remainder when that total value is present
  (`SpendableNotes.valueSum_answer_add_val_oldestFirstQuery`); a present checked total of its
  result is the total value of the eligible notes
  (`SpendableNotes.eq_of_qualifyingTotal?_answer_oldestFirstQuery`);
* the qualifying set of the most-valuable query is a permutation of the eligible notes and the
  dust notes of the lock class (`SpendableNotes.perm_qualifying_mostValuableQuery`); its sorted
  qualifying set is the sorted eligible notes followed by the sorted dust notes
  (`SpendableNotes.sorted_mostValuableQuery`), so every eligible note of its result comes before
  every dust note (`SpendableNotes.eligible_before_dust_answer_mostValuableQuery`);
* the eligible notes of the result of the most-valuable query are the result of the same query
  with the bound `minValue` equal to the floor
  (`SpendableNotes.filter_answer_mostValuableQuery`), and their number is the lesser of the cap
  and the number of eligible notes (`SpendableNotes.length_answer_forSearch_floor`);
* the result of the most-valuable query holds a dust note exactly when the lock class has fewer
  eligible notes than the cap and has a dust note
  (`SpendableNotes.exists_dust_mem_answer_mostValuableQuery_iff`);
* the length of the result of the most-valuable query plus the count of its remainder is the
  number of eligible notes plus the number of dust notes, and the same holds for the total values
  of the result and of the notes of the remainder
  (`SpendableNotes.length_answer_add_count_mostValuableQuery`,
  `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes_mostValuableQuery`);
* an eligible note and a dust note of one value pool have different positions
  (`SpendableNotes.position_ne_of_mem_eligible_of_mem_dust`);
* the eligible notes of a lock class have distinct positions and are worth more than the floor
  (`SpendableNotes.distinctPositions_eligible`, `SpendableNotes.floor_lt_value_of_mem_eligible`),
  also the eligible notes of the two lock classes together
  (`SpendableNotes.distinctPositions_eligible_append`),
  and their order most valuable first is ordered most valuable first and is the list of
  `EligibleNotes.byValue` for a value pool whose eligible notes they are
  (`SpendableNotes.mostValuableFirst_sorted`, `SpendableNotes.byValue_notes_eq_sorted`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The queries of a search -/

namespace NoteListQuery

/-- A query of a search. The arguments are the lock class `c`, the order `order`, the bound
`minValue`, and the cap `cap` of the value pool. The query holds the lock class `c`, the order
`order`, the bound `minValue`, no `maxValue`, and `maxNotes` equal to `cap`. The wallet makes no
query for a value pool with the cap 0. -/
def forSearch (c : LockClass) (order : NoteOrder) (minValue cap : Nat) : NoteListQuery :=
  { lockClass := c
    order := order
    minValue := minValue
    maxValue := none
    maxNotes := cap }

/-- The oldest-first query of a search. The arguments are the lock class `c`, the floor
`floor`, and the cap `cap` of the value pool. The query holds the lock class `c`, the order
`oldestFirst`, the bound `minValue` equal to `floor`, no `maxValue`, and `maxNotes` equal to
`cap`. -/
def oldestFirstQuery (c : LockClass) (floor cap : Nat) : NoteListQuery :=
  forSearch c .oldestFirst floor cap

/-- The most-valuable query of a search. The arguments are the lock class `c` and the cap `cap`
of the value pool. The query holds the lock class `c`, the order `mostValuableFirst`, the bound
`minValue` equal to 0, no `maxValue`, and `maxNotes` equal to `cap`. -/
def mostValuableQuery (c : LockClass) (cap : Nat) : NoteListQuery :=
  forSearch c .mostValuableFirst 0 cap

end NoteListQuery

namespace SpendableNotes

open NoteListQuery (forSearch oldestFirstQuery mostValuableQuery)

/-! ## Eligible notes and dust notes of a lock class -/

/-- The eligible notes of a lock class. The argument `s` is the spendable notes of the value
pool, `c` is the lock class, and `floor` is the floor. The result is the list of the spendable
notes of the lock class `c` that are worth more than `floor`, in the order of `s.notes c`. -/
def eligible (s : SpendableNotes) (c : LockClass) (floor : Nat) : List Note :=
  (s.notes c).filter fun note => decide (floor < note.value)

/-- The dust notes of a lock class. The argument `s` is the spendable notes of the value pool,
`c` is the lock class, and `floor` is the floor. The result is the list of the spendable notes of
the lock class `c` that are worth more than 0 and at most `floor`, in the order of
`s.notes c`. -/
def dust (s : SpendableNotes) (c : LockClass) (floor : Nat) : List Note :=
  (s.notes c).filter fun note => decide (0 < note.value) && decide (note.value ≤ floor)

/-- A note is an eligible note of the lock class `c` exactly when it is a spendable note of `c`
worth more than `floor`. -/
theorem mem_eligible_iff (s : SpendableNotes) (c : LockClass) (floor : Nat) (note : Note) :
    note ∈ s.eligible c floor ↔ note ∈ s.notes c ∧ floor < note.value := by
  rw [eligible, List.mem_filter, decide_eq_true_eq]

/-- A note is a dust note of the lock class `c` exactly when it is a spendable note of `c` worth
more than 0 and at most `floor`. -/
theorem mem_dust_iff (s : SpendableNotes) (c : LockClass) (floor : Nat) (note : Note) :
    note ∈ s.dust c floor ↔ note ∈ s.notes c ∧ 0 < note.value ∧ note.value ≤ floor := by
  rw [dust, List.mem_filter, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq]

/-- Every eligible note of a lock class is worth more than the floor. -/
theorem floor_lt_value_of_mem_eligible {s : SpendableNotes} {c : LockClass} {floor : Nat}
    {note : Note} (h : note ∈ s.eligible c floor) : floor < note.value := by
  obtain ⟨_, hlt⟩ := (s.mem_eligible_iff c floor note).mp h
  exact hlt

/-- Every dust note of a lock class is worth at most the floor. -/
theorem value_le_of_mem_dust {s : SpendableNotes} {c : LockClass} {floor : Nat} {note : Note}
    (h : note ∈ s.dust c floor) : note.value ≤ floor := by
  obtain ⟨_, _, hle⟩ := (s.mem_dust_iff c floor note).mp h
  exact hle

/-- A note worth 0 is neither an eligible note nor a dust note of any lock class. -/
theorem not_mem_eligible_dust_of_value_eq_zero (s : SpendableNotes) (c : LockClass)
    (floor : Nat) {note : Note} (h : note.value = 0) :
    note ∉ s.eligible c floor ∧ note ∉ s.dust c floor := by
  rw [mem_eligible_iff, mem_dust_iff]
  omega

/-- An eligible note and a dust note of the spendable notes of one value pool have different
positions. Let `e` be an eligible note of the lock class `c` and `d` a dust note of the lock class
`c'`, over the same floor. Then `e.position ≠ d.position`. -/
theorem position_ne_of_mem_eligible_of_mem_dust {s : SpendableNotes} {c c' : LockClass}
    {floor : Nat} {e d : Note} (he : e ∈ s.eligible c floor) (hd : d ∈ s.dust c' floor) :
    e.position ≠ d.position := by
  intro hpos
  obtain ⟨he', hlt⟩ := (s.mem_eligible_iff c floor e).mp he
  obtain ⟨hd', _, hle⟩ := (s.mem_dust_iff c' floor d).mp hd
  by_cases hcc : c = c'
  · rw [hcc] at he'
    have hed := (s.distinctPositions_notes c').eq_of_position_eq he' hd' hpos
    rw [hed] at hlt
    omega
  · exact position_ne_of_mem_of_ne hcc he' hd' hpos

/-- No two eligible notes of a lock class have the same position. -/
theorem distinctPositions_eligible (s : SpendableNotes) (c : LockClass) (floor : Nat) :
    Note.DistinctPositions (s.eligible c floor) :=
  Note.DistinctPositions.sublist List.filter_sublist (s.distinctPositions_notes c)

/-- The eligible notes of the two lock classes together have distinct positions. -/
theorem distinctPositions_eligible_append (s : SpendableNotes) (floor : Nat) :
    Note.DistinctPositions (s.eligible .unlocked floor ++ s.eligible .admittedLocked floor) :=
  Note.DistinctPositions.sublist (List.filter_sublist.append List.filter_sublist)
    s.distinctPositions

/-! ## The qualifying sets of the queries of a search -/

/-- The qualifying set of a query of a search with the bound `minValue` equal to `m` is the list
of the spendable notes of its lock class that are worth more than `m`. -/
theorem qualifying_forSearch (s : SpendableNotes) (c : LockClass) (o : NoteOrder)
    (m cap : Nat) :
    s.qualifying (forSearch c o m cap) =
      (s.notes c).filter fun note => decide (m < note.value) := by
  unfold qualifying
  apply List.filter_congr
  intro note _
  show (decide (m < note.value) && true) = decide (m < note.value)
  rw [Bool.and_true]

/-- The qualifying set of a query of a search with the bound `minValue` equal to the floor is
the list of the eligible notes of its lock class. -/
theorem qualifying_forSearch_floor (s : SpendableNotes) (c : LockClass) (o : NoteOrder)
    (floor cap : Nat) :
    s.qualifying (forSearch c o floor cap) = s.eligible c floor :=
  s.qualifying_forSearch c o floor cap

/-- The result of a query of a search with the bound `minValue` equal to the floor has as many
notes as the lesser of the cap and the number of eligible notes of its lock class. -/
theorem length_answer_forSearch_floor (s : SpendableNotes) (c : LockClass) (o : NoteOrder)
    (floor cap : Nat) :
    (s.answer (forSearch c o floor cap)).notes.length =
      min cap (s.eligible c floor).length := by
  rw [length_answer, qualifying_forSearch_floor]
  rfl

/-! ## The oldest-first query -/

/-- The qualifying set of the oldest-first query of a search is the list of the eligible notes
of its lock class. -/
theorem qualifying_oldestFirstQuery (s : SpendableNotes) (c : LockClass) (floor cap : Nat) :
    s.qualifying (oldestFirstQuery c floor cap) = s.eligible c floor :=
  s.qualifying_forSearch_floor c .oldestFirst floor cap

/-- The sorted qualifying set of the oldest-first query of a search is the list of the eligible
notes of its lock class sorted by position. -/
theorem sorted_oldestFirstQuery (s : SpendableNotes) (c : LockClass) (floor cap : Nat) :
    s.sorted (oldestFirstQuery c floor cap) =
      (s.eligible c floor).mergeSort NoteOrder.oldestFirst.before := by
  rw [sorted, qualifying_oldestFirstQuery]
  rfl

/-- Every note of the result of the oldest-first query of a search is an eligible note of its
lock class. -/
theorem mem_eligible_of_mem_answer_oldestFirstQuery {s : SpendableNotes} {c : LockClass}
    {floor cap : Nat} {note : Note}
    (h : note ∈ (s.answer (oldestFirstQuery c floor cap)).notes) :
    note ∈ s.eligible c floor := by
  rw [← qualifying_oldestFirstQuery s c floor cap]
  exact mem_qualifying_of_mem_answer h

/-- The number of eligible notes of a lock class is the number of notes of the result of the
oldest-first query of a search plus the count of its remainder. -/
theorem length_answer_add_count_oldestFirstQuery (s : SpendableNotes) (c : LockClass)
    (floor cap : Nat) :
    (s.answer (oldestFirstQuery c floor cap)).notes.length +
        (s.answer (oldestFirstQuery c floor cap)).remainder.count =
      (s.eligible c floor).length := by
  rw [length_answer_add_count, qualifying_oldestFirstQuery]

/-- The total value of the eligible notes of a lock class is the total value of the result of
the oldest-first query of a search plus the total value of the notes of its remainder. -/
theorem valueSum_answer_add_valueSum_remainderNotes_oldestFirstQuery (s : SpendableNotes)
    (c : LockClass) (floor cap : Nat) :
    Note.valueSum (s.answer (oldestFirstQuery c floor cap)).notes +
        Note.valueSum (s.remainderNotes (oldestFirstQuery c floor cap)) =
      Note.valueSum (s.eligible c floor) := by
  rw [valueSum_answer_add_valueSum_remainderNotes, qualifying_oldestFirstQuery]

/-- Let the total value of the remainder of the oldest-first query of a search be present, with
the amount `z`. Then the total value of the eligible notes of its lock class is the total value
of its result plus the value of `z`. -/
theorem valueSum_answer_add_val_oldestFirstQuery {s : SpendableNotes} {c : LockClass}
    {floor cap : Nat} {z : Zatoshis}
    (h : (s.answer (oldestFirstQuery c floor cap)).remainder.totalValue = some z) :
    Note.valueSum (s.answer (oldestFirstQuery c floor cap)).notes + z.val =
      Note.valueSum (s.eligible c floor) := by
  rw [valueSum_answer_add_val_of_totalValue_eq_some h, qualifying_oldestFirstQuery]

/-- A checked total of the result of the oldest-first query of a search that is present is the
total value of the eligible notes of its lock class. -/
theorem eq_of_qualifyingTotal?_answer_oldestFirstQuery {s : SpendableNotes} {c : LockClass}
    {floor cap n : Nat} (h : (s.answer (oldestFirstQuery c floor cap)).qualifyingTotal? = some n) :
    n = Note.valueSum (s.eligible c floor) := by
  rw [eq_of_qualifyingTotal?_answer_eq_some h, qualifying_oldestFirstQuery]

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

/-! ## The eligible notes of a lock class and the eligible notes of an attempt -/

/-- The sorted qualifying set of a query in the order `mostValuableFirst` is ordered most
valuable first. -/
theorem mostValuableFirst_sorted (s : SpendableNotes) {q : NoteListQuery}
    (h : q.order = .mostValuableFirst) : MostValuableFirst (s.sorted q) := by
  have hord := s.ordered_sorted q
  rw [h] at hord
  exact hord.mostValuableFirst

/-- The sorted qualifying set of a query of a search in the order `mostValuableFirst` with the
bound `minValue` equal to the floor is the list of the eligible notes of its lock class sorted
by `Note.mostValuableBefore`. -/
theorem sorted_forSearch_floor_mostValuableFirst (s : SpendableNotes) (c : LockClass)
    (floor cap : Nat) :
    s.sorted (forSearch c .mostValuableFirst floor cap) =
      (s.eligible c floor).mergeSort Note.mostValuableBefore := by
  rw [sorted, qualifying_forSearch_floor]
  rfl

/-- Let `e` be eligible notes of an attempt over the floor `floor`, and let the eligible notes
of `e` in the value pool `x` be the eligible notes of the lock class `c`. Then the list of
`e.byValue` for `x` is the sorted qualifying set of the query of a search in the order
`mostValuableFirst` with the bound `minValue` equal to `floor`. -/
theorem byValue_notes_eq_sorted {s : SpendableNotes} {c : LockClass} {floor : Nat}
    {e : EligibleNotes floor} {x : Pool} (hx : e.notes x = s.eligible c floor) (cap : Nat) :
    e.byValue.notes x = s.sorted (forSearch c .mostValuableFirst floor cap) := by
  rw [sorted_forSearch_floor_mostValuableFirst, ← hx]
  rfl

end SpendableNotes

end InputSelection
