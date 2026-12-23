import InputSelection.NoteListAnswerFacts

/-!
# The two note lists of a search for one value pool

For a search, the wallet makes two queries for each value pool and the lock classes of each attempt
of its policy: one oldest first with the bound `minValue` equal to the floor, and one most valuable
first with the bound `minValue` equal to 0 (`NoteListQuery.oldestFirstQuery`,
`NoteListQuery.mostValuableQuery`). Both have `maxNotes` equal to the cap of the value pool and no
`maxValue`, and the call of a search has no excluded position. The wallet makes no query for a
value pool with the cap 0. This module covers one value pool. It defines the eligible notes of a
lock class, which are worth more than the floor (`SpendableNotes.eligible`), the dust notes of a
lock class, which are worth more than 0 and at most the floor (`SpendableNotes.dust`, with the
predicate `Note.isDust`), and the eligible notes and the dust notes of the lock classes of an
attempt (`SpendableNotes.eligibleFor`, `SpendableNotes.dustFor`). A note worth 0 is neither an
eligible note nor a dust note. The theorems of the most-valuable query are in the module
`MostValuableQuery`.

The module holds these theorems:

* a note qualifies for a query of a search exactly when it is worth more than its bound
  `minValue` (`NoteListQuery.qualifies_forSearch`), so the qualifying set and the sorted qualifying
  set of a query of a search are the notes of its lock classes worth more than that bound
  (`SpendableNotes.qualifying_forSearch`, `SpendableNotes.sorted_forSearch`);
* the qualifying set of the oldest-first query is the list of the eligible notes of its lock
  classes (`SpendableNotes.qualifying_oldestFirstQuery`); its result holds eligible notes only,
  the number of eligible notes is the length of its result plus the count of its remainder, and
  the total value of the eligible notes is the total value of its result plus the total value of
  the notes of its remainder (`SpendableNotes.length_answer_add_count_oldestFirstQuery`,
  `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes_oldestFirstQuery`), which is the
  value of the total value of the remainder when that total value is present
  (`SpendableNotes.valueSum_answer_add_val_oldestFirstQuery`); a present checked total of its
  result is the total value of the eligible notes
  (`SpendableNotes.eq_of_qualifyingTotal?_answer_oldestFirstQuery`);
* the result of a query of a search with the bound `minValue` equal to the floor has the lesser
  of the cap and the number of eligible notes as its length
  (`SpendableNotes.length_answer_forSearch_floor`);
* an eligible note and a dust note of one value pool have different positions
  (`SpendableNotes.position_ne_of_mem_eligible_of_mem_dust`);
* the eligible notes of a lock class have distinct positions and are worth more than the floor
  (`SpendableNotes.distinctPositions_eligible`, `SpendableNotes.floor_lt_value_of_mem_eligible`),
  also the eligible notes of the two lock classes together
  (`SpendableNotes.distinctPositions_eligible_append`),
  and their order most valuable first is ordered most valuable first and is the list of
  `EligibleNotes.byValue` for a value pool whose eligible notes they are
  (`SpendableNotes.mostValuableFirst_sorted`, `SpendableNotes.byValue_notes_eq_sorted`);
* the eligible notes of the lock classes of an attempt in one value pool have distinct positions
  across both lock classes and are worth more than the floor
  (`SpendableNotes.distinctPositions_eligibleFor`,
  `SpendableNotes.floor_lt_value_of_mem_eligibleFor`);
* the eligible notes of more lock classes are worth at least as much
  (`SpendableNotes.valueSum_eligible_le_eligibleFor`, `SpendableNotes.valueSum_eligibleFor_le`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The queries of a search -/

namespace NoteListQuery

/-- A query of a search. The arguments are the lock classes `L` of an attempt, the order `order`,
the bound `minValue`, and the cap `cap` of the value pool. The query holds the lock classes `L`,
the order `order`, the bound `minValue`, no `maxValue`, and `maxNotes` equal to `cap`. The wallet
makes no query for a value pool with the cap 0. -/
def forSearch (L : AttemptLocks) (order : NoteOrder) (minValue cap : Nat) : NoteListQuery :=
  { lockClasses := L
    order := order
    minValue := minValue
    maxValue := none
    maxNotes := cap }

/-- The oldest-first query of a search. The arguments are the lock classes `L` of an attempt, the
floor `floor`, and the cap `cap` of the value pool. The query holds the lock classes `L`, the order
`oldestFirst`, the bound `minValue` equal to `floor`, no `maxValue`, and `maxNotes` equal to
`cap`. -/
def oldestFirstQuery (L : AttemptLocks) (floor cap : Nat) : NoteListQuery :=
  forSearch L .oldestFirst floor cap

/-- The most-valuable query of a search. The arguments are the lock classes `L` of an attempt and
the cap `cap` of the value pool. The query holds the lock classes `L`, the order
`mostValuableFirst`, the bound `minValue` equal to 0, no `maxValue`, and `maxNotes` equal to
`cap`. -/
def mostValuableQuery (L : AttemptLocks) (cap : Nat) : NoteListQuery :=
  forSearch L .mostValuableFirst 0 cap

/-- A note qualifies for a query of a search with the bound `minValue` equal to `m` exactly when
it is worth more than `m`. -/
theorem qualifies_forSearch (L : AttemptLocks) (o : NoteOrder) (m cap : Nat) :
    (forSearch L o m cap).qualifies = fun note => decide (m < note.value) := by
  funext note
  exact Bool.and_true _

end NoteListQuery

/-- Whether a note is a dust note. The argument `floor` is the floor, and `note` is a note. The
result is `true` when `note` is worth more than 0 and at most `floor`. -/
def Note.isDust (floor : Nat) (note : Note) : Bool :=
  decide (0 < note.value) && decide (note.value ≤ floor)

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

/-! ## The eligible notes and the dust notes of the lock classes of an attempt -/

/-- The eligible notes of the lock classes of an attempt in one value pool. The argument `s` is
the spendable notes of the value pool, `L` is the lock classes of the attempt, and `floor` is
the floor. The result is the eligible notes of `L.preferred`, followed by the eligible notes of
the other lock class when `L.both` is `true`: `s.notesWhere L` for the notes worth more than
`floor`. -/
def eligibleFor (s : SpendableNotes) (L : AttemptLocks) (floor : Nat) : List Note :=
  s.notesWhere L fun note => decide (floor < note.value)

/-- With both lock classes, `s.eligibleFor L floor` is the eligible notes of the preferred lock
class followed by those of the other lock class. -/
theorem eligibleFor_of_both {L : AttemptLocks} (h : L.both = true) (s : SpendableNotes)
    (floor : Nat) :
    s.eligibleFor L floor = s.eligible L.preferred floor ++ s.eligible L.preferred.other floor :=
  s.notesWhere_of_both h _

/-- With one lock class, `s.eligibleFor L floor` is the eligible notes of the preferred lock
class. -/
theorem eligibleFor_of_not_both {L : AttemptLocks} (h : L.both = false) (s : SpendableNotes)
    (floor : Nat) : s.eligibleFor L floor = s.eligible L.preferred floor :=
  s.notesWhere_of_not_both h _

/-- The eligible notes of the lock classes of an attempt in one value pool have distinct
positions, across both lock classes. -/
theorem distinctPositions_eligibleFor (s : SpendableNotes) (L : AttemptLocks) (floor : Nat) :
    Note.DistinctPositions (s.eligibleFor L floor) :=
  s.distinctPositions_notesWhere L _

/-- A note is an eligible note of the lock classes `L` exactly when it is an eligible note of a
lock class of `L.classes`. -/
theorem mem_eligibleFor_iff (s : SpendableNotes) (L : AttemptLocks) (floor : Nat) (note : Note) :
    note ∈ s.eligibleFor L floor ↔ ∃ c, c ∈ L.classes ∧ note ∈ s.eligible c floor := by
  rw [eligibleFor, mem_notesWhere_iff]
  simp only [mem_eligible_iff, decide_eq_true_eq]

/-- Every eligible note of the lock classes of an attempt is worth more than the floor. -/
theorem floor_lt_value_of_mem_eligibleFor {s : SpendableNotes} {L : AttemptLocks} {floor : Nat}
    {note : Note} (h : note ∈ s.eligibleFor L floor) : floor < note.value := by
  obtain ⟨_, _, hmem⟩ := (s.mem_eligibleFor_iff L floor note).mp h
  exact floor_lt_value_of_mem_eligible hmem

/-- The eligible notes of a lock class of an attempt are worth at most the eligible notes of the
lock classes of the attempt together: for `c ∈ L.classes`, the total value of
`s.eligible c floor` is at most the total value of `s.eligibleFor L floor`. -/
theorem valueSum_eligible_le_eligibleFor {L : AttemptLocks} {c : LockClass}
    (hc : c ∈ L.classes) (s : SpendableNotes) (floor : Nat) :
    Note.valueSum (s.eligible c floor) ≤ Note.valueSum (s.eligibleFor L floor) := by
  cases h : L.both with
  | false =>
    rw [AttemptLocks.classes_of_not_both h] at hc
    rw [eligibleFor_of_not_both h, List.mem_singleton.mp hc]
    exact Nat.le_refl _
  | true =>
    rw [AttemptLocks.classes_of_both h] at hc
    rw [eligibleFor_of_both h, Note.valueSum_append]
    cases List.mem_cons.mp hc with
    | inl hp =>
      rw [hp]
      exact Nat.le_add_right _ _
    | inr ho =>
      rw [List.mem_singleton.mp ho]
      exact Nat.le_add_left _ _

/-- The eligible notes of more lock classes are worth at least as much. Let `L` and `L'` have the
same preferred lock class, and let `L'.both` be `true` whenever `L.both` is `true`. Then the
eligible notes of `L` are worth at most the eligible notes of `L'`. -/
theorem valueSum_eligibleFor_le {L L' : AttemptLocks} (hp : L.preferred = L'.preferred)
    (hb : L.both = true → L'.both = true) (s : SpendableNotes) (floor : Nat) :
    Note.valueSum (s.eligibleFor L floor) ≤ Note.valueSum (s.eligibleFor L' floor) := by
  cases h : L.both with
  | false =>
    rw [eligibleFor_of_not_both h, hp]
    exact valueSum_eligible_le_eligibleFor (AttemptLocks.preferred_mem_classes L') s floor
  | true =>
    rw [eligibleFor_of_both h, eligibleFor_of_both (hb h), hp]
    exact Nat.le_refl _

/-- The dust notes of the lock classes of an attempt in one value pool. The argument `s` is the
spendable notes of the value pool, `L` is the lock classes of the attempt, and `floor` is the
floor. The result is `s.notesWhere L (Note.isDust floor)`: the dust notes of `L.preferred`,
followed by those of the other lock class when `L.both` is `true`. -/
def dustFor (s : SpendableNotes) (L : AttemptLocks) (floor : Nat) : List Note :=
  s.notesWhere L (Note.isDust floor)

/-- A note is a dust note of the lock classes `L` exactly when it is a dust note of a lock class of
`L.classes`. -/
theorem mem_dustFor_iff (s : SpendableNotes) (L : AttemptLocks) (floor : Nat) (note : Note) :
    note ∈ s.dustFor L floor ↔ ∃ c, c ∈ L.classes ∧ note ∈ s.dust c floor := by
  rw [dustFor, mem_notesWhere_iff]
  simp only [mem_dust_iff, Note.isDust, Bool.and_eq_true, decide_eq_true_eq]

/-- Every dust note of the lock classes of an attempt is worth at most the floor. -/
theorem value_le_of_mem_dustFor {s : SpendableNotes} {L : AttemptLocks} {floor : Nat}
    {note : Note} (h : note ∈ s.dustFor L floor) : note.value ≤ floor := by
  obtain ⟨_, _, hmem⟩ := (s.mem_dustFor_iff L floor note).mp h
  exact value_le_of_mem_dust hmem

/-! ## The qualifying sets of the queries of a search -/

/-- The qualifying set of a query of a search with the bound `minValue` equal to `m` is the list
of the spendable notes of its lock classes that are worth more than `m`. -/
theorem qualifying_forSearch (s : SpendableNotes) (L : AttemptLocks) (o : NoteOrder)
    (m cap : Nat) :
    s.qualifying (forSearch L o m cap) = s.notesWhere L fun note => decide (m < note.value) := by
  rw [qualifying, NoteListQuery.qualifies_forSearch]
  rfl

/-- The sorted qualifying set of a query of a search with the bound `minValue` equal to `m` is the
list of the spendable notes of its lock classes that are worth more than `m` in the order `o`:
`s.orderWhere o L` for those notes. -/
theorem sorted_forSearch (s : SpendableNotes) (L : AttemptLocks) (o : NoteOrder) (m cap : Nat) :
    s.sorted (forSearch L o m cap) = s.orderWhere o L fun note => decide (m < note.value) := by
  rw [sorted, NoteListQuery.qualifies_forSearch]
  rfl

/-- The qualifying set of a query of a search with the bound `minValue` equal to the floor is
the list of the eligible notes of its lock classes. -/
theorem qualifying_forSearch_floor (s : SpendableNotes) (L : AttemptLocks) (o : NoteOrder)
    (floor cap : Nat) :
    s.qualifying (forSearch L o floor cap) = s.eligibleFor L floor :=
  s.qualifying_forSearch L o floor cap

/-- The result of a query of a search with the bound `minValue` equal to the floor has as many
notes as the lesser of the cap and the number of eligible notes of its lock classes. -/
theorem length_answer_forSearch_floor (s : SpendableNotes) (L : AttemptLocks) (o : NoteOrder)
    (floor cap : Nat) :
    (s.answer (forSearch L o floor cap)).notes.length =
      min cap (s.eligibleFor L floor).length := by
  rw [length_answer, qualifying_forSearch_floor]
  rfl

/-! ## The oldest-first query -/

/-- The qualifying set of the oldest-first query of a search is the list of the eligible notes
of its lock classes. -/
theorem qualifying_oldestFirstQuery (s : SpendableNotes) (L : AttemptLocks) (floor cap : Nat) :
    s.qualifying (oldestFirstQuery L floor cap) = s.eligibleFor L floor :=
  s.qualifying_forSearch_floor L .oldestFirst floor cap

/-- The sorted qualifying set of the oldest-first query of a search is the list of the eligible
notes of its lock classes in the order `oldestFirst`: each lock class by position, and with both
lock classes the eligible notes of the preferred lock class first. -/
theorem sorted_oldestFirstQuery (s : SpendableNotes) (L : AttemptLocks) (floor cap : Nat) :
    s.sorted (oldestFirstQuery L floor cap) =
      s.orderWhere .oldestFirst L fun note => decide (floor < note.value) :=
  s.sorted_forSearch L .oldestFirst floor cap

/-- Every note of the result of the oldest-first query of a search is an eligible note of its
lock class. -/
theorem mem_eligible_of_mem_answer_oldestFirstQuery {s : SpendableNotes} {L : AttemptLocks}
    {floor cap : Nat} {note : Note}
    (h : note ∈ (s.answer (oldestFirstQuery L floor cap)).notes) :
    note ∈ s.eligibleFor L floor := by
  rw [← qualifying_oldestFirstQuery s L floor cap]
  exact mem_qualifying_of_mem_answer h

/-- The number of eligible notes of the lock classes of an attempt is the number of notes of the
result of the oldest-first query of a search plus the count of its remainder. -/
theorem length_answer_add_count_oldestFirstQuery (s : SpendableNotes) (L : AttemptLocks)
    (floor cap : Nat) :
    (s.answer (oldestFirstQuery L floor cap)).notes.length +
        (s.answer (oldestFirstQuery L floor cap)).remainder.count =
      (s.eligibleFor L floor).length := by
  rw [length_answer_add_count, qualifying_oldestFirstQuery]

/-- The total value of the eligible notes of the lock classes of an attempt is the total value of
the result of the oldest-first query of a search plus the total value of the notes of its remainder.
-/
theorem valueSum_answer_add_valueSum_remainderNotes_oldestFirstQuery (s : SpendableNotes)
    (L : AttemptLocks) (floor cap : Nat) :
    Note.valueSum (s.answer (oldestFirstQuery L floor cap)).notes +
        Note.valueSum (s.remainderNotes (oldestFirstQuery L floor cap)) =
      Note.valueSum (s.eligibleFor L floor) := by
  rw [valueSum_answer_add_valueSum_remainderNotes, qualifying_oldestFirstQuery]

/-- Let the total value of the remainder of the oldest-first query of a search be present, with
the amount `z`. Then the total value of the eligible notes of its lock classes is the total value
of its result plus the value of `z`. -/
theorem valueSum_answer_add_val_oldestFirstQuery {s : SpendableNotes} {L : AttemptLocks}
    {floor cap : Nat} {z : Zatoshis}
    (h : (s.answer (oldestFirstQuery L floor cap)).remainder.totalValue = some z) :
    Note.valueSum (s.answer (oldestFirstQuery L floor cap)).notes + z.val =
      Note.valueSum (s.eligibleFor L floor) := by
  rw [valueSum_answer_add_val_of_totalValue_eq_some h, qualifying_oldestFirstQuery]

/-- A checked total of the result of the oldest-first query of a search that is present is the
total value of the eligible notes of its lock classes. -/
theorem eq_of_qualifyingTotal?_answer_oldestFirstQuery {s : SpendableNotes} {L : AttemptLocks}
    {floor cap n : Nat} (h : (s.answer (oldestFirstQuery L floor cap)).qualifyingTotal? = some n) :
    n = Note.valueSum (s.eligibleFor L floor) := by
  rw [eq_of_qualifyingTotal?_answer_eq_some h, qualifying_oldestFirstQuery]

/-! ## The eligible notes of a lock class and the eligible notes of an attempt -/

/-- The sorted qualifying set of a query in the order `mostValuableFirst` is ordered most
valuable first. -/
theorem mostValuableFirst_sorted (s : SpendableNotes) {q : NoteListQuery}
    (h : q.order = .mostValuableFirst) : MostValuableFirst (s.sorted q) := by
  have hord := s.ordered_sorted q
  rw [h] at hord
  exact hord.imp fun hab => by
    simp only [NoteOrder.listsBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hab
    omega

/-- Let `e` be eligible notes of an attempt over the floor `floor`, and let the eligible notes
of `e` in the value pool `x` be the eligible notes of the lock class `c`. Then the list of
`e.byValue` for `x` is the sorted qualifying set of the query of a search for `c` alone in the
order `mostValuableFirst` with the bound `minValue` equal to `floor`. -/
theorem byValue_notes_eq_sorted {s : SpendableNotes} {c : LockClass} {floor : Nat}
    {e : EligibleNotes floor} {x : Pool} (hx : e.notes x = s.eligible c floor) (cap : Nat) :
    e.byValue.notes x =
      s.sorted (forSearch (AttemptLocks.alone c) .mostValuableFirst floor cap) := by
  rw [sorted_forSearch, EligibleNotes.byValue_notes, hx]
  rfl

end SpendableNotes

end InputSelection
