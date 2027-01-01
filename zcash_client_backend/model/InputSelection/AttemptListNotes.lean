import InputSelection.AttemptLists

/-!
# The note lists of an attempt, its eligible notes, and the notes and the length of the lists

This module covers several value pools. It holds the theorems that relate the note lists of an
attempt (`SearchLists.eligibleByValue`, `SearchLists.eligibleByAge`) to the eligible notes of the
attempt, and the theorems about the notes and the length of the note lists of the attempt:

* the list by value, the eligible notes of the most-valuable list for the lock classes of the
  attempt, is the first notes, up to the cap, of the eligible notes of those lock classes by value,
  among notes of equal value the notes of the preferred lock class first, and within one lock class
  by position (`WalletView.eligibleByValue_searchLists_eq_orderWhere`); with both lock classes, it
  is the first notes of the stable merge by value of the eligible notes of the two lock classes
  (`WalletView.eligibleByValue_searchLists_of_both`), and the notes of the function
  `NoteList.mergeLockClasses` of the answers by value for each lock class
  (`WalletView.eligibleByValue_searchLists_eq_mergeLockClasses`); the list by age with both lock
  classes is the notes of that function of the oldest-first answers for each lock class
  (`WalletView.eligibleByAge_searchLists_eq_mergeLockClasses`); in a source value pool, it is the
  first notes, up to the cap, of the arrangement `WalletView.attemptByValue` of the eligible notes
  of the attempt (`WalletView.eligibleByValue_searchLists`); the list by age is the first notes, up
  to the cap, of the order by age (`WalletView.eligibleByAge_searchLists`); with one lock class, the
  two lists are the first notes of the two orders of the eligible notes of that lock class
  (`WalletView.eligibleByValue_searchLists_of_not_both`,
  `WalletView.eligibleByAge_searchLists_of_not_both`);
* the most-valuable list with its dust notes holds, up to the cap, the first notes of the
  spendable notes of the lock classes of the attempt worth more than 0, in the same order, and its
  eligible notes are the list by value (`WalletView.byValueWithDust_searchLists`,
  `WalletView.filter_byValueWithDust_searchLists`);
* no dust note enters a note list of the attempt: every note of a note list of the attempt is an
  eligible note of the attempt (`WalletView.mem_attemptEligible_of_mem_eligibleByValue`,
  `WalletView.floor_lt_value_of_mem_eligibleByValue`, and the same for the list by age), and the
  notes of a note list of the attempt have distinct positions
  (`WalletView.distinctPositions_eligibleByValue`, `WalletView.distinctPositions_eligibleByAge`);
* a note list of the attempt has the lesser of the cap and the number of eligible notes as its
  length (`WalletView.length_eligibleByValue_searchLists`,
  `WalletView.length_eligibleByAge_searchLists`); when the attempt has at most as many eligible
  notes in the value pool as the cap, the note list of the attempt is a permutation of all of them
  (`WalletView.eligibleByValue_perm_of_length_le`, `WalletView.eligibleByAge_perm_of_length_le`), so
  it holds fewer notes than the cap only if it holds every eligible note
  (`WalletView.mem_eligibleByValue_of_length_lt`, `WalletView.mem_eligibleByAge_of_length_lt`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

open NoteListQuery (forSearch oldestFirstQuery mostValuableQuery)

/-! ## The lists of an attempt and the eligible notes of the attempt -/

namespace WalletView

/-- The list by value is the first `params.cap x` notes of the eligible notes of the lock
classes of the attempt in the order `(v x).orderWhere .mostValuableFirst L`: by value, among
notes of equal value the notes of the preferred lock class first, and within one lock class by
position. -/
theorem eligibleByValue_searchLists_eq_orderWhere (v : WalletView) (params : SearchParams)
    (L : AttemptLocks) (x : Pool) :
    (v.searchLists params).eligibleByValue params L x =
      ((v x).orderWhere .mostValuableFirst L
        (fun note => decide (params.floor < note.value))).take (params.cap x) := by
  rw [SearchLists.eligibleByValue, SearchLists.mostValuableWhere, searchLists_mostValuable,
    SpendableNotes.filter_answer_mostValuableQuery (floor := params.floor),
    SpendableNotes.answer_notes, SpendableNotes.sorted_forSearch]
  rfl

/-- With both lock classes, the list by value is the first `params.cap x` notes of the
merge `NoteOrder.mostValuableFirst.mergeLists` of the eligible notes of the preferred lock class
and those of the other lock class, each sorted by `Note.mostValuableBefore`. -/
theorem eligibleByValue_searchLists_of_both {L : AttemptLocks} (h : L.both = true)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).eligibleByValue params L x =
      (NoteOrder.mostValuableFirst.mergeLists
        (((v x).eligible L.preferred params.floor).mergeSort Note.mostValuableBefore)
        (((v x).eligible L.preferred.other params.floor).mergeSort Note.mostValuableBefore)).take
        (params.cap x) := by
  rw [eligibleByValue_searchLists_eq_orderWhere, SpendableNotes.orderWhere_of_both h]
  rfl

/-- With one lock class, the list by value is the first `params.cap x` eligible notes of
the preferred lock class, by value and then by position. -/
theorem eligibleByValue_searchLists_of_not_both {L : AttemptLocks} (h : L.both = false)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).eligibleByValue params L x =
      (((v x).eligible L.preferred params.floor).mergeSort Note.mostValuableBefore).take
        (params.cap x) := by
  rw [eligibleByValue_searchLists_eq_orderWhere, SpendableNotes.orderWhere_of_not_both h]
  rfl

/-- The list by value for both lock classes is the merge of the answers for each lock class.
With both lock classes, the list by value that the wallet reads is the notes of
`NoteList.mergeLockClasses` with the order `mostValuableFirst` and the bound `params.cap x`, of the
answers of the queries of a search by value with the bound `minValue` equal to the floor, for the
preferred lock class alone and for the other lock class alone. -/
theorem eligibleByValue_searchLists_eq_mergeLockClasses {L : AttemptLocks} (h : L.both = true)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).eligibleByValue params L x =
      (NoteList.mergeLockClasses .mostValuableFirst (params.cap x)
        ((v x).answer (forSearch (AttemptLocks.alone L.preferred) .mostValuableFirst
          params.floor (params.cap x)))
        ((v x).answer (forSearch (AttemptLocks.alone L.preferred.other) .mostValuableFirst
          params.floor (params.cap x)))).notes := by
  rw [eligibleByValue_searchLists_of_both h]
  show _ = (NoteOrder.mostValuableFirst.mergeLists _ _).take (params.cap x)
  rw [SpendableNotes.answer_notes, SpendableNotes.answer_notes, SpendableNotes.sorted_forSearch,
    SpendableNotes.sorted_forSearch]
  exact (NoteOrder.take_mergeLists_take _ _ _ (params.cap x)).symm

/-- The list by value. In a source value pool `x` of the attempt, the list by value
is the first `params.cap x` notes of the arrangement `v.attemptByValue` of the eligible notes of
the attempt in `x`: by value, among notes of equal value the notes of the preferred lock class
first, and within one lock class by position. -/
theorem eligibleByValue_searchLists {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) :
    (v.searchLists params).eligibleByValue params L x =
      ((v.attemptByValue params.floor U L).notes x).take (params.cap x) := by
  rw [attemptByValue_notes, attemptOrder_of_source hx, eligibleByValue_searchLists_eq_orderWhere]

/-- With one lock class, the list by age is the first `params.cap x` eligible notes of the
preferred lock class, by position. -/
theorem eligibleByAge_searchLists_of_not_both {L : AttemptLocks} (h : L.both = false)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).eligibleByAge L x =
      (((v x).eligible L.preferred params.floor).mergeSort NoteOrder.oldestFirst.before).take
        (params.cap x) := by
  rw [SearchLists.eligibleByAge, oldestFirst_searchLists_notes,
    SpendableNotes.orderWhere_of_not_both h]
  rfl

/-- The list by age for both lock classes is the merge of the answers for each lock class.
With both lock classes, the list by age that the wallet reads is the notes of
`NoteList.mergeLockClasses` with the order `oldestFirst` and the bound `params.cap x`, of the
answers of the oldest-first queries of a search for the preferred lock class alone and for the
other lock class alone: the first `params.cap x` notes of the first answer followed by the
second. -/
theorem eligibleByAge_searchLists_eq_mergeLockClasses {L : AttemptLocks} (h : L.both = true)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).eligibleByAge L x =
      (NoteList.mergeLockClasses .oldestFirst (params.cap x)
        ((v x).answer (oldestFirstQuery (AttemptLocks.alone L.preferred) params.floor
          (params.cap x)))
        ((v x).answer (oldestFirstQuery (AttemptLocks.alone L.preferred.other) params.floor
          (params.cap x)))).notes := by
  rw [SearchLists.eligibleByAge, searchLists_oldestFirst, SpendableNotes.answer_of_both h]
  rfl

/-- The list by age. In a source value pool `x` of the attempt, the list by age is
the first `params.cap x` notes of the order by age of the eligible notes of the attempt in `x`. -/
theorem eligibleByAge_searchLists {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) :
    (v.searchLists params).eligibleByAge L x =
      (v.attemptByAge params.floor U L x).take (params.cap x) := by
  rw [attemptByAge_of_source hx, SearchLists.eligibleByAge, oldestFirst_searchLists_notes]

/-! ## The most-valuable list with its dust notes -/

/-- The most-valuable list with its dust notes holds, up to the cap, the first notes of the
spendable notes of the lock classes of the attempt that are worth more than 0, in the order
`(v x).orderWhere .mostValuableFirst L`: by value, among notes of equal value the notes of the
preferred lock class first, and within one lock class by position. These notes are the eligible
notes and the dust notes. -/
theorem byValueWithDust_searchLists (v : WalletView) (params : SearchParams) (L : AttemptLocks)
    (x : Pool) :
    (v.searchLists params).byValueWithDust L x =
      ((v x).orderWhere .mostValuableFirst L (fun note => decide (0 < note.value))).take
        (params.cap x) := by
  rw [SearchLists.byValueWithDust, searchLists_mostValuable, SpendableNotes.answer_notes,
    mostValuableQuery, SpendableNotes.sorted_forSearch]
  rfl

/-- The eligible notes of the most-valuable list with its dust notes are the list by
value. -/
theorem filter_byValueWithDust_searchLists (v : WalletView) (params : SearchParams)
    (L : AttemptLocks) (x : Pool) :
    ((v.searchLists params).byValueWithDust L x).filter
        (fun note => decide (params.floor < note.value)) =
      (v.searchLists params).eligibleByValue params L x :=
  rfl

end WalletView

namespace WalletView

/-! ## Every note of a note list of the attempt is an eligible note of the attempt -/

/-- Every note of the list by value in a source value pool is an eligible note of the
attempt there. -/
theorem mem_attemptEligible_of_mem_eligibleByValue {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} {note : Note} (hx : U x = true)
    (h : note ∈ (v.searchLists params).eligibleByValue params L x) :
    note ∈ (v.attemptEligible params.floor U L).notes x := by
  rw [eligibleByValue_searchLists hx] at h
  exact ((v.attemptByValue params.floor U L).perm x).mem_iff.mp (List.mem_of_mem_take h)

/-- Every note of the list by age in a source value pool is an eligible note of the
attempt there. -/
theorem mem_attemptEligible_of_mem_eligibleByAge {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} {note : Note} (hx : U x = true)
    (h : note ∈ (v.searchLists params).eligibleByAge L x) :
    note ∈ (v.attemptEligible params.floor U L).notes x := by
  rw [eligibleByAge_searchLists hx] at h
  exact (v.attemptByAge_perm params.floor U L x).mem_iff.mp (List.mem_of_mem_take h)

/-- No dust note enters the list by value: every note of it is worth more than the
floor. -/
theorem floor_lt_value_of_mem_eligibleByValue {v : WalletView} {params : SearchParams}
    {L : AttemptLocks} {x : Pool} {note : Note}
    (h : note ∈ (v.searchLists params).eligibleByValue params L x) : params.floor < note.value :=
  (v.attemptEligible params.floor (fun _ => true) L).floor_lt_value x note
    (mem_attemptEligible_of_mem_eligibleByValue rfl h)

/-- No dust note enters the list by age: every note of it is worth more than the floor. -/
theorem floor_lt_value_of_mem_eligibleByAge {v : WalletView} {params : SearchParams}
    {L : AttemptLocks} {x : Pool} {note : Note}
    (h : note ∈ (v.searchLists params).eligibleByAge L x) : params.floor < note.value :=
  (v.attemptEligible params.floor (fun _ => true) L).floor_lt_value x note
    (mem_attemptEligible_of_mem_eligibleByAge rfl h)

/-- The list by value in a source value pool has distinct positions. -/
theorem distinctPositions_eligibleByValue {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) :
    Note.DistinctPositions ((v.searchLists params).eligibleByValue params L x) := by
  rw [eligibleByValue_searchLists hx]
  exact Note.DistinctPositions.sublist (List.take_sublist _ _)
    (Note.DistinctPositions.perm ((v.attemptByValue params.floor U L).perm x).symm
      ((v.attemptEligible params.floor U L).distinctPositions x))

/-- The list by age in a source value pool has distinct positions. -/
theorem distinctPositions_eligibleByAge {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) :
    Note.DistinctPositions ((v.searchLists params).eligibleByAge L x) := by
  rw [eligibleByAge_searchLists hx]
  exact Note.DistinctPositions.sublist (List.take_sublist _ _)
    (Note.DistinctPositions.perm (v.attemptByAge_perm params.floor U L x).symm
      ((v.attemptEligible params.floor U L).distinctPositions x))

/-! ## The length of a note list of the attempt -/

/-- The list by value in a source value pool has the lesser of the cap and the number of
eligible notes of the attempt there as its length. -/
theorem length_eligibleByValue_searchLists {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) :
    ((v.searchLists params).eligibleByValue params L x).length =
      min (params.cap x) ((v.attemptEligible params.floor U L).notes x).length := by
  rw [eligibleByValue_searchLists hx, List.length_take,
    (v.attemptByValue params.floor U L).length_notes x]

/-- The list by age in a source value pool has the lesser of the cap and the number of
eligible notes of the attempt there as its length. -/
theorem length_eligibleByAge_searchLists {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) :
    ((v.searchLists params).eligibleByAge L x).length =
      min (params.cap x) ((v.attemptEligible params.floor U L).notes x).length := by
  rw [eligibleByAge_searchLists hx, List.length_take,
    (v.attemptByAge_perm params.floor U L x).length_eq]

/-- The list by value holds every eligible note when they fit. If the attempt has at most
`params.cap x` eligible notes in the source value pool `x`, then the list by value of `x`
is a permutation of the eligible notes of the attempt there. -/
theorem eligibleByValue_perm_of_length_le {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} (hx : U x = true)
    (h : ((v.attemptEligible params.floor U L).notes x).length ≤ params.cap x) :
    ((v.searchLists params).eligibleByValue params L x).Perm
      ((v.attemptEligible params.floor U L).notes x) := by
  have hshort : ((v.attemptByValue params.floor U L).notes x).length ≤ params.cap x := by
    rw [(v.attemptByValue params.floor U L).length_notes x]
    exact h
  rw [eligibleByValue_searchLists hx, List.take_of_length_le hshort]
  exact (v.attemptByValue params.floor U L).perm x

/-- The list by age holds every eligible note when they fit. If the attempt has at most
`params.cap x` eligible notes in the source value pool `x`, then the list by age of `x` is
a permutation of the eligible notes of the attempt there. -/
theorem eligibleByAge_perm_of_length_le {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} (hx : U x = true)
    (h : ((v.attemptEligible params.floor U L).notes x).length ≤ params.cap x) :
    ((v.searchLists params).eligibleByAge L x).Perm
      ((v.attemptEligible params.floor U L).notes x) := by
  have hshort : (v.attemptByAge params.floor U L x).length ≤ params.cap x := by
    rw [(v.attemptByAge_perm params.floor U L x).length_eq]
    exact h
  rw [eligibleByAge_searchLists hx, List.take_of_length_le hshort]
  exact v.attemptByAge_perm params.floor U L x

/-- No eligible note is left out of a short list by value. If the list by value in
a source value pool holds fewer notes than the cap, then it holds every eligible note of the
attempt there. -/
theorem mem_eligibleByValue_of_length_lt {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} {note : Note} (hx : U x = true)
    (hlt : ((v.searchLists params).eligibleByValue params L x).length < params.cap x)
    (h : note ∈ (v.attemptEligible params.floor U L).notes x) :
    note ∈ (v.searchLists params).eligibleByValue params L x := by
  have hlen := length_eligibleByValue_searchLists hx v params L
  exact (eligibleByValue_perm_of_length_le hx (by omega)).mem_iff.mpr h

/-- No eligible note is left out of a short list by age. If the list by age in a
source value pool holds fewer notes than the cap, then it holds every eligible note of the
attempt there. -/
theorem mem_eligibleByAge_of_length_lt {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} {note : Note} (hx : U x = true)
    (hlt : ((v.searchLists params).eligibleByAge L x).length < params.cap x)
    (h : note ∈ (v.attemptEligible params.floor U L).notes x) :
    note ∈ (v.searchLists params).eligibleByAge L x := by
  have hlen := length_eligibleByAge_searchLists hx v params L
  exact (eligibleByAge_perm_of_length_le hx (by omega)).mem_iff.mpr h

end WalletView

end InputSelection
