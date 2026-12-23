import InputSelection.AttemptLists

/-!
# The merged lists of an attempt, its eligible notes, and the notes and the length of the lists

This module covers several value pools. It holds the theorems that relate the merged lists of an
attempt (`SearchLists.mergedByValue`, `SearchLists.mergedByAge`) to the eligible notes of the
attempt, and the theorems about the notes and the length of the merged lists:

* the merged list by value is the first notes, up to the cap, of the stable merge by value of the
  eligible notes of the two lock classes, each sorted by value and then by position
  (`WalletView.mergedByValue_searchLists_of_both`), that is, of the eligible notes of the lock
  classes of the attempt by value, among notes of equal value the notes of the preferred lock class
  first, and within one lock class by position
  (`WalletView.mergedByValue_searchLists_eq_orderWhere`); in a source value pool, it is the first
  notes, up to the cap, of the arrangement `WalletView.attemptByValue` of the eligible notes of the
  attempt (`WalletView.mergedByValue_searchLists`); the merged list by age is the first notes, up to
  the cap, of the order by age (`WalletView.mergedByAge_searchLists`); with one lock class, the two
  lists are the first notes of the two orders of the eligible notes of that lock class
  (`WalletView.mergedByValue_searchLists_of_not_both`,
  `WalletView.mergedByAge_searchLists_of_not_both`);
* the merge of the most-valuable lists with their dust notes holds, up to the cap, the first notes
  of the spendable notes of the lock classes of the attempt worth more than 0, in the same order,
  and its eligible notes are the merged list by value (`WalletView.mergedRawByValue_searchLists`,
  `WalletView.filter_mergedRawByValue_searchLists`), so the wallet can remove the dust notes
  before or after it takes the first notes up to the cap;
* no dust note enters a merged list: every note of a merged list is an eligible note of the
  attempt (`WalletView.mem_attemptEligible_of_mem_mergedByValue`,
  `WalletView.floor_lt_value_of_mem_mergedByValue`, and the same for the merged list by age),
  and the notes of a merged list have distinct positions
  (`WalletView.distinctPositions_mergedByValue`, `WalletView.distinctPositions_mergedByAge`);
* a merged list has the lesser of the cap and the number of eligible notes as its length
  (`WalletView.length_mergedByValue_searchLists`, `WalletView.length_mergedByAge_searchLists`);
  when the attempt has at most as many eligible notes in the value pool as the cap, the merged
  list is a permutation of all of them (`WalletView.mergedByValue_perm_of_length_le`,
  `WalletView.mergedByAge_perm_of_length_le`), so it holds fewer notes than the cap only if it
  holds every eligible note (`WalletView.mem_mergedByValue_of_length_lt`,
  `WalletView.mem_mergedByAge_of_length_lt`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

open NoteListQuery (mostValuableQuery)

/-! ## The merged lists and the eligible notes of an attempt -/

namespace WalletView

/-- The eligible notes of a most-valuable list are the first `params.cap x` eligible notes of the
lock class, by value and then by position. -/
theorem eligibleMostValuable_searchLists (v : WalletView) (params : SearchParams) (x : Pool)
    (c : LockClass) :
    (v.searchLists params).eligibleMostValuable params.floor x c =
      (((v x).eligible c params.floor).mergeSort Note.mostValuableBefore).take (params.cap x) := by
  rw [SearchLists.eligibleMostValuable, SearchLists.mostValuableWhere, searchLists_mostValuable,
    SpendableNotes.filter_answer_mostValuableQuery, SpendableNotes.answer_notes,
    SpendableNotes.sorted_forSearch_floor_mostValuableFirst]
  rfl

/-- With both lock classes, the merged list by value is the first `params.cap x` notes of the
merge `NoteOrder.mostValuableFirst.mergeLists` of the eligible notes of the preferred lock class
and those of the other lock class, each sorted by `Note.mostValuableBefore`. -/
theorem mergedByValue_searchLists_of_both {L : AttemptLocks} (h : L.both = true)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).mergedByValue params L x =
      (NoteOrder.mostValuableFirst.mergeLists
        (((v x).eligible L.preferred params.floor).mergeSort Note.mostValuableBefore)
        (((v x).eligible L.preferred.other params.floor).mergeSort Note.mostValuableBefore)).take
        (params.cap x) := by
  rw [SearchLists.mergedByValue_of_both h, eligibleMostValuable_searchLists,
    eligibleMostValuable_searchLists, NoteOrder.take_mergeLists_take]

/-- With one lock class, the merged list by value is the first `params.cap x` eligible notes of
the preferred lock class, by value and then by position. -/
theorem mergedByValue_searchLists_of_not_both {L : AttemptLocks} (h : L.both = false)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).mergedByValue params L x =
      (((v x).eligible L.preferred params.floor).mergeSort Note.mostValuableBefore).take
        (params.cap x) := by
  rw [SearchLists.mergedByValue_of_not_both h, eligibleMostValuable_searchLists]

/-- The merged list by value is the first `params.cap x` notes of the eligible notes of the lock
classes of the attempt in the order `(v x).orderWhere .mostValuableFirst L`: by value, among
notes of equal value the notes of the preferred lock class first, and within one lock class by
position. -/
theorem mergedByValue_searchLists_eq_orderWhere (v : WalletView) (params : SearchParams)
    (L : AttemptLocks) (x : Pool) :
    (v.searchLists params).mergedByValue params L x =
      ((v x).orderWhere .mostValuableFirst L
        (fun note => decide (params.floor < note.value))).take (params.cap x) := by
  cases h : L.both with
  | false =>
    rw [mergedByValue_searchLists_of_not_both h, SpendableNotes.orderWhere_of_not_both h]
    rfl
  | true =>
    rw [mergedByValue_searchLists_of_both h, SpendableNotes.orderWhere_of_both h]
    rfl

/-- The merged list by value. In a source value pool `x` of the attempt, the merged list by value
is the first `params.cap x` notes of the arrangement `v.attemptByValue` of the eligible notes of
the attempt in `x`: by value, among notes of equal value the notes of the preferred lock class
first, and within one lock class by position. -/
theorem mergedByValue_searchLists {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) :
    (v.searchLists params).mergedByValue params L x =
      ((v.attemptByValue params.floor U L).notes x).take (params.cap x) := by
  rw [attemptByValue_notes, attemptOrder_of_source hx, mergedByValue_searchLists_eq_orderWhere]

/-- With one lock class, the merged list by age is the first `params.cap x` eligible notes of the
preferred lock class, by position. -/
theorem mergedByAge_searchLists_of_not_both {L : AttemptLocks} (h : L.both = false)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).mergedByAge params L x =
      (((v x).eligible L.preferred params.floor).mergeSort NoteOrder.oldestFirst.before).take
        (params.cap x) := by
  rw [SearchLists.mergedByAge_of_not_both h, oldestFirst_searchLists_notes]

/-- The merged list by age. In a source value pool `x` of the attempt, the merged list by age is
the first `params.cap x` notes of the order by age of the eligible notes of the attempt in `x`. -/
theorem mergedByAge_searchLists {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) :
    (v.searchLists params).mergedByAge params L x =
      (v.attemptByAge params.floor U L x).take (params.cap x) := by
  rw [attemptByAge_of_source hx]
  cases h : L.both with
  | false =>
    rw [mergedByAge_searchLists_of_not_both h, SpendableNotes.orderWhere_of_not_both h]
    rfl
  | true =>
    rw [SearchLists.mergedByAge_of_both h, SpendableNotes.orderWhere_of_both h,
      NoteOrder.mergeLists_oldestFirst, oldestFirst_searchLists_notes,
      oldestFirst_searchLists_notes, ListTake.take_append_take_take]
    rfl

/-! ## The merge of the most-valuable lists with their dust notes -/

/-- The merge of the most-valuable lists with their dust notes holds, up to the cap, the first
notes of the spendable notes of the lock classes of the attempt that are worth more than 0, in the
order `(v x).orderWhere .mostValuableFirst L`: by value, among notes of equal value the notes of
the preferred lock class first, and within one lock class by position. These notes are the
eligible notes and the dust notes. -/
theorem mergedRawByValue_searchLists (v : WalletView) (params : SearchParams) (L : AttemptLocks)
    (x : Pool) :
    (v.searchLists params).mergedRawByValue params L x =
      ((v x).orderWhere .mostValuableFirst L (fun note => decide (0 < note.value))).take
        (params.cap x) := by
  cases h : L.both with
  | false =>
    rw [SearchLists.mergedRawByValue_of_not_both h, searchLists_mostValuable,
      SpendableNotes.answer_notes, SpendableNotes.orderWhere_of_not_both h, SpendableNotes.sorted,
      mostValuableQuery, SpendableNotes.qualifying_forSearch]
    rfl
  | true =>
    rw [SearchLists.mergedRawByValue_of_both h, searchLists_mostValuable,
      searchLists_mostValuable, SpendableNotes.answer_notes, SpendableNotes.answer_notes]
    refine (NoteOrder.take_mergeLists_take _ _ _ (params.cap x)).trans ?_
    rw [SpendableNotes.orderWhere_of_both h, SpendableNotes.sorted, SpendableNotes.sorted,
      mostValuableQuery, mostValuableQuery, SpendableNotes.qualifying_forSearch,
      SpendableNotes.qualifying_forSearch]
    rfl

/-- The eligible notes of the merge of the most-valuable lists with their dust notes are the
merged list by value. The wallet can remove the dust notes before or after it takes the first
notes up to the cap, with the same result. -/
theorem filter_mergedRawByValue_searchLists (v : WalletView) (params : SearchParams)
    (L : AttemptLocks) (x : Pool) :
    ((v.searchLists params).mergedRawByValue params L x).filter
        (fun note => decide (params.floor < note.value)) =
      (v.searchLists params).mergedByValue params L x := by
  have hdown :
      ((v x).orderWhere .mostValuableFirst L (fun note => decide (0 < note.value))).Pairwise
      (fun a b => decide (params.floor < b.value) = true →
        decide (params.floor < a.value) = true) :=
    ((v x).pairwise_orderWhere .mostValuableFirst L _).imp fun hab hb => by
      simp only [NoteOrder.listsBefore, Bool.or_eq_true, Bool.and_eq_true,
        decide_eq_true_eq] at hab hb ⊢
      omega
  have hkeep : (fun note : Note => decide (0 < note.value) && decide (params.floor < note.value)) =
      fun note => decide (params.floor < note.value) := by
    funext note
    rw [Bool.eq_iff_iff, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq]
    omega
  rw [mergedRawByValue_searchLists, ListFilter.filter_take_of_pairwise hdown,
    SpendableNotes.filter_orderWhere, hkeep, mergedByValue_searchLists_eq_orderWhere]

end WalletView

namespace WalletView

/-! ## Every note of a merged list is an eligible note of the attempt -/

/-- Every note of the merged list by value in a source value pool is an eligible note of the
attempt there. -/
theorem mem_attemptEligible_of_mem_mergedByValue {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} {note : Note} (hx : U x = true)
    (h : note ∈ (v.searchLists params).mergedByValue params L x) :
    note ∈ (v.attemptEligible params.floor U L).notes x := by
  rw [mergedByValue_searchLists hx] at h
  exact ((v.attemptByValue params.floor U L).perm x).mem_iff.mp (List.mem_of_mem_take h)

/-- Every note of the merged list by age in a source value pool is an eligible note of the
attempt there. -/
theorem mem_attemptEligible_of_mem_mergedByAge {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} {note : Note} (hx : U x = true)
    (h : note ∈ (v.searchLists params).mergedByAge params L x) :
    note ∈ (v.attemptEligible params.floor U L).notes x := by
  rw [mergedByAge_searchLists hx] at h
  exact (v.attemptByAge_perm params.floor U L x).mem_iff.mp (List.mem_of_mem_take h)

/-- No dust note enters the merged list by value: every note of it is worth more than the
floor. -/
theorem floor_lt_value_of_mem_mergedByValue {v : WalletView} {params : SearchParams}
    {L : AttemptLocks} {x : Pool} {note : Note}
    (h : note ∈ (v.searchLists params).mergedByValue params L x) : params.floor < note.value :=
  (v.attemptEligible params.floor (fun _ => true) L).floor_lt_value x note
    (mem_attemptEligible_of_mem_mergedByValue rfl h)

/-- No dust note enters the merged list by age: every note of it is worth more than the floor. -/
theorem floor_lt_value_of_mem_mergedByAge {v : WalletView} {params : SearchParams}
    {L : AttemptLocks} {x : Pool} {note : Note}
    (h : note ∈ (v.searchLists params).mergedByAge params L x) : params.floor < note.value :=
  (v.attemptEligible params.floor (fun _ => true) L).floor_lt_value x note
    (mem_attemptEligible_of_mem_mergedByAge rfl h)

/-- The merged list by value in a source value pool has distinct positions. -/
theorem distinctPositions_mergedByValue {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) :
    Note.DistinctPositions ((v.searchLists params).mergedByValue params L x) := by
  rw [mergedByValue_searchLists hx]
  exact Note.DistinctPositions.sublist (List.take_sublist _ _)
    (Note.DistinctPositions.perm ((v.attemptByValue params.floor U L).perm x).symm
      ((v.attemptEligible params.floor U L).distinctPositions x))

/-- The merged list by age in a source value pool has distinct positions. -/
theorem distinctPositions_mergedByAge {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) :
    Note.DistinctPositions ((v.searchLists params).mergedByAge params L x) := by
  rw [mergedByAge_searchLists hx]
  exact Note.DistinctPositions.sublist (List.take_sublist _ _)
    (Note.DistinctPositions.perm (v.attemptByAge_perm params.floor U L x).symm
      ((v.attemptEligible params.floor U L).distinctPositions x))

/-! ## The length of a merged list -/

/-- The merged list by value in a source value pool has the lesser of the cap and the number of
eligible notes of the attempt there as its length. -/
theorem length_mergedByValue_searchLists {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) :
    ((v.searchLists params).mergedByValue params L x).length =
      min (params.cap x) ((v.attemptEligible params.floor U L).notes x).length := by
  rw [mergedByValue_searchLists hx, List.length_take,
    (v.attemptByValue params.floor U L).length_notes x]

/-- The merged list by age in a source value pool has the lesser of the cap and the number of
eligible notes of the attempt there as its length. -/
theorem length_mergedByAge_searchLists {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (params : SearchParams) (L : AttemptLocks) :
    ((v.searchLists params).mergedByAge params L x).length =
      min (params.cap x) ((v.attemptEligible params.floor U L).notes x).length := by
  rw [mergedByAge_searchLists hx, List.length_take,
    (v.attemptByAge_perm params.floor U L x).length_eq]

/-- The merged list by value holds every eligible note when they fit. If the attempt has at most
`params.cap x` eligible notes in the source value pool `x`, then the merged list by value of `x`
is a permutation of the eligible notes of the attempt there. -/
theorem mergedByValue_perm_of_length_le {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} (hx : U x = true)
    (h : ((v.attemptEligible params.floor U L).notes x).length ≤ params.cap x) :
    ((v.searchLists params).mergedByValue params L x).Perm
      ((v.attemptEligible params.floor U L).notes x) := by
  have hshort : ((v.attemptByValue params.floor U L).notes x).length ≤ params.cap x := by
    rw [(v.attemptByValue params.floor U L).length_notes x]
    exact h
  rw [mergedByValue_searchLists hx, List.take_of_length_le hshort]
  exact (v.attemptByValue params.floor U L).perm x

/-- The merged list by age holds every eligible note when they fit. If the attempt has at most
`params.cap x` eligible notes in the source value pool `x`, then the merged list by age of `x` is
a permutation of the eligible notes of the attempt there. -/
theorem mergedByAge_perm_of_length_le {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} (hx : U x = true)
    (h : ((v.attemptEligible params.floor U L).notes x).length ≤ params.cap x) :
    ((v.searchLists params).mergedByAge params L x).Perm
      ((v.attemptEligible params.floor U L).notes x) := by
  have hshort : (v.attemptByAge params.floor U L x).length ≤ params.cap x := by
    rw [(v.attemptByAge_perm params.floor U L x).length_eq]
    exact h
  rw [mergedByAge_searchLists hx, List.take_of_length_le hshort]
  exact v.attemptByAge_perm params.floor U L x

/-- No eligible note is left out of a short merged list by value. If the merged list by value in
a source value pool holds fewer notes than the cap, then it holds every eligible note of the
attempt there. -/
theorem mem_mergedByValue_of_length_lt {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} {note : Note} (hx : U x = true)
    (hlt : ((v.searchLists params).mergedByValue params L x).length < params.cap x)
    (h : note ∈ (v.attemptEligible params.floor U L).notes x) :
    note ∈ (v.searchLists params).mergedByValue params L x := by
  have hlen := length_mergedByValue_searchLists hx v params L
  exact (mergedByValue_perm_of_length_le hx (by omega)).mem_iff.mpr h

/-- No eligible note is left out of a short merged list by age. If the merged list by age in a
source value pool holds fewer notes than the cap, then it holds every eligible note of the
attempt there. -/
theorem mem_mergedByAge_of_length_lt {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} {note : Note} (hx : U x = true)
    (hlt : ((v.searchLists params).mergedByAge params L x).length < params.cap x)
    (h : note ∈ (v.attemptEligible params.floor U L).notes x) :
    note ∈ (v.searchLists params).mergedByAge params L x := by
  have hlen := length_mergedByAge_searchLists hx v params L
  exact (mergedByAge_perm_of_length_le hx (by omega)).mem_iff.mpr h

end WalletView

end InputSelection
