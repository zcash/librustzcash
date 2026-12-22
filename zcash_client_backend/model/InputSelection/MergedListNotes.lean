import InputSelection.AttemptLists

/-!
# The notes and the length of the merged lists of an attempt

This module covers several value pools. It holds the theorems about the notes and the length of
the merged lists of an attempt (`SearchLists.mergedByValue`, `SearchLists.mergedByAge`):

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

namespace WalletView

/-! ## Every note of a merged list is an eligible note of the attempt -/

/-- Every note of the merged list by value in a source value pool is an eligible note of the
attempt there. -/
theorem mem_attemptEligible_of_mem_mergedByValue {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} {note : Note} (hx : U x = true)
    (h : note ∈ (v.searchLists params).mergedByValue params L x) :
    note ∈ (v.attemptEligible params.floor U L).notes x := by
  rw [mergedByValue_searchLists hx] at h
  exact ((v.attemptEligible params.floor U L).byValue.perm x).mem_iff.mp (List.mem_of_mem_take h)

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
    (Note.DistinctPositions.perm ((v.attemptEligible params.floor U L).byValue.perm x).symm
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
    (v.attemptEligible params.floor U L).byValue.length_notes x]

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
  have hshort : ((v.attemptEligible params.floor U L).byValue.notes x).length ≤ params.cap x := by
    rw [(v.attemptEligible params.floor U L).byValue.length_notes x]
    exact h
  rw [mergedByValue_searchLists hx, List.take_of_length_le hshort]
  exact (v.attemptEligible params.floor U L).byValue.perm x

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
