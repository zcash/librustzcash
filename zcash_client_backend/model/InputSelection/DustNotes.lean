import InputSelection.SearchContext

/-!
# The dust notes of a value pool in the note lists of a search

A dust note is a spendable note worth more than 0 and at most the floor. The search selects no dust
note. After the search, the wallet can spend dust notes as free inputs (module `FreeInputStep`). The
wallet takes them from the most-valuable list that it holds after the call of a search for the lock
classes of an attempt, and makes no further query. This module defines the dust notes of a value
pool for the lock classes of an attempt (`SearchLists.dustNotes`): the notes of the most-valuable
list for those lock classes that are worth more than 0 and at most the floor, in the order of the
list, an instance of the notes of a most-valuable list that satisfy a predicate
(`SearchLists.mostValuableWhere`), as the eligible notes are. A dust note that is only in the
remainder of the list is not a dust note of the value pool. With both lock classes, the one list
holds a dust note only when the two lock classes together have fewer eligible notes than the cap.

The module holds these theorems:

* every dust note of a value pool is worth more than 0 and at most the floor, so it is no eligible
  note of any attempt (`SearchLists.value_pos_of_mem_dustNotes`,
  `SearchLists.value_le_of_mem_dustNotes`, `SearchLists.not_mem_eligible_of_mem_dustNotes`);
* the dust notes depend only on the most-valuable list of their value pool and of the lock classes
  of the attempt (`SearchLists.dustNotes_congr`);
* for the lists of a view, the dust notes of a value pool are the first dust notes of the lock
  classes of the attempt in the order by value, as many as the cap leaves after the eligible notes
  of the lock classes (`WalletView.dustNotes_searchLists`); a value pool has a dust note only when
  the lock classes of the attempt together have fewer eligible notes than the cap
  (`WalletView.lt_cap_of_mem_dustNotes_searchLists`);
* for lists that agree with the view for some sets of lock classes, every dust note of a value pool
  with queries is a dust note of the view in that value pool, with a lock class of the attempt
  (`WalletView.mem_dust_of_mem_dustNotes`); the dust notes have distinct positions
  (`WalletView.distinctPositions_dustNotes`), and they are in the order by value from the greatest,
  among notes of equal value the notes of the preferred lock class first, and within one lock class
  by position (`WalletView.ordered_dustNotes`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

open NoteListQuery (forSearch mostValuableQuery)

namespace SearchLists

/-! ## The dust notes of a value pool -/

/-- The dust notes of a value pool for the lock classes of an attempt. A dust note is a spendable
note worth more than 0 and at most the floor. The argument `lists` is the note lists of the search,
`floor` is the floor, `L` is the lock classes of the attempt, and `x` is the value pool. The result
is the notes of the most-valuable list `lists.mostValuable x L` that are worth more than 0 and at
most `floor`, in the order of the list: `SearchLists.mostValuableWhere` for `Note.isDust floor`. A
dust note that is only in the remainder of the list is not in the result. -/
def dustNotes (lists : SearchLists) (floor : Nat) (L : AttemptLocks) (x : Pool) : List Note :=
  lists.mostValuableWhere (Note.isDust floor) x L

/-- A note is a dust note of a value pool exactly when it is a note of the most-valuable list of the
lock classes of the attempt that is worth more than 0 and at most the floor. -/
theorem mem_dustNotes_iff (lists : SearchLists) (floor : Nat) (L : AttemptLocks) (x : Pool)
    (note : Note) :
    note ∈ lists.dustNotes floor L x ↔
      note ∈ (lists.mostValuable x L).notes ∧ 0 < note.value ∧ note.value ≤ floor := by
  rw [dustNotes, mostValuableWhere, List.mem_filter, Note.isDust, Bool.and_eq_true,
    decide_eq_true_eq, decide_eq_true_eq]

/-- Every dust note of a value pool is worth more than 0. -/
theorem value_pos_of_mem_dustNotes {lists : SearchLists} {floor : Nat} {L : AttemptLocks}
    {x : Pool} {note : Note} (h : note ∈ lists.dustNotes floor L x) : 0 < note.value := by
  obtain ⟨_, hpos, _⟩ := (lists.mem_dustNotes_iff floor L x note).mp h
  exact hpos

/-- Every dust note of a value pool is worth at most the floor. -/
theorem value_le_of_mem_dustNotes {lists : SearchLists} {floor : Nat} {L : AttemptLocks}
    {x : Pool} {note : Note} (h : note ∈ lists.dustNotes floor L x) : note.value ≤ floor := by
  obtain ⟨_, _, hle⟩ := (lists.mem_dustNotes_iff floor L x note).mp h
  exact hle

/-- No dust note is an eligible note. A dust note of a value pool `x` over the floor `floor` is no
eligible note of any attempt over the same floor, in any value pool `y`. -/
theorem not_mem_eligible_of_mem_dustNotes {lists : SearchLists} {floor : Nat} {L : AttemptLocks}
    {x : Pool} {note : Note} (h : note ∈ lists.dustNotes floor L x) (e : EligibleNotes floor)
    (y : Pool) : note ∉ e.notes y := fun he => by
  have hlt := e.floor_lt_value y note he
  have hle := value_le_of_mem_dustNotes h
  omega

/-- The dust notes depend only on the most-valuable list of their value pool and of the lock
classes of the attempt. Let `lists` and `lists'` agree on `queried` and `locks`, let `x` be in
`queried`, and let `L` be in `locks`. Then the two lists of the dust notes of `x` are equal. -/
theorem dustNotes_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) (floor : Nat) :
    lists.dustNotes floor L x = lists'.dustNotes floor L x :=
  mostValuableWhere_congr h hx hL _

end SearchLists

/-! ## The dust notes of the lists of a view -/

namespace WalletView

/-- The dust notes of a value pool for the lists of a view. For the value pool `x` and the lock
classes `L`, the dust notes are the first dust notes of the lock classes `L` in `x`, in the order
`(v x).orderWhere .mostValuableFirst L`, as many as `params.cap x` minus the number of eligible
notes of `L` in `x`. -/
theorem dustNotes_searchLists (v : WalletView) (params : SearchParams) (L : AttemptLocks)
    (x : Pool) :
    (v.searchLists params).dustNotes params.floor L x =
      ((v x).orderWhere .mostValuableFirst L (Note.isDust params.floor)).take
        (params.cap x - ((v x).eligibleFor L params.floor).length) := by
  rw [SearchLists.dustNotes, SearchLists.mostValuableWhere, searchLists_mostValuable,
    SpendableNotes.answer_mostValuableQuery_notes (v x) L params.floor (params.cap x),
    List.filter_append]
  have hnil : (((v x).answer (forSearch L .mostValuableFirst params.floor (params.cap x))).notes
      ).filter (Note.isDust params.floor) = [] := by
    apply List.filter_eq_nil_iff.mpr
    intro note hmem hdust
    have hq := SpendableNotes.mem_qualifying_of_mem_answer hmem
    rw [SpendableNotes.qualifying_forSearch_floor] at hq
    have hlt := SpendableNotes.floor_lt_value_of_mem_eligibleFor hq
    rw [Note.isDust, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq] at hdust
    omega
  have hself : (((v x).orderWhere .mostValuableFirst L (Note.isDust params.floor)).take
      (params.cap x - ((v x).eligibleFor L params.floor).length)).filter
        (Note.isDust params.floor) =
      ((v x).orderWhere .mostValuableFirst L (Note.isDust params.floor)).take
        (params.cap x - ((v x).eligibleFor L params.floor).length) := by
    apply List.filter_eq_self.mpr
    intro note hmem
    obtain ⟨_, _, _, hd⟩ := ((v x).mem_notesWhere_iff L _ note).mp
      (((v x).orderWhere_perm _ L _).mem_iff.mp (List.mem_of_mem_take hmem))
    exact hd
  rw [hnil, hself, List.nil_append]

/-- A value pool has a dust note for the lists of a view only when the lock classes of the attempt
together have fewer eligible notes than the cap. -/
theorem lt_cap_of_mem_dustNotes_searchLists {v : WalletView} {params : SearchParams}
    {L : AttemptLocks} {x : Pool} {note : Note}
    (h : note ∈ (v.searchLists params).dustNotes params.floor L x) :
    ((v x).eligibleFor L params.floor).length < params.cap x := by
  obtain ⟨hmem, _, hle⟩ := ((v.searchLists params).mem_dustNotes_iff params.floor L x note).mp h
  exact SpendableNotes.lt_cap_of_mem_answer_mostValuableQuery hmem hle

/-- The dust notes of a value pool of the view are a sublist of the dust notes of the lock classes
of the attempt in the order `(v x).orderWhere .mostValuableFirst L`. -/
theorem dustNotes_sublist (v : WalletView) (params : SearchParams) (L : AttemptLocks) (x : Pool) :
    ((v.searchLists params).dustNotes params.floor L x).Sublist
      ((v x).orderWhere .mostValuableFirst L (Note.isDust params.floor)) := by
  rw [dustNotes_searchLists]
  exact List.take_sublist _ _

variable {v : WalletView} {params : SearchParams} {lists : SearchLists}

/-- The dust notes of a value pool of lists that agree with the view are the dust notes of the lists
of the view.

Hypotheses: the lists agree with the view for the sets of lock classes `locks`
(`SearchLists.AgreesFor`); `x` has queries; and `L` is in `locks`.

Conclusion: the dust notes of `x` for `L` in `lists` are those in the lists of the view. -/
theorem dustNotes_of_agreeOn {locks : List AttemptLocks}
    (hagree : lists.AgreesFor v params locks) {x : Pool} (hx : params.queried x = true)
    {L : AttemptLocks} (hL : L ∈ locks) :
    lists.dustNotes params.floor L x = (v.searchLists params).dustNotes params.floor L x :=
  SearchLists.dustNotes_congr hagree.notes hx hL params.floor

/-- Every dust note of a value pool is a dust note of the view, under the hypotheses of
`WalletView.dustNotes_of_agreeOn`: every note of `lists.dustNotes params.floor L x` is a dust note
of a lock class of `L` in the spendable notes `v x`, a spendable note of that lock class worth more
than 0 and at most the floor. -/
theorem mem_dust_of_mem_dustNotes {locks : List AttemptLocks}
    (hagree : lists.AgreesFor v params locks) {x : Pool} (hx : params.queried x = true)
    {L : AttemptLocks} (hL : L ∈ locks)
    {note : Note} (h : note ∈ lists.dustNotes params.floor L x) :
    ∃ c, c ∈ L.classes ∧ note ∈ (v x).dust c params.floor := by
  rw [dustNotes_of_agreeOn hagree hx hL] at h
  exact ((v x).mem_dustFor_iff L params.floor note).mp
    (((v x).orderWhere_perm _ L _).mem_iff.mp ((dustNotes_sublist v params L x).subset h))

/-- The order of the dust notes of a value pool, under the hypotheses of
`WalletView.dustNotes_of_agreeOn`. Every dust note `a` before a dust note `b` satisfies
`NoteOrder.mostValuableFirst.listsBefore ((v x).inClass L.preferred) a b = true`: by value from the
greatest, among notes of equal value the notes of the preferred lock class first, and within one
lock class by position. -/
theorem ordered_dustNotes {locks : List AttemptLocks}
    (hagree : lists.AgreesFor v params locks) {x : Pool} (hx : params.queried x = true)
    {L : AttemptLocks} (hL : L ∈ locks) :
    (lists.dustNotes params.floor L x).Pairwise
      fun a b =>
        NoteOrder.mostValuableFirst.listsBefore ((v x).inClass L.preferred) a b = true := by
  rw [dustNotes_of_agreeOn hagree hx hL]
  exact ((v x).pairwise_orderWhere _ L _).sublist (dustNotes_sublist v params L x)

/-- The dust notes of a value pool have distinct positions, under the hypotheses of
`WalletView.dustNotes_of_agreeOn`. -/
theorem distinctPositions_dustNotes {locks : List AttemptLocks}
    (hagree : lists.AgreesFor v params locks) {x : Pool} (hx : params.queried x = true)
    {L : AttemptLocks} (hL : L ∈ locks) :
    Note.DistinctPositions (lists.dustNotes params.floor L x) := by
  rw [dustNotes_of_agreeOn hagree hx hL]
  exact Note.DistinctPositions.sublist (dustNotes_sublist v params L x)
    (Note.DistinctPositions.perm ((v x).orderWhere_perm _ L _).symm
      ((v x).distinctPositions_notesWhere L _))

end WalletView

end InputSelection
