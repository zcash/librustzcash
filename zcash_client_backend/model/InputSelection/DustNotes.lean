import InputSelection.SearchContext

/-!
# The dust notes of a value pool in the note lists of a search

A dust note is a spendable note worth more than 0 and at most the floor. The search selects no dust
note. After the search, the wallet can spend dust notes as free inputs (module `FreeInputStep`). The
wallet takes them from the most-valuable lists that it holds after the call of a search, and makes
no further query. This module defines the dust notes of a most-valuable list
(`SearchLists.dustMostValuable`), and the dust notes of a value pool for the lock classes of an
attempt (`SearchLists.dustNotes`). Both are instances of the notes of the most-valuable lists that
satisfy a predicate (`SearchLists.mostValuableWhere`, `SearchLists.mergedByValueWhere`), as the
eligible notes are; the merge of the dust notes has no bound. With both lock classes, the wallet
takes the dust notes of each most-valuable list first, and merges them then with
`NoteOrder.mostValuableFirst.mergeLists`: by value from the greatest, among notes of equal value the
notes of the preferred lock class first, and within one lock class by position. The result holds
every dust note of the two lists. The wallet can also merge the two lists first and bound the merge
by the cap (`SearchLists.mergedRawByValue`). That merged list can have an eligible note of one lock
class where the result has a dust note of the other.

The module holds these theorems:

* every dust note of a value pool is worth more than 0 and at most the floor, so it is no eligible
  note of any attempt (`SearchLists.value_pos_of_mem_dustNotes`,
  `SearchLists.value_le_of_mem_dustNotes`, `SearchLists.not_mem_eligible_of_mem_dustNotes`);
* the dust notes depend only on the most-valuable lists of their value pool and of the lock classes
  of the attempt (`SearchLists.dustNotes_congr`);
* for the lists of a view, the dust notes of a most-valuable list are the first dust notes of the
  lock class in the order by value, as many as the cap leaves after the eligible notes of the lock
  class (`WalletView.dustMostValuable_searchLists`);
* for lists that agree with the view, every dust note of a value pool with queries is a dust note of
  the view in that value pool, with a lock class of the attempt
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

/-- The dust notes of a most-valuable list. The argument `lists` is the note lists of the search,
`floor` is the floor, `x` is the value pool, and `c` is the lock class. The result is the notes of
`lists.mostValuable x c` that are worth more than 0 and at most `floor`, in the order of the
list: `SearchLists.mostValuableWhere` for that predicate. -/
def dustMostValuable (lists : SearchLists) (floor : Nat) (x : Pool) (c : LockClass) : List Note :=
  lists.mostValuableWhere (fun note => decide (0 < note.value) && decide (note.value ≤ floor)) x c

/-- The dust notes of a value pool for the lock classes of an attempt. A dust note is a spendable
note worth more than 0 and at most the floor. The argument `lists` is the note lists of the search,
`floor` is the floor, `L` is the lock classes of the attempt, and `x` is the value pool. With both
lock classes, the result is the merge `NoteOrder.mostValuableFirst.mergeLists` of the dust notes of
the most-valuable list of the preferred lock class and of the other lock class: by value from the
greatest, and among notes of equal value the notes of the preferred lock class first. With one lock
class, the result is the dust notes of the
most-valuable list of that lock class. A dust note that is only in the remainder of a list is not in
the result. The result is `SearchLists.mergedByValueWhere` for the dust notes, with no bound. -/
def dustNotes (lists : SearchLists) (floor : Nat) (L : AttemptLocks) (x : Pool) : List Note :=
  lists.mergedByValueWhere (fun note => decide (0 < note.value) && decide (note.value ≤ floor))
    none L x

/-- `dustNotes` with both lock classes. -/
theorem dustNotes_of_both {L : AttemptLocks} (h : L.both = true) (lists : SearchLists)
    (floor : Nat) (x : Pool) :
    lists.dustNotes floor L x =
      NoteOrder.mostValuableFirst.mergeLists (lists.dustMostValuable floor x L.preferred)
        (lists.dustMostValuable floor x L.preferred.other) :=
  mergedByValueWhere_of_both h lists _ none x

/-- `dustNotes` with one lock class. -/
theorem dustNotes_of_not_both {L : AttemptLocks} (h : L.both = false) (lists : SearchLists)
    (floor : Nat) (x : Pool) :
    lists.dustNotes floor L x = lists.dustMostValuable floor x L.preferred :=
  mergedByValueWhere_of_not_both h lists _ none x

/-- A note is a dust note of a value pool exactly when it is a dust note of the most-valuable list
of a lock class of the attempt. -/
theorem mem_dustNotes_iff (lists : SearchLists) (floor : Nat) (L : AttemptLocks) (x : Pool)
    (note : Note) :
    note ∈ lists.dustNotes floor L x ↔
      ∃ c, c ∈ L.classes ∧ note ∈ lists.dustMostValuable floor x c := by
  cases h : L.both with
  | false =>
    rw [dustNotes_of_not_both h, AttemptLocks.classes_of_not_both h]
    constructor
    · intro hmem
      exact ⟨L.preferred, List.mem_singleton_self _, hmem⟩
    · intro ⟨c, hc, hmem⟩
      rw [List.mem_singleton.mp hc] at hmem
      exact hmem
  | true =>
    rw [dustNotes_of_both h, AttemptLocks.classes_of_both h, NoteOrder.mergeLists,
      List.mem_merge]
    constructor
    · intro hmem
      cases hmem with
      | inl hp => exact ⟨L.preferred, List.mem_cons_self, hp⟩
      | inr ho => exact ⟨L.preferred.other, List.mem_cons_of_mem _ List.mem_cons_self, ho⟩
    · intro ⟨c, hc, hmem⟩
      cases List.mem_cons.mp hc with
      | inl hp =>
        rw [hp] at hmem
        exact Or.inl hmem
      | inr ho =>
        rw [List.mem_singleton.mp ho] at hmem
        exact Or.inr hmem

/-- Every dust note of a most-valuable list is worth more than 0 and at most the floor. -/
theorem value_bounds_of_mem_dustMostValuable {lists : SearchLists} {floor : Nat} {x : Pool}
    {c : LockClass} {note : Note} (h : note ∈ lists.dustMostValuable floor x c) :
    0 < note.value ∧ note.value ≤ floor := by
  rw [dustMostValuable, mostValuableWhere, List.mem_filter, Bool.and_eq_true, decide_eq_true_eq,
    decide_eq_true_eq] at h
  obtain ⟨_, hpos, hle⟩ := h
  exact ⟨hpos, hle⟩

/-- Every dust note of a value pool is worth more than 0. -/
theorem value_pos_of_mem_dustNotes {lists : SearchLists} {floor : Nat} {L : AttemptLocks}
    {x : Pool} {note : Note} (h : note ∈ lists.dustNotes floor L x) : 0 < note.value := by
  obtain ⟨_, _, hmem⟩ := (lists.mem_dustNotes_iff floor L x note).mp h
  obtain ⟨hpos, _⟩ := value_bounds_of_mem_dustMostValuable hmem
  exact hpos

/-- Every dust note of a value pool is worth at most the floor. -/
theorem value_le_of_mem_dustNotes {lists : SearchLists} {floor : Nat} {L : AttemptLocks}
    {x : Pool} {note : Note} (h : note ∈ lists.dustNotes floor L x) : note.value ≤ floor := by
  obtain ⟨_, _, hmem⟩ := (lists.mem_dustNotes_iff floor L x note).mp h
  obtain ⟨_, hle⟩ := value_bounds_of_mem_dustMostValuable hmem
  exact hle

/-- No dust note is an eligible note. A dust note of a value pool `x` over the floor `floor` is no
eligible note of any attempt over the same floor, in any value pool `y`. -/
theorem not_mem_eligible_of_mem_dustNotes {lists : SearchLists} {floor : Nat} {L : AttemptLocks}
    {x : Pool} {note : Note} (h : note ∈ lists.dustNotes floor L x) (e : EligibleNotes floor)
    (y : Pool) : note ∉ e.notes y := fun he => by
  have hlt := e.floor_lt_value y note he
  have hle := value_le_of_mem_dustNotes h
  omega

/-- The dust notes depend only on the most-valuable lists of their value pool and of the lock
classes of the attempt. Let `lists` and `lists'` agree on `queried` and `classes`, let `x` be in
`queried`, and let every lock class of `L` be in `classes`. Then the two lists of the dust notes of
`x` are equal. -/
theorem dustNotes_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes) (floor : Nat) :
    lists.dustNotes floor L x = lists'.dustNotes floor L x :=
  mergedByValueWhere_congr h hx hL _ none

end SearchLists

/-! ## The dust notes of the lists of a view -/

namespace WalletView

/-- The dust notes of a most-valuable list of the view. For the value pool `x` and the lock class
`c`, the dust notes of the most-valuable list of the search are the first dust notes of `c` in `x`,
sorted by `Note.mostValuableBefore`, as many as `params.cap x` minus the number of eligible notes of
`c` in `x`. -/
theorem dustMostValuable_searchLists (v : WalletView) (params : SearchParams) (x : Pool)
    (c : LockClass) :
    (v.searchLists params).dustMostValuable params.floor x c =
      (((v x).dust c params.floor).mergeSort Note.mostValuableBefore).take
        (params.cap x - ((v x).eligible c params.floor).length) := by
  rw [SearchLists.dustMostValuable, SearchLists.mostValuableWhere, searchLists_mostValuable,
    SpendableNotes.answer_mostValuableQuery_notes (v x) c params.floor (params.cap x),
    List.filter_append]
  have hnil : (((v x).answer (forSearch c .mostValuableFirst params.floor (params.cap x))).notes
      ).filter (fun note => decide (0 < note.value) && decide (note.value ≤ params.floor)) =
        [] := by
    apply List.filter_eq_nil_iff.mpr
    intro note hmem hdust
    have hq := SpendableNotes.mem_qualifying_of_mem_answer hmem
    rw [SpendableNotes.qualifying_forSearch_floor] at hq
    have hlt := SpendableNotes.floor_lt_value_of_mem_eligible hq
    rw [Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq] at hdust
    omega
  have hself : ((((v x).dust c params.floor).mergeSort Note.mostValuableBefore).take
      (params.cap x - ((v x).eligible c params.floor).length)).filter
        (fun note => decide (0 < note.value) && decide (note.value ≤ params.floor)) =
      (((v x).dust c params.floor).mergeSort Note.mostValuableBefore).take
        (params.cap x - ((v x).eligible c params.floor).length) := by
    apply List.filter_eq_self.mpr
    intro note hmem
    have hd := List.mem_mergeSort.mp (List.mem_of_mem_take hmem)
    obtain ⟨_, hpos, hle⟩ := ((v x).mem_dust_iff c params.floor note).mp hd
    rw [Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq]
    exact ⟨hpos, hle⟩
  rw [hnil, hself, List.nil_append]

variable {v : WalletView} {params : SearchParams} {lists : SearchLists}

/-- The dust notes of a most-valuable list of lists that agree with the view. For a value pool `x`
with queries and a lock class `c` of the policy, the dust notes of the most-valuable list of `lists`
are those of `v.searchLists params`. -/
theorem dustMostValuable_of_agreeOn (hagree : lists.AgreesWith v params) {x : Pool}
    (hx : params.queried x = true) {c : LockClass} (hc : c ∈ params.policy.largestLocks.classes) :
    lists.dustMostValuable params.floor x c =
      (v.searchLists params).dustMostValuable params.floor x c := by
  rw [SearchLists.dustMostValuable, SearchLists.dustMostValuable, SearchLists.mostValuableWhere,
    SearchLists.mostValuableWhere, hagree.mostValuable_eq hx hc]

/-- Every dust note of a value pool is a dust note of the view. Let the lists agree with the view,
let `x` have queries, and let `L` be the lock classes of an attempt of the policy. Then every note
of `lists.dustNotes params.floor L x` is a dust note of a lock class of `L` in the spendable notes
`v x`: a spendable note of that lock class worth more than 0 and at most the floor. -/
theorem mem_dust_of_mem_dustNotes (hagree : lists.AgreesWith v params) {x : Pool}
    (hx : params.queried x = true) {L : AttemptLocks} (hL : L ∈ params.policy.attemptLocks)
    {note : Note} (h : note ∈ lists.dustNotes params.floor L x) :
    ∃ c, c ∈ L.classes ∧ note ∈ (v x).dust c params.floor := by
  obtain ⟨c, hc, hmem⟩ := (lists.mem_dustNotes_iff params.floor L x note).mp h
  rw [dustMostValuable_of_agreeOn hagree hx (LockedInputPolicy.classes_subset_largestLocks hL hc),
    dustMostValuable_searchLists] at hmem
  exact ⟨c, hc, List.mem_mergeSort.mp (List.mem_of_mem_take hmem)⟩

/-- The dust notes of a value pool of lists that agree with the view are the dust notes of the lists
of the view, under the hypotheses of `WalletView.mem_dust_of_mem_dustNotes`. -/
theorem dustNotes_of_agreeOn (hagree : lists.AgreesWith v params) {x : Pool}
    (hx : params.queried x = true) {L : AttemptLocks} (hL : L ∈ params.policy.attemptLocks) :
    lists.dustNotes params.floor L x = (v.searchLists params).dustNotes params.floor L x :=
  SearchLists.dustNotes_congr hagree hx (LockedInputPolicy.classes_subset_largestLocks hL)
    params.floor

/-- The dust notes of a most-valuable list of the view are a sublist of the dust notes of the lock
class sorted by `Note.mostValuableBefore`. -/
theorem dustMostValuable_sublist (v : WalletView) (params : SearchParams) (x : Pool)
    (c : LockClass) :
    ((v.searchLists params).dustMostValuable params.floor x c).Sublist
      (((v x).dust c params.floor).mergeSort Note.mostValuableBefore) := by
  rw [dustMostValuable_searchLists]
  exact List.take_sublist _ _

/-- The dust notes of a most-valuable list of the view, which hold notes of one lock class, are in
the order by value from the greatest, and then by position. -/
theorem ordered_dustMostValuable_searchLists (v : WalletView) (params : SearchParams) (x : Pool)
    (c : LockClass) :
    NoteOrder.mostValuableFirst.Ordered
      ((v.searchLists params).dustMostValuable params.floor x c) := by
  rw [dustMostValuable_searchLists]
  exact (NoteOrder.ordered_mergeSort .mostValuableFirst _).sublist (List.take_sublist _ _)

/-- The order of the dust notes of a value pool, under the hypotheses of
`WalletView.mem_dust_of_mem_dustNotes`. Every dust note `a` before a dust note `b` satisfies
`NoteOrder.mostValuableFirst.listsBefore ((v x).inClass L.preferred) a b = true`: by value from the
greatest, among notes of equal value the notes of the preferred lock class first, and within one
lock class by position. -/
theorem ordered_dustNotes (hagree : lists.AgreesWith v params) {x : Pool}
    (hx : params.queried x = true) {L : AttemptLocks} (hL : L ∈ params.policy.attemptLocks) :
    (lists.dustNotes params.floor L x).Pairwise
      fun a b =>
        NoteOrder.mostValuableFirst.listsBefore ((v x).inClass L.preferred) a b = true := by
  rw [dustNotes_of_agreeOn hagree hx hL]
  have hin : ∀ c, ∀ note ∈ (v.searchLists params).dustMostValuable params.floor x c,
      note ∈ (v x).notes c := by
    intro c note h
    obtain ⟨hmem, _, _⟩ := ((v x).mem_dust_iff c params.floor note).mp
      (List.mem_mergeSort.mp ((dustMostValuable_sublist v params x c).subset h))
    exact hmem
  cases h : L.both with
  | false =>
    rw [SearchLists.dustNotes_of_not_both h]
    exact (ordered_dustMostValuable_searchLists v params x L.preferred).pairwise_listsBefore
      fun note hn => decide_eq_true (hin _ note hn)
  | true =>
    rw [SearchLists.dustNotes_of_both h]
    exact NoteOrder.pairwise_mergeLists (ordered_dustMostValuable_searchLists v params x _)
      (ordered_dustMostValuable_searchLists v params x _)
      (fun note hn => decide_eq_true (hin _ note hn))
      fun note hn => SpendableNotes.inClass_eq_false_of_mem_other (hin _ note hn)

/-- The dust notes of a value pool have distinct positions, under the hypotheses of
`WalletView.mem_dust_of_mem_dustNotes`. -/
theorem distinctPositions_dustNotes (hagree : lists.AgreesWith v params) {x : Pool}
    (hx : params.queried x = true) {L : AttemptLocks} (hL : L ∈ params.policy.attemptLocks) :
    Note.DistinctPositions (lists.dustNotes params.floor L x) := by
  rw [dustNotes_of_agreeOn hagree hx hL]
  have hsorted : Note.DistinctPositions
      (((v x).dust L.preferred params.floor).mergeSort Note.mostValuableBefore ++
        ((v x).dust L.preferred.other params.floor).mergeSort Note.mostValuableBefore) :=
    Note.DistinctPositions.perm ((List.mergeSort_perm _ _).append (List.mergeSort_perm _ _)).symm
      (Note.DistinctPositions.sublist (List.filter_sublist.append List.filter_sublist)
        ((v x).distinctPositions_notes_append_other L.preferred))
  cases h : L.both with
  | false =>
    rw [SearchLists.dustNotes_of_not_both h]
    exact Note.DistinctPositions.sublist
      ((dustMostValuable_sublist v params x L.preferred).trans (List.sublist_append_left _ _))
      hsorted
  | true =>
    rw [SearchLists.dustNotes_of_both h]
    exact Note.DistinctPositions.perm (NoteOrder.mergeLists_perm _ _ _).symm
      (Note.DistinctPositions.sublist
        ((dustMostValuable_sublist v params x L.preferred).append
          (dustMostValuable_sublist v params x L.preferred.other)) hsorted)

end WalletView

end InputSelection
