import InputSelection.AttemptNotes
import InputSelection.NoteListRelations

/-!
# The note lists of a search and the merged lists of an attempt

This module covers several value pools. It defines the parameters of a search (`SearchParams`) and
the note lists that the wallet holds after the call of a search (`SearchLists`,
`WalletView.searchLists`): for each value pool and each lock class, the result of the oldest-first
query and the result of the most-valuable query of a search, with the cap of the value pool as the
bound. Two values of `SearchLists` agree on value pools and lock classes when they hold the same
lists there (`SearchLists.AgreeOn`), and agree on their oldest-first lists when they hold the same
oldest-first lists there (`SearchLists.OldestFirstAgreeOn`). From these lists alone, the wallet
computes the merged list by value and the merged list by age of an attempt in a value pool
(`SearchLists.mergedByValue`, `SearchLists.mergedByAge`): the first notes of a merge, up to the cap.
The merged list by value is an instance of the merge of the notes of the most-valuable lists that
satisfy a predicate (`SearchLists.mostValuableWhere`, `SearchLists.mergedByValueWhere`), with an
optional bound. The merge of the most-valuable lists with their dust notes,
`SearchLists.mergedRawByValue`, is an instance too, for the predicate that holds for every note.

The module holds these theorems:

* the two lists of a value pool and a lock class are the note lists of a call with no excluded
  position (`WalletView.noteLists_searchLists`);
* each merged list depends only on the lists of its value pool and of the lock classes of the
  attempt (`SearchLists.mergedByValueWhere_congr`, `SearchLists.mergedByValue_congr`,
  `SearchLists.mergedByAge_congr`, `SearchLists.mergedRawByValue_congr`);
* the merged list by value in a source value pool is the first notes, up to the cap, of the
  eligible notes of the attempt there, by value and then by position
  (`WalletView.mergedByValue_searchLists`); the merged list by age is the first notes, up to the
  cap, of the order by age (`WalletView.mergedByAge_searchLists`); with one lock class, the two
  lists are the first notes of the two orders of the eligible notes of that lock class
  (`WalletView.mergedByValue_searchLists_of_not_both`,
  `WalletView.mergedByAge_searchLists_of_not_both`);
* the merge of the most-valuable lists with their dust notes holds, up to the cap, the first notes
  of the two qualifying sets together by value and then by position, and its eligible notes are
  the merged list by value (`WalletView.mergedRawByValue_searchLists`,
  `WalletView.filter_mergedRawByValue_searchLists`), so the wallet can remove the dust notes
  before or after it takes the first notes up to the cap;
* the theorems about the notes and the length of a merged list are in the module
  `MergedListNotes`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

open NoteListQuery (forSearch oldestFirstQuery mostValuableQuery)

/-! ## The parameters and the note lists of a search -/

/-- The parameters of a search. The structure holds the floor (`floor`), the cap of each value
pool (`cap`), the set of the value pools for which the wallet makes queries (`queried`), and the
policy of the wallet for locked notes (`policy`). In the wallet, the floor is the floor of the
fee rule, and the cap of a value pool is `Limits.cap` for the limits that the wallet applies. The
wallet makes queries for the value pools of `queried` and for the lock classes of
`policy.largestLocks`. Each property of these values that a proof uses is a hypothesis of its
theorem. -/
structure SearchParams where
  /-- The floor. -/
  floor : Nat
  /-- The cap of each value pool. -/
  cap : Pool → Nat
  /-- The value pools for which the wallet makes queries. -/
  queried : PoolSet
  /-- The policy of the wallet for locked notes. -/
  policy : LockedInputPolicy

/-- The note lists that the wallet holds after the call of a search. For each value pool and
each lock class, the structure holds the result of the oldest-first query of a search
(`oldestFirst`) and the result of the most-valuable query of a search (`mostValuable`). The
wallet makes queries only for the value pools of `SearchParams.queried` and for the lock classes
of its policy. The other entries of the structure are not results of queries, and the
wallet reads none of them (`SearchLists.AgreeOn` and the congruence theorems). -/
structure SearchLists where
  /-- For each value pool and lock class, the result of the oldest-first query of a search. -/
  oldestFirst : Pool → LockClass → NoteList
  /-- For each value pool and lock class, the result of the most-valuable query of a search. -/
  mostValuable : Pool → LockClass → NoteList

namespace SearchLists

/-- Two values of the note lists agree on value pools and lock classes. The argument `queried`
is a set of value pools, `classes` is a list of lock classes, and `lists` and `lists'` are the
note lists. The proposition is that, for every value pool `x` of `queried` and every lock class
`c` of `classes`, `lists` and `lists'` hold the same oldest-first list and the same most-valuable
list for `x` and `c`. -/
def AgreeOn (queried : PoolSet) (classes : List LockClass) (lists lists' : SearchLists) : Prop :=
  ∀ x, queried x = true → ∀ c, c ∈ classes →
    lists.oldestFirst x c = lists'.oldestFirst x c ∧
      lists.mostValuable x c = lists'.mostValuable x c

/-- Two note lists that agree on `queried` and `classes` hold the same oldest-first list for a
value pool of `queried` and a lock class of `classes`. -/
theorem AgreeOn.oldestFirst_eq {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {c : LockClass} (hc : c ∈ classes) :
    lists.oldestFirst x c = lists'.oldestFirst x c := by
  obtain ⟨ho, _⟩ := h x hx c hc
  exact ho

/-- Two note lists that agree on `queried` and `classes` hold the same most-valuable list for a
value pool of `queried` and a lock class of `classes`. -/
theorem AgreeOn.mostValuable_eq {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {c : LockClass} (hc : c ∈ classes) :
    lists.mostValuable x c = lists'.mostValuable x c := by
  obtain ⟨_, hm⟩ := h x hx c hc
  exact hm

/-- Two values of the note lists agree on their oldest-first lists. The argument `queried` is a set
of value pools, `classes` is a list of lock classes, and `lists` and `lists'` are the note lists.
The proposition is that, for every value pool `x` of `queried` and every lock class `c` of
`classes`, `lists` and `lists'` hold the same oldest-first list for `x` and `c`. The most-valuable
lists are not part of the proposition. -/
def OldestFirstAgreeOn (queried : PoolSet) (classes : List LockClass)
    (lists lists' : SearchLists) : Prop :=
  ∀ x, queried x = true → ∀ c, c ∈ classes → lists.oldestFirst x c = lists'.oldestFirst x c

/-- Two note lists that agree on `queried` and `classes` agree on their oldest-first lists
there. -/
theorem AgreeOn.oldestFirstAgreeOn {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') :
    lists.OldestFirstAgreeOn queried classes lists' :=
  fun _ hx _ hc => h.oldestFirst_eq hx hc

end SearchLists

namespace WalletView

/-- The note lists of a search, from the view. The argument `v` is the view, and `params` is the
parameters of the search. For the value pool `x` and the lock class `c`, the oldest-first list is
the result of `oldestFirstQuery c params.floor (params.cap x)` for the spendable notes `v x`, and
the most-valuable list is the result of `mostValuableQuery c (params.cap x)`. The call of a
search excludes no position. -/
def searchLists (v : WalletView) (params : SearchParams) : SearchLists :=
  { oldestFirst := fun x c => (v x).answer (oldestFirstQuery c params.floor (params.cap x))
    mostValuable := fun x c => (v x).answer (mostValuableQuery c (params.cap x)) }

/-- The oldest-first list of the search for `x` and `c` is the result of the oldest-first query
of a search for the spendable notes `v x`. -/
theorem searchLists_oldestFirst (v : WalletView) (params : SearchParams) (x : Pool)
    (c : LockClass) :
    (v.searchLists params).oldestFirst x c =
      (v x).answer (oldestFirstQuery c params.floor (params.cap x)) :=
  rfl

/-- The most-valuable list of the search for `x` and `c` is the result of the most-valuable query
of a search for the spendable notes `v x`. -/
theorem searchLists_mostValuable (v : WalletView) (params : SearchParams) (x : Pool)
    (c : LockClass) :
    (v.searchLists params).mostValuable x c = (v x).answer (mostValuableQuery c (params.cap x)) :=
  rfl

/-- The two lists of a value pool and a lock class are the note lists of a call with no excluded
position and the two queries of a search. -/
theorem noteLists_searchLists (v : WalletView) (params : SearchParams) (x : Pool)
    (c : LockClass) :
    (v x).noteLists []
        [oldestFirstQuery c params.floor (params.cap x), mostValuableQuery c (params.cap x)] =
      [(v.searchLists params).oldestFirst x c, (v.searchLists params).mostValuable x c] := by
  rw [SpendableNotes.noteLists, SpendableNotes.excluding_nil]
  rfl

/-- The oldest-first list of a value pool and a lock class holds the first `params.cap x`
eligible notes of that lock class, by position. -/
theorem oldestFirst_searchLists_notes (v : WalletView) (params : SearchParams) (x : Pool)
    (c : LockClass) :
    ((v.searchLists params).oldestFirst x c).notes =
      (((v x).eligible c params.floor).mergeSort NoteOrder.oldestFirst.before).take
        (params.cap x) := by
  rw [searchLists_oldestFirst, SpendableNotes.answer_notes,
    SpendableNotes.sorted_oldestFirstQuery]
  rfl

end WalletView

/-! ## The merged lists -/

namespace SearchLists

/-- The notes of a most-valuable list that satisfy a predicate. The argument `lists` is the note
lists of the search, `keep` is the predicate, `x` is the value pool, and `c` is the lock class. The
result is the notes `note` of `lists.mostValuable x c` with `keep note = true`, in the order of the
list. -/
def mostValuableWhere (lists : SearchLists) (keep : Note → Bool) (x : Pool) (c : LockClass) :
    List Note :=
  (lists.mostValuable x c).notes.filter keep

/-- The merge of the notes of the most-valuable lists of an attempt that satisfy a predicate. The
argument `lists` is the note lists of the search, `keep` is the predicate, `bound` is the optional
greatest length of a merge, `L` is the lock classes of the attempt, and `x` is the value pool. With
both lock classes, the wallet merges the notes of the two most-valuable lists that satisfy `keep`
by `Note.mostValuableBefore`, by value and then by position whatever the preferred lock class. The
result is the first `n` notes of the merge for `bound = some n`, and the whole merge for
`bound = none`. With one lock class, the result is the notes of the most-valuable list of that lock
class that satisfy `keep`. -/
def mergedByValueWhere (lists : SearchLists) (keep : Note → Bool) (bound : Option Nat)
    (L : AttemptLocks) (x : Pool) : List Note :=
  if L.both then
    bound.elim id List.take
      ((lists.mostValuableWhere keep x L.preferred).merge
        (lists.mostValuableWhere keep x L.preferred.other) Note.mostValuableBefore)
  else lists.mostValuableWhere keep x L.preferred

/-- The eligible notes of a most-valuable list. The argument `lists` is the note lists of the
search, `floor` is the floor, `x` is the value pool, and `c` is the lock class. The result is the
notes of `lists.mostValuable x c` that are worth more than `floor`, in the order of the list:
`lists.mostValuableWhere (fun note => decide (floor < note.value)) x c`. -/
def eligibleMostValuable (lists : SearchLists) (floor : Nat) (x : Pool) (c : LockClass) :
    List Note :=
  lists.mostValuableWhere (fun note => decide (floor < note.value)) x c

/-- The merged list by value of an attempt in a value pool. The argument `lists` is the note
lists of the search, `params` is its parameters, `L` is the lock classes of the attempt, and `x`
is the value pool. With both lock classes, the wallet merges the eligible notes of the two
most-valuable lists by `Note.mostValuableBefore`, by value and then by position whatever the
preferred lock class, and the result is the first `params.cap x` notes of the merge. With one
lock class, the result is the eligible notes of the most-valuable list of that lock class. The
result is `lists.mergedByValueWhere` for the notes worth more than `params.floor` and the bound
`some (params.cap x)`. -/
def mergedByValue (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) (x : Pool) :
    List Note :=
  lists.mergedByValueWhere (fun note => decide (params.floor < note.value))
    (some (params.cap x)) L x

/-- The merged list by age of an attempt in a value pool. The argument `lists` is the note lists
of the search, `params` is its parameters, `L` is the lock classes of the attempt, and `x` is the
value pool. With both lock classes, the result is the first `params.cap x` notes of the
oldest-first list of the preferred lock class followed by the oldest-first list of the other
lock class. With one lock class, the result is the oldest-first list of that lock class. -/
def mergedByAge (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) (x : Pool) :
    List Note :=
  if L.both then
    ((lists.oldestFirst x L.preferred).notes ++
      (lists.oldestFirst x L.preferred.other).notes).take (params.cap x)
  else (lists.oldestFirst x L.preferred).notes

/-- The merge of the most-valuable lists with their dust notes. The argument `lists` is the note
lists of the search, `params` is its parameters, `L` is the lock classes of the attempt, and `x`
is the value pool. With both lock classes, the result is the first `params.cap x` notes of the
merge by `Note.mostValuableBefore` of the two most-valuable lists. With one lock class, the
result is the most-valuable list of that lock class. The result is `lists.mergedByValueWhere` for
the predicate that holds for every note and the bound `some (params.cap x)`. -/
def mergedRawByValue (lists : SearchLists) (params : SearchParams) (L : AttemptLocks)
    (x : Pool) : List Note :=
  lists.mergedByValueWhere (fun _ => true) (some (params.cap x)) L x

/-- `mergedByValueWhere` with both lock classes. -/
theorem mergedByValueWhere_of_both {L : AttemptLocks} (h : L.both = true) (lists : SearchLists)
    (keep : Note → Bool) (bound : Option Nat) (x : Pool) :
    lists.mergedByValueWhere keep bound L x =
      bound.elim id List.take
        ((lists.mostValuableWhere keep x L.preferred).merge
          (lists.mostValuableWhere keep x L.preferred.other) Note.mostValuableBefore) :=
  ite_eq_left h

/-- `mergedByValueWhere` with one lock class. -/
theorem mergedByValueWhere_of_not_both {L : AttemptLocks} (h : L.both = false)
    (lists : SearchLists) (keep : Note → Bool) (bound : Option Nat) (x : Pool) :
    lists.mergedByValueWhere keep bound L x = lists.mostValuableWhere keep x L.preferred :=
  ite_eq_right (by rw [h]; exact Bool.false_ne_true)

/-- `mergedByValue` with both lock classes. -/
theorem mergedByValue_of_both {L : AttemptLocks} (h : L.both = true) (lists : SearchLists)
    (params : SearchParams) (x : Pool) :
    lists.mergedByValue params L x =
      ((lists.eligibleMostValuable params.floor x L.preferred).merge
        (lists.eligibleMostValuable params.floor x L.preferred.other)
        Note.mostValuableBefore).take (params.cap x) :=
  mergedByValueWhere_of_both h lists _ _ x

/-- `mergedByValue` with one lock class. -/
theorem mergedByValue_of_not_both {L : AttemptLocks} (h : L.both = false) (lists : SearchLists)
    (params : SearchParams) (x : Pool) :
    lists.mergedByValue params L x = lists.eligibleMostValuable params.floor x L.preferred :=
  mergedByValueWhere_of_not_both h lists _ _ x

/-- `mergedByAge` with both lock classes. -/
theorem mergedByAge_of_both {L : AttemptLocks} (h : L.both = true) (lists : SearchLists)
    (params : SearchParams) (x : Pool) :
    lists.mergedByAge params L x =
      ((lists.oldestFirst x L.preferred).notes ++
        (lists.oldestFirst x L.preferred.other).notes).take (params.cap x) :=
  ite_eq_left h

/-- `mergedByAge` with one lock class. -/
theorem mergedByAge_of_not_both {L : AttemptLocks} (h : L.both = false) (lists : SearchLists)
    (params : SearchParams) (x : Pool) :
    lists.mergedByAge params L x = (lists.oldestFirst x L.preferred).notes :=
  ite_eq_right (by rw [h]; exact Bool.false_ne_true)

/-- `mergedRawByValue` with both lock classes. -/
theorem mergedRawByValue_of_both {L : AttemptLocks} (h : L.both = true) (lists : SearchLists)
    (params : SearchParams) (x : Pool) :
    lists.mergedRawByValue params L x =
      ((lists.mostValuable x L.preferred).notes.merge
        (lists.mostValuable x L.preferred.other).notes Note.mostValuableBefore).take
          (params.cap x) := by
  rw [mergedRawByValue, mergedByValueWhere_of_both h, mostValuableWhere, mostValuableWhere,
    List.filter_eq_self.mpr fun _ _ => rfl, List.filter_eq_self.mpr fun _ _ => rfl]
  rfl

/-- `mergedRawByValue` with one lock class. -/
theorem mergedRawByValue_of_not_both {L : AttemptLocks} (h : L.both = false)
    (lists : SearchLists) (params : SearchParams) (x : Pool) :
    lists.mergedRawByValue params L x = (lists.mostValuable x L.preferred).notes := by
  rw [mergedRawByValue, mergedByValueWhere_of_not_both h, mostValuableWhere]
  exact List.filter_eq_self.mpr fun _ _ => rfl

/-! ### The merged lists depend only on the lists of the attempt -/

/-- The merge of the notes that satisfy a predicate depends only on the most-valuable lists of its
value pool and of the lock classes of the attempt. Let `lists` and `lists'` agree on `queried` and
`classes`, let `x` be in `queried`, and let every lock class of `L` be in `classes`. Then the two
merges of `x` are equal, for every predicate and every bound. -/
theorem mergedByValueWhere_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes) (keep : Note → Bool)
    (bound : Option Nat) :
    lists.mergedByValueWhere keep bound L x = lists'.mergedByValueWhere keep bound L x := by
  have hp := h.mostValuable_eq hx (hL L.preferred_mem_classes)
  cases hb : L.both with
  | false =>
    rw [mergedByValueWhere_of_not_both hb, mergedByValueWhere_of_not_both hb, mostValuableWhere,
      mostValuableWhere, hp]
  | true =>
    have ho := h.mostValuable_eq hx (hL (AttemptLocks.other_mem_classes hb))
    rw [mergedByValueWhere_of_both hb, mergedByValueWhere_of_both hb, mostValuableWhere,
      mostValuableWhere, mostValuableWhere, mostValuableWhere, hp, ho]

/-- The merged list by value depends only on the most-valuable lists of its value pool and of the
lock classes of the attempt. Let `lists` and `lists'` agree on `queried` and `classes`, let `x` be
in `queried`, and let every lock class of `L` be in `classes`. Then the two merged lists by value of
`x` are equal. -/
theorem mergedByValue_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes)
    (params : SearchParams) :
    lists.mergedByValue params L x = lists'.mergedByValue params L x :=
  mergedByValueWhere_congr h hx hL _ _

/-- The merged list by age depends only on the oldest-first lists of its value pool and of the lock
classes of the attempt, under the hypotheses of `SearchLists.mergedByValue_congr`. -/
theorem mergedByAge_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes)
    (params : SearchParams) :
    lists.mergedByAge params L x = lists'.mergedByAge params L x := by
  have hp := h.oldestFirst_eq hx (hL L.preferred_mem_classes)
  cases hb : L.both with
  | false => rw [mergedByAge_of_not_both hb, mergedByAge_of_not_both hb, hp]
  | true =>
    have ho := h.oldestFirst_eq hx (hL (AttemptLocks.other_mem_classes hb))
    rw [mergedByAge_of_both hb, mergedByAge_of_both hb, hp, ho]

/-- The merge with the dust notes depends only on the most-valuable lists of its value pool and of
the lock classes of the attempt, under the hypotheses of `SearchLists.mergedByValue_congr`. -/
theorem mergedRawByValue_congr {queried : PoolSet} {classes : List LockClass}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried classes lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L.classes ⊆ classes)
    (params : SearchParams) :
    lists.mergedRawByValue params L x = lists'.mergedRawByValue params L x :=
  mergedByValueWhere_congr h hx hL _ _

end SearchLists

namespace SpendableNotes

/-- The qualifying sets of the most-valuable queries of a lock class and of the other lock class
together have distinct positions. -/
theorem distinctPositions_qualifying_mostValuableQuery_append (s : SpendableNotes)
    (c : LockClass) (cap : Nat) :
    Note.DistinctPositions (s.qualifying (mostValuableQuery c cap) ++
      s.qualifying (mostValuableQuery c.other cap)) :=
  Note.DistinctPositions.sublist (List.filter_sublist.append List.filter_sublist)
    (s.distinctPositions_notes_append_other c)

end SpendableNotes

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

/-- The order by value and then by position of the eligible notes of an attempt in a source value
pool is `(v x).eligibleFor L floor` sorted by `Note.mostValuableBefore`. -/
theorem byValue_attemptEligible_notes {U : PoolSet} {x : Pool} (hx : U x = true)
    (v : WalletView) (floor : Nat) (L : AttemptLocks) :
    (v.attemptEligible floor U L).byValue.notes x =
      ((v x).eligibleFor L floor).mergeSort Note.mostValuableBefore := by
  rw [EligibleNotes.byValue_notes, attemptEligible_notes, attemptNotes_of_source hx]

/-- With both lock classes, the merged list by value is the first `params.cap x` notes of the
eligible notes of the two lock classes together, sorted by `Note.mostValuableBefore`. -/
theorem mergedByValue_searchLists_of_both {L : AttemptLocks} (h : L.both = true)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).mergedByValue params L x =
      (((v x).eligible L.preferred params.floor ++ (v x).eligible L.preferred.other params.floor
        ).mergeSort Note.mostValuableBefore).take (params.cap x) := by
  rw [SearchLists.mergedByValue_of_both h, eligibleMostValuable_searchLists,
    eligibleMostValuable_searchLists,
    ListMerge.take_merge_take_take _ _ _ _ _ _ (Nat.le_refl _) (Nat.le_refl _)]
  exact congrArg (List.take (params.cap x))
    (NoteOrder.merge_mergeSort (o := .mostValuableFirst)
      ((v x).distinctPositions_eligible_append_other L.preferred params.floor))

/-- With one lock class, the merged list by value is the first `params.cap x` eligible notes of
the preferred lock class, by value and then by position. -/
theorem mergedByValue_searchLists_of_not_both {L : AttemptLocks} (h : L.both = false)
    (v : WalletView) (params : SearchParams) (x : Pool) :
    (v.searchLists params).mergedByValue params L x =
      (((v x).eligible L.preferred params.floor).mergeSort Note.mostValuableBefore).take
        (params.cap x) := by
  rw [SearchLists.mergedByValue_of_not_both h, eligibleMostValuable_searchLists]

/-- The merged list by value. In a source value pool `x` of the attempt, the merged list by value
is the first `params.cap x` eligible notes of the attempt in `x`, by value and then by position:
`(e.byValue.notes x).take (params.cap x)` for the eligible notes `e` of the attempt. -/
theorem mergedByValue_searchLists {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) :
    (v.searchLists params).mergedByValue params L x =
      ((v.attemptEligible params.floor U L).byValue.notes x).take (params.cap x) := by
  rw [byValue_attemptEligible_notes hx]
  cases h : L.both with
  | false =>
    rw [mergedByValue_searchLists_of_not_both h, SpendableNotes.eligibleFor_of_not_both h]
  | true =>
    rw [mergedByValue_searchLists_of_both h, SpendableNotes.eligibleFor_of_both h]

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
    rw [mergedByAge_searchLists_of_not_both h, SpendableNotes.byAgeFor_of_not_both h]
  | true =>
    rw [SearchLists.mergedByAge_of_both h, SpendableNotes.byAgeFor_of_both h,
      oldestFirst_searchLists_notes, oldestFirst_searchLists_notes,
      ListTake.take_append_take_take]

/-! ## The merge of the most-valuable lists with their dust notes -/

/-- The merge of the most-valuable lists with their dust notes holds, up to the cap, the first
notes of the qualifying sets of the most-valuable queries of the lock classes of the attempt
together, sorted by `Note.mostValuableBefore`. These qualifying sets hold the eligible notes and
the dust notes. -/
theorem mergedRawByValue_searchLists (v : WalletView) (params : SearchParams) (L : AttemptLocks)
    (x : Pool) :
    (v.searchLists params).mergedRawByValue params L x =
      ((L.classes.flatMap fun c => (v x).qualifying (mostValuableQuery c (params.cap x))).mergeSort
        Note.mostValuableBefore).take (params.cap x) := by
  cases h : L.both with
  | false =>
    rw [SearchLists.mergedRawByValue_of_not_both h, AttemptLocks.classes_of_not_both h,
      List.flatMap_singleton, searchLists_mostValuable, SpendableNotes.answer_notes]
    rfl
  | true =>
    rw [SearchLists.mergedRawByValue_of_both h, AttemptLocks.classes_of_both h,
      List.flatMap_cons, List.flatMap_singleton, searchLists_mostValuable,
      searchLists_mostValuable, SpendableNotes.answer_notes, SpendableNotes.answer_notes]
    exact (ListMerge.take_merge_take_take Note.mostValuableBefore (params.cap x) (params.cap x)
      (params.cap x) _ _ (Nat.le_refl _) (Nat.le_refl _)).trans
      (congrArg (List.take (params.cap x))
        (NoteOrder.merge_mergeSort (o := .mostValuableFirst)
          ((v x).distinctPositions_qualifying_mostValuableQuery_append L.preferred
            (params.cap x))))

/-- The eligible notes of the merge of the most-valuable lists with their dust notes are the
merged list by value. The wallet can remove the dust notes before or after it takes the first
notes up to the cap, with the same result. -/
theorem filter_mergedRawByValue_searchLists (v : WalletView) (params : SearchParams)
    (L : AttemptLocks) (x : Pool) :
    ((v.searchLists params).mergedRawByValue params L x).filter
        (fun note => decide (params.floor < note.value)) =
      (v.searchLists params).mergedByValue params L x := by
  cases hb : L.both with
  | false =>
    rw [SearchLists.mergedRawByValue_of_not_both hb, SearchLists.mergedByValue_of_not_both hb]
    rfl
  | true =>
    rw [mergedRawByValue_searchLists, mergedByValue_searchLists_of_both hb,
      AttemptLocks.classes_of_both hb, List.flatMap_cons, List.flatMap_singleton]
    have hdown : (((v x).qualifying (mostValuableQuery L.preferred (params.cap x)) ++
        (v x).qualifying (mostValuableQuery L.preferred.other (params.cap x))).mergeSort
          Note.mostValuableBefore).Pairwise
        (fun a b => decide (params.floor < b.value) = true →
          decide (params.floor < a.value) = true) :=
      (NoteOrder.ordered_mergeSort .mostValuableFirst _).imp fun hab hb' =>
        decide_eq_true (Nat.lt_of_lt_of_le (of_decide_eq_true hb')
          (Note.value_le_of_mostValuableBefore hab))
    have helig : ∀ c, ((v x).qualifying (mostValuableQuery c (params.cap x))).filter
        (fun note => decide (params.floor < note.value)) = (v x).eligible c params.floor := by
      intro c
      rw [mostValuableQuery, SpendableNotes.qualifying_forSearch, List.filter_filter]
      apply List.filter_congr
      intro note _
      rw [Bool.eq_iff_iff, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq]
      omega
    have hperm := (List.mergeSort_perm
      ((v x).qualifying (mostValuableQuery L.preferred (params.cap x)) ++
        (v x).qualifying (mostValuableQuery L.preferred.other (params.cap x)))
      Note.mostValuableBefore).filter (fun note => decide (params.floor < note.value))
    rw [List.filter_append, helig, helig] at hperm
    rw [ListFilter.filter_take_of_pairwise hdown]
    exact congrArg (List.take (params.cap x))
      (NoteOrder.mergeSort_eq_of_perm_of_ordered (o := .mostValuableFirst)
        ((v x).distinctPositions_eligible_append_other L.preferred params.floor) hperm
        ((NoteOrder.ordered_mergeSort .mostValuableFirst _).filter _)).symm

end WalletView

end InputSelection
