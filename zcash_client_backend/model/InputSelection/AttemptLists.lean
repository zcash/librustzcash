import InputSelection.AttemptNotes
import InputSelection.NoteListRelations

/-!
# The note lists of a search and the merged lists of an attempt

This module covers several value pools. It defines the parameters of a search (`SearchParams`) and
the note lists that the wallet holds after the call of a search (`SearchLists`,
`WalletView.searchLists`): for each value pool and the lock classes of each attempt, the result of
the oldest-first query and the result of the most-valuable query of a search, with the cap of the
value pool as the bound. A query for both lock classes names the preferred one, and storage
returns one list for it. Two values of `SearchLists` agree on value pools and lock classes when
they hold the same lists there (`SearchLists.AgreeOn`), and agree on their oldest-first lists when
they hold the same oldest-first lists there (`SearchLists.OldestFirstAgreeOn`).

For an attempt, the wallet reads the lists of the queries for the lock classes of the attempt. The
answer of storage for both lock classes is defined by `NoteList.mergeLockClasses`. The merged list
by value of an attempt in a value pool is the eligible notes of the most-valuable list
(`SearchLists.mergedByValue`), the merged list by age is the oldest-first list
(`SearchLists.mergedByAge`), and the list with the dust notes is the most-valuable list itself
(`SearchLists.mergedRawByValue`). The notes of a most-valuable list that satisfy a predicate are
`SearchLists.mostValuableWhere`. The wallet applies no bound: the query has the bound.

The module holds these theorems:

* the two lists of a value pool and the lock classes of an attempt are the note lists of a call
  with no excluded position (`WalletView.noteLists_searchLists`);
* each list of an attempt depends only on the lists of its value pool and of the lock classes of
  the attempt (`SearchLists.mostValuableWhere_congr`, `SearchLists.mergedByValue_congr`,
  `SearchLists.mergedByAge_congr`, `SearchLists.mergedRawByValue_congr`);
* the theorems that relate the lists of an attempt to the eligible notes of the attempt, and the
  theorems about the notes and the length of these lists, are in the module `MergedListNotes`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

open NoteListQuery (forSearch oldestFirstQuery mostValuableQuery)

/-! ## The parameters and the note lists of a search -/

/-- The parameters of a search. The structure holds the floor (`floor`), the cap of each value pool
(`cap`), the set of the value pools for which the wallet makes queries (`queried`), and the policy
of the wallet for locked notes (`policy`). In the wallet, the floor is the floor of the fee rule,
and the cap of a value pool is `Limits.cap` for the limits that the wallet applies. The wallet makes
queries for the value pools of `queried` and for the lock classes of the attempts of `policy`
(`LockedInputPolicy.attemptLocks`): the preferred lock class alone, and both lock classes unless the
policy for locked notes is `LockedInputPolicy.exclude`. Each property of these values that a proof
uses is a hypothesis of its theorem. -/
structure SearchParams where
  /-- The floor. -/
  floor : Nat
  /-- The cap of each value pool. -/
  cap : Pool → Nat
  /-- The value pools for which the wallet makes queries. -/
  queried : PoolSet
  /-- The policy of the wallet for locked notes. -/
  policy : LockedInputPolicy

/-- The note lists that the wallet holds after the call of a search. For each value pool and the
lock classes of each attempt, the structure holds the result of the oldest-first query of a search
(`oldestFirst`) and the result of the most-valuable query of a search (`mostValuable`). The wallet
makes queries only for the value pools of `SearchParams.queried` and for the lock classes of the
attempts of its policy. The other entries of the structure are not results of queries, and the
wallet reads none of them (`SearchLists.AgreeOn` and the congruence theorems). -/
structure SearchLists where
  /-- For each value pool and the lock classes of an attempt, the result of the oldest-first query
  of a search. -/
  oldestFirst : Pool → AttemptLocks → NoteList
  /-- For each value pool and the lock classes of an attempt, the result of the most-valuable query
  of a search. -/
  mostValuable : Pool → AttemptLocks → NoteList

namespace SearchLists

/-- Two values of the note lists agree on value pools and lock classes. The argument `queried`
is a set of value pools, `locks` is a list of the lock classes of attempts, and `lists` and
`lists'` are the note lists. The proposition is that, for every value pool `x` of `queried` and
every `L` of `locks`, `lists` and `lists'` hold the same oldest-first list and the same
most-valuable list for `x` and `L`. -/
def AgreeOn (queried : PoolSet) (locks : List AttemptLocks) (lists lists' : SearchLists) : Prop :=
  ∀ x, queried x = true → ∀ L, L ∈ locks →
    lists.oldestFirst x L = lists'.oldestFirst x L ∧
      lists.mostValuable x L = lists'.mostValuable x L

/-- Two note lists that agree on `queried` and `locks` hold the same oldest-first list for a
value pool of `queried` and lock classes of `locks`. -/
theorem AgreeOn.oldestFirst_eq {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.oldestFirst x L = lists'.oldestFirst x L := by
  obtain ⟨ho, _⟩ := h x hx L hL
  exact ho

/-- Two note lists that agree on `queried` and `locks` hold the same most-valuable list for a
value pool of `queried` and lock classes of `locks`. -/
theorem AgreeOn.mostValuable_eq {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.mostValuable x L = lists'.mostValuable x L := by
  obtain ⟨_, hm⟩ := h x hx L hL
  exact hm

/-- Two values of the note lists agree on their oldest-first lists. The argument `queried` is a set
of value pools, `locks` is a list of the lock classes of attempts, and `lists` and `lists'` are the
note lists. The proposition is that, for every value pool `x` of `queried` and every `L` of
`locks`, `lists` and `lists'` hold the same oldest-first list for `x` and `L`. The most-valuable
lists are not part of the proposition. -/
def OldestFirstAgreeOn (queried : PoolSet) (locks : List AttemptLocks)
    (lists lists' : SearchLists) : Prop :=
  ∀ x, queried x = true → ∀ L, L ∈ locks → lists.oldestFirst x L = lists'.oldestFirst x L

/-- Two note lists that agree on `queried` and `locks` agree on their oldest-first lists there. -/
theorem AgreeOn.oldestFirstAgreeOn {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') :
    lists.OldestFirstAgreeOn queried locks lists' :=
  fun _ hx _ hL => h.oldestFirst_eq hx hL

end SearchLists

namespace WalletView

/-- The note lists of a search, from the view. The argument `v` is the view, and `params` is the
parameters of the search. For the value pool `x` and the lock classes `L`, the oldest-first list is
the result of `oldestFirstQuery L params.floor (params.cap x)` for the spendable notes `v x`, and
the most-valuable list is the result of `mostValuableQuery L (params.cap x)`. The call of a search
excludes no position. -/
def searchLists (v : WalletView) (params : SearchParams) : SearchLists :=
  { oldestFirst := fun x L => (v x).answer (oldestFirstQuery L params.floor (params.cap x))
    mostValuable := fun x L => (v x).answer (mostValuableQuery L (params.cap x)) }

/-- The oldest-first list of the search for `x` and `L` is the result of the oldest-first query
of a search for the spendable notes `v x`. -/
theorem searchLists_oldestFirst (v : WalletView) (params : SearchParams) (x : Pool)
    (L : AttemptLocks) :
    (v.searchLists params).oldestFirst x L =
      (v x).answer (oldestFirstQuery L params.floor (params.cap x)) :=
  rfl

/-- The most-valuable list of the search for `x` and `L` is the result of the most-valuable query
of a search for the spendable notes `v x`. -/
theorem searchLists_mostValuable (v : WalletView) (params : SearchParams) (x : Pool)
    (L : AttemptLocks) :
    (v.searchLists params).mostValuable x L = (v x).answer (mostValuableQuery L (params.cap x)) :=
  rfl

/-- The two lists of a value pool and the lock classes of an attempt are the note lists of a call
with no excluded position and the two queries of a search. -/
theorem noteLists_searchLists (v : WalletView) (params : SearchParams) (x : Pool)
    (L : AttemptLocks) :
    (v x).noteLists []
        [oldestFirstQuery L params.floor (params.cap x), mostValuableQuery L (params.cap x)] =
      [(v.searchLists params).oldestFirst x L, (v.searchLists params).mostValuable x L] := by
  rw [SpendableNotes.noteLists, SpendableNotes.excluding_nil]
  rfl

/-- The oldest-first list of a value pool and the lock classes of an attempt holds the first
`params.cap x` eligible notes of those lock classes in the order `oldestFirst`: each lock class by
position, and with both lock classes the eligible notes of the preferred lock class first. -/
theorem oldestFirst_searchLists_notes (v : WalletView) (params : SearchParams) (x : Pool)
    (L : AttemptLocks) :
    ((v.searchLists params).oldestFirst x L).notes =
      ((v x).orderWhere .oldestFirst L (fun note => decide (params.floor < note.value))).take
        (params.cap x) := by
  rw [searchLists_oldestFirst, SpendableNotes.answer_notes,
    SpendableNotes.sorted_oldestFirstQuery]
  rfl

end WalletView

/-! ## The lists of an attempt -/

namespace SearchLists

/-- The notes of a most-valuable list that satisfy a predicate. The argument `lists` is the note
lists of the search, `keep` is the predicate, `x` is the value pool, and `L` is the lock classes
of the attempt. The result is the notes `note` of `lists.mostValuable x L` with `keep note = true`,
in the order of the list. -/
def mostValuableWhere (lists : SearchLists) (keep : Note → Bool) (x : Pool) (L : AttemptLocks) :
    List Note :=
  (lists.mostValuable x L).notes.filter keep

/-- The merged list by value of an attempt in a value pool. The argument `lists` is the note
lists of the search, `params` is its parameters, `L` is the lock classes of the attempt, and `x`
is the value pool. The wallet reads the most-valuable list of the query for the lock classes `L`.
The result is the notes of `lists.mostValuable x L` that are worth more than
`params.floor`, in the order of the list: `lists.mostValuableWhere` for these notes. -/
def mergedByValue (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) (x : Pool) :
    List Note :=
  lists.mostValuableWhere (fun note => decide (params.floor < note.value)) x L

/-- The merged list by age of an attempt in a value pool. The argument `lists` is the note lists
of the search, `L` is the lock classes of the attempt, and `x` is the value pool. The wallet reads
the oldest-first list of the query for the lock classes `L`. The result is the notes of
`lists.oldestFirst x L`. -/
def mergedByAge (lists : SearchLists) (L : AttemptLocks) (x : Pool) : List Note :=
  (lists.oldestFirst x L).notes

/-- The most-valuable list of an attempt in a value pool, with its dust notes. The argument
`lists` is the note lists of the search, `L` is the lock classes of the attempt, and `x` is the
value pool. The result is the notes of `lists.mostValuable x L`. -/
def mergedRawByValue (lists : SearchLists) (L : AttemptLocks) (x : Pool) : List Note :=
  (lists.mostValuable x L).notes

/-! ### The lists of an attempt depend only on the lists of the attempt -/

/-- The notes of a most-valuable list that satisfy a predicate depend only on the most-valuable
list of their value pool and of the lock classes of the attempt. Let `lists` and `lists'` agree on
`queried` and `locks`, let `x` be in `queried`, and let `L` be in `locks`. Then the two lists of
`x` are equal, for every predicate. -/
theorem mostValuableWhere_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) (keep : Note → Bool) :
    lists.mostValuableWhere keep x L = lists'.mostValuableWhere keep x L := by
  rw [mostValuableWhere, mostValuableWhere, h.mostValuable_eq hx hL]

/-- The merged list by value depends only on the most-valuable list of its value pool and of the
lock classes of the attempt, under the hypotheses of `SearchLists.mostValuableWhere_congr`. -/
theorem mergedByValue_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) (params : SearchParams) :
    lists.mergedByValue params L x = lists'.mergedByValue params L x :=
  mostValuableWhere_congr h hx hL _

/-- The merged list by age depends only on the oldest-first list of its value pool and of the lock
classes of the attempt, under the hypotheses of `SearchLists.mostValuableWhere_congr`. -/
theorem mergedByAge_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.mergedByAge L x = lists'.mergedByAge L x := by
  rw [mergedByAge, mergedByAge, h.oldestFirst_eq hx hL]

/-- The most-valuable list with its dust notes depends only on the most-valuable list of its value
pool and of the lock classes of the attempt, under the hypotheses of
`SearchLists.mostValuableWhere_congr`. -/
theorem mergedRawByValue_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.mergedRawByValue L x = lists'.mergedRawByValue L x := by
  rw [mergedRawByValue, mergedRawByValue, h.mostValuable_eq hx hL]

end SearchLists

end InputSelection
