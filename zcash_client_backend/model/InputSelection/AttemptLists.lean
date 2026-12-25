import InputSelection.AttemptNotes
import InputSelection.InsertionSort
import InputSelection.SpendableOutput
import InputSelection.NoteListRelations

/-!
# The note lists of a search and the note lists of an attempt

This module covers several value pools. It defines the parameters of a search (`SearchParams`) and
the note lists that the wallet holds after the call of a search (`SearchLists`,
`WalletView.searchLists`): for each value pool and the lock classes of each attempt, the result of
the oldest-first query and the result of the most-valuable query of a search, with the cap of the
value pool as the bound; and for the lock classes of each attempt and each transparent input class,
the list of the most valuable transparent outputs (`WalletView.outputsFor`), with the cap of the
class as the bound, and the total value of the eligible ones (`WalletView.outputTotal`). A query for
both lock classes names the preferred one, and storage returns one list for it. Two values of
`SearchLists` agree on value pools and lock classes when they hold the same lists there
(`SearchLists.AgreeOn`), and agree on their oldest-first lists when they hold the same oldest-first
lists there (`SearchLists.OldestFirstAgreeOn`).

For an attempt, the wallet reads the lists of the queries for the lock classes of the attempt. The
answer of storage for both lock classes is defined by `NoteList.mergeLockClasses`. The list by value
of an attempt in a value pool is the eligible notes of the most-valuable list
(`SearchLists.eligibleByValue`), the list by age is the oldest-first list
(`SearchLists.eligibleByAge`), and the list with the dust notes is the most-valuable list itself
(`SearchLists.byValueWithDust`). The notes of a most-valuable list that satisfy a predicate are
`SearchLists.mostValuableWhere`. The wallet applies no bound: the query has the bound.

The module holds these theorems:

* the two lists of a value pool and the lock classes of an attempt are the note lists of a call
  with no excluded position (`WalletView.noteLists_searchLists`);
* each list of an attempt depends only on the lists of its value pool and of the lock classes of
  the attempt (`SearchLists.mostValuableWhere_congr`, `SearchLists.eligibleByValue_congr`,
  `SearchLists.eligibleByAge_congr`, `SearchLists.byValueWithDust_congr`);
* the outputs of a class for the lock classes of an attempt are those of the view
  (`WalletView.outputsFor_perm`), the most valuable first (`WalletView.outputsFor_pairwise_value`),
  and no two outputs of the view in these lock classes have the same outpoint
  (`WalletView.outpoints_pairwise`, `WalletView.outpoint_ne_of_ne`). So the outputs of the lists of
  several classes have distinct outpoints (`WalletView.outpoints_nodup_flatMap`);
* the theorems that relate the lists of an attempt to the eligible notes of the attempt, and the
  theorems about the notes and the length of these lists, are in the module `AttemptListNotes`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

open NoteListQuery (forSearch oldestFirstQuery mostValuableQuery)

/-! ## The parameters and the note lists of a search -/

/-- The parameters of a search. The structure holds the floor (`floor`), the cap of each value pool
(`cap`), the set of the value pools for which the wallet makes queries (`queried`), the policy of
the wallet for locked notes (`policy`), and for the transparent input classes the source classes
(`sourceClasses`), the floors (`outputFloor`) and the caps (`outputCap`). In the wallet, the floor
is the floor of the fee rule, the cap of a value pool is `Limits.cap` for the limits that the wallet
applies, the floor of a transparent input class is `LayoutContext.classFloor`, and its cap is
`Limits.transparentCap`. The wallet makes queries for the value pools of `queried` and for the lock
classes of the attempts of `policy` (`LockedInputPolicy.attemptLocks`): the preferred lock class
alone, and both lock classes unless the policy for locked notes is `LockedInputPolicy.exclude`. Each
property of these values that a proof uses is a hypothesis of its theorem. -/
structure SearchParams where
  /-- The floor. -/
  floor : Nat
  /-- The cap of each value pool. -/
  cap : Pool → Nat
  /-- The value pools for which the wallet makes queries. -/
  queried : PoolSet
  /-- The policy of the wallet for locked notes. -/
  policy : LockedInputPolicy
  /-- The source classes: the transparent input classes for whose outputs the wallet makes queries.
  The default is no class. -/
  sourceClasses : TransparentClass → Bool := fun _ => false
  /-- The floor of each transparent input class. The default is 0 for every class. It has no effect
  without a source class. -/
  outputFloor : TransparentClass → Nat := fun _ => 0
  /-- The cap of each transparent input class: the greatest number of outputs in a list of the
  class. The default 0 gives an empty list for every class. -/
  outputCap : TransparentClass → Nat := fun _ => 0

/-- The note lists and the output lists that the wallet holds after the call of a search. For each
value pool and the lock classes of each attempt, the structure holds the result of the oldest-first
query of a search (`oldestFirst`) and the result of the most-valuable query of a search
(`mostValuable`). For the lock classes of each attempt and each transparent input class, it holds
the list of the most valuable outputs of the class (`outputs`). For each transparent input class, it
holds the total value and the number of the eligible outputs (`outputTotal?`, `outputCount`). The
wallet makes queries only for the value pools of `SearchParams.queried`, the transparent input
classes of `SearchParams.sourceClasses`, and the lock classes of the attempts of its policy. The
other entries of the structure are not results of queries, and the wallet reads none of them
(`SearchLists.AgreeOn` and the congruence theorems). -/
structure SearchLists where
  /-- For each value pool and the lock classes of an attempt, the result of the oldest-first query
  of a search. -/
  oldestFirst : Pool → AttemptLocks → NoteList
  /-- For each value pool and the lock classes of an attempt, the result of the most-valuable query
  of a search. -/
  mostValuable : Pool → AttemptLocks → NoteList
  /-- For the lock classes of an attempt and each transparent input class, the list of outputs of
  the query with the least value 0. The default is the empty list for every class. -/
  outputs : AttemptLocks → TransparentClass → List SpendableOutput := fun _ _ => []
  /-- For each transparent input class, the total value of the eligible outputs of the class in the
  lock classes of the policy: those worth more than the floor of the class. The value is `none` when
  the total is more than `MAX_MONEY`. The default is the total 0 for every class. -/
  outputTotal? : TransparentClass → Option Nat := fun _ => some 0
  /-- For each transparent input class, the number of the eligible outputs of the class in the lock
  classes of the policy. The list of the class can hold fewer of them, because of its cap. The
  default is 0 for every class. -/
  outputCount : TransparentClass → Nat := fun _ => 0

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

/-- The spendable transparent outputs of a class for the lock classes of an attempt, in the order of
a list of storage. The argument `v` is the view, `L` is the lock classes, and `t` is the class. The
result holds the outputs of the class `t` in the lock classes `L.classes`: the most valuable first,
among outputs of equal value those of the preferred lock class first, and within one lock class by
outpoint. -/
def outputsFor (v : WalletView) (L : AttemptLocks) (t : TransparentClass) : List SpendableOutput :=
  InsertionSort.sort (fun o p => decide (p.value ≤ o.value)) <| L.classes.flatMap fun c =>
    InsertionSort.sort (fun o p => decide (o.outpoint ≤ p.outpoint))
      ((v.outputs c).filter fun o => decide (o.cls = t))

/-- The total value of the eligible transparent outputs of a class. The argument `v` is the view,
`floor` is the floor of the class, `L` is the lock classes, and `t` is the class. The result is the
total value of the outputs of `v.outputsFor L t` that are worth more than `floor`. -/
def outputTotal (v : WalletView) (floor : Nat) (L : AttemptLocks) (t : TransparentClass) : Nat :=
  SpendableOutput.valueSum ((v.outputsFor L t).filter fun o => decide (floor < o.value))

/-- The number of the eligible transparent outputs of a class. The argument `v` is the view, `floor`
is the floor of the class, `L` is the lock classes, and `t` is the class. The result is the number
of the outputs of `v.outputsFor L t` that are worth more than `floor`. -/
def outputCount (v : WalletView) (floor : Nat) (L : AttemptLocks) (t : TransparentClass) : Nat :=
  ((v.outputsFor L t).filter fun o => decide (floor < o.value)).length

/-- The note lists and the output lists of a search, from the view. The argument `v` is the view,
and `params` is the parameters of the search. For the value pool `x` and the lock classes `L`, the
oldest-first list is the result of `oldestFirstQuery L params.floor (params.cap x)` for the
spendable notes `v x`, and the most-valuable list is the result of
`mostValuableQuery L (params.cap x)`. The call of a search excludes no position. For the lock
classes `L` and the transparent input class `t`, the list of outputs is the first
`params.outputCap t` outputs of `v.outputsFor L t`. The total of `t` is `v.outputTotal` for the
floor `params.outputFloor t` and the lock classes of the policy (`LockedInputPolicy.largestLocks`),
when it is at most `MAX_MONEY`, and `none` otherwise. The number of `t` is `v.outputCount` for the
same floor and lock classes. -/
def searchLists (v : WalletView) (params : SearchParams) : SearchLists :=
  { oldestFirst := fun x L => (v x).answer (oldestFirstQuery L params.floor (params.cap x))
    mostValuable := fun x L => (v x).answer (mostValuableQuery L (params.cap x))
    outputs := fun L t => (v.outputsFor L t).take (params.outputCap t)
    outputTotal? := fun t =>
      let total := v.outputTotal (params.outputFloor t) params.policy.largestLocks t
      if total ≤ MAX_MONEY then some total else none
    outputCount := fun t =>
      v.outputCount (params.outputFloor t) params.policy.largestLocks t }

/-- The outputs of `v.outputsFor L t` are the spendable outputs of the class `t` in the lock classes
`L`, each as often as in the view. -/
theorem outputsFor_perm (v : WalletView) (L : AttemptLocks) (t : TransparentClass) :
    (v.outputsFor L t).Perm ((L.classes.flatMap v.outputs).filter fun o => decide (o.cls = t)) := by
  refine (InsertionSort.sort_perm _ _).trans ?_
  rw [List.filter_flatMap]
  induction L.classes with
  | nil => exact List.Perm.refl _
  | cons c rest ih =>
    rw [List.flatMap_cons, List.flatMap_cons]
    exact (InsertionSort.sort_perm _ _).append ih

/-- Each two spendable outputs of the view in the lock classes `L` have different outpoints. -/
theorem outpoints_pairwise (v : WalletView) (L : AttemptLocks) :
    (L.classes.flatMap v.outputs).Pairwise fun o p => o.outpoint ≠ p.outpoint := by
  have h := List.pairwise_map.mp (List.nodup_iff_pairwise_ne.mp v.outpoints_nodup)
  obtain ⟨hu, ha, _⟩ := List.pairwise_append.mp h
  obtain ⟨c, both⟩ := L
  cases both <;> cases c
  · show (v.outputs .unlocked ++ []).Pairwise _
    rw [List.append_nil]
    exact hu
  · show (v.outputs .admittedLocked ++ []).Pairwise _
    rw [List.append_nil]
    exact ha
  · show (v.outputs .unlocked ++ (v.outputs .admittedLocked ++ [])).Pairwise _
    rw [List.append_nil]
    exact h
  · show (v.outputs .admittedLocked ++ (v.outputs .unlocked ++ [])).Pairwise _
    rw [List.append_nil]
    exact (List.pairwise_append_comm fun h heq => h heq.symm).mp h

/-- Different spendable outputs of the view in the lock classes `L` have different outpoints: if `o`
and `p` are such outputs and `o ≠ p`, then `o.outpoint ≠ p.outpoint`. -/
theorem outpoint_ne_of_ne {v : WalletView} {L : AttemptLocks} {o p : SpendableOutput}
    (ho : o ∈ L.classes.flatMap v.outputs) (hp : p ∈ L.classes.flatMap v.outputs) (h : o ≠ p) :
    o.outpoint ≠ p.outpoint := by
  let R := fun o p : SpendableOutput => o ≠ p → o.outpoint ≠ p.outpoint
  have hview := v.outpoints_pairwise L
  exact List.Pairwise.forall_of_forall_of_flip (R := R) (fun _ _ hne => absurd rfl hne)
    (hview.imp (S := R) fun hne _ => hne)
    (hview.imp (S := flip R) fun hne _ heq => hne heq.symm) ho hp h

/-- Outputs of the lists of several classes have distinct outpoints. Let `l` be a list of
transparent input classes without duplicates. For each class `t` of `l`, let `f t` be some of the
outputs of `v.outputsFor L t`, in the same order. Then no outpoint occurs twice in the lists `f t`
in sequence. -/
theorem outpoints_nodup_flatMap {v : WalletView} {L : AttemptLocks} {l : List TransparentClass}
    {f : TransparentClass → List SpendableOutput} (hl : l.Nodup)
    (hf : ∀ t ∈ l, (f t).Sublist (v.outputsFor L t)) :
    ((l.flatMap f).map SpendableOutput.outpoint).Nodup := by
  have hview : ∀ t ∈ l, ∀ o ∈ f t, o ∈ L.classes.flatMap v.outputs ∧ o.cls = t :=
    fun t ht o ho =>
      have h := List.mem_filter.mp ((v.outputsFor_perm L t).mem_iff.mp ((hf t ht).subset ho))
      ⟨h.1, of_decide_eq_true h.2⟩
  rw [List.nodup_iff_pairwise_ne, List.pairwise_map]
  refine List.pairwise_flatMap.mpr ⟨fun t ht => ?_, hl.imp_of_mem fun ht hu htu o ho p hp => ?_⟩
  · exact (((v.outputsFor_perm L t).pairwise_iff fun h heq => h heq.symm).mpr
      ((v.outpoints_pairwise L).sublist List.filter_sublist)).sublist (hf t ht)
  · obtain ⟨ho, hocls⟩ := hview _ ht o ho
    obtain ⟨hp, hpcls⟩ := hview _ hu p hp
    exact outpoint_ne_of_ne ho hp fun heq => htu (by rw [← hocls, ← hpcls, heq])

/-- The list `v.outputsFor L t` has the most valuable outputs first. -/
theorem outputsFor_pairwise_value (v : WalletView) (L : AttemptLocks) (t : TransparentClass) :
    (v.outputsFor L t).Pairwise fun o p => p.value ≤ o.value :=
  (InsertionSort.pairwise_sort
    (fun o p : SpendableOutput => (Nat.le_total p.value o.value).imp decide_eq_true decide_eq_true)
    (fun _ _ _ h h' => decide_eq_true
      (Nat.le_trans (of_decide_eq_true h') (of_decide_eq_true h))) _).imp of_decide_eq_true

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

/-- The list by value of an attempt in a value pool. The argument `lists` is the note
lists of the search, `params` is its parameters, `L` is the lock classes of the attempt, and `x`
is the value pool. The wallet reads the most-valuable list of the query for the lock classes `L`.
The result is the notes of `lists.mostValuable x L` that are worth more than
`params.floor`, in the order of the list: `lists.mostValuableWhere` for these notes. -/
def eligibleByValue (lists : SearchLists) (params : SearchParams) (L : AttemptLocks) (x : Pool) :
    List Note :=
  lists.mostValuableWhere (fun note => decide (params.floor < note.value)) x L

/-- The list by age of an attempt in a value pool. The argument `lists` is the note lists
of the search, `L` is the lock classes of the attempt, and `x` is the value pool. The wallet reads
the oldest-first list of the query for the lock classes `L`. The result is the notes of
`lists.oldestFirst x L`. -/
def eligibleByAge (lists : SearchLists) (L : AttemptLocks) (x : Pool) : List Note :=
  (lists.oldestFirst x L).notes

/-- The most-valuable list of an attempt in a value pool, with its dust notes. The argument
`lists` is the note lists of the search, `L` is the lock classes of the attempt, and `x` is the
value pool. The result is the notes of `lists.mostValuable x L`. -/
def byValueWithDust (lists : SearchLists) (L : AttemptLocks) (x : Pool) : List Note :=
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

/-- The list by value depends only on the most-valuable list of its value pool and of the
lock classes of the attempt, under the hypotheses of `SearchLists.mostValuableWhere_congr`. -/
theorem eligibleByValue_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) (params : SearchParams) :
    lists.eligibleByValue params L x = lists'.eligibleByValue params L x :=
  mostValuableWhere_congr h hx hL _

/-- The list by age depends only on the oldest-first list of its value pool and of the lock
classes of the attempt, under the hypotheses of `SearchLists.mostValuableWhere_congr`. -/
theorem eligibleByAge_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.eligibleByAge L x = lists'.eligibleByAge L x := by
  rw [eligibleByAge, eligibleByAge, h.oldestFirst_eq hx hL]

/-- The most-valuable list with its dust notes depends only on the most-valuable list of its value
pool and of the lock classes of the attempt, under the hypotheses of
`SearchLists.mostValuableWhere_congr`. -/
theorem byValueWithDust_congr {queried : PoolSet} {locks : List AttemptLocks}
    {lists lists' : SearchLists} (h : lists.AgreeOn queried locks lists') {x : Pool}
    (hx : queried x = true) {L : AttemptLocks} (hL : L ∈ locks) :
    lists.byValueWithDust L x = lists'.byValueWithDust L x := by
  rw [byValueWithDust, byValueWithDust, h.mostValuable_eq hx hL]

end SearchLists

end InputSelection
