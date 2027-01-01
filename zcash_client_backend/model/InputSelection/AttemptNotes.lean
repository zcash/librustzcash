import InputSelection.MostValuableQuery

/-!
# The eligible notes of an attempt

This module covers several value pools. It defines the policy of the wallet for locked notes
(`LockedInputPolicy`), the view of the wallet (`WalletView`): the spendable notes of each value pool
and the spendable transparent outputs in one view, the eligible notes of an attempt built from the
view (`WalletView.attemptEligible`), the order of the eligible notes of an attempt in a value pool
(`WalletView.attemptOrder`), its instance by age (`WalletView.attemptByAge`), and the arrangement of
the eligible notes of an attempt by value (`WalletView.attemptByValue`). The lock classes of an
attempt (`AttemptLocks`) are in the module `LockClasses`, and the eligible notes of the lock classes
of an attempt in one value pool (`SpendableNotes.eligibleFor`) are in the module `SearchLists`.

An attempt is one try of the wallet during input selection. Each attempt has its own source
value pools and lock classes: the preferred lock class alone, or both lock classes with the
preferred lock class first. The change mode is not part of an attempt. In a source value pool,
the eligible notes of an attempt are the eligible notes of the preferred lock class, followed by
those of the other lock class when the attempt has both. The order by age of these notes is the
eligible notes of the preferred lock class by position, followed by those of the other lock
class by position. The order by value of these notes is by value from the greatest, among notes
of equal value the notes of the preferred lock class first, and within one lock class by
position.

The module holds these theorems:

* the lock classes of an attempt under a policy have the preferred lock class of the policy, and
  both lock classes only under a policy that admits locked notes
  (`LockedInputPolicy.mem_attemptLocks_iff`); the lock classes of the policy are the lock classes
  of an attempt of the policy (`LockedInputPolicy.largestLocks_mem_attemptLocks`); the lock classes
  of the attempts of a policy are distinct, and the preferred lock class alone comes before both
  lock classes (`LockedInputPolicy.nodup_attemptLocks`,
  `LockedInputPolicy.pairwise_both_attemptLocks`);
* a note is an eligible note of an attempt exactly when its value pool is a source value pool of
  the attempt and the note is an eligible note of a lock class of the attempt there
  (`WalletView.mem_attemptEligible_iff`), that is, a note of the qualifying set of the oldest-first
  query of a search for that value pool and the lock classes of the attempt
  (`WalletView.mem_attemptEligible_iff_qualifying`);
* the order of the eligible notes of an attempt in a value pool is a permutation of those notes,
  is in the comparison `NoteOrder.listsBefore` with the notes of the preferred lock class as the
  first list, and is the only such permutation (`WalletView.attemptOrder_perm`,
  `WalletView.pairwise_attemptOrder`, `WalletView.eq_attemptOrder_of_perm_of_pairwise`); the
  order by age is a permutation of those notes (`WalletView.attemptByAge_perm`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

open NoteListQuery (oldestFirstQuery)

/-! ## The policy for locked notes -/

/-- The policy of the wallet for locked notes, after `LockedInputPolicy` of `zcash_client_backend`.
Under `exclude`, the wallet admits no lock owner, so no spendable note and no spendable transparent
output is admitted-locked, and every attempt has the unlocked class alone. Under `preferUnlocked`,
the preferred lock class is the unlocked class. Under `preferLocked`, the preferred lock class is
the admitted-locked class. The preference of the policy is the order of the two groups of attempts:
the wallet makes the attempts with the preferred lock class alone first, and the attempts with both
lock classes after them. The model does not hold the owners whose locks the wallet admits. -/
inductive LockedInputPolicy where
  /-- The wallet admits no lock owner. -/
  | exclude
  /-- The attempts with the unlocked class alone come first. -/
  | preferUnlocked
  /-- The attempts with the admitted-locked class alone come first. -/
  | preferLocked
  deriving DecidableEq, Repr

namespace LockedInputPolicy

/-- The preferred lock class of a policy. The argument is the policy. The result is
`admittedLocked` for `preferLocked`, and `unlocked` for `preferUnlocked` and for `exclude`. -/
def preferred : LockedInputPolicy → LockClass
  | exclude => .unlocked
  | preferUnlocked => .unlocked
  | preferLocked => .admittedLocked

/-- Whether a policy admits locked notes, after the method `admits_locked` of
`LockedInputPolicy` in `zcash_client_backend`. The argument is the policy. The result is `false`
for `exclude`, and `true` for the other two policies. The wallet makes attempts with both lock
classes exactly under a policy that admits locked notes. -/
def admitsLocked : LockedInputPolicy → Bool
  | exclude => false
  | preferUnlocked => true
  | preferLocked => true

/-- The lock classes of the attempts under a policy, in the order of the two groups of attempts.
The argument `p` is the policy. The first element is the preferred lock class alone. When
`p.admitsLocked` is `true`, the second element is both lock classes with the preferred lock class
first. Each source value pool of an attempt has an eligible note in the lock classes of the
attempt, so the two groups need not have the same attempts. With two such value pools, one attempt
has the first of them alone as its source. -/
def attemptLocks (p : LockedInputPolicy) : List AttemptLocks :=
  { preferred := p.preferred, both := false } ::
    if p.admitsLocked then [{ preferred := p.preferred, both := true }] else []

/-- The lock classes of a policy. The argument `p` is the policy. The result has the preferred
lock class of `p`, and the flag `both` equal to `p.admitsLocked`: both lock classes, and the
unlocked class alone under `exclude`. The wallet makes queries for these lock classes. -/
def largestLocks (p : LockedInputPolicy) : AttemptLocks :=
  { preferred := p.preferred, both := p.admitsLocked }

/-- The lock classes of a policy are the lock classes of an attempt under the policy:
`p.largestLocks ∈ p.attemptLocks`. -/
theorem largestLocks_mem_attemptLocks (p : LockedInputPolicy) :
    p.largestLocks ∈ p.attemptLocks := by
  cases p <;> decide

/-- The lock classes `L` are those of an attempt under the policy `p` exactly when `L` has the
preferred lock class of `p`, and `L.both` is `true` only when `p.admitsLocked` is `true`. -/
theorem mem_attemptLocks_iff (p : LockedInputPolicy) (L : AttemptLocks) :
    L ∈ p.attemptLocks ↔ L.preferred = p.preferred ∧ (L.both = true → p.admitsLocked = true) := by
  obtain ⟨c, b⟩ := L
  cases p <;> cases c <;> cases b <;> decide

/-- The lock classes of the attempts under a policy are distinct: `p.attemptLocks` has no
duplicates. -/
theorem nodup_attemptLocks (p : LockedInputPolicy) : p.attemptLocks.Nodup := by
  cases p <;> decide

/-- In `p.attemptLocks`, the lock classes with both lock classes come after the preferred lock
class alone: for each two elements of the list, if the earlier has both lock classes, the later
has both lock classes. -/
theorem pairwise_both_attemptLocks (p : LockedInputPolicy) :
    p.attemptLocks.Pairwise (fun L L' => L.both = true → L'.both = true) := by
  cases p <;> decide

end LockedInputPolicy

/-! ## The view of the wallet and the eligible notes of an attempt -/

/-- The view of the wallet: the spendable notes and the spendable transparent outputs of the wallet
that have a lock class, in one view. The structure holds the notes of each value pool (`notes`), the
transparent outputs of each lock class (`outputs`), and the fact that no two of these outputs have
the same outpoint (`outpoints_nodup`). Storage answers every query of one call from one view. Within
one value pool and one view, no two notes have the same position. -/
structure WalletView where
  /-- For each value pool, the spendable notes of that value pool that have a lock class. -/
  notes : Pool → SpendableNotes
  /-- For each lock class, the spendable transparent outputs of that lock class, of all transparent
  input classes, in any order. The default is the empty list: the view has no transparent output. -/
  outputs : LockClass → List SpendableOutput := fun _ => []
  /-- No outpoint occurs twice among the transparent outputs of the view. For a view that is written
  out, `decide` supplies the proof. -/
  outpoints_nodup :
    ((outputs .unlocked ++ outputs .admittedLocked).map SpendableOutput.outpoint).Nodup := by decide

/-- A view of the wallet as a function on the value pools: `v x` is the spendable notes `v.notes x`
of the value pool `x`. -/
instance : CoeFun WalletView fun _ => Pool → SpendableNotes :=
  ⟨WalletView.notes⟩

namespace WalletView

/-- The eligible notes of an attempt in one value pool. The argument `v` is the view, `floor` is
the floor, `U` is the source value pools of the attempt, `L` is its lock classes, and `x` is the
value pool. The result is `(v x).eligibleFor L floor` when `x` is in `U`, and the empty list
otherwise. -/
def attemptNotes (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks) (x : Pool) :
    List Note :=
  if U x then (v x).eligibleFor L floor else []

/-- In a source value pool of the attempt, the eligible notes of the attempt are the eligible
notes of its lock classes. -/
theorem attemptNotes_of_source {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (floor : Nat) (L : AttemptLocks) : v.attemptNotes floor U L x = (v x).eligibleFor L floor :=
  ite_eq_left hx

/-- Outside the source value pools of the attempt, the attempt has no eligible note. -/
theorem attemptNotes_of_not_source {U : PoolSet} {x : Pool} (hx : U x = false) (v : WalletView)
    (floor : Nat) (L : AttemptLocks) : v.attemptNotes floor U L x = [] :=
  ite_eq_right (by rw [hx]; exact Bool.false_ne_true)

/-- The eligible notes of an attempt in one value pool have distinct positions. -/
theorem distinctPositions_attemptNotes (v : WalletView) (floor : Nat) (U : PoolSet)
    (L : AttemptLocks) (x : Pool) : Note.DistinctPositions (v.attemptNotes floor U L x) := by
  cases hx : U x with
  | false =>
    rw [attemptNotes_of_not_source hx]
    exact List.nodup_nil
  | true =>
    rw [attemptNotes_of_source hx]
    exact (v x).distinctPositions_eligibleFor L floor

/-- Every eligible note of an attempt is worth more than the floor. -/
theorem floor_lt_value_of_mem_attemptNotes {v : WalletView} {floor : Nat} {U : PoolSet}
    {L : AttemptLocks} {x : Pool} {note : Note} (h : note ∈ v.attemptNotes floor U L x) :
    floor < note.value := by
  cases hx : U x with
  | false =>
    rw [attemptNotes_of_not_source hx] at h
    exact absurd h List.not_mem_nil
  | true =>
    rw [attemptNotes_of_source hx] at h
    exact SpendableNotes.floor_lt_value_of_mem_eligibleFor h

/-- The eligible notes of an attempt, built from the view. The argument `v` is the view, `floor` is
the floor, `U` is the source value pools of the attempt, `L` is its lock classes, and `outputs` is
the transparent outputs that every candidate of the attempt spends. The default of `outputs` is the
empty list: the candidates of the attempt spend no transparent output. In each value pool `x` of
`U`, the list holds the eligible notes of the preferred lock class, followed by those of the other
lock class when `L.both` is `true` (`SpendableNotes.eligibleFor`). Every other value pool has the
empty list. -/
def attemptEligible (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput := []) :
    EligibleNotes floor :=
  { attemptSources := U
    notes := v.attemptNotes floor U L
    distinctPositions := v.distinctPositions_attemptNotes floor U L
    floor_lt_value := fun _ _ h => floor_lt_value_of_mem_attemptNotes h
    notes_of_not_source := fun _ hx => attemptNotes_of_not_source hx v floor L
    outputs := outputs }

/-- The eligible notes of an attempt in the value pool `x` are `v.attemptNotes floor U L x`. -/
theorem attemptEligible_notes (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    {outputs : List SpendableOutput} (x : Pool) :
    (v.attemptEligible floor U L outputs).notes x = v.attemptNotes floor U L x :=
  rfl

/-- A note is an eligible note of an attempt in the value pool `x` exactly when `x` is a source
value pool of the attempt and the note is an eligible note of a lock class of the attempt in
`x`. -/
theorem mem_attemptEligible_iff (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    (x : Pool) (note : Note) :
    note ∈ (v.attemptEligible floor U L).notes x ↔
      U x = true ∧ ∃ c, c ∈ L.classes ∧ note ∈ (v x).eligible c floor := by
  rw [attemptEligible_notes]
  cases hx : U x with
  | false =>
    rw [attemptNotes_of_not_source hx]
    exact ⟨fun h => absurd h List.not_mem_nil, fun ⟨h, _⟩ => absurd h Bool.false_ne_true⟩
  | true =>
    rw [attemptNotes_of_source hx, SpendableNotes.mem_eligibleFor_iff]
    exact ⟨fun h => ⟨rfl, h⟩, fun ⟨_, h⟩ => h⟩

/-- The eligible notes of an attempt as the qualifying sets of queries. For every cap `cap`, a note
is an eligible note of an attempt in the value pool `x` exactly when `x` is a source value pool of
the attempt and the note is in the qualifying set of the oldest-first query of a search for the
lock classes of the attempt. -/
theorem mem_attemptEligible_iff_qualifying (v : WalletView) (floor : Nat) (U : PoolSet)
    (L : AttemptLocks) (x : Pool) (note : Note) (cap : Nat) :
    note ∈ (v.attemptEligible floor U L).notes x ↔
      U x = true ∧ note ∈ (v x).qualifying (oldestFirstQuery L floor cap) := by
  rw [attemptEligible_notes, SpendableNotes.qualifying_oldestFirstQuery]
  cases hx : U x with
  | false =>
    rw [attemptNotes_of_not_source hx]
    exact ⟨fun h => absurd h List.not_mem_nil, fun ⟨h, _⟩ => absurd h Bool.false_ne_true⟩
  | true =>
    rw [attemptNotes_of_source hx]
    exact ⟨fun h => ⟨rfl, h⟩, fun ⟨_, h⟩ => h⟩

/-- The order of the eligible notes of an attempt in one value pool. The argument `v` is the view,
`o` is the order, `floor` is the floor, `U` is the source value pools of the attempt, `L` is its
lock classes, and `x` is the value pool. When `x` is in `U`, the result is
`(v x).orderWhere o L` for the notes worth more than `floor`: with both lock classes, the merge
`o.mergeLists` of the eligible notes of the preferred lock class and those of the other lock
class, each sorted by `o.before`. Otherwise the result is the empty list. -/
def attemptOrder (v : WalletView) (o : NoteOrder) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    (x : Pool) : List Note :=
  if U x then (v x).orderWhere o L (fun note => decide (floor < note.value)) else []

/-- In a source value pool of the attempt, the order of the eligible notes of the attempt is
`(v x).orderWhere o L` for the notes worth more than the floor. -/
theorem attemptOrder_of_source {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (o : NoteOrder) (floor : Nat) (L : AttemptLocks) :
    v.attemptOrder o floor U L x = (v x).orderWhere o L (fun note => decide (floor < note.value)) :=
  ite_eq_left hx

/-- Outside the source value pools of the attempt, the order of the eligible notes of the attempt
is the empty list. -/
theorem attemptOrder_of_not_source {U : PoolSet} {x : Pool} (hx : U x = false) (v : WalletView)
    (o : NoteOrder) (floor : Nat) (L : AttemptLocks) : v.attemptOrder o floor U L x = [] :=
  ite_eq_right (by rw [hx]; exact Bool.false_ne_true)

/-- The order of the eligible notes of an attempt in a value pool is a permutation of those
notes. -/
theorem attemptOrder_perm (v : WalletView) (o : NoteOrder) (floor : Nat) (U : PoolSet)
    (L : AttemptLocks) (x : Pool) :
    (v.attemptOrder o floor U L x).Perm ((v.attemptEligible floor U L).notes x) := by
  rw [attemptEligible_notes]
  cases hx : U x with
  | false => rw [attemptNotes_of_not_source hx, attemptOrder_of_not_source hx]
  | true =>
    rw [attemptNotes_of_source hx, attemptOrder_of_source hx]
    exact (v x).orderWhere_perm o L _

/-- The order of the eligible notes of an attempt. In `v.attemptOrder o floor U L x`, every note
`a` before a note `b` satisfies `o.listsBefore ((v x).inClass L.preferred) a b = true`: for the
two orders by value, by value first, then the notes of the preferred lock class before those of
the other lock class, then by position; for `oldestFirst`, the notes of the preferred lock class
first, each lock class by position. The list is the only permutation of the eligible notes of the
attempt in `x` with this property (`WalletView.eq_attemptOrder_of_perm_of_pairwise`). -/
theorem pairwise_attemptOrder (v : WalletView) (o : NoteOrder) (floor : Nat) (U : PoolSet)
    (L : AttemptLocks) (x : Pool) :
    (v.attemptOrder o floor U L x).Pairwise
      fun a b => o.listsBefore ((v x).inClass L.preferred) a b = true := by
  cases hx : U x with
  | false =>
    rw [attemptOrder_of_not_source hx]
    exact List.Pairwise.nil
  | true =>
    rw [attemptOrder_of_source hx]
    exact (v x).pairwise_orderWhere o L _

/-- Uniqueness of the order of the eligible notes of an attempt. Let the list `l` be a permutation
of the eligible notes of the attempt in `x`, and let every note `a` before a note `b` of `l`
satisfy `o.listsBefore ((v x).inClass L.preferred) a b = true`. Then
`l = v.attemptOrder o floor U L x`. -/
theorem eq_attemptOrder_of_perm_of_pairwise {v : WalletView} {o : NoteOrder} {floor : Nat}
    {U : PoolSet} {L : AttemptLocks} {x : Pool} {l : List Note}
    (hperm : l.Perm ((v.attemptEligible floor U L).notes x))
    (hl : l.Pairwise fun a b => o.listsBefore ((v x).inClass L.preferred) a b = true) :
    l = v.attemptOrder o floor U L x :=
  Note.eq_of_perm_of_pairwise NoteOrder.position_eq_of_listsBefore_of_listsBefore
    (Note.DistinctPositions.perm hperm.symm ((v.attemptEligible floor U L).distinctPositions x))
    (hperm.trans (v.attemptOrder_perm o floor U L x).symm) hl
    (v.pairwise_attemptOrder o floor U L x)

/-- The order by age of the eligible notes of an attempt in one value pool. The argument `v` is
the view, `floor` is the floor, `U` is the source value pools of the attempt, `L` is its lock
classes, and `x` is the value pool. The result is `v.attemptOrder .oldestFirst floor U L x`: when
`x` is in `U`, the eligible notes of the preferred lock class by position, followed by those of
the other lock class by position when `L.both` is `true`, and the empty list otherwise. -/
def attemptByAge (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks) (x : Pool) :
    List Note :=
  v.attemptOrder .oldestFirst floor U L x

/-- In a source value pool of the attempt, the order by age is `(v x).orderWhere .oldestFirst L`
for the notes worth more than the floor. -/
theorem attemptByAge_of_source {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (floor : Nat) (L : AttemptLocks) :
    v.attemptByAge floor U L x =
      (v x).orderWhere .oldestFirst L (fun note => decide (floor < note.value)) :=
  v.attemptOrder_of_source hx _ floor L

/-- The order by age of the eligible notes of an attempt in a value pool is a permutation of
those notes. -/
theorem attemptByAge_perm (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    (x : Pool) : (v.attemptByAge floor U L x).Perm ((v.attemptEligible floor U L).notes x) :=
  v.attemptOrder_perm .oldestFirst floor U L x

/-- The arrangement of the eligible notes of an attempt by value. The argument `v` is the view,
`floor` is the floor, `U` is the source value pools of the attempt, `L` is its lock classes, and
`outputs` is the transparent outputs that every candidate of the attempt spends, by default none.
The list of each value pool `x` is `v.attemptOrder .mostValuableFirst floor U L x`: by value from
the greatest, among notes of equal value the notes of the preferred lock class first, and within
one lock class by position. -/
def attemptByValue (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput := []) :
    MostValuableArrangement (v.attemptEligible floor U L outputs) :=
  { notes := v.attemptOrder .mostValuableFirst floor U L
    perm := v.attemptOrder_perm .mostValuableFirst floor U L
    mostValuableFirst := fun x =>
      (v.pairwise_attemptOrder .mostValuableFirst floor U L x).imp fun h => by
        simp only [NoteOrder.listsBefore, Bool.or_eq_true, Bool.and_eq_true,
          decide_eq_true_eq] at h
        omega }

/-- The list of `v.attemptByValue floor U L outputs` for the value pool `x` is
`v.attemptOrder .mostValuableFirst floor U L x`. -/
theorem attemptByValue_notes (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    {outputs : List SpendableOutput} (x : Pool) :
    (v.attemptByValue floor U L outputs).notes x = v.attemptOrder .mostValuableFirst floor U L x :=
  rfl

end WalletView

end InputSelection
