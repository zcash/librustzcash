import InputSelection.MostValuableQuery

/-!
# The eligible notes of an attempt

This module covers several value pools. It defines the policy of the wallet for locked notes
(`LockedInputPolicy`), the view of the wallet (`WalletView`): the spendable notes of each value
pool in one view, the eligible notes of an attempt built from the view
(`WalletView.attemptEligible`), and the order by age of the eligible notes of an attempt in a value
pool (`WalletView.attemptByAge`). The lock classes of an attempt (`AttemptLocks`) are in the module
`LockClasses`, and the eligible notes of the lock classes of an attempt in one value pool
(`SpendableNotes.eligibleFor`) and their order by age (`SpendableNotes.byAgeFor`) are in the
module `SearchLists`.

An attempt is one try of the wallet during input selection. Each attempt has its own source
value pools and lock classes: the preferred lock class alone, or both lock classes with the
preferred lock class first. The change mode is not part of an attempt. In a source value pool,
the eligible notes of an attempt are the eligible notes of the preferred lock class, followed by
those of the other lock class when the attempt has both. The order by age of these notes is the
eligible notes of the preferred lock class by position, followed by those of the other lock
class by position. The order by value of these notes does not depend on the preferred lock
class.

The module holds these theorems:

* the lock classes of an attempt under a policy have the preferred lock class of the policy, and
  both lock classes only under a policy that admits locked notes
  (`LockedInputPolicy.mem_attemptLocks_iff`); the lock classes of every attempt of a policy are
  among those of the policy (`LockedInputPolicy.classes_subset_largestLocks`); the lock classes
  of the attempts of a policy are distinct, and the preferred lock class alone comes before both
  lock classes (`LockedInputPolicy.nodup_attemptLocks`,
  `LockedInputPolicy.pairwise_both_attemptLocks`);
* a note is an eligible note of an attempt exactly when its value pool is a source value pool of
  the attempt and the note is an eligible note of a lock class of the attempt there
  (`WalletView.mem_attemptEligible_iff`), that is, a note of the qualifying set of the oldest-first
  query of a search for that value pool and that lock class
  (`WalletView.mem_attemptEligible_iff_qualifying`);
* the order by age is a permutation of the eligible notes of the attempt in the value pool
  (`WalletView.attemptByAge_perm`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

open NoteListQuery (oldestFirstQuery)

/-! ## The policy for locked notes -/

/-- The policy of the wallet for locked notes, after `LockedInputPolicy` of
`zcash_client_backend`. Under `exclude`, the wallet admits no lock owner, so no spendable note is
admitted-locked, and every attempt has the unlocked class alone. Under `preferUnlocked`, the
preferred lock class is the unlocked class. Under `preferLocked`, the preferred lock class is the
admitted-locked class. The preference of the policy is the order of the two groups of attempts:
the wallet makes the attempts with the preferred lock class alone first, and the attempts with
both lock classes after them. The model does not hold the owners whose locks the wallet
admits. -/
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

/-- The lock classes `L` are those of an attempt under the policy `p` exactly when `L` has the
preferred lock class of `p`, and `L.both` is `true` only when `p.admitsLocked` is `true`. -/
theorem mem_attemptLocks_iff (p : LockedInputPolicy) (L : AttemptLocks) :
    L ∈ p.attemptLocks ↔ L.preferred = p.preferred ∧ (L.both = true → p.admitsLocked = true) := by
  obtain ⟨c, b⟩ := L
  cases p <;> cases c <;> cases b <;> decide

/-- The lock classes of an attempt under the policy `p` are lock classes of `p`:
`L.classes ⊆ p.largestLocks.classes`. -/
theorem classes_subset_largestLocks {p : LockedInputPolicy} {L : AttemptLocks}
    (hL : L ∈ p.attemptLocks) : L.classes ⊆ p.largestLocks.classes := by
  intro c hc
  obtain ⟨hp, hb⟩ := (p.mem_attemptLocks_iff L).mp hL
  cases h : L.both with
  | false =>
    rw [AttemptLocks.classes_of_not_both h, List.mem_singleton] at hc
    rw [hc, hp]
    exact AttemptLocks.preferred_mem_classes p.largestLocks
  | true =>
    rw [AttemptLocks.classes_of_both h, hp] at hc
    rw [AttemptLocks.classes_of_both (hb h)]
    exact hc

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

/-- The view of the wallet: for each value pool, the spendable notes of that value pool that
have a lock class, in one view of the wallet. Storage answers every query of one call from one
view. Within one value pool and one view, no two notes have the same position. -/
abbrev WalletView := Pool → SpendableNotes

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

/-- The eligible notes of an attempt, built from the view. The argument `v` is the view, `floor`
is the floor, `U` is the source value pools of the attempt, and `L` is its lock classes. In each
value pool `x` of `U`, the list holds the eligible notes of the preferred lock class, followed by
those of the other lock class when `L.both` is `true` (`SpendableNotes.eligibleFor`). Every other
value pool has the empty list. -/
def attemptEligible (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks) :
    EligibleNotes floor :=
  { attemptSources := U
    notes := v.attemptNotes floor U L
    distinctPositions := v.distinctPositions_attemptNotes floor U L
    floor_lt_value := fun _ _ h => floor_lt_value_of_mem_attemptNotes h
    notes_of_not_source := fun _ hx => attemptNotes_of_not_source hx v floor L }

/-- The eligible notes of an attempt in the value pool `x` are `v.attemptNotes floor U L x`. -/
theorem attemptEligible_notes (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    (x : Pool) : (v.attemptEligible floor U L).notes x = v.attemptNotes floor U L x :=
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

/-- The eligible notes of an attempt as the union of qualifying sets. For every cap `cap`, a note
is an eligible note of an attempt in the value pool `x` exactly when `x` is a source value pool
of the attempt and the note is in the qualifying set of the oldest-first query of a search for a
lock class of the attempt. -/
theorem mem_attemptEligible_iff_qualifying (v : WalletView) (floor : Nat) (U : PoolSet)
    (L : AttemptLocks) (x : Pool) (note : Note) (cap : Nat) :
    note ∈ (v.attemptEligible floor U L).notes x ↔
      U x = true ∧ ∃ c, c ∈ L.classes ∧ note ∈ (v x).qualifying (oldestFirstQuery c floor cap) := by
  rw [mem_attemptEligible_iff]
  constructor
  · intro ⟨hx, c, hc, hmem⟩
    exact ⟨hx, c, hc, by rw [SpendableNotes.qualifying_oldestFirstQuery]; exact hmem⟩
  · intro ⟨hx, c, hc, hmem⟩
    exact ⟨hx, c, hc, by rw [← SpendableNotes.qualifying_oldestFirstQuery]; exact hmem⟩

/-- The order by age of the eligible notes of an attempt in one value pool. The argument `v` is
the view, `floor` is the floor, `U` is the source value pools of the attempt, `L` is its lock
classes, and `x` is the value pool. The result is `(v x).byAgeFor L floor` when `x` is in `U`,
and the empty list otherwise: the eligible notes of the preferred lock class by position,
followed by those of the other lock class by position when `L.both` is `true`. -/
def attemptByAge (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks) (x : Pool) :
    List Note :=
  if U x then (v x).byAgeFor L floor else []

/-- In a source value pool of the attempt, the order by age is `(v x).byAgeFor L floor`. -/
theorem attemptByAge_of_source {U : PoolSet} {x : Pool} (hx : U x = true) (v : WalletView)
    (floor : Nat) (L : AttemptLocks) : v.attemptByAge floor U L x = (v x).byAgeFor L floor :=
  ite_eq_left hx

/-- Outside the source value pools of the attempt, the order by age is the empty list. -/
theorem attemptByAge_of_not_source {U : PoolSet} {x : Pool} (hx : U x = false) (v : WalletView)
    (floor : Nat) (L : AttemptLocks) : v.attemptByAge floor U L x = [] :=
  ite_eq_right (by rw [hx]; exact Bool.false_ne_true)

/-- The order by age of the eligible notes of an attempt in a value pool is a permutation of
those notes. -/
theorem attemptByAge_perm (v : WalletView) (floor : Nat) (U : PoolSet) (L : AttemptLocks)
    (x : Pool) : (v.attemptByAge floor U L x).Perm ((v.attemptEligible floor U L).notes x) := by
  rw [attemptEligible_notes]
  cases hx : U x with
  | false =>
    rw [attemptNotes_of_not_source hx, attemptByAge_of_not_source hx]
  | true =>
    rw [attemptNotes_of_source hx, attemptByAge_of_source hx]
    exact (v x).byAgeFor_perm L floor

end WalletView

end InputSelection
