import InputSelection.Notes

/-!
# Lock classes and the spendable notes of a value pool

This module defines the lock classes of a note (`LockClass`) and the other lock class
(`LockClass.other`), the spendable notes of one value pool in one view of the wallet
(`SpendableNotes`), and the lock classes of an attempt (`AttemptLocks`), with the list of these
lock classes (`AttemptLocks.classes`).

A spendable note of the value pool in a call is a note that the account received there, that is
unspent, whose nullifier and position storage knows, for which storage can produce a witness at
the anchor height, and that satisfies the confirmations rule. The structure `SpendableNotes`
holds the spendable notes that have a lock class. In the model, these notes are given.

The module holds these theorems:

* the spendable notes of one lock class have distinct positions, spendable notes of two different
  lock classes have different positions, and the spendable notes of a lock class and of the other
  lock class together have distinct positions (`SpendableNotes.distinctPositions_notes`,
  `SpendableNotes.position_ne_of_mem_of_ne`,
  `SpendableNotes.distinctPositions_notes_append_other`);
* the list of the lock classes of an attempt is `[L.preferred, L.preferred.other]` with both lock
  classes and `[L.preferred]` with one (`AttemptLocks.classes_of_both`,
  `AttemptLocks.classes_of_not_both`), and holds the preferred lock class, and the other lock
  class with both (`AttemptLocks.preferred_mem_classes`, `AttemptLocks.other_mem_classes`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Lock classes -/

/-- The lock class of a spendable note. A note is unlocked when it carries no lock, or when the
expiry height of its lock is below the target height. A note is admitted-locked when it carries a
lock that has not expired and the wallet admits the owner of the lock under its policy for locked
notes. No note has both lock classes. A spendable note whose lock has not expired and belongs to
an owner that the wallet does not admit has no lock class. A note whose lock has expired is
unlocked, whoever owns the lock. In the model, the lock class of each note is given. -/
inductive LockClass where
  /-- The note carries no lock, or the expiry height of its lock is below the target height. -/
  | unlocked
  /-- The note carries a lock that has not expired, and the wallet admits the owner of the
  lock under its policy for locked notes. -/
  | admittedLocked
  deriving DecidableEq, Repr

/-- The other lock class. The argument is a lock class. The result is `admittedLocked` for
`unlocked`, and `unlocked` for `admittedLocked`. -/
def LockClass.other : LockClass → LockClass
  | .unlocked => .admittedLocked
  | .admittedLocked => .unlocked

/-! ## The spendable notes of a value pool in one view -/

/-- The spendable notes of one value pool in one view of the wallet that have a lock class. A
spendable note of the value pool is a note that the account received in the value pool, that is
unspent, whose nullifier and position storage knows, for which storage can produce a witness at
the anchor height, and that satisfies the confirmations rule. The structure holds, for each lock
class, the list of the spendable notes of that lock class. A spendable note whose lock has not
expired and belongs to an owner that the wallet does not admit is in neither list. No two notes
of the two lists together have the same position. A note can have any value, also the value 0.
The notes of a wallet are worth at most `MAX_MONEY` each. The model does not assume this bound:
a value of this structure can hold a note worth more, and a result then holds that note. No
theorem of the model has the bound as a hypothesis. Storage answers every query of one call from
one value of this structure. -/
structure SpendableNotes where
  /-- For each lock class, the spendable notes of that lock class. -/
  notes : LockClass → List Note
  /-- No two notes of the two lists together have the same position. -/
  distinctPositions : Note.DistinctPositions (notes .unlocked ++ notes .admittedLocked)

namespace SpendableNotes

/-- No two spendable notes of one lock class have the same position. -/
theorem distinctPositions_notes (s : SpendableNotes) (c : LockClass) :
    Note.DistinctPositions (s.notes c) := by
  cases c
  · exact Note.DistinctPositions.sublist (List.sublist_append_left _ _) s.distinctPositions
  · exact Note.DistinctPositions.sublist (List.sublist_append_right _ _) s.distinctPositions

/-- Spendable notes of two different lock classes have different positions. The hypotheses are
`c ≠ c'`, `a ∈ s.notes c` and `b ∈ s.notes c'`. The conclusion is
`a.position ≠ b.position`. -/
theorem position_ne_of_mem_of_ne {s : SpendableNotes} {c c' : LockClass} (hne : c ≠ c')
    {a b : Note} (ha : a ∈ s.notes c) (hb : b ∈ s.notes c') : a.position ≠ b.position := by
  have hd : ((s.notes .unlocked).map Note.position ++
      (s.notes .admittedLocked).map Note.position).Nodup := by
    rw [← List.map_append]
    exact s.distinctPositions
  obtain ⟨_, _, hdisj⟩ := List.nodup_append.mp hd
  cases c with
  | unlocked =>
    cases c' with
    | unlocked => exact absurd rfl hne
    | admittedLocked => exact hdisj _ (List.mem_map_of_mem ha) _ (List.mem_map_of_mem hb)
  | admittedLocked =>
    cases c' with
    | unlocked =>
      exact fun h => hdisj _ (List.mem_map_of_mem hb) _ (List.mem_map_of_mem ha) h.symm
    | admittedLocked => exact absurd rfl hne

/-- The spendable notes of a lock class and of the other lock class together have distinct
positions. -/
theorem distinctPositions_notes_append_other (s : SpendableNotes) (c : LockClass) :
    Note.DistinctPositions (s.notes c ++ s.notes c.other) := by
  cases c with
  | unlocked => exact s.distinctPositions
  | admittedLocked => exact Note.DistinctPositions.perm List.perm_append_comm s.distinctPositions

end SpendableNotes

/-! ## The lock classes of an attempt -/

/-- The lock classes of an attempt. An attempt is one try of the wallet during input selection.
Each attempt has its own source value pools and lock classes. The change mode is not part of an
attempt. The lock classes of an attempt are the preferred lock class alone, or both lock classes
with the preferred lock class first. The structure holds the preferred lock class and the flag
`both`, which is `true` when the attempt also has the other lock class. In an attempt with both
lock classes, the order by age has the eligible notes of the preferred lock class first. The order
by value does not. In the order by value, the eligible notes of both lock classes are sorted by
value and then by position, so the first notes of that order can include notes of the other lock
class. -/
structure AttemptLocks where
  /-- The preferred lock class of the attempt. -/
  preferred : LockClass
  /-- `true` when the attempt also has the other lock class. -/
  both : Bool
  deriving DecidableEq, Repr

attribute [ext] AttemptLocks

namespace AttemptLocks

/-- The lock classes of an attempt as a list. The argument `L` is the lock classes of the
attempt. The result is `[L.preferred, L.preferred.other]` when `L.both` is `true`, and
`[L.preferred]` otherwise. -/
def classes (L : AttemptLocks) : List LockClass :=
  if L.both then [L.preferred, L.preferred.other] else [L.preferred]

/-- With both lock classes, the list of the lock classes is
`[L.preferred, L.preferred.other]`. -/
theorem classes_of_both {L : AttemptLocks} (h : L.both = true) :
    L.classes = [L.preferred, L.preferred.other] :=
  ite_eq_left h

/-- With one lock class, the list of the lock classes is `[L.preferred]`. -/
theorem classes_of_not_both {L : AttemptLocks} (h : L.both = false) :
    L.classes = [L.preferred] :=
  ite_eq_right (by rw [h]; exact Bool.false_ne_true)

/-- The preferred lock class is a lock class of the attempt. -/
theorem preferred_mem_classes (L : AttemptLocks) : L.preferred ∈ L.classes := by
  cases h : L.both with
  | false =>
    rw [classes_of_not_both h]
    exact List.mem_singleton_self _
  | true =>
    rw [classes_of_both h]
    exact List.mem_cons_self

/-- With both lock classes, the other lock class is a lock class of the attempt. -/
theorem other_mem_classes {L : AttemptLocks} (h : L.both = true) :
    L.preferred.other ∈ L.classes := by
  rw [classes_of_both h]
  exact List.mem_cons_of_mem _ List.mem_cons_self

end AttemptLocks

end InputSelection
