import InputSelection.NoteOrder

/-!
# Lock classes and the spendable notes of a value pool

This module defines the lock classes of a note (`LockClass`) and the other lock class
(`LockClass.other`), the spendable notes of one value pool in one view of the wallet
(`SpendableNotes`), and the lock classes of an attempt (`AttemptLocks`), with the list of these
lock classes (`AttemptLocks.classes`). For the lock classes of an attempt, it defines the spendable
notes that satisfy a predicate (`SpendableNotes.notesWhere`), and the same notes in an order
(`SpendableNotes.orderWhere`): the notes of each lock class sorted in the order, and with both lock
classes the merge `NoteOrder.mergeLists` of the notes of the preferred lock class and those of the
other lock class. Whether a note is a spendable note of a lock class is `SpendableNotes.inClass`.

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
  class with both (`AttemptLocks.preferred_mem_classes`, `AttemptLocks.other_mem_classes`), and
  its lock classes are distinct (`AttemptLocks.nodup_classes`);
* a note is in `SpendableNotes.notesWhere` exactly when it is a spendable note of a lock class of
  the attempt that satisfies the predicate, and these notes have distinct positions
  (`SpendableNotes.mem_notesWhere_iff`, `SpendableNotes.distinctPositions_notesWhere`); its notes
  that satisfy a second predicate are `SpendableNotes.notesWhere` for both predicates
  (`SpendableNotes.filter_notesWhere`);
* `SpendableNotes.orderWhere` is a permutation of `SpendableNotes.notesWhere`, is in the comparison
  `NoteOrder.listsBefore` with the notes of the preferred lock class as the first list, and is the
  only such list (`SpendableNotes.orderWhere_perm`, `SpendableNotes.pairwise_orderWhere`,
  `SpendableNotes.eq_orderWhere_of_perm_of_pairwise`): for the two orders by value, by value, then
  the notes of the preferred lock class, then by position; its notes that satisfy a second predicate
  are `SpendableNotes.orderWhere` for both predicates (`SpendableNotes.filter_orderWhere`).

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
by value has the more valuable note first, whatever its lock class, and among notes of equal value
the note of the preferred lock class. So the first notes of that order can include notes of the
other lock class. -/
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

/-- The lock classes of an attempt are distinct. -/
theorem nodup_classes (L : AttemptLocks) : L.classes.Nodup := by
  cases h : L.both with
  | false =>
    rw [classes_of_not_both h]
    exact List.nodup_cons.mpr ⟨List.not_mem_nil, List.nodup_nil⟩
  | true =>
    rw [classes_of_both h]
    have hpair : ∀ c : LockClass, [c, c.other].Nodup := by
      intro c
      cases c <;> decide
    exact hpair L.preferred

end AttemptLocks

/-! ## The spendable notes of the lock classes of an attempt -/

namespace SpendableNotes

/-- Whether a note is a spendable note of a lock class. The argument `s` is the spendable notes of
the value pool, `c` is the lock class, and `note` is the note. The result is
`decide (note ∈ s.notes c)`. -/
def inClass (s : SpendableNotes) (c : LockClass) (note : Note) : Bool :=
  decide (note ∈ s.notes c)

/-- A spendable note of the other lock class is not a spendable note of a lock class: if
`note ∈ s.notes c.other`, then `s.inClass c note = false`. -/
theorem inClass_eq_false_of_mem_other {s : SpendableNotes} {c : LockClass} {note : Note}
    (h : note ∈ s.notes c.other) : s.inClass c note = false := by
  have hne : c ≠ c.other := by cases c <;> decide
  exact decide_eq_false fun hc => position_ne_of_mem_of_ne hne hc h rfl

/-- The spendable notes of the lock classes of an attempt that satisfy a predicate. The argument
`s` is the spendable notes of the value pool, `L` is the lock classes of the attempt, and `keep`
is the predicate. The result is, for each lock class `c` of `L.classes` in turn, the notes `note`
of `s.notes c` with `keep note = true`, in the order of `s`: the notes of the preferred lock
class, followed, when `L.both` is `true`, by the notes of the other lock class. -/
def notesWhere (s : SpendableNotes) (L : AttemptLocks) (keep : Note → Bool) : List Note :=
  L.classes.flatMap fun c => (s.notes c).filter keep

/-- The spendable notes of the lock classes of an attempt that satisfy a predicate, in an order.
The argument `s` is the spendable notes of the value pool, `o` is the order, `L` is the lock
classes of the attempt, and `keep` is the predicate. The notes of each lock class that satisfy
`keep` are sorted by `o.before` with `List.mergeSort`. With both lock classes, the result is the
merge `o.mergeLists` of the sorted notes of the preferred lock class and the sorted notes of the
other lock class. With one lock class, the result is the sorted notes of the preferred lock
class. -/
def orderWhere (s : SpendableNotes) (o : NoteOrder) (L : AttemptLocks) (keep : Note → Bool) :
    List Note :=
  if L.both then
    o.mergeLists (((s.notes L.preferred).filter keep).mergeSort o.before)
      (((s.notes L.preferred.other).filter keep).mergeSort o.before)
  else ((s.notes L.preferred).filter keep).mergeSort o.before

/-- `notesWhere` with both lock classes. -/
theorem notesWhere_of_both {L : AttemptLocks} (h : L.both = true) (s : SpendableNotes)
    (keep : Note → Bool) :
    s.notesWhere L keep =
      (s.notes L.preferred).filter keep ++ (s.notes L.preferred.other).filter keep := by
  rw [notesWhere, AttemptLocks.classes_of_both h, List.flatMap_cons, List.flatMap_singleton]

/-- `notesWhere` with one lock class. -/
theorem notesWhere_of_not_both {L : AttemptLocks} (h : L.both = false) (s : SpendableNotes)
    (keep : Note → Bool) : s.notesWhere L keep = (s.notes L.preferred).filter keep := by
  rw [notesWhere, AttemptLocks.classes_of_not_both h, List.flatMap_singleton]

/-- `orderWhere` with both lock classes. -/
theorem orderWhere_of_both {L : AttemptLocks} (h : L.both = true) (s : SpendableNotes)
    (o : NoteOrder) (keep : Note → Bool) :
    s.orderWhere o L keep =
      o.mergeLists (((s.notes L.preferred).filter keep).mergeSort o.before)
        (((s.notes L.preferred.other).filter keep).mergeSort o.before) :=
  ite_eq_left h

/-- `orderWhere` with one lock class. -/
theorem orderWhere_of_not_both {L : AttemptLocks} (h : L.both = false) (s : SpendableNotes)
    (o : NoteOrder) (keep : Note → Bool) :
    s.orderWhere o L keep = ((s.notes L.preferred).filter keep).mergeSort o.before :=
  ite_eq_right (by rw [h]; exact Bool.false_ne_true)

/-- A note is in `s.notesWhere L keep` exactly when it is a spendable note of a lock class of
`L.classes` that satisfies `keep`. -/
theorem mem_notesWhere_iff (s : SpendableNotes) (L : AttemptLocks) (keep : Note → Bool)
    (note : Note) :
    note ∈ s.notesWhere L keep ↔ ∃ c, c ∈ L.classes ∧ note ∈ s.notes c ∧ keep note = true := by
  rw [notesWhere, List.mem_flatMap]
  constructor
  · intro ⟨c, hc, hmem⟩
    exact ⟨c, hc, List.mem_filter.mp hmem⟩
  · intro ⟨c, hc, hmem⟩
    exact ⟨c, hc, List.mem_filter.mpr hmem⟩

/-- The notes of `s.notesWhere L keep` have distinct positions, across both lock classes. -/
theorem distinctPositions_notesWhere (s : SpendableNotes) (L : AttemptLocks)
    (keep : Note → Bool) : Note.DistinctPositions (s.notesWhere L keep) := by
  unfold Note.DistinctPositions notesWhere
  rw [List.nodup_iff_pairwise_ne, List.pairwise_map, List.pairwise_flatMap]
  refine ⟨fun c _ => ?_, L.nodup_classes.imp fun hne a ha b hb => ?_⟩
  · have hc := s.distinctPositions_notes c
    unfold Note.DistinctPositions at hc
    rw [List.nodup_iff_pairwise_ne, List.pairwise_map] at hc
    exact hc.sublist List.filter_sublist
  · exact position_ne_of_mem_of_ne hne (List.mem_filter.mp ha).1 (List.mem_filter.mp hb).1

/-- The notes of `s.notesWhere L keep` that satisfy a predicate `p`, in the order of the list, are
`s.notesWhere L (fun note => keep note && p note)`. -/
theorem filter_notesWhere (s : SpendableNotes) (L : AttemptLocks) (keep p : Note → Bool) :
    (s.notesWhere L keep).filter p = s.notesWhere L (fun note => keep note && p note) := by
  rw [notesWhere, notesWhere, List.filter_flatMap]
  congr 1
  funext c
  rw [List.filter_filter]
  exact List.filter_congr fun _ _ => Bool.and_comm _ _

/-- `s.orderWhere o L keep` is a permutation of `s.notesWhere L keep`. -/
theorem orderWhere_perm (s : SpendableNotes) (o : NoteOrder) (L : AttemptLocks)
    (keep : Note → Bool) : (s.orderWhere o L keep).Perm (s.notesWhere L keep) := by
  cases h : L.both with
  | false =>
    rw [orderWhere_of_not_both h, notesWhere_of_not_both h]
    exact List.mergeSort_perm _ _
  | true =>
    rw [orderWhere_of_both h, notesWhere_of_both h]
    exact (o.mergeLists_perm _ _).trans ((List.mergeSort_perm _ _).append (List.mergeSort_perm _ _))

/-- The order of the notes of the lock classes of an attempt. In `s.orderWhere o L keep`, every
note `a` before a note `b` satisfies `o.listsBefore (s.inClass L.preferred) a b = true`: for the
two orders by value, by value first, then the notes of the preferred lock class before those of
the other lock class, then by position; for `oldestFirst`, the notes of the preferred lock class
first, each lock class by position. -/
theorem pairwise_orderWhere (s : SpendableNotes) (o : NoteOrder) (L : AttemptLocks)
    (keep : Note → Bool) :
    (s.orderWhere o L keep).Pairwise
      fun a b => o.listsBefore (s.inClass L.preferred) a b = true := by
  have hmem : ∀ c, ∀ note ∈ ((s.notes c).filter keep).mergeSort o.before, note ∈ s.notes c := by
    intro c note h
    obtain ⟨hn, _⟩ := List.mem_filter.mp (List.mem_mergeSort.mp h)
    exact hn
  cases h : L.both with
  | false =>
    rw [orderWhere_of_not_both h]
    exact (NoteOrder.ordered_mergeSort o _).pairwise_listsBefore fun note h =>
      decide_eq_true (hmem _ note h)
  | true =>
    rw [orderWhere_of_both h]
    exact NoteOrder.pairwise_mergeLists (NoteOrder.ordered_mergeSort o _)
      (NoteOrder.ordered_mergeSort o _) (fun note h => decide_eq_true (hmem _ note h))
      fun note h => inClass_eq_false_of_mem_other (hmem _ note h)

/-- Uniqueness of the order of the notes of the lock classes of an attempt. Let the list `l` be a
permutation of `s.notesWhere L keep`, and let every note `a` before a note `b` of `l` satisfy
`o.listsBefore (s.inClass L.preferred) a b = true`. Then `l = s.orderWhere o L keep`. -/
theorem eq_orderWhere_of_perm_of_pairwise {s : SpendableNotes} {o : NoteOrder}
    {L : AttemptLocks} {keep : Note → Bool} {l : List Note} (hperm : l.Perm (s.notesWhere L keep))
    (hl : l.Pairwise fun a b => o.listsBefore (s.inClass L.preferred) a b = true) :
    l = s.orderWhere o L keep :=
  Note.eq_of_perm_of_pairwise NoteOrder.position_eq_of_listsBefore_of_listsBefore
    (Note.DistinctPositions.perm hperm.symm (s.distinctPositions_notesWhere L keep))
    (hperm.trans (s.orderWhere_perm o L keep).symm) hl (s.pairwise_orderWhere o L keep)

/-- The notes of `s.orderWhere o L keep` that satisfy a predicate `p`, in the order of the list,
are `s.orderWhere o L (fun note => keep note && p note)`. -/
theorem filter_orderWhere (s : SpendableNotes) (o : NoteOrder) (L : AttemptLocks)
    (keep p : Note → Bool) :
    (s.orderWhere o L keep).filter p = s.orderWhere o L (fun note => keep note && p note) := by
  apply eq_orderWhere_of_perm_of_pairwise
  · rw [← filter_notesWhere]
    exact (s.orderWhere_perm o L keep).filter p
  · exact (s.pairwise_orderWhere o L keep).filter p

end SpendableNotes

end InputSelection
