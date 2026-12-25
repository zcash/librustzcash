import InputSelection.RuleContext
import InputSelection.ListSum

/-!
# Notes, eligible notes, selections and the candidate of a selection

This module defines notes (`Note`), the eligible notes of an attempt (`EligibleNotes`), a
selection of eligible notes (`Selection`), and the candidate of a list of notes for each
value pool (`Candidate.ofNotes`) and of a selection (`Selection.candidate`).

A note has a value in zatoshis and a position in the note commitment tree of its value
pool. A note does not hold its value pool: the eligible notes and a selection hold a list
of notes for each value pool. Within the list of one value pool, the position determines
the note. Notes of different value pools can have the same position.

An attempt is one try of the wallet during input selection. Each attempt has a fixed set
of source value pools. An eligible note of an attempt is a note in a source value pool of
the attempt that the wallet can spend in the attempt and that is worth more than the
floor. The model holds the eligible notes as given lists, one for each value pool. Every
theorem of the model holds for each order of the lists.

A selection holds, for each value pool, a set of distinct eligible notes of that value
pool. The model represents the set by a list of eligible notes with distinct positions.
Every set of distinct eligible notes has such a list, in each order of its notes. The
candidate of a selection has the number of selected notes of each value pool as its spend
count there, and their total value as its input total there. Two selections with the same
notes in each value pool have the same candidate (`Selection.candidate_eq_of_mem_iff`).
Two selections with the same list of notes in each value pool are equal (`Selection.ext`).
A selection with a note in each source value pool of the attempt has a candidate whose
source value pools are those of the attempt (`Selection.sources_candidate_eq_of_ne_nil`).

The candidate of a list of notes with one more note at the end of the list of one value
pool is the candidate with one more note in that value pool
(`Candidate.addsNote_ofNotes_update_append`). The same holds for the first `k + 1` notes
of a list against its first `k` notes (`Candidate.addsNote_ofNotes_update_take_succ`). When every
note is worth more than 0, the spend counts and the input totals of the candidate of a list of
notes for each value pool agree (`Candidate.countsAgree_ofNotes`).

The module holds these theorems about the candidate of a selection: its spend counts and
its input totals agree (`Selection.countsAgree_candidate`); each spend count is at most the
number of eligible notes of the value pool (`Selection.counts_le`); a value pool that is not
a source value pool of the attempt has the spend count 0
(`Selection.counts_eq_zero_of_not_source`); and the sum of its input totals is at most the
total value of all eligible notes (`Selection.sumClasses_totals_le`), so at most `MAX_MONEY`
when that total value is at most `MAX_MONEY` (`Selection.sumClasses_totals_le_maxMoney`). The
selection of all eligible notes is `EligibleNotes.allNotes`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Notes -/

/-- A note of a value pool: its value in zatoshis and its position in the note commitment
tree of the value pool. A note does not hold its value pool. Equality of two values of
`Note` compares both fields. Within the list of one value pool, the position determines the
note: the eligible notes of one value pool have distinct positions, so two values of `Note`
with one position and two values are never both eligible notes of that value pool. Notes
of different value pools can have the same position. -/
structure Note where
  /-- The value of the note in zatoshis. -/
  value : Nat
  /-- The position of the note in the note commitment tree of its value pool. -/
  position : Nat
  deriving DecidableEq, Repr

namespace Note

/-- The total value of a list of notes. The argument `notes` is the list. The result is the
sum of the values of the notes of the list. -/
def valueSum (notes : List Note) : Nat :=
  (notes.map Note.value).sum

/-- The notes of a list have distinct positions. The argument `notes` is the list. The
proposition is that no two notes of the list have the same position:
`(notes.map Note.position).Nodup`. For a list of notes of one value pool, the notes of the
list are then distinct notes, and the position of a note of the list determines the note
within the list. Notes of different value pools are in different lists. -/
def DistinctPositions (notes : List Note) : Prop :=
  (notes.map Note.position).Nodup

/-- `DistinctPositions` is decidable. -/
instance (notes : List Note) : Decidable (DistinctPositions notes) :=
  inferInstanceAs (Decidable (notes.map Note.position).Nodup)

/-- A list of notes with distinct positions has no duplicates. -/
theorem DistinctPositions.nodup {notes : List Note} (h : DistinctPositions notes) :
    notes.Nodup :=
  List.Pairwise.of_map Note.position (fun _ _ hne heq => hne (congrArg Note.position heq)) h

/-- A sublist of a list of notes with distinct positions has distinct positions. -/
theorem DistinctPositions.sublist {notes notes' : List Note} (hsub : notes'.Sublist notes)
    (h : DistinctPositions notes) : DistinctPositions notes' :=
  List.Sublist.nodup (hsub.map Note.position) h

/-- A permutation of a list of notes with distinct positions has distinct positions. -/
theorem DistinctPositions.perm {notes notes' : List Note} (hperm : notes.Perm notes')
    (h : DistinctPositions notes) : DistinctPositions notes' :=
  List.Perm.nodup (hperm.map Note.position) h

/-- Two lists of notes with distinct positions, where no note of the second list has the position
of a note of the first list, together have distinct positions. -/
theorem DistinctPositions.append {notes notes' : List Note} (h : DistinctPositions notes)
    (h' : DistinctPositions notes')
    (hdisj : ∀ note ∈ notes', note.position ∉ notes.map Note.position) :
    DistinctPositions (notes ++ notes') := by
  unfold DistinctPositions
  rw [List.map_append]
  refine List.nodup_append.mpr ⟨h, h', fun p1 hp1 p2 hp2 heq => ?_⟩
  obtain ⟨d, hd, hdp⟩ := List.mem_map.mp hp2
  have hnot := hdisj d hd
  rw [hdp, ← heq] at hnot
  exact hnot hp1

/-- Two lists of notes that are permutations of each other have the same total value. -/
theorem valueSum_eq_of_perm {notes notes' : List Note} (hperm : notes.Perm notes') :
    valueSum notes = valueSum notes' :=
  (hperm.map Note.value).sum_nat

/-- Two notes of a list with distinct positions that have the same position are the same
note. The hypotheses are `DistinctPositions notes`, `a ∈ notes`, `b ∈ notes` and
`a.position = b.position`. The conclusion is `a = b`. -/
theorem DistinctPositions.eq_of_position_eq {notes : List Note} (h : DistinctPositions notes)
    {a b : Note} (ha : a ∈ notes) (hb : b ∈ notes) (hpos : a.position = b.position) : a = b := by
  have hpw : notes.Pairwise (fun x y => x.position ≠ y.position) := List.pairwise_map.mp h
  clear h
  induction notes with
  | nil => cases ha
  | cons c rest ih =>
    obtain ⟨hc, hrest⟩ := List.pairwise_cons.mp hpw
    cases ha with
    | head =>
      cases hb with
      | head => rfl
      | tail _ hb' => exact absurd hpos (hc b hb')
    | tail _ ha' =>
      cases hb with
      | head => exact absurd hpos.symm (hc a ha')
      | tail _ hb' => exact ih ha' hb' hrest

/-- The total value of the concatenation of two lists of notes is the sum of their total
values. -/
theorem valueSum_append (notes notes' : List Note) :
    valueSum (notes ++ notes') = valueSum notes + valueSum notes' := by
  rw [valueSum, valueSum, valueSum, List.map_append, List.sum_append]

/-- The total value of a list of notes with one more note at its end is the total value of
the list plus the value of that note. -/
theorem valueSum_append_singleton (notes : List Note) (note : Note) :
    valueSum (notes ++ [note]) = valueSum notes + note.value := by
  rw [valueSum, valueSum, List.map_append, List.sum_append, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, Nat.add_zero]

end Note

/-! ## The eligible notes of an attempt -/

/-- The eligible notes of an attempt, over the floor `floor`. An attempt is one try of the
wallet during input selection. Each attempt has a fixed set of source value pools. An
eligible note of the attempt is a note in a source value pool of the attempt that the
wallet can spend in the attempt, and that is worth more than the floor. In the wallet, the
floor is the floor of the fee rule. The structure holds the source value pools of the
attempt and, for each value pool, the list of the eligible notes of that value pool. No two
notes of one list have the same position, and each note is worth more than `floor`, so
more than 0. A value pool that is not a source value pool of the attempt has the empty
list. The structure also permits a source value pool of the attempt with the empty list.
The wallet makes no attempt with a source value pool that has no eligible note. Every
theorem of the model holds for each order of the lists. -/
structure EligibleNotes (floor : Nat) where
  /-- The source value pools of the attempt. -/
  attemptSources : PoolSet
  /-- For each value pool, the eligible notes of the attempt in that value pool. -/
  notes : Pool → List Note
  /-- No two eligible notes of one value pool have the same position. -/
  distinctPositions : ∀ x, Note.DistinctPositions (notes x)
  /-- Each eligible note is worth more than the floor. -/
  floor_lt_value : ∀ x, ∀ note ∈ notes x, floor < note.value
  /-- A value pool that is not a source value pool of the attempt has no eligible note. -/
  notes_of_not_source : ∀ x, attemptSources x = false → notes x = []

namespace EligibleNotes

variable {floor : Nat}

/-- The total value of the eligible notes. The argument `e` is the eligible notes. The
result is the sum, over all value pools, of the values of the eligible notes of each value
pool. -/
def totalValue (e : EligibleNotes floor) : Nat :=
  sumPools fun x => Note.valueSum (e.notes x)

/-- Each eligible note is worth more than 0. -/
theorem value_pos {e : EligibleNotes floor} {x : Pool} {note : Note} (h : note ∈ e.notes x) :
    0 < note.value :=
  Nat.lt_of_le_of_lt (Nat.zero_le floor) (e.floor_lt_value x note h)

end EligibleNotes

/-! ## The candidate of a list of notes for each value pool -/

/-- The note counts of a list of notes for each value pool. The argument `notes` holds the list of
notes of each value pool. The result is `(notes x).length` in each value pool `x`. -/
def NoteCounts.ofNotes (notes : Pool → List Note) : NoteCounts :=
  fun x => (notes x).length

/-- The candidate of a list of notes for each value pool. The argument `notes` holds the
list of notes of each value pool. The candidate has, in the notes of each value pool `x`, the
spend count `(notes x).length` and the input total `Note.valueSum (notes x)`, and the spend count
0 and the input total 0 in every other input class. -/
def Candidate.ofNotes (notes : Pool → List Note) : Candidate :=
  { counts := InputClass.ofPools (NoteCounts.ofNotes notes) 0
    totals := InputClass.ofPools (fun x => Note.valueSum (notes x)) 0 }

/-- The spend count of `Candidate.ofNotes notes` in the value pool `x` is the length of
`notes x`. -/
theorem Candidate.ofNotes_counts (notes : Pool → List Note) (x : Pool) :
    (Candidate.ofNotes notes).counts (.notes x) = (notes x).length :=
  rfl

/-- The input total of `Candidate.ofNotes notes` in the notes of the value pool `x` is the total
value of `notes x`. -/
theorem Candidate.ofNotes_totals (notes : Pool → List Note) (x : Pool) :
    (Candidate.ofNotes notes).totals (.notes x) = Note.valueSum (notes x) :=
  rfl

/-- The candidate of a list of notes for each value pool is a candidate of notes:
`(Candidate.ofNotes notes).NotesOnly`. -/
theorem Candidate.notesOnly_ofNotes (notes : Pool → List Note) :
    (Candidate.ofNotes notes).NotesOnly :=
  fun _ hk => InputClass.ofPools_of_pool?_eq_none _ 0 hk

/-- The input totals of `Candidate.ofNotes notes` sum to the sum, over the value pools, of the total
value of `notes x`. -/
theorem Candidate.sumClasses_ofNotes_totals (notes : Pool → List Note) :
    sumClasses (Candidate.ofNotes notes).totals = sumPools fun x => Note.valueSum (notes x) :=
  sumClasses_ofPools fun x => Note.valueSum (notes x)

/-- With fewer notes in each value pool, no spend count is greater. Let `(notes x).length` be at
most `(notes' x).length` for each value pool `x`. Then each spend count of `Candidate.ofNotes notes`
is at most the spend count of `Candidate.ofNotes notes'` in the same input class. -/
theorem Candidate.ofNotes_counts_le {notes notes' : Pool → List Note}
    (h : ∀ x, (notes x).length ≤ (notes' x).length) (k : InputClass) :
    (Candidate.ofNotes notes).counts k ≤ (Candidate.ofNotes notes').counts k :=
  InputClass.ofPools_le_ofPools (f := NoteCounts.ofNotes notes) (g := NoteCounts.ofNotes notes') h k

/-- Let `notes x` be a permutation of `notes' x` for each value pool `x`. Then
`Candidate.ofNotes notes` and `Candidate.ofNotes notes'` are the same candidate. -/
theorem Candidate.ofNotes_eq_of_perm {notes notes' : Pool → List Note}
    (hperm : ∀ x, (notes x).Perm (notes' x)) :
    Candidate.ofNotes notes = Candidate.ofNotes notes' := by
  have hcounts : (Candidate.ofNotes notes).counts = (Candidate.ofNotes notes').counts :=
    congrArg (fun f => InputClass.ofPools f 0) (funext fun x => (hperm x).length_eq)
  have htotals : (Candidate.ofNotes notes).totals = (Candidate.ofNotes notes').totals :=
    congrArg (fun f => InputClass.ofPools f 0) (funext fun x => Note.valueSum_eq_of_perm (hperm x))
  show Candidate.mk _ _ = Candidate.mk _ _
  rw [Candidate.mk.injEq]
  exact ⟨hcounts, htotals⟩

/-- Let `notes x` be the list `l`. The candidate of `notes` with `l ++ [note]` in the value
pool `x` is the candidate of `notes` with one more note worth `note.value` in `x`:
`Candidate.AddsNote` holds between `Candidate.ofNotes (Pool.update notes x l)` and
`Candidate.ofNotes (Pool.update notes x (l ++ [note]))`, for the value pool `x` and the
value `note.value`. -/
theorem Candidate.addsNote_ofNotes_update_append (notes : Pool → List Note) (x : Pool)
    (l : List Note) (note : Note) :
    (Candidate.ofNotes (Pool.update notes x l)).AddsNote
      (Candidate.ofNotes (Pool.update notes x (l ++ [note]))) (.notes x) note.value :=
  { counts_eq := by
      funext j
      by_cases hj : j = .notes x
      · rw [hj, SpendCounts.addOne_self, Candidate.ofNotes_counts, Candidate.ofNotes_counts,
          Pool.update_self, Pool.update_self, List.length_append, List.length_singleton]
      · rw [SpendCounts.addOne_of_ne hj]
        exact InputClass.ofPools_eq_of_ne
            (f := NoteCounts.ofNotes (Pool.update notes x (l ++ [note])))
          (g := NoteCounts.ofNotes (Pool.update notes x l)) (fun y hy => by
            show (Pool.update notes x (l ++ [note]) y).length = (Pool.update notes x l y).length
            rw [Pool.update_of_ne hy, Pool.update_of_ne hy]) 0 hj
    total_self := by
      rw [Candidate.ofNotes_totals, Candidate.ofNotes_totals, Pool.update_self,
        Pool.update_self, Note.valueSum_append_singleton]
    total_of_ne := fun j hj =>
      InputClass.ofPools_eq_of_ne
        (f := fun y => Note.valueSum (Pool.update notes x (l ++ [note]) y))
        (g := fun y => Note.valueSum (Pool.update notes x l y)) (fun y hy => by
          show Note.valueSum (Pool.update notes x (l ++ [note]) y) =
            Note.valueSum (Pool.update notes x l y)
          rw [Pool.update_of_ne hy, Pool.update_of_ne hy]) 0 hj }

/-- The first `k + 1` notes of a list hold one more note than its first `k` notes. Let `l`
be a list of notes with `k < l.length`. The candidate of `notes` with the first `k + 1`
notes of `l` in the value pool `x` is the candidate of `notes` with the first `k` notes of
`l` there and one more note worth `l[k].value` in `x`. -/
theorem Candidate.addsNote_ofNotes_update_take_succ (notes : Pool → List Note) (x : Pool)
    {l : List Note} {k : Nat} (hk : k < l.length) :
    (Candidate.ofNotes (Pool.update notes x (l.take k))).AddsNote
      (Candidate.ofNotes (Pool.update notes x (l.take (k + 1)))) (.notes x) l[k].value := by
  rw [List.take_succ_eq_append_getElem hk]
  exact Candidate.addsNote_ofNotes_update_append notes x (l.take k) l[k]

/-- Let every note of `notes x` be worth more than 0, for every value pool `x`. Then the spend
counts and the input totals of `Candidate.ofNotes notes` agree. -/
theorem Candidate.countsAgree_ofNotes {notes : Pool → List Note}
    (hpos : ∀ x, ∀ note ∈ notes x, 0 < note.value) : (Candidate.ofNotes notes).CountsAgree := by
  refine InputClass.of_notes_of_pool?_eq_none (fun x => ?_) (fun k hk => ?_)
  · rw [Candidate.ofNotes_counts, Candidate.ofNotes_totals, List.length_eq_zero_iff, Note.valueSum,
      ListSum.sum_map_eq_zero_iff (hpos x)]
  · show InputClass.ofPools (NoteCounts.ofNotes notes) 0 k = 0 ↔
      InputClass.ofPools (fun x => Note.valueSum (notes x)) 0 k = 0
    rw [InputClass.ofPools_of_pool?_eq_none _ 0 hk, InputClass.ofPools_of_pool?_eq_none _ 0 hk]

/-! ## Selections -/

/-- A selection of eligible notes. The argument `e` is the eligible notes. A selection holds,
for each value pool, a set of distinct eligible notes of that value pool. The structure
holds the set as a list. No two notes of the list have the same position, and each note of
the list is an eligible note of the value pool. Every set of distinct eligible notes of a
value pool has such a list, in each order of its notes. The structure also permits a
selection without a note in a source value pool of the attempt. The wallet generates no
candidate from such a selection. -/
structure Selection {floor : Nat} (e : EligibleNotes floor) where
  /-- For each value pool, the selected notes of that value pool. -/
  notes : Pool → List Note
  /-- No two selected notes of one value pool have the same position. -/
  distinctPositions : ∀ x, Note.DistinctPositions (notes x)
  /-- Each selected note of a value pool is an eligible note of that value pool. -/
  mem_eligible : ∀ x, ∀ note ∈ notes x, note ∈ e.notes x

namespace Selection

variable {floor : Nat} {e : EligibleNotes floor}

/-- The candidate of a selection. The argument `s` is the selection. The candidate has, in the
notes of each value pool, the number of selected notes of that value pool as its spend count, and
the total value of those notes as its input total: `Candidate.ofNotes s.notes`. -/
def candidate (s : Selection e) : Candidate :=
  Candidate.ofNotes s.notes

/-- Two selections with the same list of notes in each value pool are equal: if
`s.notes = s'.notes`, then `s = s'`. -/
@[ext]
theorem ext {s s' : Selection e} (h : s.notes = s'.notes) : s = s' := by
  cases s
  cases s'
  cases h
  rfl

/-- The candidate of a selection is a function of the sets of selected notes. Let the
selections `s` and `s'` hold the same notes in each value pool, in any order. Then `s` and
`s'` have the same candidate. -/
theorem candidate_eq_of_mem_iff {s s' : Selection e}
    (h : ∀ x note, note ∈ s.notes x ↔ note ∈ s'.notes x) : s.candidate = s'.candidate :=
  Candidate.ofNotes_eq_of_perm fun x =>
    (List.perm_ext_iff_of_nodup (s.distinctPositions x).nodup
      (s'.distinctPositions x).nodup).mpr (h x)

/-- The spend counts and the input totals of the candidate of a selection agree. -/
theorem countsAgree_candidate (s : Selection e) : s.candidate.CountsAgree :=
  Candidate.countsAgree_ofNotes fun x _ h => EligibleNotes.value_pos (s.mem_eligible x _ h)

/-- Each spend count of the candidate of a selection is at most the number of eligible
notes of the value pool. -/
theorem counts_le (s : Selection e) (x : Pool) : s.candidate.counts (.notes x) ≤
    (e.notes x).length :=
  (s.distinctPositions x).nodup.length_le_of_subset (s.mem_eligible x)

/-- A value pool that is not a source value pool of the attempt has the spend count 0 in
the candidate of every selection. -/
theorem counts_eq_zero_of_not_source (s : Selection e) {x : Pool}
    (hx : e.attemptSources x = false) : s.candidate.counts (.notes x) = 0 := by
  have h := s.counts_le x
  rw [e.notes_of_not_source x hx, List.length_nil] at h
  omega

/-- Let the selection `s` hold a note in each source value pool of the attempt. Then the
spend count of its candidate in a value pool `x` is positive exactly when `x` is a source
value pool of the attempt. -/
theorem counts_pos_iff_of_ne_nil {s : Selection e}
    (hsome : ∀ x, e.attemptSources x = true → s.notes x ≠ []) (x : Pool) :
    0 < s.candidate.counts (.notes x) ↔ e.attemptSources x = true := by
  constructor
  · intro hpos
    cases hx : e.attemptSources x with
    | true => rfl
    | false => exact absurd (s.counts_eq_zero_of_not_source hx) (Nat.pos_iff_ne_zero.mp hpos)
  · intro hx
    exact List.length_pos_iff.mpr (hsome x hx)

/-- The candidate of a selection is a candidate of notes: `s.candidate.NotesOnly` holds for every
selection `s`. -/
theorem notesOnly_candidate (s : Selection e) : s.candidate.NotesOnly :=
  Candidate.notesOnly_ofNotes _

/-- Let the selection `s` hold a note in each source value pool of the attempt. Then the
source value pools of its candidate are the source value pools of the attempt. -/
theorem sources_candidate_eq_of_ne_nil {s : Selection e}
    (hsome : ∀ x, e.attemptSources x = true → s.notes x ≠ []) :
    s.candidate.sources = e.attemptSources := by
  funext x
  rw [Bool.eq_iff_iff, Candidate.sources_eq_true_iff]
  exact counts_pos_iff_of_ne_nil hsome x

/-- Each input total of the candidate of a selection is at most the total value of the
eligible notes of the value pool. -/
theorem totals_le (s : Selection e) (x : Pool) :
    s.candidate.totals (.notes x) ≤ Note.valueSum (e.notes x) :=
  ListSum.sum_map_le_of_nodup_of_subset Note.value (s.distinctPositions x).nodup
    (s.mem_eligible x)

/-- The input totals of the candidate of a selection sum to at most the total value of the
eligible notes. -/
theorem sumClasses_totals_le (s : Selection e) : sumClasses s.candidate.totals ≤ e.totalValue := by
  rw [Selection.candidate, Candidate.sumClasses_ofNotes_totals]
  exact sumPools_le_sumPools s.totals_le

/-- Let the total value of the eligible notes be at most `MAX_MONEY`. Then the input totals
of the candidate of every selection sum to at most `MAX_MONEY`. -/
theorem sumClasses_totals_le_maxMoney (hrange : e.totalValue ≤ MAX_MONEY) (s : Selection e) :
    sumClasses s.candidate.totals ≤ MAX_MONEY :=
  Nat.le_trans s.sumClasses_totals_le hrange

end Selection

/-! ## The selection of all eligible notes -/

namespace EligibleNotes

variable {floor : Nat}

/-- The selection of all eligible notes. The argument `e` is the eligible notes. The
selection holds, for each value pool, every eligible note of that value pool. Its candidate
is the all-notes candidate of the attempt. -/
def allNotes (e : EligibleNotes floor) : Selection e :=
  { notes := e.notes
    distinctPositions := e.distinctPositions
    mem_eligible := fun _ _ h => h }

/-- The all-notes candidate has, in the notes of each value pool, the number of eligible notes of
that value pool as its spend count, and their total value as its input total, and the spend count
0 and the input total 0 in every other input class. -/
theorem allNotes_candidate (e : EligibleNotes floor) :
    e.allNotes.candidate =
      { counts := InputClass.ofPools (fun x => (e.notes x).length) 0
        totals := InputClass.ofPools (fun x => Note.valueSum (e.notes x)) 0 } :=
  rfl

/-- The input totals of the all-notes candidate sum to the total value of the eligible
notes. -/
theorem sumClasses_allNotes_totals (e : EligibleNotes floor) :
    sumClasses e.allNotes.candidate.totals = e.totalValue :=
  Candidate.sumClasses_ofNotes_totals e.notes

end EligibleNotes

end InputSelection
