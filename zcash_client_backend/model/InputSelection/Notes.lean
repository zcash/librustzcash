import InputSelection.FunctionUpdate
import InputSelection.RuleContext
import InputSelection.ListSum
import InputSelection.SpendableOutput

/-!
# Notes, eligible notes and the candidate of a list of notes

This module defines notes (`Note`), the eligible notes of an attempt with the transparent outputs
that every candidate of the attempt spends (`EligibleNotes`), and the candidate of a list of notes
for each value pool and a list of transparent outputs (`Candidate.ofNotes`). The selections of
eligible notes are in the module `Selection`.

A note has a value in zatoshis and a position in the note commitment tree of its value
pool. A note does not hold its value pool: the eligible notes hold a list of notes for each value
pool. Within the list of one value pool, the position determines the note. Notes of different value
pools can have the same position.

An attempt is one try of the wallet during input selection. Each attempt has a fixed set
of source value pools. An eligible note of an attempt is a note in a source value pool of
the attempt that the wallet can spend in the attempt and that is worth more than the
floor. The model holds the eligible notes as given lists, one for each value pool. Every
theorem of the model holds for each order of the lists.

The candidate of a list of notes with one more note at the end of the list of one value
pool, and the same transparent outputs, is the candidate with one more note in that value pool
(`Candidate.addsNote_ofNotes_update_append`). The same holds for the first `k + 1` notes
of a list against its first `k` notes (`Candidate.addsNote_ofNotes_update_take_succ`). When every
note is worth more than 0, the spend counts and the input totals of the candidate of a list of
notes for each value pool and a list of transparent outputs agree
(`Candidate.countsAgree_ofNotes`). Without a transparent output, the candidate is a candidate of
notes (`Candidate.notesOnly_ofNotes`).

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
theorem of the model holds for each order of the lists. The structure also holds the transparent
outputs that every candidate of the attempt spends. They need not be worth more than `floor`. -/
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
  /-- The transparent outputs that every candidate of the attempt spends. The default is the empty
  list: the candidates of the attempt spend no transparent output. -/
  outputs : List SpendableOutput := []

namespace EligibleNotes

variable {floor : Nat}

/-- The total value of the eligible notes and of the transparent outputs that every candidate of the
attempt spends. The argument `e` is the eligible notes. The result is the sum, over all value pools,
of the values of the eligible notes of each value pool, plus the total value of `e.outputs`. Without
a transparent output, it is the total value of the eligible notes. -/
def totalValue (e : EligibleNotes floor) : Nat :=
  (sumPools fun x => Note.valueSum (e.notes x)) + SpendableOutput.valueSum e.outputs

/-- Each eligible note is worth more than 0. -/
theorem value_pos {e : EligibleNotes floor} {x : Pool} {note : Note} (h : note ∈ e.notes x) :
    0 < note.value :=
  Nat.lt_of_le_of_lt (Nat.zero_le floor) (e.floor_lt_value x note h)

end EligibleNotes

/-! ## The candidate of a list of notes for each value pool and a list of outputs -/

/-- The note counts of a list of notes for each value pool. The argument `notes` holds the list of
notes of each value pool. The result is `(notes x).length` in each value pool `x`. -/
def NoteCounts.ofNotes (notes : Pool → List Note) : NoteCounts :=
  fun x => (notes x).length

/-- The candidate of a list of notes for each value pool and a list of transparent outputs. The
argument `notes` holds the list of notes of each value pool, and `outputs` is the list of
transparent outputs. The default of `outputs` is the empty list: no transparent output. The
candidate has, in the notes of each value pool `x`, the spend count `(notes x).length` and the input
total `Note.valueSum (notes x)`. In each transparent input class `t`, it has the number of outputs
of `outputs` in `t` as its spend count, and their total value as its input total. -/
def Candidate.ofNotes (notes : Pool → List Note) (outputs : List SpendableOutput := []) :
    Candidate :=
  { counts := InputClass.ofParts (NoteCounts.ofNotes notes) (SpendableOutput.countIn outputs)
    totals := InputClass.ofParts (fun x => Note.valueSum (notes x))
      (SpendableOutput.valueIn outputs) }

/-- The spend count of `Candidate.ofNotes notes outputs` in the notes of the value pool `x` is the
length of `notes x`. -/
theorem Candidate.ofNotes_counts (notes : Pool → List Note) (outputs : List SpendableOutput)
    (x : Pool) : (Candidate.ofNotes notes outputs).counts (.notes x) = (notes x).length :=
  rfl

/-- The input total of `Candidate.ofNotes notes outputs` in the notes of the value pool `x` is the
total value of `notes x`. -/
theorem Candidate.ofNotes_totals (notes : Pool → List Note) (outputs : List SpendableOutput)
    (x : Pool) : (Candidate.ofNotes notes outputs).totals (.notes x) = Note.valueSum (notes x) :=
  rfl

/-- The candidate of a list of notes for each value pool, without a transparent output, is a
candidate of notes: `(Candidate.ofNotes notes).NotesOnly`. -/
theorem Candidate.notesOnly_ofNotes (notes : Pool → List Note) :
    (Candidate.ofNotes notes).NotesOnly :=
  fun k hk => by
    obtain ⟨t, rfl⟩ := (InputClass.pool?_eq_none_iff k).mp hk
    rfl

/-- The input totals of `Candidate.ofNotes notes outputs` sum to the sum, over the value pools, of
the total value of `notes x`, plus the total value of `outputs`. -/
theorem Candidate.sumClasses_ofNotes_totals (notes : Pool → List Note)
    (outputs : List SpendableOutput) :
    sumClasses (Candidate.ofNotes notes outputs).totals =
      (sumPools fun x => Note.valueSum (notes x)) + SpendableOutput.valueSum outputs := by
  rw [← SpendableOutput.sum_valueIn]
  exact InputClass.sum_map_all_ofParts _ _

/-- With fewer notes in each value pool and the same transparent outputs, no spend count is greater.
Let `(notes x).length` be at most `(notes' x).length` for each value pool `x`. Then each spend count
of `Candidate.ofNotes notes outputs` is at most the spend count of
`Candidate.ofNotes notes' outputs` in the same input class. -/
theorem Candidate.ofNotes_counts_le {notes notes' : Pool → List Note}
    (h : ∀ x, (notes x).length ≤ (notes' x).length) (outputs : List SpendableOutput)
    (k : InputClass) :
    (Candidate.ofNotes notes outputs).counts k ≤ (Candidate.ofNotes notes' outputs).counts k :=
  InputClass.ofParts_le_ofParts (f := NoteCounts.ofNotes notes) (g := NoteCounts.ofNotes notes') h
    _ k

/-- Let `notes x` be a permutation of `notes' x` for each value pool `x`. Then
`Candidate.ofNotes notes outputs` and `Candidate.ofNotes notes' outputs` are the same candidate. -/
theorem Candidate.ofNotes_eq_of_perm {notes notes' : Pool → List Note}
    (hperm : ∀ x, (notes x).Perm (notes' x)) (outputs : List SpendableOutput) :
    Candidate.ofNotes notes outputs = Candidate.ofNotes notes' outputs := by
  have hcounts : (Candidate.ofNotes notes outputs).counts =
      (Candidate.ofNotes notes' outputs).counts :=
    congrArg (fun f => InputClass.ofParts f _) (funext fun x => (hperm x).length_eq)
  have htotals : (Candidate.ofNotes notes outputs).totals =
      (Candidate.ofNotes notes' outputs).totals :=
    congrArg (fun f => InputClass.ofParts f _)
      (funext fun x => Note.valueSum_eq_of_perm (hperm x))
  show Candidate.mk _ _ = Candidate.mk _ _
  rw [Candidate.mk.injEq]
  exact ⟨hcounts, htotals⟩

/-- Let `notes x` be the list `l`. The candidate of `notes` with `l ++ [note]` in the value
pool `x`, and of the transparent outputs `outputs`, is the candidate of `notes` and `outputs` with
one more note worth `note.value` in `x`: `Candidate.AddsInput` holds between
`Candidate.ofNotes (Fun.update notes x l) outputs` and
`Candidate.ofNotes (Fun.update notes x (l ++ [note])) outputs`, for the notes of the value pool `x`
and the value `note.value`. -/
theorem Candidate.addsNote_ofNotes_update_append (notes : Pool → List Note)
    (outputs : List SpendableOutput) (x : Pool) (l : List Note) (note : Note) :
    (Candidate.ofNotes (Fun.update notes x l) outputs).AddsInput
      (Candidate.ofNotes (Fun.update notes x (l ++ [note])) outputs) (.notes x) note.value :=
  { counts_eq := by
      funext j
      by_cases hj : j = .notes x
      · rw [hj, SpendCounts.addOne_self, Candidate.ofNotes_counts, Candidate.ofNotes_counts,
          Fun.update_self, Fun.update_self, List.length_append, List.length_singleton]
      · rw [SpendCounts.addOne_of_ne hj]
        exact InputClass.ofParts_eq_of_ne
          (f := NoteCounts.ofNotes (Fun.update notes x (l ++ [note])))
          (g := NoteCounts.ofNotes (Fun.update notes x l)) (fun y hy => by
            show (Fun.update notes x (l ++ [note]) y).length = (Fun.update notes x l y).length
            rw [Fun.update_of_ne hy, Fun.update_of_ne hy]) _ hj
    total_self := by
      rw [Candidate.ofNotes_totals, Candidate.ofNotes_totals, Fun.update_self,
        Fun.update_self, Note.valueSum_append_singleton]
    total_of_ne := fun j hj =>
      InputClass.ofParts_eq_of_ne
        (f := fun y => Note.valueSum (Fun.update notes x (l ++ [note]) y))
        (g := fun y => Note.valueSum (Fun.update notes x l y)) (fun y hy => by
          show Note.valueSum (Fun.update notes x (l ++ [note]) y) =
            Note.valueSum (Fun.update notes x l y)
          rw [Fun.update_of_ne hy, Fun.update_of_ne hy]) _ hj }

/-- The first `k + 1` notes of a list hold one more note than its first `k` notes. Let `l`
be a list of notes with `k < l.length`. The candidate of `notes` with the first `k + 1`
notes of `l` in the value pool `x`, and of the transparent outputs `outputs`, is the candidate of
`notes` with the first `k` notes of `l` there, and of `outputs`, with one more note worth
`l[k].value` in `x`. -/
theorem Candidate.addsNote_ofNotes_update_take_succ (notes : Pool → List Note)
    (outputs : List SpendableOutput) (x : Pool) {l : List Note} {k : Nat} (hk : k < l.length) :
    (Candidate.ofNotes (Fun.update notes x (l.take k)) outputs).AddsInput
      (Candidate.ofNotes (Fun.update notes x (l.take (k + 1))) outputs) (.notes x) l[k].value := by
  rw [List.take_succ_eq_append_getElem hk]
  exact Candidate.addsNote_ofNotes_update_append notes outputs x (l.take k) l[k]

/-- Let every note of `notes x` be worth more than 0, for every value pool `x`. Then the spend
counts and the input totals of `Candidate.ofNotes notes outputs` agree. Every transparent output is
worth more than 0. -/
theorem Candidate.countsAgree_ofNotes {notes : Pool → List Note}
    (hpos : ∀ x, ∀ note ∈ notes x, 0 < note.value) (outputs : List SpendableOutput) :
    (Candidate.ofNotes notes outputs).CountsAgree := by
  refine InputClass.of_notes_of_pool?_eq_none (fun x => ?_) (fun k hk => ?_)
  · rw [Candidate.ofNotes_counts, Candidate.ofNotes_totals, List.length_eq_zero_iff, Note.valueSum,
      ListSum.sum_map_eq_zero_iff (hpos x)]
  · obtain ⟨t, rfl⟩ := (InputClass.pool?_eq_none_iff k).mp hk
    exact SpendableOutput.countIn_eq_zero_iff outputs t

end InputSelection
