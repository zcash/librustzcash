import InputSelection.CandidateOutcomes

/-!
# The search within an attempt with one source value pool

This module defines the candidates of an attempt with one source value pool `x` and the search
within such an attempt. The wallet takes the candidates from the note lists of the attempt of `x`. A
candidate with `k` notes holds the first `k` notes of a note list of the attempt in `x`, and no note
in any other value pool (`Note.prefixIn`). Every candidate also spends the transparent outputs of
the attempt (`Attempt.outputs`). The sequence of a note list of the attempt holds these candidates
for `k = 1, 2, …` up to a bound (`Note.prefixesIn`). The bound is the least count `k` of the range
from 1 to the length of the note list of the attempt for which every listed change mode fails the
limit test with `k` spends in `x`, or the length when no count of the range does
(`SearchContext.BreaksAll`, a case of `SearchContext.BreaksAllAt`, and `SearchContext.sizeBound`).
The candidates of the attempt are the sequence of the list by age and then the sequence of the list
by value under the note selection `accumulate`, and the sequence of the list by value alone under
`preferFewest` (`SearchContext.oneSourceCandidates`). The search within the attempt is the run over
these candidates (`SearchContext.oneSourceSearch`). The arguments of every definition are the note
lists, the fixed context, the attempt and its source value pool; no argument is the view.

The module holds these theorems:

* the candidates of a list in one value pool: their notes, their spend counts, and their notes as
  the notes of a selection (`Note.prefixIn_self` and the theorems after it); no sequence up to the
  length of its list holds a candidate twice (`Note.prefixesIn_nodup`); the candidate with every
  note of a permutation of the eligible notes of the only source value pool is the all-notes
  candidate (`Note.ofNotes_prefixIn_length_eq_allNotes`);
* the spend counts of a selection of an attempt with one source value pool
  (`Selection.counts_eq_update_of_single`);
* the bound: it is at most the length; no positive count below it breaks the limits in every listed
  change mode; when it is below the length, it breaks them, and so does every greater count, under
  the monotonicity of the size estimate; and it is the length exactly when no positive count below
  the length breaks them (`SearchContext.sizeBound_le` and the theorems after it);
* the list of the candidates under each note selection
  (`SearchContext.oneSourceCandidates_of_accumulate`,
  `SearchContext.oneSourceCandidates_of_preferFewest`); a candidate is in the list exactly when it
  is in the sequence by age under `accumulate` or in the sequence by value
  (`SearchContext.mem_oneSourceCandidates_iff`); every positive count up to the bound by value is
  in the list, and under `accumulate` every positive count up to the bound by age
  (`SearchContext.prefixIn_mem_oneSourceCandidates_of_le`); no sequence holds a candidate twice,
  and the candidates of a sequence come in the increasing order of their number of notes
  (`Note.prefixesIn_pairwise_length`, `SearchContext.nodup_ageSequence_valueSequence`).

The facts about the candidates for lists that agree with the view, and soundness, are in the module
`OneSourceSound`. Completeness is in the module `OneSourceComplete`. No definition or theorem of
this module names a particular value pool.
-/

namespace InputSelection

/-! ## The candidates of a list in one value pool -/

namespace Note

/-- The notes of the candidate with the first notes of a list in one value pool. The argument `l` is
the list, `x` is the value pool, and `k` is the count. The result holds the first `k` notes of `l`
in `x`, and the empty list in every other value pool: `Fun.update (fun _ => []) x (l.take k)`. -/
def prefixIn (l : List Note) (x : Pool) (k : Nat) : Pool → List Note :=
  Fun.update (fun _ => []) x (l.take k)

/-- The sequence of the candidates of a list in one value pool. The argument `l` is the list, `x` is
the value pool, and `bound` is the greatest count. The result holds `prefixIn l x k` for
`k = 1, 2, …, bound`, in this order. -/
def prefixesIn (l : List Note) (x : Pool) (bound : Nat) : List (Pool → List Note) :=
  (List.range' 1 bound).map (prefixIn l x)

/-- In the value pool `x`, `prefixIn l x k` holds the first `k` notes of `l`. -/
theorem prefixIn_self (l : List Note) (x : Pool) (k : Nat) : prefixIn l x k x = l.take k :=
  Fun.update_self _ _ _

/-- In a value pool `y` other than `x`, `prefixIn l x k` holds no note. -/
theorem prefixIn_of_ne {y x : Pool} (h : y ≠ x) (l : List Note) (k : Nat) : prefixIn l x k y = [] :=
  Fun.update_of_ne h _ _

/-- The note counts of `prefixIn l x k` are `min k l.length` in `x` and 0 in every other value
pool. -/
theorem counts_ofNotes_prefixIn (l : List Note) (x : Pool) (k : Nat) :
    NoteCounts.ofNotes (prefixIn l x k) = Fun.update (fun _ => 0) x (min k l.length) := by
  funext y
  show (prefixIn l x k y).length = _
  by_cases hy : y = x
  · rw [hy, prefixIn_self, Fun.update_self, List.length_take]
  · rw [prefixIn_of_ne hy, Fun.update_of_ne hy, List.length_nil]

/-- The candidates of `prefixesIn l x bound` are `prefixIn l x k` for the counts `k` from 1 to
`bound`. -/
theorem mem_prefixesIn_iff (l : List Note) (x : Pool) (bound : Nat) (notes : Pool → List Note) :
    notes ∈ prefixesIn l x bound ↔ ∃ k, 1 ≤ k ∧ k ≤ bound ∧ notes = prefixIn l x k := by
  rw [prefixesIn, List.mem_map]
  constructor
  · intro ⟨k, hk, heq⟩
    rw [List.mem_range'_1] at hk
    exact ⟨k, by omega, by omega, heq.symm⟩
  · intro ⟨k, hk1, hk2, heq⟩
    exact ⟨k, List.mem_range'_1.mpr ⟨hk1, by omega⟩, heq.symm⟩

/-- The candidates of a sequence up to the length of its list come in the increasing order of their
number of notes in `x`: if `bound ≤ l.length`, then each candidate of `prefixesIn l x bound` holds
fewer notes in `x` than every candidate after it. -/
theorem prefixesIn_pairwise_length {l : List Note} {bound : Nat} (h : bound ≤ l.length) (x : Pool) :
    (prefixesIn l x bound).Pairwise fun n n' => (n x).length < (n' x).length := by
  rw [prefixesIn, List.pairwise_map]
  refine (List.pairwise_lt_range' (s := 1) (n := bound)).imp_of_mem fun hi hj hij => ?_
  rw [List.mem_range'_1] at hi hj
  rw [prefixIn_self, prefixIn_self, List.length_take, List.length_take]
  omega

/-- A sequence up to the length of its list holds no candidate twice: if `bound ≤ l.length`, then
`prefixesIn l x bound` has no duplicates. -/
theorem prefixesIn_nodup {l : List Note} {bound : Nat} (h : bound ≤ l.length) (x : Pool) :
    (prefixesIn l x bound).Nodup :=
  (prefixesIn_pairwise_length h x).imp fun {n n'} hlt (heq : n = n') => by
    rw [heq] at hlt
    exact Nat.lt_irrefl _ hlt

/-- Let the notes of `l` be distinct eligible notes of `x`. Then `prefixIn l x k` is the list of
notes of a selection of the eligible notes `e`. -/
theorem exists_selection_prefixIn {floor : Nat} {e : EligibleNotes floor} {l : List Note}
    {x : Pool} (hd : DistinctPositions l) (hmem : ∀ note ∈ l, note ∈ e.notes x) (k : Nat) :
    ∃ s : Selection e, s.notes = prefixIn l x k := by
  have hdist : ∀ y, DistinctPositions (prefixIn l x k y) := by
    intro y
    by_cases hy : y = x
    · rw [hy, prefixIn_self]
      exact DistinctPositions.sublist (List.take_sublist k l) hd
    · rw [prefixIn_of_ne hy]
      exact List.nodup_nil
  have helig : ∀ y, ∀ note ∈ prefixIn l x k y, note ∈ e.notes y := by
    intro y note h
    by_cases hy : y = x
    · rw [hy, prefixIn_self] at h
      rw [hy]
      exact hmem note (List.mem_of_mem_take h)
    · rw [prefixIn_of_ne hy] at h
      exact absurd h List.not_mem_nil
  exact ⟨{ notes := prefixIn l x k, distinctPositions := hdist, mem_eligible := helig }, rfl⟩

/-- The candidate of every note of a permutation of the eligible notes of the only source value
pool, and of the transparent outputs that every candidate of the attempt spends, is the all-notes
candidate. Let the eligible notes `e` have the only source value pool `x`, and let `l` be a
permutation of the eligible notes of `x`. Then the candidate of `prefixIn l x l.length` and of
`e.outputs` is the all-notes candidate of `e`. -/
theorem ofNotes_prefixIn_length_eq_allNotes {floor : Nat} {e : EligibleNotes floor} {l : List Note}
    {x : Pool} (hsrc : e.attemptSources = PoolSet.single x) (hperm : l.Perm (e.notes x)) :
    Candidate.ofNotes (prefixIn l x l.length) e.outputs = e.allNotes.candidate := by
  refine Candidate.ofNotes_eq_of_perm (fun y => ?_) _
  by_cases hy : y = x
  · rw [hy, prefixIn_self, List.take_length]
    exact hperm
  · rw [prefixIn_of_ne hy]
    show [].Perm (e.notes y)
    rw [e.notes_of_not_source y
      ((congrFun hsrc y).trans ((PoolSet.single_eq_false_iff x y).mpr hy))]

end Note

/-! ## Selections of an attempt with one source value pool -/

/-- The spend counts of a selection of the eligible notes of an attempt with the only source value
pool `x` are its spend count in the notes of `x`, 0 in the notes of every other value pool, and the
number of the transparent outputs that every candidate of the attempt spends in each transparent
input class. -/
theorem Selection.counts_eq_update_of_single {floor : Nat} {e : EligibleNotes floor} {x : Pool}
    (s : Selection e) (hsrc : e.attemptSources = PoolSet.single x) :
    s.candidate.counts =
      InputClass.ofParts (Fun.update (fun _ => 0) x (s.candidate.counts (.notes x)))
        (SpendableOutput.countIn e.outputs) :=
  congrArg (fun f => InputClass.ofParts f _) (a₁ := NoteCounts.ofNotes s.notes) (funext fun y => by
    by_cases hy : y = x
    · rw [hy, Fun.update_self]
      rfl
    · rw [Fun.update_of_ne hy]
      exact s.counts_eq_zero_of_not_source
        ((congrFun hsrc y).trans ((PoolSet.single_eq_false_iff x y).mpr hy)))

/-! ## The bound on the size -/

namespace SearchContext

/-- Every listed change mode breaks the limits with given spend counts. The argument `sc` is the
fixed context, `a` is the attempt, and `counts` is the spend counts. The proposition is that, for
every change mode `m` that the change strategy lists for `a`, the layout of `m` with `counts` is not
within the limits. -/
def BreaksAllAt (sc : SearchContext) (a : Attempt) (counts : SpendCounts) : Prop :=
  ∀ m ∈ sc.listedModes a.kind a.sourceSummary,
    ¬ sc.limits.WithinLimits sc.layout (sc.layout.layout (sc.attemptContext a) m counts)

/-- `BreaksAllAt` is decidable. -/
instance (sc : SearchContext) (a : Attempt) (counts : SpendCounts) :
    Decidable (sc.BreaksAllAt a counts) :=
  inferInstanceAs (Decidable (∀ m ∈ sc.listedModes a.kind a.sourceSummary,
    ¬ sc.limits.WithinLimits sc.layout (sc.layout.layout (sc.attemptContext a) m counts)))

/-- Every listed change mode fails the limit test with `k` spends in `x`. The argument `sc` is the
fixed context, `a` is the attempt, `x` is the value pool, and `k` is the count. The proposition is
`sc.BreaksAllAt a counts` for the spend counts `counts` with `k` spends in the notes of `x`, none in
the notes of any other value pool, and the number of the transparent outputs that every candidate of
`a` spends in each transparent input class. For every change mode `m` that the change strategy lists
for `a`, the layout of `m` with these spend counts is not within the limits. -/
def BreaksAll (sc : SearchContext) (a : Attempt) (x : Pool) (k : Nat) : Prop :=
  sc.BreaksAllAt a
    (InputClass.ofParts (Fun.update (fun _ => 0) x k) (SpendableOutput.countIn a.outputs))

/-- `BreaksAll` is decidable. -/
instance (sc : SearchContext) (a : Attempt) (x : Pool) (k : Nat) :
    Decidable (sc.BreaksAll a x k) :=
  inferInstanceAs (Decidable (sc.BreaksAllAt a
    (InputClass.ofParts (Fun.update (fun _ => 0) x k) (SpendableOutput.countIn a.outputs))))

/-- The bound on the size of the candidates of a sequence. The argument `sc` is the fixed context,
`a` is the attempt, `x` is the value pool, and `len` is the length of the note list of the attempt.
The result is the least count `k` from 1 to `len` with `sc.BreaksAll a x k`, and `len` when no such
count exists. -/
def sizeBound (sc : SearchContext) (a : Attempt) (x : Pool) (len : Nat) : Nat :=
  ((List.range' 1 len).find? fun k => decide (sc.BreaksAll a x k)).getD len

variable {sc : SearchContext} {a : Attempt} {x : Pool}

/-- The bound is at most the length. -/
theorem sizeBound_le (sc : SearchContext) (a : Attempt) (x : Pool) (len : Nat) :
    sc.sizeBound a x len ≤ len := by
  unfold sizeBound
  cases hf : (List.range' 1 len).find? fun k => decide (sc.BreaksAll a x k) with
  | none => exact Nat.le_refl len
  | some i =>
    obtain ⟨_, hi, _⟩ := List.find?_range'_eq_some.mp hf
    rw [List.mem_range'_1] at hi
    show i ≤ len
    omega

/-- No count from 1 to below the bound breaks the limits in every listed change mode. -/
theorem not_breaksAll_of_lt_sizeBound {len k : Nat} (hk1 : 1 ≤ k) (hk : k < sc.sizeBound a x len) :
    ¬ sc.BreaksAll a x k := by
  unfold sizeBound at hk
  cases hf : (List.range' 1 len).find? fun k => decide (sc.BreaksAll a x k) with
  | none =>
    rw [hf] at hk
    have hlt : k < 1 + len := by
      have hle : none.getD len = len := rfl
      omega
    exact of_decide_eq_false
      (Eq.mp (Bool.not_eq_true' _) (List.find?_range'_eq_none.mp hf k hk1 hlt))
  | some i =>
    rw [hf] at hk
    obtain ⟨_, _, hbefore⟩ := List.find?_range'_eq_some.mp hf
    exact of_decide_eq_false (Eq.mp (Bool.not_eq_true' _) (hbefore k hk1 hk))

/-- A bound below the length breaks the limits in every listed change mode: if
`sc.sizeBound a x len < len`, then the bound is at least 1 and `sc.BreaksAll a x` holds at it. -/
theorem breaksAll_sizeBound_of_lt {len : Nat} (h : sc.sizeBound a x len < len) :
    1 ≤ sc.sizeBound a x len ∧ sc.BreaksAll a x (sc.sizeBound a x len) := by
  unfold sizeBound at h ⊢
  cases hf : (List.range' 1 len).find? fun k => decide (sc.BreaksAll a x k) with
  | none =>
    rw [hf] at h
    exact absurd h (Nat.lt_irrefl len)
  | some i =>
    obtain ⟨hp, hi, _⟩ := List.find?_range'_eq_some.mp hf
    rw [List.mem_range'_1] at hi
    exact ⟨hi.1, of_decide_eq_true hp⟩

/-- Every count above the bound and at most the length breaks the limits in every listed change
mode, when the size estimate does not fall as the numbers of a layout grow. -/
theorem breaksAll_of_sizeBound_lt (hmono : sc.layout.EstimateMonotone) {len k : Nat}
    (hB : sc.sizeBound a x len < k) (hk : k ≤ len) : sc.BreaksAll a x k := by
  obtain ⟨_, hbreak⟩ := breaksAll_sizeBound_of_lt (Nat.lt_of_lt_of_le hB hk)
  intro m hm
  refine Limits.not_withinLimits_of_counts_le hmono (hbreak m hm)
    (InputClass.ofParts_le_ofParts (fun y => ?_) _)
  by_cases hy : y = x
  · rw [hy, Fun.update_self, Fun.update_self]
    exact Nat.le_of_lt hB
  · rw [Fun.update_of_ne hy, Fun.update_of_ne hy]
    exact Nat.le_refl 0

/-- The bound is the length exactly when no count from 1 to below the length breaks the limits in
every listed change mode. -/
theorem sizeBound_eq_self_iff (sc : SearchContext) (a : Attempt) (x : Pool) (len : Nat) :
    sc.sizeBound a x len = len ↔ ∀ k, 1 ≤ k → k < len → ¬ sc.BreaksAll a x k := by
  constructor
  · intro h k hk1 hk
    rw [← h] at hk
    exact not_breaksAll_of_lt_sizeBound hk1 hk
  · intro h
    have hle := sc.sizeBound_le a x len
    apply Decidable.byContradiction
    intro hne
    obtain ⟨hB1, hbreak⟩ := breaksAll_sizeBound_of_lt (Nat.lt_of_le_of_ne hle hne)
    exact h _ hB1 (Nat.lt_of_le_of_ne hle hne) hbreak

end SearchContext

/-! ## The candidates and the search within an attempt with one source value pool -/

namespace SearchContext

/-- The bound of the sequence by age. The argument `sc` is the fixed context, `lists` is the note
lists of the search, `a` is the attempt, and `x` is its source value pool. The result is
`sc.sizeBound a x` of the length of `lists.eligibleByAge a.locks x`. -/
def ageBound (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) : Nat :=
  sc.sizeBound a x (lists.eligibleByAge a.locks x).length

/-- The bound of the sequence by value. The arguments are those of `SearchContext.ageBound`. The
result is `sc.sizeBound a x` of the length of `lists.eligibleByValue sc.params a.locks x`. -/
def valueBound (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) : Nat :=
  sc.sizeBound a x (lists.eligibleByValue sc.params a.locks x).length

/-- The sequence by age. The arguments are those of `SearchContext.ageBound`. The result holds the
candidates with the first `k` notes of `lists.eligibleByAge a.locks x` in `x`, for
`k = 1, 2, …, sc.ageBound lists a x`. -/
def ageSequence (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) :
    List (Pool → List Note) :=
  Note.prefixesIn (lists.eligibleByAge a.locks x) x (sc.ageBound lists a x)

/-- The sequence by value. The arguments are those of `SearchContext.ageBound`. The result holds the
candidates with the first `k` notes of `lists.eligibleByValue sc.params a.locks x` in `x`, for
`k = 1, 2, …, sc.valueBound lists a x`. -/
def valueSequence (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) :
    List (Pool → List Note) :=
  Note.prefixesIn (lists.eligibleByValue sc.params a.locks x) x (sc.valueBound lists a x)

/-- The candidates of an attempt with one source value pool, in the order of the search. The
arguments are those of `SearchContext.ageBound`. Under the note selection `accumulate`, the result
is the sequence by age followed by the sequence by value. Under `preferFewest`, the result is the
sequence by value. -/
def oneSourceCandidates (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) :
    List (Pool → List Note) :=
  match sc.noteSelection with
  | .accumulate => sc.ageSequence lists a x ++ sc.valueSequence lists a x
  | .preferFewest => sc.valueSequence lists a x

/-- The search within an attempt with one source value pool. The argument `sc` is the fixed context,
`lists` is the note lists of the search, `a` is the attempt, `x` is its source value pool, and
`records` holds the records before the search. The result is the run over
`sc.oneSourceCandidates lists a x` with `records`. The wallet calls the function only for an attempt
whose only source value pool is `x`: `a.sources = PoolSet.single x`. -/
def oneSourceSearch (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool)
    (records : Records SurplusRecord) : AttemptRun :=
  sc.runCandidates a (sc.oneSourceCandidates lists a x) records

variable {sc : SearchContext} {lists : SearchLists} {a : Attempt} {x : Pool}

/-- Under `accumulate`, the candidates are the sequence by age followed by the sequence by
value. -/
theorem oneSourceCandidates_of_accumulate (h : sc.noteSelection = .accumulate)
    (lists : SearchLists) (a : Attempt) (x : Pool) :
    sc.oneSourceCandidates lists a x = sc.ageSequence lists a x ++ sc.valueSequence lists a x := by
  rw [oneSourceCandidates, h]

/-- Under `preferFewest`, the candidates are the sequence by value. -/
theorem oneSourceCandidates_of_preferFewest (h : sc.noteSelection = .preferFewest)
    (lists : SearchLists) (a : Attempt) (x : Pool) :
    sc.oneSourceCandidates lists a x = sc.valueSequence lists a x := by
  rw [oneSourceCandidates, h]

/-- A candidate is in the list exactly when it is in the sequence by age under `accumulate`, or in
the sequence by value. -/
theorem mem_oneSourceCandidates_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (x : Pool) (notes : Pool → List Note) :
    notes ∈ sc.oneSourceCandidates lists a x ↔
      (sc.noteSelection = .accumulate ∧ notes ∈ sc.ageSequence lists a x) ∨
        notes ∈ sc.valueSequence lists a x := by
  cases hsel : sc.noteSelection with
  | accumulate =>
    rw [oneSourceCandidates_of_accumulate hsel, List.mem_append]
    exact ⟨fun h => h.imp_left fun h' => ⟨rfl, h'⟩, fun h => h.imp_left fun ⟨_, h'⟩ => h'⟩
  | preferFewest =>
    rw [oneSourceCandidates_of_preferFewest hsel]
    exact ⟨Or.inr, fun h => h.resolve_left fun ⟨hne, _⟩ => nomatch hne⟩

/-- Every positive count up to the bound of the sequence by value is in the list, and under
`accumulate` every positive count up to the bound of the sequence by age is in the list. -/
theorem prefixIn_mem_oneSourceCandidates_of_le (sc : SearchContext) (lists : SearchLists)
    (a : Attempt) (x : Pool) {k : Nat} (hk1 : 1 ≤ k) :
    (k ≤ sc.valueBound lists a x →
      Note.prefixIn (lists.eligibleByValue sc.params a.locks x) x k ∈
        sc.oneSourceCandidates lists a x) ∧
    (sc.noteSelection = .accumulate → k ≤ sc.ageBound lists a x →
      Note.prefixIn (lists.eligibleByAge a.locks x) x k ∈
        sc.oneSourceCandidates lists a x) := by
  refine ⟨fun hk => ?_, fun hacc hk => ?_⟩
  · refine (mem_oneSourceCandidates_iff ..).mpr (Or.inr ?_)
    exact (Note.mem_prefixesIn_iff ..).mpr ⟨k, hk1, hk, rfl⟩
  · refine (mem_oneSourceCandidates_iff ..).mpr (Or.inl ⟨hacc, ?_⟩)
    exact (Note.mem_prefixesIn_iff ..).mpr ⟨k, hk1, hk, rfl⟩

/-- No sequence holds a candidate twice: the sequence by age and the sequence by value have no
duplicates. -/
theorem nodup_ageSequence_valueSequence (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (x : Pool) : (sc.ageSequence lists a x).Nodup ∧ (sc.valueSequence lists a x).Nodup :=
  ⟨Note.prefixesIn_nodup (sc.sizeBound_le a x _) x, Note.prefixesIn_nodup (sc.sizeBound_le a x _) x⟩

end SearchContext

end InputSelection
