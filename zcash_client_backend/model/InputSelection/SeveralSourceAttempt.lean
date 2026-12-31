import InputSelection.EarlierChoices
import InputSelection.FamilySearch

/-!
# The search within an attempt with several source value pools, and within any attempt

This module defines the search within an attempt with several source value pools
(`SearchContext.severalSourceSearch`) and the search within any attempt
(`SearchContext.attemptSearch`).

For each choice of earlier counts that the wallet does not leave out (`SearchContext.keptChoices`),
in the order of the choices, the wallet runs the search within each family of the choice
(`SearchContext.choiceSearch`). The families are the family by age and then the family by value
under the note selection `accumulate`, and the family by value alone under `preferFewest`
(`SearchContext.familyOrders`). After the choices, if every source value pool of the attempt has at
most as many eligible notes as its cap (`SearchContext.AllNotesFit`), the wallet evaluates the
candidate of every note of the lists by value of the source value pools
(`SearchLists.allByValueNotes`, `SearchContext.allNotesSearch`). Every candidate also spends the
transparent outputs of the attempt (`Attempt.outputs`). The wallet runs these searches in order
(`AttemptRun.seq`), and stops at the first result or error. The steps of the search
(`SearchContext.severalSourceSteps`) are the steps of the families of the pairs of a kept choice and
a family order (`SearchContext.familyPairs`) and the step of the all-notes candidate. The candidates
of the steps up to the first error are `SearchContext.severalSourceCandidates`. The wallet does not
compute these lists: it computes each step only when the steps before it have no result. The lists
are the form in which the theorems describe the search.

The search within an attempt dispatches on the last value pool and the earlier value pools of the
attempt: with the last value pool `x` alone, it is the search within an attempt with one source
value pool (`SearchContext.oneSourceSearch`); with earlier value pools, it is the search of this
module for `x`; without a source value pool, it is the evaluation of the candidate with the
transparent outputs that every candidate of the attempt spends and without a note, and it has no
result when the attempt has no such output (`Attempt.candidatesWithoutNotes`). Its steps
(`SearchContext.attemptSteps`) are the one step of that candidate, the one step of the candidates of
the search with one source value pool, or the steps of the search of this module, and its candidates
are `SearchContext.attemptCandidates`.

The module holds these theorems: the search within an attempt with several source value pools is
the sequence of the runs of its steps, and so the run over its candidates followed by the first
error of the steps (`SearchContext.severalSourceSearch_eq_seq`,
`SearchContext.severalSourceSearch_eq`); the families of a choice under each note selection
(`SearchContext.familyOrders_of_accumulate`, `SearchContext.familyOrders_of_preferFewest`); the
step of the all-notes candidate in each case (`SearchContext.allNotesStep_of_fit`,
`SearchContext.allNotesStep_of_not_fit`); the steps by the pairs of a choice and a family order
(`SearchContext.severalSourceSteps_eq_familyPairs`); and the search within an attempt in each case
of the source value pools (`SearchContext.attemptSearch_cases`), as the sequence of the runs of its
steps and as the run over its candidates followed by the first error of its steps
(`SearchContext.attemptSearch_eq_seq`, `SearchContext.attemptSearch_eq`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchLists

/-- The notes of every note of the lists by value of the source value pools. The argument
`lists` is the note lists of the search, `params` is its parameters, `U` is the source value pools
of the attempt, and `L` is its lock classes. The result is
`lists.earlierNotes params U L (fun y => (lists.eligibleByValue params L y).length)`: every note of
`lists.eligibleByValue params L y` in each value pool `y` of `U`, and no note elsewhere. -/
def allByValueNotes (lists : SearchLists) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) : Pool → List Note :=
  lists.earlierNotes params U L fun y => (lists.eligibleByValue params L y).length

/-- In a value pool `y` of `U`, `lists.allByValueNotes params U L` holds every note of the list
by value of `y`. -/
theorem allByValueNotes_of_source {U : PoolSet} {y : Pool} (hy : U y = true) (lists : SearchLists)
    (params : SearchParams) (L : AttemptLocks) :
    lists.allByValueNotes params U L y = lists.eligibleByValue params L y := by
  rw [allByValueNotes, earlierNotes_of_source hy, List.take_length]

end SearchLists

namespace SearchContext

/-! ## The families of a choice -/

/-- The orders of the families that the wallet takes for a choice of earlier counts. The argument
`sc` is the fixed context. Under the note selection `accumulate`, the result is the family by age
and then the family by value. Under `preferFewest`, the result is the family by value alone. -/
def familyOrders (sc : SearchContext) : List FamilyOrder :=
  match sc.noteSelection with
  | .accumulate => [.byAge, .byValue]
  | .preferFewest => [.byValue]

/-- Under `accumulate`, the families are the family by age and then the family by value. -/
theorem familyOrders_of_accumulate {sc : SearchContext} (h : sc.noteSelection = .accumulate) :
    sc.familyOrders = [.byAge, .byValue] := by
  rw [familyOrders, h]

/-- Under `preferFewest`, the family by value is the only family. -/
theorem familyOrders_of_preferFewest {sc : SearchContext}
    (h : sc.noteSelection = .preferFewest) : sc.familyOrders = [.byValue] := by
  rw [familyOrders, h]

/-- The family by value is a family of every choice, under both note selections. -/
theorem byValue_mem_familyOrders (sc : SearchContext) : .byValue ∈ sc.familyOrders := by
  cases h : sc.noteSelection with
  | accumulate =>
    rw [familyOrders_of_accumulate h]
    exact List.mem_cons_of_mem _ List.mem_cons_self
  | preferFewest =>
    rw [familyOrders_of_preferFewest h]
    exact List.mem_cons_self

/-- The steps of a choice of earlier counts. The argument `sc` is the fixed context, `lists` is the
note lists of the search, `a` is the attempt, `n` is the choice, and `x` is the last value pool. The
result holds the step of each family of `sc.familyOrders`, in that order. -/
def choiceSteps (sc : SearchContext) (lists : SearchLists) (a : Attempt) (n : NoteCounts)
    (x : Pool) : List AttemptStep :=
  sc.familyOrders.map (sc.familyStep lists a n x)

/-- The search within a choice of earlier counts. The arguments are those of
`SearchContext.choiceSteps`, and `records` holds the records before the choice. The result is the
sequence (`AttemptRun.seq`) of the searches within the families of `sc.familyOrders`, in that order,
from `records`. -/
def choiceSearch (sc : SearchContext) (lists : SearchLists) (a : Attempt) (n : NoteCounts)
    (x : Pool) (records : Records SurplusRecord) : AttemptRun :=
  AttemptRun.seq (sc.familyOrders.map (sc.familySearch lists a n x)) records

/-! ## The all-notes candidate -/

/-- Every source value pool of an attempt has at most as many eligible notes as its cap, by the
counts from the lists. The argument `sc` is the fixed context, `lists` is the note lists of the
search, and `a` is the attempt. The proposition is that `lists.eligibleCount a.locks y ≤ sc.cap y`
for every source value pool `y` of `a`. -/
def AllNotesFit (sc : SearchContext) (lists : SearchLists) (a : Attempt) : Prop :=
  ∀ y, a.sources y = true → lists.eligibleCount a.locks y ≤ sc.cap y

/-- `AllNotesFit` is decidable. -/
instance (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    Decidable (sc.AllNotesFit lists a) :=
  inferInstanceAs (Decidable (∀ y, a.sources y = true → lists.eligibleCount a.locks y ≤ sc.cap y))

/-- The step of the all-notes candidate. The argument `sc` is the fixed context, `lists` is the note
lists of the search, and `a` is the attempt. When `sc.AllNotesFit lists a` holds, the result is the
list of the one candidate `lists.allByValueNotes sc.params a.sources a.locks`. Otherwise the result
is the empty list. -/
def allNotesStep (sc : SearchContext) (lists : SearchLists) (a : Attempt) : AttemptStep :=
  .ok (if sc.AllNotesFit lists a then [lists.allByValueNotes sc.params a.sources a.locks] else [])

/-- The search of the all-notes candidate. The arguments are those of `SearchContext.allNotesStep`,
and `records` holds the records before the search. The result is the run of
`sc.allNotesStep lists a` with `records`. -/
def allNotesSearch (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (records : Records SurplusRecord) : AttemptRun :=
  sc.runStep a (sc.allNotesStep lists a) records

variable {sc : SearchContext} {lists : SearchLists} {a : Attempt} {x : Pool}

/-- When every source value pool has at most as many eligible notes as its cap, the step of the
all-notes candidate is the list of that one candidate. -/
theorem allNotesStep_of_fit (h : sc.AllNotesFit lists a) :
    sc.allNotesStep lists a = .ok [lists.allByValueNotes sc.params a.sources a.locks] := by
  rw [allNotesStep, ite_eq_left h]

/-- Otherwise the step of the all-notes candidate is the empty list. -/
theorem allNotesStep_of_not_fit (h : ¬ sc.AllNotesFit lists a) :
    sc.allNotesStep lists a = .ok [] := by
  rw [allNotesStep, ite_eq_right h]

/-! ## The search within an attempt with several source value pools -/

/-- The steps of the search within an attempt with several source value pools. The argument `sc` is
the fixed context, `lists` is the note lists of the search, `a` is the attempt, and `x` is its last
value pool. The result holds the steps of each kept choice (`SearchContext.choiceSteps`), in the
order of `sc.keptChoices lists a x`, and then the step of the all-notes candidate.

The wallet does not compute this list. It computes each step only when the steps before it have no
result (`SearchContext.severalSourceSearch`). The list is the form in which the theorems describe
the search. Its steps are values, so the list does not distinguish equal steps at two positions:
the provenance of a step is the list of the pairs of a choice and a family
(`SearchContext.familyPairs`). -/
def severalSourceSteps (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) :
    List AttemptStep :=
  (sc.keptChoices lists a x).flatMap (fun n => sc.choiceSteps lists a n x) ++
    [sc.allNotesStep lists a]

/-- The candidates of the search within an attempt with several source value pools: the candidates
of its steps up to the first error (`AttemptStep.candidatesOf`). The arguments are those of
`SearchContext.severalSourceSteps`. The wallet evaluates these candidates in order until one passes
or an evaluation ends with an error; the list is the form in which the theorems describe the
search, as for `SearchContext.severalSourceSteps`. -/
def severalSourceCandidates (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) :
    List (Pool → List Note) :=
  AttemptStep.candidatesOf (sc.severalSourceSteps lists a x)

/-- The search within an attempt with several source value pools. The argument `sc` is the fixed
context, `lists` is the note lists of the search, `a` is the attempt, `x` is its last value pool,
and `records` holds the records before the search. The result is the sequence (`AttemptRun.seq`) of
the searches within the kept choices (`SearchContext.choiceSearch`), in the order of
`sc.keptChoices lists a x`, followed by the search of the all-notes candidate
(`SearchContext.allNotesSearch`). -/
def severalSourceSearch (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool)
    (records : Records SurplusRecord) : AttemptRun :=
  AttemptRun.seq ((sc.keptChoices lists a x).map (fun n => sc.choiceSearch lists a n x) ++
    [sc.allNotesSearch lists a]) records

/-- The search within an attempt with several source value pools is the sequence of the runs of its
steps. -/
theorem severalSourceSearch_eq_seq (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (x : Pool) (records : Records SurplusRecord) :
    sc.severalSourceSearch lists a x records =
      AttemptRun.seq ((sc.severalSourceSteps lists a x).map (sc.runStep a)) records := by
  have hchoice : (fun n => sc.choiceSearch lists a n x) =
      fun n => AttemptRun.seq ((sc.choiceSteps lists a n x).map (sc.runStep a)) := by
    funext n records
    rw [choiceSearch, choiceSteps, List.map_map]
    rfl
  rw [severalSourceSearch, severalSourceSteps, hchoice, List.map_append, List.map_flatMap,
    AttemptRun.seq_append, AttemptRun.seq_append, AttemptRun.seq_map_seq]
  rfl

/-- The search within an attempt with several source value pools is the run over its candidates,
followed by the first error of its steps when that run has no result. -/
theorem severalSourceSearch_eq (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool)
    (records : Records SurplusRecord) :
    sc.severalSourceSearch lists a x records =
      (sc.runCandidates a (sc.severalSourceCandidates lists a x) records).andThen
        (AttemptRun.ofError? (AttemptStep.firstError? (sc.severalSourceSteps lists a x))) := by
  rw [severalSourceSearch_eq_seq, seq_map_runStep]
  rfl

/-- The step of each family of a kept choice is a step of the search. -/
theorem familyStep_mem_severalSourceSteps {n : NoteCounts} {o : FamilyOrder}
    (hn : n ∈ sc.keptChoices lists a x) (ho : o ∈ sc.familyOrders) :
    sc.familyStep lists a n x o ∈ sc.severalSourceSteps lists a x :=
  List.mem_append_left _ (List.mem_flatMap.mpr ⟨n, hn, List.mem_map.mpr ⟨o, ho, rfl⟩⟩)

/-- The step of the all-notes candidate is a step of the search. -/
theorem allNotesStep_mem_severalSourceSteps (sc : SearchContext) (lists : SearchLists)
    (a : Attempt) (x : Pool) : sc.allNotesStep lists a ∈ sc.severalSourceSteps lists a x :=
  List.mem_append_right _ List.mem_cons_self

/-- The pairs of a kept choice and the order of a family, in the order of the search. The argument
`sc` is the fixed context, `lists` is the note lists of the search, `a` is the attempt, and `x` is
its last value pool. For each choice `n` of `sc.keptChoices lists a x`, in order, the result holds
the pair of `n` and each order of `sc.familyOrders`, in order. -/
def familyPairs (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) :
    List (NoteCounts × FamilyOrder) :=
  (sc.keptChoices lists a x).flatMap fun n => sc.familyOrders.map fun o => (n, o)

/-- The note counts of a pair of `sc.familyPairs lists a x` are a choice of earlier counts. -/
theorem mem_earlierChoices_of_mem_familyPairs {sc : SearchContext} {lists : SearchLists}
    {a : Attempt} {x : Pool} {n : NoteCounts} {o : FamilyOrder}
    (h : (n, o) ∈ sc.familyPairs lists a x) : n ∈ sc.earlierChoices lists a := by
  obtain ⟨n', hn, hpair⟩ := List.mem_flatMap.mp h
  obtain ⟨_, _, heq⟩ := List.mem_map.mp hpair
  rw [← (Prod.mk.inj heq).1]
  exact ((mem_keptChoices_iff ..).mp hn).1

/-- The steps of the search within an attempt with several source value pools are the steps of the
families of the pairs of `sc.familyPairs lists a x`, in order, followed by the step of the all-notes
candidate. -/
theorem severalSourceSteps_eq_familyPairs (sc : SearchContext) (lists : SearchLists)
    (a : Attempt) (x : Pool) :
    sc.severalSourceSteps lists a x =
      (sc.familyPairs lists a x).map (fun p => sc.familyStep lists a p.1 x p.2) ++
        [sc.allNotesStep lists a] := by
  rw [severalSourceSteps, familyPairs, List.map_flatMap]
  have hchoice : (fun n => sc.choiceSteps lists a n x) =
      fun n => (sc.familyOrders.map fun o => (n, o)).map
        (fun p => sc.familyStep lists a p.1 x p.2) := by
    funext n
    rw [choiceSteps, List.map_map]
    rfl
  rw [hchoice]

/-! ## The search within an attempt -/

/-- The search within an attempt. The argument `sc` is the fixed context, `lists` is the note lists
of the search, `a` is the attempt, and `records` holds the records before the search. The result
depends on the last value pool of `a` (`Attempt.lastPool?`) and its earlier value pools
(`Attempt.earlierPools`). Without a last value pool, the attempt has no source value pool, and the
result is the run over `a.candidatesWithoutNotes`: the evaluation of the outputs `a.outputs` alone,
or no result when `a` has no such output. With the last value pool `x` and no earlier value pool,
the result is `sc.oneSourceSearch lists a x records`. With the last value pool `x` and an earlier
value pool, the result is `sc.severalSourceSearch lists a x records`. -/
def attemptSearch (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (records : Records SurplusRecord) : AttemptRun :=
  match a.lastPool?, a.earlierPools with
  | none, _ => sc.runCandidates a a.candidatesWithoutNotes records
  | some x, [] => sc.oneSourceSearch lists a x records
  | some x, _ :: _ => sc.severalSourceSearch lists a x records

/-- The steps of the search within an attempt. The arguments are those of
`SearchContext.attemptSearch` without the records. Without a last value pool, the result has one
step for each candidate of `a.candidatesWithoutNotes`: one step, or none when `a.outputs = []`. With
the last value pool `x` and no earlier value pool, the result is the one step that holds the
candidates `sc.oneSourceCandidates lists a x`. With the last value pool `x` and an earlier value
pool, the result is `sc.severalSourceSteps lists a x`.

The wallet does not compute this list. It computes each step only when the steps before it have no
result (`SearchContext.attemptSearch`). The list is the form in which the theorems describe the
search. Its steps are values, so the list does not distinguish equal steps at two positions. -/
def attemptSteps (sc : SearchContext) (lists : SearchLists) (a : Attempt) : List AttemptStep :=
  match a.lastPool?, a.earlierPools with
  | none, _ => a.candidatesWithoutNotes.map fun notes => .ok [notes]
  | some x, [] => [.ok (sc.oneSourceCandidates lists a x)]
  | some x, _ :: _ => sc.severalSourceSteps lists a x

/-- The candidates of the search within an attempt: the candidates of its steps up to the first
error, `AttemptStep.candidatesOf (sc.attemptSteps lists a)`. The arguments are those of
`SearchContext.attemptSteps`. -/
def attemptCandidates (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    List (Pool → List Note) :=
  AttemptStep.candidatesOf (sc.attemptSteps lists a)

/-- The three cases of the search within an attempt.

* The attempt has no source value pool, the search is the run over `a.candidatesWithoutNotes`, and
  it has one step for each of these candidates.
* The attempt has the only source value pool `x`; the search is the search within an attempt with
  one source value pool `x`, and its one step holds the candidates of that search.
* The attempt has the last value pool `x` and an earlier value pool; the search and its steps are
  those of the search within an attempt with several source value pools. -/
theorem attemptSearch_cases (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (records : Records SurplusRecord) :
    (a.sources.members = [] ∧
        sc.attemptSearch lists a records =
          sc.runCandidates a a.candidatesWithoutNotes records ∧
        sc.attemptSteps lists a = a.candidatesWithoutNotes.map fun notes => .ok [notes]) ∨
      (∃ x, a.sources = PoolSet.single x ∧
        sc.attemptSearch lists a records = sc.oneSourceSearch lists a x records ∧
        sc.attemptSteps lists a = [.ok (sc.oneSourceCandidates lists a x)]) ∨
      ∃ x, a.lastPool? = some x ∧ a.earlierPools ≠ [] ∧
        sc.attemptSearch lists a records = sc.severalSourceSearch lists a x records ∧
        sc.attemptSteps lists a = sc.severalSourceSteps lists a x := by
  unfold attemptSearch attemptSteps
  cases hl : a.lastPool? with
  | none =>
    exact Or.inl ⟨List.getLast?_eq_none_iff.mp hl, rfl, rfl⟩
  | some x =>
    have hm := Attempt.members_eq_earlierPools_append hl
    cases he : a.earlierPools with
    | nil =>
      rw [he, List.nil_append] at hm
      exact Or.inr (Or.inl ⟨x, PoolSet.eq_single_of_members_eq hm, rfl, rfl⟩)
    | cons y rest => exact Or.inr (Or.inr ⟨x, rfl, List.cons_ne_nil y rest, rfl, rfl⟩)

/-- The search within an attempt is the sequence of the runs of its steps. -/
theorem attemptSearch_eq_seq (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (records : Records SurplusRecord) :
    sc.attemptSearch lists a records =
      AttemptRun.seq ((sc.attemptSteps lists a).map (sc.runStep a)) records := by
  rcases sc.attemptSearch_cases lists a records with ⟨_, hs, hsteps⟩ | ⟨x, _, hs, hsteps⟩ |
    ⟨x, _, _, hs, hsteps⟩
  · rw [hs, hsteps]
    unfold Attempt.candidatesWithoutNotes
    split
    · rfl
    · rw [List.map_cons, List.map_nil, List.map_cons, List.map_nil, AttemptRun.seq_cons]
      exact (AttemptRun.andThen_start _).symm
  · rw [hs, hsteps, List.map_cons, List.map_nil, AttemptRun.seq_cons]
    exact (AttemptRun.andThen_start _).symm
  · rw [hs, hsteps]
    exact severalSourceSearch_eq_seq sc lists a x records

/-- The search within an attempt is the run over its candidates, followed by the first error of its
steps when that run has no result. -/
theorem attemptSearch_eq (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (records : Records SurplusRecord) :
    sc.attemptSearch lists a records =
      (sc.runCandidates a (sc.attemptCandidates lists a) records).andThen
        (AttemptRun.ofError? (AttemptStep.firstError? (sc.attemptSteps lists a))) := by
  rw [attemptSearch_eq_seq, seq_map_runStep]
  rfl

end SearchContext

end InputSelection
