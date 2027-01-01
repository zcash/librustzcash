import InputSelection.AttemptSteps
import InputSelection.ListLeastCountErr
import InputSelection.AttemptLowerBound
import InputSelection.ListExcept

/-!
# The search within a family of an attempt with several source value pools

For a choice of earlier counts `n` and the last value pool `x` of an attempt, the wallet looks at
two families of candidates. A member of a family holds the first `n y` notes of the list by value of
each earlier value pool `y`, and the first notes of a list of `x`: the list by age for the family by
age, and the list by value for the family by value (`FamilyOrder`, `SearchLists.familyList` and
`SearchLists.memberNotes` of the module `ListMembers`). The notes of the earlier value pools are the
same in both families. Every member also spends the transparent outputs of the attempt
(`Attempt.outputs`). The candidates of the members are `SearchLists.ageMember` and
`SearchLists.valueMember`.

The search within a family (`SearchContext.familySearch`) has two parts.

* The wallet runs the binary search with errors for the least count
  (`SearchLists.familyLeastCountErr`) for each searched change mode of the attempt
  (`SearchContext.searchedModes`), in the order of the strategy (`SearchContext.familyLeastCounts`).
  A searched change mode is a change mode that the change strategy lists for the attempt. It has no
  change output, or it is a lower-bound mode for the attempt whose change threshold is an amount.
  The first search that returns an error ends the search within the attempt with that error, before
  the wallet evaluates any member of the family.
* Otherwise the wallet evaluates the members with the counts that the searches returned, in
  increasing order and each once (`LeastCount.ascending`, `SearchContext.familyCandidates`), with
  the run over candidates.

The family is a step of the search within the attempt (`SearchContext.familyStep`): the error of
the searches for the least counts, or the list of the members to evaluate. The arguments of every
definition are the note lists, the fixed context, the attempt, the choice and the last value pool;
no argument is the view.

The module holds these theorems: the value of the search within a family in each case
(`SearchContext.familySearch_of_error`, `SearchContext.familySearch_of_ok`); the counts in
increasing order and each once are exactly the counts that the searches returned
(`LeastCount.mem_ascending_iff`, `LeastCount.pairwise_ascending`,
`SearchContext.mem_ascending_familyLeastCounts_iff`); each change mode of
`SearchContext.searchedModes` has a search with a result when no search returns an error
(`SearchContext.exists_mem_of_familyLeastCounts_eq_ok`); a searched change mode with a change output
is a lower-bound mode for the attempt (`SearchContext.lowerBoundModeFor_of_mem_searchedModes`); and
an error is the error of the first search with one, at the first count of its binary search at which
the step returns an error (`SearchContext.exists_of_familyLeastCounts_eq_error`,
`SearchContext.exists_probe_of_familyLeastCounts_eq_error`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The search for the least count of a family -/

namespace SearchLists

/-- The binary search with errors for the least count of a family. The arguments are those of
`SearchLists.memberNotes` without the count, the transparent outputs `outputs` that every candidate
of the attempt spends, the layout context `lctx`, the fee rule `rule`, the context of the rules
`ctx`, and the change mode `m`. The result is
`lists.ageLeastCountErr params U L outputs n x lctx rule ctx m` for the family by age, and
`lists.valueLeastCountErr params U L outputs n x lctx rule ctx m` for the family by value. -/
def familyLeastCountErr (lists : SearchLists) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) (outputs : List SpendableOutput) (n : NoteCounts) (x : Pool)
    (o : FamilyOrder) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    Except SearchError (Option Nat) :=
  match o with
  | .byAge => lists.ageLeastCountErr params U L outputs n x lctx rule ctx m
  | .byValue => lists.valueLeastCountErr params U L outputs n x lctx rule ctx m

/-- The search for the least count of a family is the binary search with errors over the step of
the wallet (`Candidate.searchStep`) for the candidates of the notes of the members and of the
transparent outputs `outputs`, over the counts from 1 to the length of the list of the family. -/
theorem familyLeastCountErr_eq (lists : SearchLists) (params : SearchParams) (U : PoolSet)
    (L : AttemptLocks) {outputs : List SpendableOutput} (n : NoteCounts) (x : Pool)
    (o : FamilyOrder) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    lists.familyLeastCountErr params U L outputs n x o lctx rule ctx m =
      LeastCount.leastErr
        (fun k =>
          (Candidate.ofNotes (lists.memberNotes params U L n x o k) outputs).searchStep lctx rule
          ctx m)
        1 (lists.familyList params L x o).length := by
  cases o <;> rfl

/-- A count that the search for the least count of a family returns is from 1 to the length of the
list of the family. -/
theorem familyLeastCountErr_sound {lists : SearchLists} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {outputs : List SpendableOutput} {n : NoteCounts} {x : Pool}
    {o : FamilyOrder} {lctx : LayoutContext} {rule : FeeRule} {ctx : RuleContext} {m : ChangeMode}
    {k : Nat}
    (h : lists.familyLeastCountErr params U L outputs n x o lctx rule ctx m = .ok (some k)) :
    1 ≤ k ∧ k ≤ (lists.familyList params L x o).length := by
  rw [familyLeastCountErr_eq] at h
  obtain ⟨h1, h2, _⟩ := LeastCount.leastErr_sound h
  exact ⟨h1, h2⟩

end SearchLists

/-! ## The counts in increasing order, each once -/

namespace LeastCount

/-- The counts that searches for least counts over the range from 1 to `hi` return, in increasing
order and each once. The argument `hi` is the greatest count of the range, and `results` holds the
result of each search: a count, or `none` when the search found no count. The result holds each
count `k` from 1 to `hi` such that `some k` is an element of `results`, in increasing order. Every
strictly increasing list with the same members is this list (`LeastCount.pairwise_ascending`,
`LeastCount.mem_ascending_iff`), so a wallet that sorts the counts that the searches found and
removes the repetitions computes the same list. -/
def ascending (hi : Nat) (results : List (Option Nat)) : List Nat :=
  (List.range' 1 hi).filter fun k => results.contains (some k)

/-- A count is in `ascending hi results` exactly when it is from 1 to `hi` and `some` of it is an
element of `results`. -/
theorem mem_ascending_iff (hi : Nat) (results : List (Option Nat)) (k : Nat) :
    k ∈ ascending hi results ↔ 1 ≤ k ∧ k ≤ hi ∧ some k ∈ results := by
  rw [ascending, List.mem_filter, List.mem_range'_1, List.contains_iff_mem]
  constructor
  · intro ⟨⟨h1, h2⟩, hk⟩
    exact ⟨h1, by omega, hk⟩
  · intro ⟨h1, h2, hk⟩
    exact ⟨⟨h1, by omega⟩, hk⟩

/-- The counts of `ascending hi results` are in increasing order: each is less than every count
after it. So no count comes twice. -/
theorem pairwise_ascending (hi : Nat) (results : List (Option Nat)) :
    (ascending hi results).Pairwise (· < ·) :=
  (List.pairwise_lt_range' (s := 1) (n := hi)).sublist List.filter_sublist

end LeastCount

/-! ## The search within a family -/

namespace SearchContext

/-- The candidate of a member of a family. The argument `sc` is the fixed context, `lists` is the
note lists of the search, `a` is the attempt, `n` is the choice of earlier counts, `x` is the last
value pool, `o` is the order of the family, and `k` is the count. The candidate has the notes
`lists.memberNotes sc.params a.sources a.locks n x o k`, and the transparent outputs that every
candidate of the attempt spends. -/
abbrev memberCandidate (sc : SearchContext) (lists : SearchLists) (a : Attempt) (n : NoteCounts)
    (x : Pool) (o : FamilyOrder) (k : Nat) : Candidate :=
  Candidate.ofNotes (lists.memberNotes sc.params a.sources a.locks n x o k) a.outputs

/-- The searched change modes of an attempt: the change modes for which the wallet makes a binary
search for a family that it reaches in the search within the attempt `a` with several source value
pools. The list does not say which families the wallet reaches. In an attempt with one source value
pool or with none, the wallet makes no binary search. The argument `sc` is the fixed context, and
`a` is the attempt. The result holds the change modes `m` of
`sc.listedModes a.kind a.sourceSummary`, in the order of the strategy, for which one of these holds:

* `m` has no change output. The binary search finds the least count whose member covers the payouts
  and the mode fee of `m` (`Candidate.covers`);
* `m` is a lower-bound mode for `a` (`SearchContext.LowerBoundModeFor`), and its change threshold is
  an amount (`(m.changeThreshold? sc.settings).isSome`). The binary search finds the least count
  whose member is sufficient in `m`. No surplus of a candidate whose input totals sum to at most
  `MAX_MONEY` reaches a change threshold above `MAX_MONEY`, so a binary search for a change mode
  with a greater change threshold finds no count. -/
def searchedModes (sc : SearchContext) (a : Attempt) : List ChangeMode :=
  (sc.listedModes a.kind a.sourceSummary).filter fun m =>
    decide (¬ m.HasChangeOutput ∨
      (sc.LowerBoundModeFor a m ∧ (m.changeThreshold? sc.settings).isSome))

/-- A change mode is in `sc.searchedModes a` exactly when the change strategy lists it for `a`, and
it has no change output, or is a lower-bound mode for `a` with a change threshold that is an
amount. -/
theorem mem_searchedModes_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode) :
    m ∈ sc.searchedModes a ↔
      m ∈ sc.listedModes a.kind a.sourceSummary ∧
        (¬ m.HasChangeOutput ∨
          (sc.LowerBoundModeFor a m ∧ (m.changeThreshold? sc.settings).isSome)) := by
  rw [searchedModes, List.mem_filter, decide_eq_true_iff]

/-- A searched change mode with a change output is a lower-bound mode for the attempt. -/
theorem lowerBoundModeFor_of_mem_searchedModes {sc : SearchContext} {a : Attempt} {m : ChangeMode}
    (h : m ∈ sc.searchedModes a) (hchange : m.HasChangeOutput) : sc.LowerBoundModeFor a m :=
  (((mem_searchedModes_iff ..).mp h).2.resolve_left fun hno => hno hchange).1

/-- The searches for the least counts of a family. The argument `sc` is the fixed context, `lists`
is the note lists of the search, `a` is the attempt, `n` is the choice of earlier counts, `x` is
the last value pool, and `o` is the order of the family. For each change mode `m` of
`sc.searchedModes a`, in order, the wallet runs the search `lists.familyLeastCountErr` for `m`,
with the parameters of the call, the source value pools and the lock classes of `a`, the choice
`n`, the last value pool `x`, the order `o`, the layout context and the fee rule of `sc`, and the
rule context of `a`. The result is the first error of these searches, or the list of their
results in the same order (`List.mapM`). -/
def familyLeastCounts (sc : SearchContext) (lists : SearchLists) (a : Attempt) (n : NoteCounts)
    (x : Pool) (o : FamilyOrder) : Except SearchError (List (Option Nat)) :=
  (sc.searchedModes a).mapM fun m =>
    lists.familyLeastCountErr sc.params a.sources a.locks a.outputs n x o sc.layout sc.feeRule
      (sc.attemptContext a) m

/-- The members of a family that the wallet evaluates. The arguments are those of
`SearchContext.familyLeastCounts`, and `results` is the list of the results of the searches for the
least counts. The result holds the notes of the member with each count of
`LeastCount.ascending hi results`, in that order, with `hi` the length of the list of the family
`lists.familyList sc.params a.locks x o`. -/
def familyCandidates (sc : SearchContext) (lists : SearchLists) (a : Attempt) (n : NoteCounts)
    (x : Pool) (o : FamilyOrder) (results : List (Option Nat)) : List (Pool → List Note) :=
  (LeastCount.ascending (lists.familyList sc.params a.locks x o).length results).map
    (lists.memberNotes sc.params a.sources a.locks n x o)

/-- The step of a family. The arguments are those of `SearchContext.familyLeastCounts`. The result
is `.error e` when the searches for the least counts return the error `e`, and
`.ok (sc.familyCandidates lists a n x o results)` when they return `results`. -/
def familyStep (sc : SearchContext) (lists : SearchLists) (a : Attempt) (n : NoteCounts)
    (x : Pool) (o : FamilyOrder) : AttemptStep :=
  (sc.familyLeastCounts lists a n x o).map (sc.familyCandidates lists a n x o)

/-- The search within a family. The arguments are those of `SearchContext.familyLeastCounts`, and
`records` holds the records before the family. The result is the run of the step of the family
(`SearchContext.runStep`). When a search for a least count returns an error, the search ends with
that error and keeps `records`. Otherwise the wallet runs over the members of
`SearchContext.familyCandidates` with `records`. -/
def familySearch (sc : SearchContext) (lists : SearchLists) (a : Attempt) (n : NoteCounts)
    (x : Pool) (o : FamilyOrder) (records : Records SurplusRecord) : AttemptRun :=
  sc.runStep a (sc.familyStep lists a n x o) records

variable {sc : SearchContext} {lists : SearchLists} {a : Attempt} {n : NoteCounts} {x : Pool}
  {o : FamilyOrder}

/-- The step of a family whose searches for the least counts return an error is that error. -/
theorem familyStep_of_error {e : SearchError} (h : sc.familyLeastCounts lists a n x o = .error e) :
    sc.familyStep lists a n x o = .error e := by
  rw [familyStep, h]
  rfl

/-- The step of a family whose searches for the least counts return `results` is the list of the
members with the counts of `results`. -/
theorem familyStep_of_ok {results : List (Option Nat)}
    (h : sc.familyLeastCounts lists a n x o = .ok results) :
    sc.familyStep lists a n x o = .ok (sc.familyCandidates lists a n x o results) := by
  rw [familyStep, h]
  rfl

/-- A family whose searches for the least counts return the error `e`: the search within the family
ends with `e` and keeps the records, and the wallet evaluates no member. -/
theorem familySearch_of_error {e : SearchError}
    (h : sc.familyLeastCounts lists a n x o = .error e) (records : Records SurplusRecord) :
    sc.familySearch lists a n x o records = AttemptRun.ofError e records := by
  rw [familySearch, familyStep_of_error h]
  rfl

/-- A family whose searches for the least counts return `results`: the search within the family is
the run over the members with the counts of `results`, in increasing order and each once. -/
theorem familySearch_of_ok {results : List (Option Nat)}
    (h : sc.familyLeastCounts lists a n x o = .ok results) (records : Records SurplusRecord) :
    sc.familySearch lists a n x o records =
      sc.runCandidates a (sc.familyCandidates lists a n x o results) records := by
  rw [familySearch, familyStep_of_ok h]
  rfl

/-- When no search for the least count of a family returns an error, each change mode `m` of
`sc.searchedModes a` has the result `.ok r` of its search, with `r` an element of `results`. -/
theorem exists_mem_of_familyLeastCounts_eq_ok {results : List (Option Nat)}
    (h : sc.familyLeastCounts lists a n x o = .ok results) {m : ChangeMode}
    (hm : m ∈ sc.searchedModes a) :
    ∃ r ∈ results, lists.familyLeastCountErr sc.params a.sources a.locks a.outputs n x o sc.layout
      sc.feeRule (sc.attemptContext a) m = .ok r :=
  ListExcept.exists_mem_of_mapM_eq_ok h m hm

/-- The counts that the wallet evaluates are exactly the counts that the searches returned. When no
search for the least count of a family returns an error, a count `k` is in
`LeastCount.ascending hi results`, with `hi` the length of the list of the family, exactly when the
search for some change mode of `sc.searchedModes a` returns `.ok (some k)`. -/
theorem mem_ascending_familyLeastCounts_iff {results : List (Option Nat)}
    (h : sc.familyLeastCounts lists a n x o = .ok results) (k : Nat) :
    k ∈ LeastCount.ascending (lists.familyList sc.params a.locks x o).length results ↔
      ∃ m ∈ sc.searchedModes a, lists.familyLeastCountErr sc.params a.sources
        a.locks a.outputs n x o
        sc.layout sc.feeRule (sc.attemptContext a) m = .ok (some k) := by
  rw [LeastCount.mem_ascending_iff]
  constructor
  · intro ⟨_, _, hk⟩
    exact ListExcept.exists_mem_of_mem_of_mapM_eq_ok h (some k) hk
  · intro ⟨m, hm, hk⟩
    obtain ⟨r, hr, hmr⟩ := exists_mem_of_familyLeastCounts_eq_ok h hm
    rw [hk] at hmr
    rw [← Except.ok.inj hmr] at hr
    obtain ⟨h1, h2⟩ := SearchLists.familyLeastCountErr_sound hk
    exact ⟨h1, h2, hr⟩

/-- An error of the searches for the least counts of a family is the error of the first search with
one. If `sc.familyLeastCounts lists a n x o` returns `.error e`, then the searched change modes
`sc.searchedModes a` are `pre ++ m :: post`, the search for each change mode of `pre` returns no
error, and the search for `m` returns `.error e`. The wallet runs no search for a change mode of
`post`. -/
theorem exists_of_familyLeastCounts_eq_error {e : SearchError}
    (h : sc.familyLeastCounts lists a n x o = .error e) :
    ∃ pre m post, sc.searchedModes a = pre ++ m :: post ∧
      (∀ m' ∈ pre, (lists.familyLeastCountErr sc.params a.sources a.locks a.outputs n x o sc.layout
        sc.feeRule (sc.attemptContext a) m').isOk = true) ∧
      lists.familyLeastCountErr sc.params a.sources a.locks a.outputs n x o sc.layout sc.feeRule
        (sc.attemptContext a) m = .error e :=
  ListExcept.exists_of_mapM_eq_error h

/-- The count at which the searches for the least counts of a family return an error. If
`sc.familyLeastCounts lists a n x o` returns `.error e`, then the searched change modes
`sc.searchedModes a` are `pre ++ m :: post`, the search for each change mode of `pre` returns no
error, and the search for `m` returns `.error e`. In that search, the counts at which the binary
search without errors evaluates its predicate are `kpre ++ k :: kpost`, the step returns no error at
the counts of `kpre`, and the step returns `.error e` at `k`. The step at a count `j` is the step of
the wallet (`Candidate.searchStep`) for the candidate of the member with the count `j`
(`SearchContext.memberCandidate`), in the change mode `m`. -/
theorem exists_probe_of_familyLeastCounts_eq_error {e : SearchError}
    (h : sc.familyLeastCounts lists a n x o = .error e) :
    ∃ pre m post, sc.searchedModes a = pre ++ m :: post ∧
      (∀ m' ∈ pre, (lists.familyLeastCountErr sc.params a.sources a.locks a.outputs n x o sc.layout
        sc.feeRule (sc.attemptContext a) m').isOk = true) ∧
      lists.familyLeastCountErr sc.params a.sources a.locks a.outputs n x o sc.layout sc.feeRule
        (sc.attemptContext a) m = .error e ∧
      ∃ kpre k kpost,
        LeastCount.probes (fun j => LeastCount.okTrue
          ((sc.memberCandidate lists a n x o j).searchStep sc.layout sc.feeRule
            (sc.attemptContext a) m)) 1 (lists.familyList sc.params a.locks x o).length =
          kpre ++ k :: kpost ∧
        (∀ j ∈ kpre, ((sc.memberCandidate lists a n x o j).searchStep sc.layout sc.feeRule
          (sc.attemptContext a) m).isOk = true) ∧
        (sc.memberCandidate lists a n x o k).searchStep sc.layout sc.feeRule
          (sc.attemptContext a) m = .error e := by
  obtain ⟨pre, m, post, hsplit, hpre, hm⟩ := exists_of_familyLeastCounts_eq_error h
  refine ⟨pre, m, post, hsplit, hpre, hm, ?_⟩
  rw [SearchLists.familyLeastCountErr_eq] at hm
  obtain ⟨kpre, k, kpost, hprobes, hkpre, hk, _⟩ := LeastCount.leastErr_eq_error hm
  exact ⟨kpre, k, kpost, hprobes, hkpre, hk⟩

end SearchContext

end InputSelection
