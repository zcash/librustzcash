import InputSelection.AttemptsSearch
import InputSelection.RoundOrder

/-!
# The search of a request and the attempts of its report

This module defines the search of a request (`SearchContext.search`): the search over the list of
its attempts (`SearchContext.attempts`), which are those of its rounds, in order. The wallet stops
at the first attempt whose search returns a result or ends with an error. For each kind of record,
the wallet keeps the first record of the whole search, with its attempt. That attempt can have any
set of transparent outputs of any group of lock classes.

The module also defines the last round of each group (`SearchContext.lastRounds`) and the attempts
of the report (`SearchContext.reportAttempts`), which are the attempts of these rounds. When a
search has no result and no record, the wallet makes the all-notes calls for these attempts.

The module holds these theorems:

* the last round of each group is a round of the request
  (`SearchContext.mem_rounds_of_mem_lastRounds`), and for a request without a source class these are
  all its rounds (`SearchContext.lastRounds_of_no_sources`);
* the attempts of the report are attempts of the list
  (`SearchContext.mem_attempts_of_mem_reportAttempts`), all of them for a request without a source
  class (`SearchContext.reportAttempts_of_no_sources`);
* the three outcomes of the search of a request (`SearchContext.search_result`,
  `SearchContext.search_error`, `SearchContext.search_noResult`).

No definition or theorem of this module names a particular value pool. -/

namespace InputSelection

namespace SearchContext

/-! ## The search of a request and the attempts of its report -/

/-- The search of a request. The argument `sc` is the fixed context, and `lists` is the lists of the
search. For every request, the result is the search over the list of its attempts,
`sc.attempts lists`, in their order (`SearchContext.searchFrom`). For each kind, its record is the
first one in the order of the search over all rounds of all groups, with its attempt. -/
def search (sc : SearchContext) (lists : SearchLists) : SearchRun :=
  sc.searchFrom lists (sc.attempts lists)

/-- The attempts that the wallet searches for a request:
`sc.searchedFrom lists (sc.attempts lists)`. The arguments are those of `SearchContext.search`. -/
def searched (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.searchedFrom lists (sc.attempts lists)

/-- The last round of each group of a request, in the order of the groups. The argument `sc` is the
fixed context, and `lists` is the lists of the search. For the lock classes `L` of each group of the
policy, the result holds the round with `L`, with the last set of transparent outputs of the group
(`SearchContext.lastSet`), and with notes. -/
def lastRounds (sc : SearchContext) (lists : SearchLists) : List Round :=
  sc.policy.attemptLocks.map fun L =>
    { locks := L, outputs := sc.lastSet lists L, withNotes := true }

/-- The attempts of the report of a search without a result. The argument `sc` is the fixed context,
and `lists` is the lists of the search. The result is the attempts of the last round of each group
(`SearchContext.lastRounds`), in the order of the search. When the last round of a group has no
attempt, the result has no attempt of an earlier round of the group in its place. The attempts of a
round also depend on the value pools with eligible notes and on the change modes that the change
strategy lists. -/
def reportAttempts (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.attemptsFrom (sc.eligiblePools lists) (sc.lastRounds lists)

variable {sc : SearchContext} {lists : SearchLists}

/-! ### The last rounds and the attempts of the report -/

/-- The last round of a group is a round of the request. -/
theorem mem_rounds_of_mem_lastRounds {r : Round} (h : r ∈ sc.lastRounds lists) :
    r ∈ sc.rounds lists := by
  obtain ⟨L, hL, rfl⟩ := List.mem_map.mp h
  refine List.mem_flatMap.mpr
    ⟨L, hL, (sc.mem_groupRounds_iff lists L _).mpr ⟨rfl, .inr ⟨rfl, ?_⟩⟩⟩
  dsimp only [lastSet]
  cases hlast : (sc.laterSets lists L).getLast? with
  | none => exact .inl rfl
  | some X => exact .inr (List.mem_of_getLast? hlast)

/-- The last rounds of a request without a source class are all its rounds: each group has one
round. -/
theorem lastRounds_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists) :
    sc.lastRounds lists = sc.rounds lists := by
  rw [rounds_of_no_sources h, lastRounds]
  refine List.map_congr_left fun L _ => ?_
  rw [lastSet, laterSets_of_no_sources h, lastFirstSet_of_no_sources h]
  rfl

/-- Every attempt of the report is an attempt of the list. -/
theorem mem_attempts_of_mem_reportAttempts {a : Attempt} (h : a ∈ sc.reportAttempts lists) :
    a ∈ sc.attempts lists := by
  obtain ⟨r, hr, ha⟩ := List.mem_flatMap.mp h
  exact List.mem_flatMap.mpr ⟨r, mem_rounds_of_mem_lastRounds hr, ha⟩

/-- The attempts of the report of a request without a source class are all its attempts: each group
has one round. -/
theorem reportAttempts_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists) :
    sc.reportAttempts lists = sc.attempts lists := by
  rw [reportAttempts, lastRounds_of_no_sources h, attempts]

/-! ### The outcomes -/

/-- A result of the search over the attempts of a request. If the search returns
`.result a notes m b`, then the list of the attempts is `pre ++ a :: post`, the search within every
attempt of `pre` returns no result, and the search within `a` returns `.result notes m b`. The
wallet searches the attempts of `pre` and `a`, and no attempt after `a`. -/
theorem search_result {a : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : (sc.search lists).outcome = .result a notes m b) :
    ∃ pre post, sc.attempts lists = pre ++ a :: post ∧
      (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
      sc.attemptOutcome lists a = .result notes m b ∧ sc.searched lists = pre ++ [a] :=
  searchFrom_result h

/-- An error of the search over the attempts of a request. If the search ends with `.error e`, then
the list of the attempts is `pre ++ a :: post`, the search within every attempt of `pre` returns no
result, and the search within `a` ends with `e`. The wallet searches the attempts of `pre` and `a`,
and no attempt after `a`. -/
theorem search_error {e : SearchError} (h : (sc.search lists).outcome = .error e) :
    ∃ pre a post, sc.attempts lists = pre ++ a :: post ∧
      (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
      sc.attemptOutcome lists a = .error e ∧ sc.searched lists = pre ++ [a] :=
  searchFrom_error h

/-- No result of the search over the attempts of a request. If the search returns `.noResult`, then
the search within every attempt of the list returns no result, and the wallet searches every attempt
of the list. -/
theorem search_noResult (h : (sc.search lists).outcome = .noResult) :
    (∀ a ∈ sc.attempts lists, sc.attemptOutcome lists a = .noResult) ∧
      sc.searched lists = sc.attempts lists :=
  searchFrom_noResult h

end SearchContext

end InputSelection
