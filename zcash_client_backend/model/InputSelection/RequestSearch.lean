import InputSelection.AttemptsSearch
import InputSelection.RoundOrder

/-!
# The search of a request and the attempts of its report

This module defines the search of a request (`SearchContext.search`): the search over the list of
its attempts (`SearchContext.attempts`). For each group of lock classes, in order, these are the
attempts of the rounds of the group and then its further attempts. The wallet stops at the first
attempt whose search returns a result or ends with an error. For each kind of record, the wallet
keeps the first record of the whole search, with its attempt. That attempt can be of any group. An
ordinary attempt can have any set of transparent outputs of its group, and a further attempt has no
transparent output.

The module also defines the last round of each group (`SearchContext.lastRound`) and the attempts of
the report (`SearchContext.reportAttempts`), which are, for each group, the attempts of this round
and the further attempts. When a search has no result and no record, the wallet makes the all-notes
calls for these attempts.

The module holds these theorems:

* the last round of a group is a round of the group (`SearchContext.lastRound_mem_groupRounds`), and
  for a request without a source class it is its only round
  (`SearchContext.groupRounds_eq_singleton_lastRound`);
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
first one in the order of the search over the attempts of all groups, with its attempt. -/
def search (sc : SearchContext) (lists : SearchLists) : SearchRun :=
  sc.searchFrom lists (sc.attempts lists)

/-- The attempts that the wallet searches for a request:
`sc.searchedFrom lists (sc.attempts lists)`. The arguments are those of `SearchContext.search`. -/
def searched (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.searchedFrom lists (sc.attempts lists)

/-- The last round of a group of a request. The argument `sc` is the fixed context, `lists` is the
lists of the search, and `L` is the lock classes of the group. The result is the round with `L`,
with the last set of transparent outputs of the group (`SearchContext.lastSet`), and with notes. -/
def lastRound (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) : Round :=
  { locks := L, outputs := sc.lastSet lists L, withNotes := true }

/-- The attempts of the report of a search without a result. The argument `sc` is the fixed context,
and `lists` is the lists of the search. For each group, in the order of the groups, the result has
the attempts of the last round of the group (`SearchContext.lastRound`), and then the further
attempts of the group (`SearchContext.furtherAttempts`). When the last round of a group has no
attempt, the result has no attempt of an earlier round of the group in its place. The attempts of a
round also depend on the value pools with eligible notes and on the change modes that the change
strategy lists. -/
def reportAttempts (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.policy.attemptLocks.flatMap fun L =>
    sc.roundAttempts (sc.eligiblePools lists L) (sc.lastRound lists L) ++ sc.furtherAttempts lists L

variable {sc : SearchContext} {lists : SearchLists}

/-! ### The last rounds and the attempts of the report -/

/-- The last round of a group is a round of the group. -/
theorem lastRound_mem_groupRounds (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    sc.lastRound lists L ∈ sc.groupRounds lists L := by
  refine (sc.mem_groupRounds_iff lists L _).mpr ⟨rfl, .inr ⟨rfl, ?_⟩⟩
  dsimp only [lastRound, lastSet]
  cases hlast : (sc.laterSets lists L).getLast? with
  | none => exact .inl rfl
  | some X => exact .inr (List.mem_of_getLast? hlast)

/-- The last round of a group of a request without a source class is the only round of the group. -/
theorem groupRounds_eq_singleton_lastRound (h : ∀ t, sc.isSourceClass t = false)
    (lists : SearchLists) (L : AttemptLocks) :
    sc.groupRounds lists L = [sc.lastRound lists L] := by
  rw [groupRounds_of_no_sources h, lastRound, lastSet, laterSets_of_no_sources h,
    lastFirstSet_of_no_sources h]
  rfl

/-- Every attempt of the report is an attempt of the list. -/
theorem mem_attempts_of_mem_reportAttempts {a : Attempt} (h : a ∈ sc.reportAttempts lists) :
    a ∈ sc.attempts lists := by
  obtain ⟨L, hL, ha⟩ := List.mem_flatMap.mp h
  exact (sc.mem_attempts_iff_group lists a).mpr ⟨L, hL, (List.mem_append.mp ha).imp_left fun ha =>
    List.mem_flatMap.mpr ⟨_, sc.lastRound_mem_groupRounds lists L, ha⟩⟩

/-- The attempts of the report of a request without a source class are all its attempts: each group
has one round. -/
theorem reportAttempts_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists) :
    sc.reportAttempts lists = sc.attempts lists := by
  refine congrArg (List.flatMap · _) (funext fun L => congrArg (· ++ _) ?_)
  rw [ordinaryAttempts, groupRounds_eq_singleton_lastRound h, attemptsFrom, List.flatMap_singleton]
  rfl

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
