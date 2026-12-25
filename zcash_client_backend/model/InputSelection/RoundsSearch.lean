import InputSelection.AttemptsSearch

/-!
# The search over the attempts of a request

This module defines the search over the attempts of a request (`SearchContext.search`): the search
over the list `SearchContext.attempts`, in its order. It also defines the attempts that the wallet
searches for a request (`SearchContext.searched`).

The module holds these theorems:

* the search over the attempts of a request and the attempts that the wallet searches, as those of
  the search over the list of the attempts (`SearchContext.search_eq`, `SearchContext.searched_eq`);
* the three outcomes of the search over the attempts of a request (`SearchContext.search_result`,
  `SearchContext.search_error`, `SearchContext.search_noResult`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## The search and its value -/

/-- The search over the attempts of a request. The argument `sc` is the fixed context, and `lists`
is the note lists of the search. The result is the search over the attempts `sc.attempts lists`, in
their order (`SearchContext.searchFrom`). -/
def search (sc : SearchContext) (lists : SearchLists) : SearchRun :=
  sc.searchFrom lists (sc.attempts lists)

/-- The attempts that the wallet searches in the search over the attempts of a request:
`sc.searchedFrom lists (sc.attempts lists)`. The arguments are those of `SearchContext.search`. -/
def searched (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.searchedFrom lists (sc.attempts lists)

/-- The search over the attempts of a request is the search over the list of its attempts. -/
theorem search_eq (sc : SearchContext) (lists : SearchLists) :
    sc.search lists = sc.searchFrom lists (sc.attempts lists) :=
  rfl

/-- The attempts that the wallet searches for a request are those of the search over the list of
its attempts. -/
theorem searched_eq (sc : SearchContext) (lists : SearchLists) :
    sc.searched lists = sc.searchedFrom lists (sc.attempts lists) :=
  rfl

variable {sc : SearchContext} {lists : SearchLists}

/-! ## The three outcomes -/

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
