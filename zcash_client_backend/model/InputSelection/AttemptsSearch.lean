import InputSelection.SeveralSourceSound

/-!
# The search over the attempts

This module defines the search over the attempts of a request (`SearchContext.searchFrom`,
`SearchContext.search`). The wallet goes through the attempts of the list `SearchContext.attempts`
in order, and runs the search within each attempt (`SearchContext.attemptSearch`). The wallet stops
at the first attempt whose search returns a result or ends with an error. The outcome of the search
over the attempts (`SearchOutcome`) is a result with its attempt, no result, or an error that ends
the search. A record of the search over the attempts (`AttemptRecord`) is a record of a candidate
whose change would be dust, together with the attempt whose search set it. For each kind of record,
the wallet keeps the first record in the order of the search. The value of the search over the
attempts (`SearchRun`) holds the outcome and the records. The attempts that the wallet searches are
`SearchContext.searchedFrom`.

The outcome of the search within an attempt does not depend on the records before the search
(`SearchContext.attemptSearch_outcome_eq`). So the wallet searches each attempt with no record given
and keeps the first record of each kind with its attempt. The value is the value of the searches
within the attempts with the records carried through (`SearchContext.seq_map_attemptSearch` of the
module `SearchRecord`).

The module holds these theorems:

* the search over the attempts of a request and the attempts that the wallet searches, as those of
  the search over the list of the attempts (`SearchContext.search_eq`, `SearchContext.searched_eq`);
* the value for each first attempt of the list (`SearchContext.searchFrom_nil` and the lemmas after
  it), and the search over a list whose first attempts have no result
  (`SearchContext.searchFrom_append_of_noResult`);
* the three outcomes (`SearchContext.searchFrom_outcome_cases`): a result is the result of the first
  attempt whose search does not return "no result", after attempts whose searches return no result,
  and the wallet searches no attempt after it (`SearchContext.searchFrom_outcome_eq_result_iff`,
  `SearchContext.searchFrom_result`); the same for an error
  (`SearchContext.searchFrom_outcome_eq_error_iff`, `SearchContext.searchFrom_error`); no result
  means that the search within every attempt returns no result
  (`SearchContext.searchFrom_outcome_eq_noResult_iff`, `SearchContext.searchFrom_noResult`);
* the same three statements for the search over the attempts of a request, whose list is
  `SearchContext.attempts` (`SearchContext.search_result`, `SearchContext.search_error`,
  `SearchContext.search_noResult`); every attempt that the wallet searches is an attempt of the list
  (`SearchContext.mem_of_mem_searchedFrom`).

The records of the search over the attempts, and their relation to the sequence of the searches
within the attempts with the records carried through, are in the module `SearchRecord`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The outcome, the records and the value of the search over the attempts -/

/-- The outcome of the search over the attempts of a request. -/
inductive SearchOutcome where
  /-- The search within the attempt `attempt` returns a result: the candidate of the notes `notes`
  passes the evaluation in the change mode `changeMode`, with the balance `balance`. -/
  | result (attempt : Attempt) (notes : Pool → List Note) (changeMode : ChangeMode)
      (balance : TransactionBalance)
  /-- The search within every attempt returns no result. -/
  | noResult
  /-- The wallet ends the search at a call of the balance function or a step of a binary search
  that returns the error `err`. -/
  | error (err : SearchError)

/-- Equality of outcomes is decidable. Two results are equal exactly when their attempts, notes,
change modes and balances are equal; two errors are equal exactly when their errors are equal. For
the notes, the instance is `Pool.decEqFun`, and `decide` can evaluate it. -/
instance : DecidableEq SearchOutcome
  | .result a n m b, .result a' n' m' b' =>
    decidable_of_iff (a = a' ∧ n = n' ∧ m = m' ∧ b = b') (by rw [SearchOutcome.result.injEq])
  | .noResult, .noResult => isTrue rfl
  | .error e, .error e' => decidable_of_iff (e = e') (by rw [SearchOutcome.error.injEq])
  | .result _ _ _ _, .noResult => isFalse fun h => nomatch h
  | .result _ _ _ _, .error _ => isFalse fun h => nomatch h
  | .noResult, .result _ _ _ _ => isFalse fun h => nomatch h
  | .noResult, .error _ => isFalse fun h => nomatch h
  | .error _, .result _ _ _ _ => isFalse fun h => nomatch h
  | .error _, .noResult => isFalse fun h => nomatch h

namespace SearchOutcome

/-- The outcome of the search over the attempts for the outcome of the search within one attempt.
The argument `a` is the attempt, and the second argument is the outcome of the search within `a`.
The result is `.result a notes m b` for `.result notes m b`, `.noResult` for `.noResult`, and
`.error e` for `.error e`. -/
def ofAttempt (a : Attempt) : AttemptOutcome → SearchOutcome
  | .result notes m b => .result a notes m b
  | .noResult => .noResult
  | .error e => .error e

/-- The outcome of a search within an attempt for an outcome of the search over the attempts,
without the attempt. The argument is the outcome. The result is `.result notes m b` for
`.result a notes m b`, `.noResult` for `.noResult`, and `.error e` for `.error e`. -/
def toAttemptOutcome : SearchOutcome → AttemptOutcome
  | .result _ notes m b => .result notes m b
  | .noResult => .noResult
  | .error e => .error e

/-- `ofAttempt a o` without the attempt is `o`. -/
theorem toAttemptOutcome_ofAttempt (a : Attempt) (o : AttemptOutcome) :
    (ofAttempt a o).toAttemptOutcome = o := by
  cases o <;> rfl

/-- `ofAttempt a o` is `.result a' notes m b` exactly when `a = a'` and `o` is
`.result notes m b`. -/
theorem ofAttempt_eq_result_iff (a a' : Attempt) (o : AttemptOutcome) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) :
    ofAttempt a o = .result a' notes m b ↔ a = a' ∧ o = .result notes m b := by
  cases o with
  | result n m' b' =>
    show SearchOutcome.result a n m' b' = _ ↔ _
    rw [SearchOutcome.result.injEq, AttemptOutcome.result.injEq]
  | noResult => exact ⟨fun h => (nomatch h), fun ⟨_, h⟩ => (nomatch h)⟩
  | error e => exact ⟨fun h => (nomatch h), fun ⟨_, h⟩ => (nomatch h)⟩

/-- `ofAttempt a o` is `.error e` exactly when `o` is `.error e`. -/
theorem ofAttempt_eq_error_iff (a : Attempt) (o : AttemptOutcome) (e : SearchError) :
    ofAttempt a o = .error e ↔ o = .error e := by
  cases o with
  | result n m b => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | noResult => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | error e' =>
    show SearchOutcome.error e' = _ ↔ _
    rw [SearchOutcome.error.injEq, AttemptOutcome.error.injEq]

/-- `ofAttempt a o` is `.noResult` exactly when `o` is `.noResult`. -/
theorem ofAttempt_eq_noResult_iff (a : Attempt) (o : AttemptOutcome) :
    ofAttempt a o = .noResult ↔ o = .noResult := by
  cases o with
  | result n m b => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | noResult => exact ⟨fun _ => rfl, fun _ => rfl⟩
  | error e => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

end SearchOutcome

/-- A record of the search over the attempts: the record of a candidate whose change would be dust
(`record`), together with the attempt whose search set it (`attempt`). -/
structure AttemptRecord where
  /-- The attempt whose search set the record. -/
  attempt : Attempt
  /-- The record of a candidate whose change would be dust. -/
  record : DustRecord

/-- The value of the search over the attempts: its outcome and its records. -/
structure SearchRun where
  /-- The outcome of the search over the attempts. -/
  outcome : SearchOutcome
  /-- For each kind, the first record in the order of the search, with the attempt whose search set
  it. -/
  records : Records AttemptRecord

/-- The value `s` of a search over later attempts after earlier records. The argument `earlier`
holds the records of the earlier attempts, and `s` is the value of the search over the later
attempts. The outcome is the outcome of `s`. The records are those of `earlier`, completed with
those of `s`. -/
def SearchRun.afterRecords (earlier : Records AttemptRecord) (s : SearchRun) : SearchRun :=
  { outcome := s.outcome, records := earlier.or s.records }

namespace SearchContext

/-! ## The search over the attempts -/

/-- The outcome of the search within an attempt with no record given. The argument `sc` is the fixed
context, `lists` is the note lists, and `a` is the attempt. The result is the outcome of
`sc.attemptSearch lists a .empty`. The outcome does not depend on the records before the search
(`SearchContext.attemptSearch_outcome_eq`). -/
abbrev attemptOutcome (sc : SearchContext) (lists : SearchLists) (a : Attempt) : AttemptOutcome :=
  (sc.attemptSearch lists a .empty).outcome

/-- The records that the search within an attempt with no record given sets, each with that attempt.
The argument `sc` is the fixed context, `lists` is the note lists, and `a` is the attempt. The
result holds the records of `sc.attemptSearch lists a .empty`, each with the attempt `a`. -/
def attemptRecords (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    Records AttemptRecord :=
  (sc.attemptSearch lists a .empty).records.map (AttemptRecord.mk a)

/-- The search over a list of attempts. The argument `sc` is the fixed context, `lists` is the note
lists, and the list holds the attempts in the order of the search. For the empty list, the outcome
is `.noResult` and there is no record. For a list `a :: rest`, the wallet runs the search within `a`
with no record given:

* if it returns the result `.result notes m b`, the outcome is `.result a notes m b`;
* if it ends with the error `e`, the outcome is `.error e`;
* in both cases the records are those of the search within `a`, each with `a`;
* if it returns no result, the result is the search over `rest`, after the records of the search
  within `a`, each with `a` (`SearchRun.afterRecords`). -/
def searchFrom (sc : SearchContext) (lists : SearchLists) : List Attempt → SearchRun
  | [] => { outcome := .noResult, records := .empty }
  | a :: rest =>
    let r := sc.attemptSearch lists a .empty
    match r.outcome with
    | .result notes m b =>
      { outcome := .result a notes m b, records := r.records.map (AttemptRecord.mk a) }
    | .error e => { outcome := .error e, records := r.records.map (AttemptRecord.mk a) }
    | .noResult => (searchFrom sc lists rest).afterRecords (r.records.map (AttemptRecord.mk a))

/-- The attempts that the wallet searches in the search over a list of attempts. The arguments are
those of `SearchContext.searchFrom`. For the empty list, the result is empty. For a list
`a :: rest`: if the search within `a` returns no result, the result is `a` followed by the result
for `rest`; otherwise the result is `[a]`. -/
def searchedFrom (sc : SearchContext) (lists : SearchLists) : List Attempt → List Attempt
  | [] => []
  | a :: rest =>
    match sc.attemptOutcome lists a with
    | .noResult => a :: searchedFrom sc lists rest
    | _ => [a]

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

/-! ### The value for each first attempt -/

/-- For the empty list, the outcome is `.noResult`, and there is no record. -/
theorem searchFrom_nil (sc : SearchContext) (lists : SearchLists) :
    sc.searchFrom lists [] = { outcome := .noResult, records := .empty } :=
  rfl

/-- A first attempt whose search returns no result: the value is the search over the rest of the
list, after the records of the first attempt. -/
theorem searchFrom_cons_of_noResult {a : Attempt} (h : sc.attemptOutcome lists a = .noResult)
    (rest : List Attempt) :
    sc.searchFrom lists (a :: rest) =
      (sc.searchFrom lists rest).afterRecords (sc.attemptRecords lists a) := by
  unfold attemptOutcome at h
  rw [searchFrom, h]
  rfl

/-- A first attempt whose search returns a result or ends with an error: the outcome is that of the
search within the attempt, with the attempt, and the records are those of the first attempt. -/
theorem searchFrom_cons_of_ne {a : Attempt} (h : sc.attemptOutcome lists a ≠ .noResult)
    (rest : List Attempt) :
    sc.searchFrom lists (a :: rest) =
      { outcome := .ofAttempt a (sc.attemptOutcome lists a)
        records := sc.attemptRecords lists a } := by
  unfold attemptOutcome at h ⊢
  rw [searchFrom]
  cases ho : (sc.attemptSearch lists a .empty).outcome with
  | result notes m b => rfl
  | error e => rfl
  | noResult => exact absurd ho h

/-- The wallet searches no attempt of the empty list. -/
theorem searchedFrom_nil (sc : SearchContext) (lists : SearchLists) :
    sc.searchedFrom lists [] = [] :=
  rfl

/-- A first attempt whose search returns no result: the wallet searches it and goes on. -/
theorem searchedFrom_cons_of_noResult {a : Attempt} (h : sc.attemptOutcome lists a = .noResult)
    (rest : List Attempt) :
    sc.searchedFrom lists (a :: rest) = a :: sc.searchedFrom lists rest := by
  rw [searchedFrom, h]

/-- A first attempt whose search returns a result or ends with an error: the wallet searches it and
no attempt after it. -/
theorem searchedFrom_cons_of_ne {a : Attempt} (h : sc.attemptOutcome lists a ≠ .noResult)
    (rest : List Attempt) : sc.searchedFrom lists (a :: rest) = [a] := by
  rw [searchedFrom]
  cases ho : sc.attemptOutcome lists a with
  | result notes m b => rfl
  | error e => rfl
  | noResult => exact absurd ho h

/-! ### Attempts without a result -/

/-- The search over `pre ++ l`, when the search within every attempt of `pre` returns no result, has
the outcome of the search over `l`. -/
theorem searchFrom_append_of_noResult {pre : List Attempt}
    (hpre : ∀ a ∈ pre, sc.attemptOutcome lists a = .noResult) (l : List Attempt) :
    (sc.searchFrom lists (pre ++ l)).outcome = (sc.searchFrom lists l).outcome := by
  induction pre with
  | nil => rfl
  | cons a pre ih =>
    rw [List.cons_append, searchFrom_cons_of_noResult (hpre a List.mem_cons_self)]
    exact ih fun a' ha' => hpre a' (List.mem_cons_of_mem a ha')

/-- The attempts that the wallet searches in the search over `pre ++ l`, when the search within
every attempt of `pre` returns no result, are the attempts of `pre` followed by those of the search
over `l`. -/
theorem searchedFrom_append_of_noResult {pre : List Attempt}
    (hpre : ∀ a ∈ pre, sc.attemptOutcome lists a = .noResult) (l : List Attempt) :
    sc.searchedFrom lists (pre ++ l) = pre ++ sc.searchedFrom lists l := by
  induction pre with
  | nil => rfl
  | cons a pre ih =>
    rw [List.cons_append, searchedFrom_cons_of_noResult (hpre a List.mem_cons_self),
      ih fun a' ha' => hpre a' (List.mem_cons_of_mem a ha'), List.cons_append]

/-! ### The outcome of the search over the attempts -/

/-- The three outcomes of the search over a list of attempts. Either the search within every
attempt of the list returns no result, and the outcome is `.noResult`; or the list is
`pre ++ a :: post`, the search within every attempt of `pre` returns no result, the search within
`a` returns a result or ends with an error, and the outcome is that of the search within `a`, with
the attempt `a`. -/
theorem searchFrom_outcome_cases (sc : SearchContext) (lists : SearchLists) :
    ∀ l : List Attempt,
      ((∀ a ∈ l, sc.attemptOutcome lists a = .noResult) ∧
          (sc.searchFrom lists l).outcome = .noResult) ∨
        ∃ pre a post, l = pre ++ a :: post ∧
          (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
          sc.attemptOutcome lists a ≠ .noResult ∧
          (sc.searchFrom lists l).outcome = .ofAttempt a (sc.attemptOutcome lists a)
  | [] => Or.inl ⟨fun _ h => absurd h List.not_mem_nil, rfl⟩
  | a :: rest => by
    by_cases ha : sc.attemptOutcome lists a = .noResult
    · rw [searchFrom_cons_of_noResult ha]
      rcases searchFrom_outcome_cases sc lists rest with ⟨hall, hout⟩ |
        ⟨pre, a', post, hl, hpre, hne, hout⟩
      · exact Or.inl ⟨List.forall_mem_cons.mpr ⟨ha, hall⟩, hout⟩
      · exact Or.inr ⟨a :: pre, a', post, by rw [hl]; rfl, List.forall_mem_cons.mpr ⟨ha, hpre⟩,
          hne, hout⟩
    · rw [searchFrom_cons_of_ne ha]
      exact Or.inr ⟨[], a, rest, rfl, fun _ h => absurd h List.not_mem_nil, ha, rfl⟩

/-- The search over a list of attempts has the outcome `.result a notes m b` exactly when the list
is `pre ++ a :: post`, the search within every attempt of `pre` returns no result, and the search
within `a` returns `.result notes m b`. -/
theorem searchFrom_outcome_eq_result_iff (sc : SearchContext) (lists : SearchLists)
    (l : List Attempt) (a : Attempt) (notes : Pool → List Note) (m : ChangeMode)
    (b : TransactionBalance) :
    (sc.searchFrom lists l).outcome = .result a notes m b ↔
      ∃ pre post, l = pre ++ a :: post ∧
        (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
        sc.attemptOutcome lists a = .result notes m b := by
  constructor
  · intro h
    rcases searchFrom_outcome_cases sc lists l with ⟨_, hout⟩ |
      ⟨pre, a', post, hl, hpre, _, hout⟩
    · exact absurd (hout.symm.trans h) (fun h' => nomatch h')
    · obtain ⟨heq, ho⟩ := (SearchOutcome.ofAttempt_eq_result_iff ..).mp (hout.symm.trans h)
      rw [← heq]
      exact ⟨pre, post, hl, hpre, ho⟩
  · intro ⟨pre, post, hl, hpre, ho⟩
    have hne : sc.attemptOutcome lists a ≠ .noResult := fun h' => nomatch ho.symm.trans h'
    rw [hl, searchFrom_append_of_noResult hpre, searchFrom_cons_of_ne hne, ho]
    rfl

/-- The search over a list of attempts has the outcome `.error e` exactly when the list is
`pre ++ a :: post`, the search within every attempt of `pre` returns no result, and the search
within `a` ends with `e`. -/
theorem searchFrom_outcome_eq_error_iff (sc : SearchContext) (lists : SearchLists)
    (l : List Attempt) (e : SearchError) :
    (sc.searchFrom lists l).outcome = .error e ↔
      ∃ pre a post, l = pre ++ a :: post ∧
        (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
        sc.attemptOutcome lists a = .error e := by
  constructor
  · intro h
    rcases searchFrom_outcome_cases sc lists l with ⟨_, hout⟩ |
      ⟨pre, a, post, hl, hpre, _, hout⟩
    · exact absurd (hout.symm.trans h) (fun h' => nomatch h')
    · exact ⟨pre, a, post, hl, hpre,
        (SearchOutcome.ofAttempt_eq_error_iff ..).mp (hout.symm.trans h)⟩
  · intro ⟨pre, a, post, hl, hpre, ho⟩
    have hne : sc.attemptOutcome lists a ≠ .noResult := fun h' => nomatch ho.symm.trans h'
    rw [hl, searchFrom_append_of_noResult hpre, searchFrom_cons_of_ne hne, ho]
    rfl

/-- The search over a list of attempts has the outcome `.noResult` exactly when the search within
every attempt of the list returns no result. -/
theorem searchFrom_outcome_eq_noResult_iff (sc : SearchContext) (lists : SearchLists)
    (l : List Attempt) :
    (sc.searchFrom lists l).outcome = .noResult ↔
      ∀ a ∈ l, sc.attemptOutcome lists a = .noResult := by
  constructor
  · intro h
    rcases searchFrom_outcome_cases sc lists l with ⟨hall, _⟩ |
      ⟨_, a, _, _, _, hne, hout⟩
    · exact hall
    · exact absurd ((SearchOutcome.ofAttempt_eq_noResult_iff ..).mp (hout.symm.trans h)) hne
  · intro hall
    have h := searchFrom_append_of_noResult hall []
    rw [List.append_nil] at h
    exact h

/-- A result. If the search over a list of attempts returns `.result a notes m b`, then the list is
`pre ++ a :: post`, the search within every attempt of `pre` returns no result, and the search
within `a` returns `.result notes m b`. The wallet searches the attempts of `pre` and `a`, and no
attempt after `a`. -/
theorem searchFrom_result {l : List Attempt} {a : Attempt} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance}
    (h : (sc.searchFrom lists l).outcome = .result a notes m b) :
    ∃ pre post, l = pre ++ a :: post ∧
      (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
      sc.attemptOutcome lists a = .result notes m b ∧ sc.searchedFrom lists l = pre ++ [a] := by
  obtain ⟨pre, post, hl, hpre, ho⟩ := (searchFrom_outcome_eq_result_iff ..).mp h
  refine ⟨pre, post, hl, hpre, ho, ?_⟩
  rw [hl, searchedFrom_append_of_noResult hpre,
    searchedFrom_cons_of_ne (fun h' => nomatch ho.symm.trans h')]

/-- An error. If the search over a list of attempts ends with `.error e`, then the list is
`pre ++ a :: post`, the search within every attempt of `pre` returns no result, and the search
within `a` ends with `e`. The wallet searches the attempts of `pre` and `a`, and no attempt after
`a`. -/
theorem searchFrom_error {l : List Attempt} {e : SearchError}
    (h : (sc.searchFrom lists l).outcome = .error e) :
    ∃ pre a post, l = pre ++ a :: post ∧
      (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
      sc.attemptOutcome lists a = .error e ∧ sc.searchedFrom lists l = pre ++ [a] := by
  obtain ⟨pre, a, post, hl, hpre, ho⟩ := (searchFrom_outcome_eq_error_iff ..).mp h
  refine ⟨pre, a, post, hl, hpre, ho, ?_⟩
  rw [hl, searchedFrom_append_of_noResult hpre,
    searchedFrom_cons_of_ne (fun h' => nomatch ho.symm.trans h')]

/-- No result. If the search over a list of attempts returns `.noResult`, then the search within
every attempt of the list returns no result, and the wallet searches every attempt of the list. -/
theorem searchFrom_noResult {l : List Attempt}
    (h : (sc.searchFrom lists l).outcome = .noResult) :
    (∀ a ∈ l, sc.attemptOutcome lists a = .noResult) ∧ sc.searchedFrom lists l = l := by
  have hall := (searchFrom_outcome_eq_noResult_iff ..).mp h
  refine ⟨hall, ?_⟩
  rw [← List.append_nil l, searchedFrom_append_of_noResult hall, searchedFrom_nil]

/-- Every attempt that the wallet searches is an attempt of the list. -/
theorem mem_of_mem_searchedFrom {a : Attempt} :
    ∀ {l : List Attempt}, a ∈ sc.searchedFrom lists l → a ∈ l
  | [], h => absurd h List.not_mem_nil
  | a' :: rest, h => by
    by_cases ha' : sc.attemptOutcome lists a' = .noResult
    · rw [searchedFrom_cons_of_noResult ha'] at h
      cases List.mem_cons.mp h with
      | inl heq => rw [heq]; exact List.mem_cons_self
      | inr hmem => exact List.mem_cons_of_mem a' (mem_of_mem_searchedFrom hmem)
    · rw [searchedFrom_cons_of_ne ha', List.mem_singleton] at h
      rw [h]
      exact List.mem_cons_self

/-! ### The search over the attempts of a request -/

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
