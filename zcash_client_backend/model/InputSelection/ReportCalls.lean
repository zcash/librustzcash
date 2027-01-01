import InputSelection.ReportPairs
import InputSelection.ListExcept

/-!
# The all-notes call for a pair, and the calls that the wallet makes

This module defines the entry that the wallet keeps for an all-notes call (`AllNotesEntry`), the
entry of a pair (`SearchContext.allNotesEntry`), the all-notes call for a pair
(`SearchContext.allNotesCall`), and the all-notes calls that the wallet makes when the search over
the attempts of a request has no result and no record (`SearchContext.allNotesCalls`).

The all-notes call for a pair is the call of the balance function for the all-notes candidate of the
attempt, in the change mode of the pair and the rule context of the attempt, with the layout context
and the fee rule of the fixed context. The call has no limit test. The wallet takes the numbers of
the notes from the oldest-first lists and their remainders, and those of the transparent inputs from
the transparent outputs that every candidate of the attempt spends
(`SearchLists.allNotesCandidate?`). When that function returns `none`, a remainder has no total
value, and the call ends with the error `SearchError.poolTotalOutOfRange`. The entry of the pair
holds the attempt, the change mode, the all-notes candidate and the result of the call, which is a
balance or an error of the balance function; the call is the call of that entry.

The wallet makes the calls in the order of the pairs (`SearchContext.allNotesPairs`). The first call
that ends the search ends the reporting with the error of that call, and the wallet makes no later
call. When no call ends the search, the wallet holds the entries of the pairs in order.

The module holds these theorems:

* the entry and the call of one pair: their values when `SearchLists.allNotesCandidate?` returns a
  candidate and when it returns `none` (`SearchContext.allNotesEntry_of_eq_some`,
  `SearchContext.allNotesEntry_of_eq_none`, `SearchContext.allNotesCall_of_eq_some`,
  `SearchContext.allNotesCall_of_eq_none`), and their relation
  (`SearchContext.allNotesEntry_eq_error_iff`, `SearchContext.allNotesEntry_eq_ok_iff`);
* the candidate of the call: for lists that pass the test of the range,
  `SearchLists.allNotesCandidate?` returns a candidate for every attempt of the list
  (`SearchContext.allNotesCandidate?_isSome_of_mem_attempts`); for lists that agree with the view
  and pass the test of the range, the
  candidate is the all-notes candidate of the attempt in the view
  (`SearchContext.allNotesCandidate?_of_mem_attempts`,
  `SearchContext.allNotesCall_of_mem_attempts`), and a call that ends the search ends it with the
  error of the fee rule (`SearchContext.eq_feeUnavailable_of_allNotesCall_eq_ends`);
* the calls end with an error exactly when the call of some pair ends the search and no call of an
  earlier pair does, and the error is the error of that call
  (`SearchContext.allNotesCalls_eq_error_iff`);
* otherwise the entries are, in order, the pairs with their candidates and the results of their
  calls (`SearchContext.allNotesCalls_eq_ok_iff`), no result of an entry ends the search
  (`AllNotesEntry.call_ne_ends`), and no entry holds an error that ends a search
  (`SearchContext.searchError?_eq_none_of_mem_allNotesCalls`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The entries -/

/-- The entry of an all-notes call that does not end the search. The structure holds the attempt and
the change mode of the pair, the all-notes candidate of the attempt, and the result of the balance
function: a balance, or an error of the balance function. -/
structure AllNotesEntry where
  /-- The attempt of the pair. -/
  attempt : Attempt
  /-- The change mode of the pair. -/
  changeMode : ChangeMode
  /-- The all-notes candidate of the attempt: its notes from the lists and their remainders, and the
  transparent outputs that every candidate of the attempt spends. -/
  candidate : Candidate
  /-- The result of the balance function for the candidate in the change mode. -/
  result : Except ModeError TransactionBalance

namespace AllNotesEntry

/-- The pair of an entry. The argument `e` is the entry. The result is
`(e.attempt, e.changeMode)`. -/
def pair (e : AllNotesEntry) : Attempt × ChangeMode :=
  (e.attempt, e.changeMode)

/-- The result of an entry as a result of a call of the balance function. The argument `e` is the
entry. The result is `.ok b` for the result `.ok b`, and the failed test `.fails err` for the result
`.error err`. -/
def call (e : AllNotesEntry) : BalanceCall :=
  match e.result with
  | .ok b => .ok b
  | .error err => .fails err

/-- The result of an entry never ends the search. -/
theorem call_ne_ends (e : AllNotesEntry) (err : SearchError) : e.call ≠ .ends err := by
  unfold call
  cases e.result with
  | ok b => exact fun h => nomatch h
  | error err' => exact fun h => nomatch h

/-- The entry of a call. The argument `a` is the attempt, `m` is the change mode, `c` is the
candidate, and the last argument is the result of the call of the balance function. The result is
`.ok` of the entry with the result `.ok b` for `.ok b`, `.ok` of the entry with the result
`.error err` for the failed test `.fails err`, and `.error e` for `.ends e`. -/
def ofCall (a : Attempt) (m : ChangeMode) (c : Candidate) : BalanceCall →
    Except SearchError AllNotesEntry
  | .ok b => .ok { attempt := a, changeMode := m, candidate := c, result := .ok b }
  | .fails err => .ok { attempt := a, changeMode := m, candidate := c, result := .error err }
  | .ends e => .error e

/-- `ofCall a m c r` is `.error e` exactly when `r` is `.ends e`. -/
theorem ofCall_eq_error_iff (a : Attempt) (m : ChangeMode) (c : Candidate) (r : BalanceCall)
    (e : SearchError) : ofCall a m c r = .error e ↔ r = .ends e := by
  cases r with
  | ok b => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | fails err => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | ends e' => exact ⟨fun h => by rw [Except.error.inj h], fun h => by rw [h]; rfl⟩

/-- `ofCall a m c r` is `.ok ent` exactly when `ent` holds the attempt `a`, the change mode `m`, the
candidate `c`, and a result whose call is `r`. -/
theorem ofCall_eq_ok_iff (a : Attempt) (m : ChangeMode) (c : Candidate) (r : BalanceCall)
    (ent : AllNotesEntry) :
    ofCall a m c r = .ok ent ↔
      ent.attempt = a ∧ ent.changeMode = m ∧ ent.candidate = c ∧ ent.call = r := by
  obtain ⟨a', m', c', res⟩ := ent
  constructor
  · intro h
    cases r with
    | ok b =>
      cases Except.ok.inj h
      exact ⟨rfl, rfl, rfl, rfl⟩
    | fails err =>
      cases Except.ok.inj h
      exact ⟨rfl, rfl, rfl, rfl⟩
    | ends e => nomatch h
  · intro ⟨ha, hm, hc, hr⟩
    cases ha
    cases hm
    cases hc
    cases res with
    | ok b =>
      rw [← hr]
      rfl
    | error err =>
      rw [← hr]
      rfl

/-- The call of the entry of a pair, as a result of a call of the balance function. The argument is
the entry of a pair or the error with which its call ends the search. The result is `ent.call` for
`.ok ent`, and `.ends e` for `.error e`. -/
def callOf : Except SearchError AllNotesEntry → BalanceCall
  | .ok ent => ent.call
  | .error e => .ends e

/-- The call of the entry of a call is that call: `callOf (ofCall a m c r) = r`. -/
theorem callOf_ofCall (a : Attempt) (m : ChangeMode) (c : Candidate) (r : BalanceCall) :
    callOf (ofCall a m c r) = r := by
  cases r <;> rfl

end AllNotesEntry

/-! ## The calls -/

namespace SearchContext

/-- The entry of a pair. The argument `sc` is the fixed context, `lists` is the lists of the search,
and `p` is the pair of an attempt and a change mode. When
`lists.allNotesCandidate? p.1.sources p.1.locks p.1.outputs` returns the candidate `c`, the result
is `AllNotesEntry.ofCall p.1 p.2 c (sc.balanceCall p.1 c p.2)`: the entry of the call, or the error
with which the call ends the search. Otherwise the result is `.error .poolTotalOutOfRange`. -/
def allNotesEntry (sc : SearchContext) (lists : SearchLists) (p : Attempt × ChangeMode) :
    Except SearchError AllNotesEntry :=
  match lists.allNotesCandidate? p.1.sources p.1.locks p.1.outputs with
  | some c => AllNotesEntry.ofCall p.1 p.2 c (sc.balanceCall p.1 c p.2)
  | none => .error .poolTotalOutOfRange

/-- The all-notes calls that the wallet makes. The argument `sc` is the fixed context, and `lists`
is the lists of the search. The wallet goes through the pairs `sc.allNotesPairs lists` in order. The
result is the error of the first call that ends the search. When no call ends it, the result is the
list of the entries of the pairs in order: `(sc.allNotesPairs lists).mapM (sc.allNotesEntry lists)`.
-/
def allNotesCalls (sc : SearchContext) (lists : SearchLists) :
    Except SearchError (List AllNotesEntry) :=
  (sc.allNotesPairs lists).mapM (sc.allNotesEntry lists)

/-- When `lists.allNotesCandidate? p.1.sources p.1.locks p.1.outputs` returns the candidate `c`, the
entry of the pair `p` is the entry of the call of the balance function for `c`. -/
theorem allNotesEntry_of_eq_some (sc : SearchContext) {lists : SearchLists}
    {p : Attempt × ChangeMode} {c : Candidate}
    (h : lists.allNotesCandidate? p.1.sources p.1.locks p.1.outputs = some c) :
    sc.allNotesEntry lists p = AllNotesEntry.ofCall p.1 p.2 c (sc.balanceCall p.1 c p.2) := by
  rw [allNotesEntry, h]

/-- When `lists.allNotesCandidate? p.1.sources p.1.locks p.1.outputs` returns `none`, the entry of
the pair `p` is the error `.poolTotalOutOfRange`. -/
theorem allNotesEntry_of_eq_none (sc : SearchContext) {lists : SearchLists}
    {p : Attempt × ChangeMode}
      (h : lists.allNotesCandidate? p.1.sources p.1.locks p.1.outputs = none) :
    sc.allNotesEntry lists p = .error .poolTotalOutOfRange := by
  rw [allNotesEntry, h]

/-! ### The call for a pair -/
/-- The all-notes call for an attempt and a change mode. The argument `sc` is the fixed context,
`lists` is the lists of the search, `a` is the attempt, and `m` is the change mode. The result is
the call of the entry of the pair `(a, m)`: `AllNotesEntry.callOf (sc.allNotesEntry lists (a, m))`.
The call is `sc.balanceCall a c m` when `lists.allNotesCandidate? a.sources a.locks a.outputs`
returns the candidate `c`: the call of the balance function in the rule context of `a`, without a
limit test (`SearchContext.allNotesCall_of_eq_some`). The call is `.ends .poolTotalOutOfRange` when
`lists.allNotesCandidate? a.sources a.locks a.outputs` returns `none`
(`SearchContext.allNotesCall_of_eq_none`). -/
def allNotesCall (sc : SearchContext) (lists : SearchLists) (a : Attempt) (m : ChangeMode) :
    BalanceCall :=
  AllNotesEntry.callOf (sc.allNotesEntry lists (a, m))

/-- When `lists.allNotesCandidate? a.sources a.locks a.outputs` returns the candidate `c`, the
all-notes call is the call of the balance function for `c`. -/
theorem allNotesCall_of_eq_some (sc : SearchContext) {lists : SearchLists} {a : Attempt}
    {c : Candidate} (h : lists.allNotesCandidate? a.sources a.locks a.outputs = some c)
    (m : ChangeMode) :
    sc.allNotesCall lists a m = sc.balanceCall a c m := by
  rw [allNotesCall, allNotesEntry_of_eq_some sc (p := (a, m)) h, AllNotesEntry.callOf_ofCall]

/-- When `lists.allNotesCandidate? a.sources a.locks a.outputs` returns `none`, the all-notes call
ends with `.poolTotalOutOfRange`. -/
theorem allNotesCall_of_eq_none (sc : SearchContext) {lists : SearchLists} {a : Attempt}
    (h : lists.allNotesCandidate? a.sources a.locks a.outputs = none) (m : ChangeMode) :
    sc.allNotesCall lists a m = .ends .poolTotalOutOfRange := by
  rw [allNotesCall, allNotesEntry_of_eq_none sc (p := (a, m)) h]
  rfl

/-! ### The candidate of the call -/

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}

/-- For lists that pass the test of the range, `lists.allNotesCandidate?` returns the numbers of the
all-notes candidate of every attempt of the list. -/
theorem allNotesCandidate?_isSome_of_mem_attempts (hpass : sc.passesRange lists = true)
    {a : Attempt} (ha : a ∈ sc.attempts lists) :
    (lists.allNotesCandidate? a.sources a.locks a.outputs).isSome = true :=
  SearchLists.allNotesCandidate?_isSome_of_passesRange (notes_of_passesRange hpass)
    (sc.queried_of_mem_attempts ha) (sc.locks_mem_of_mem_attempts ha)

/-- The candidate of the all-notes call is the all-notes candidate of the view. For lists that agree
with the view and pass the test of the range, and an attempt `a` of the list,
`lists.allNotesCandidate? a.sources a.locks a.outputs` returns the all-notes candidate of the
eligible notes of `a` in the view. -/
theorem allNotesCandidate?_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) {a : Attempt} (ha : a ∈ sc.attempts lists) :
    lists.allNotesCandidate? a.sources a.locks a.outputs =
      some (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate :=
  WalletView.allNotesCandidate?_of_agreeOn hagree (notes_of_passesRange hpass)
    (sc.queried_of_mem_attempts ha) (sc.locks_mem_of_mem_attempts ha)

/-- The all-notes call is the call of the balance function for the all-notes candidate of the view.
For lists that agree with the view and pass the test of the range, an attempt `a` of the list and a
change mode `m`, the call is `sc.balanceCall a c m` for the all-notes candidate `c` of the eligible
notes of `a` in the view. -/
theorem allNotesCall_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    (m : ChangeMode) :
    sc.allNotesCall lists a m =
      sc.balanceCall a
        (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate m :=
  allNotesCall_of_eq_some sc (allNotesCandidate?_of_mem_attempts hagree hpass ha) m

/-- Only the error of the fee rule. For lists that agree with the view and pass the test of the
range, and an attempt `a` of the list, an all-notes call of `a` that ends the search ends it with
`.feeUnavailable`: it ends neither with `.inputTotalOutOfRange` nor with `.poolTotalOutOfRange`. -/
theorem eq_feeUnavailable_of_allNotesCall_eq_ends (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {m : ChangeMode} {e : SearchError} (h : sc.allNotesCall lists a m = .ends e) :
    e = .feeUnavailable := by
  rw [allNotesCall_of_mem_attempts hagree hpass ha m] at h
  have hsum :
      sumClasses
        (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.candidate.totals ≤
        MAX_MONEY := by
    rw [EligibleNotes.sumClasses_allNotes_totals]
    exact sc.totalValue_le_of_mem_attempts hagree hpass ha
  obtain ⟨he, _⟩ := Candidate.eq_feeUnavailable_of_balanceCall_eq_ends hsum h
  exact he

/-! ### The entries and the calls -/

/-- The entry of a pair is the error `e` exactly when the all-notes call of the pair ends the search
with `e`. -/
theorem allNotesEntry_eq_error_iff (sc : SearchContext) (lists : SearchLists)
    (p : Attempt × ChangeMode) (e : SearchError) :
    sc.allNotesEntry lists p = .error e ↔ sc.allNotesCall lists p.1 p.2 = .ends e := by
  rw [allNotesCall]
  cases sc.allNotesEntry lists p with
  | ok ent => exact ⟨fun h => (nomatch h), fun h => absurd h (ent.call_ne_ends e)⟩
  | error e' =>
    show Except.error e' = Except.error e ↔ BalanceCall.ends e' = BalanceCall.ends e
    rw [Except.error.injEq, BalanceCall.ends.injEq]

/-- The entry of a pair is `.ok ent` exactly when `ent` holds the pair, `lists.allNotesCandidate?`
returns the candidate of `ent` for the attempt of `ent`, and the all-notes call of the attempt and
the change mode of `ent` is the call of the result of `ent`. -/
theorem allNotesEntry_eq_ok_iff (sc : SearchContext) (lists : SearchLists)
    (p : Attempt × ChangeMode) (ent : AllNotesEntry) :
    sc.allNotesEntry lists p = .ok ent ↔
      ent.pair = p ∧
        (lists.allNotesCandidate? ent.attempt.sources ent.attempt.locks ent.attempt.outputs =
          some ent.candidate ∧
          sc.allNotesCall lists ent.attempt ent.changeMode = ent.call) := by
  obtain ⟨a, m⟩ := p
  cases hc : lists.allNotesCandidate? a.sources a.locks a.outputs with
  | some c =>
    rw [allNotesEntry_of_eq_some sc (p := (a, m)) hc, AllNotesEntry.ofCall_eq_ok_iff]
    constructor
    · intro ⟨ha, hm, hcand, hr⟩
      rw [AllNotesEntry.pair, ha, hm, hcand, hc, allNotesCall_of_eq_some sc hc, hr]
      exact ⟨rfl, rfl, rfl⟩
    · intro ⟨hp, hcand, hr⟩
      have ha : ent.attempt = a := congrArg Prod.fst hp
      have hm : ent.changeMode = m := congrArg Prod.snd hp
      rw [ha, hc, Option.some.injEq] at hcand
      rw [ha, hm, allNotesCall_of_eq_some sc hc] at hr
      exact ⟨ha, hm, hcand.symm, hr.symm⟩
  | none =>
    rw [allNotesEntry_of_eq_none sc (p := (a, m)) hc]
    refine ⟨fun h => (nomatch h), fun ⟨hp, hcand, _⟩ => ?_⟩
    have ha : ent.attempt = a := congrArg Prod.fst hp
    rw [ha, hc] at hcand
    nomatch hcand

/-- The entry of a pair has no error exactly when the all-notes call of the pair does not end the
search. -/
theorem allNotesEntry_isOk_iff (sc : SearchContext) (lists : SearchLists)
    (p : Attempt × ChangeMode) :
    (sc.allNotesEntry lists p).isOk = true ↔ ∀ e, sc.allNotesCall lists p.1 p.2 ≠ .ends e := by
  cases h : sc.allNotesEntry lists p with
  | ok ent =>
    refine ⟨fun _ e he => ?_, fun _ => rfl⟩
    rw [(allNotesEntry_eq_error_iff sc lists p e).mpr he] at h
    nomatch h
  | error e =>
    exact ⟨fun hf => (nomatch hf),
      fun hne => absurd ((allNotesEntry_eq_error_iff sc lists p e).mp h) (hne e)⟩

/-- The calls end with an error. `sc.allNotesCalls lists` is `.error e` exactly when the list of the
pairs is `pre ++ p :: post`, the all-notes call of no pair of `pre` ends the search, and the
all-notes call of `p` ends it with `e`. The wallet makes no call for a pair of `post`. -/
theorem allNotesCalls_eq_error_iff (sc : SearchContext) (lists : SearchLists) (e : SearchError) :
    sc.allNotesCalls lists = .error e ↔
      ∃ pre p post, sc.allNotesPairs lists = pre ++ p :: post ∧
        (∀ q ∈ pre, ∀ e', sc.allNotesCall lists q.1 q.2 ≠ .ends e') ∧
        sc.allNotesCall lists p.1 p.2 = .ends e := by
  constructor
  · intro h
    obtain ⟨pre, p, post, hl, hpre, hp⟩ := ListExcept.exists_of_mapM_eq_error h
    exact ⟨pre, p, post, hl, fun q hq => (sc.allNotesEntry_isOk_iff lists q).mp (hpre q hq),
      (sc.allNotesEntry_eq_error_iff lists p e).mp hp⟩
  · intro ⟨pre, p, post, hl, hpre, hp⟩
    rw [allNotesCalls, hl]
    exact ListExcept.mapM_append_cons_of_error ((sc.allNotesEntry_eq_error_iff lists p e).mpr hp)
      (fun q hq => (sc.allNotesEntry_isOk_iff lists q).mpr (hpre q hq)) post

/-- The entries of the calls. `sc.allNotesCalls lists` is `.ok entries` exactly when the pairs of
the entries, in order, are the pairs `sc.allNotesPairs lists`, and each entry holds the candidate
that `lists.allNotesCandidate?` returns for its attempt and the result of the all-notes call of its
attempt and its change mode. Then no all-notes call of a pair ends the search
(`AllNotesEntry.call_ne_ends`). -/
theorem allNotesCalls_eq_ok_iff (sc : SearchContext) (lists : SearchLists)
    (entries : List AllNotesEntry) :
    sc.allNotesCalls lists = .ok entries ↔
      entries.map AllNotesEntry.pair = sc.allNotesPairs lists ∧
        ∀ e ∈ entries,
          lists.allNotesCandidate? e.attempt.sources e.attempt.locks e.attempt.outputs =
            some e.candidate ∧
            sc.allNotesCall lists e.attempt e.changeMode = e.call :=
  ListExcept.mapM_eq_ok_iff (sc.allNotesEntry_eq_ok_iff lists) _ _

/-- No entry holds an error that ends a search. If `sc.allNotesCalls lists` is `.ok entries`, and
the result of an entry `e` of `entries` is the error `err`, then `err.searchError?` is `none`: `err`
is neither `.feeUnavailable` nor `.inputTotalOutOfRange`. -/
theorem searchError?_eq_none_of_mem_allNotesCalls {entries : List AllNotesEntry}
    (h : sc.allNotesCalls lists = .ok entries) {e : AllNotesEntry} (he : e ∈ entries)
    {err : ModeError} (hr : e.result = .error err) : err.searchError? = none := by
  obtain ⟨_, hall⟩ := (sc.allNotesCalls_eq_ok_iff lists entries).mp h
  obtain ⟨hcand, hcall⟩ := hall e he
  have hfails : e.call = .fails err := by
    rw [AllNotesEntry.call, hr]
  rw [allNotesCall_of_eq_some sc hcand, hfails] at hcall
  obtain ⟨_, hs⟩ := (Candidate.balanceCall_eq_fails_iff ..).mp hcall
  exact hs

end SearchContext

end InputSelection
