import InputSelection.FailureValues

/-!
# The choice of the reason from the all-notes calls

This module defines the choice of the reason from the entries of the all-notes calls
(`SearchContext.chooseReason`). The wallet reports the first of these reasons that applies, in this
order:

* "limit exceeded": the first entry that covers the payouts and whose layout breaks a limit, with
  the first limit that its layout breaks;
* "the surplus has no destination", with the surplus of the first entry whose result is the error
  `ModeError.changeBelowThreshold`, and with the constant value `true`. In a report of a request,
  under the hypotheses of `SearchContext.runRequestReport_surplusHasNoDestination_facts` of the
  module `RecordFacts`, the change strategy lists a change mode with a change output for the attempt
  of that entry. For an entry written by hand, it can list none;
* "closed value pool", with the value pool of the first entry whose result is the error
  `ModeError.closedPoolDeposit`;
* "insufficient funds": with no entry, the sum 0 and the required amount of the case without a
  pair (`SearchContext.noPairRequired?`); when every entry has the error `ModeError.valueTooLow`
  with a sum of the input totals of at most `MAX_MONEY`, the values of the first entry of the least
  rank (`SearchContext.fundsReason?`).

When no reason applies, the choice is `none`.

The module holds these theorems: the choice returns each reason exactly when the condition of that
reason holds and the condition of no earlier reason holds
(`SearchContext.chooseReason_eq_limitExceeded_iff`,
`SearchContext.chooseReason_eq_surplusHasNoDestination_iff`,
`SearchContext.chooseReason_eq_closedValuePool_iff`, `SearchContext.chooseReason_nil`,
`SearchContext.chooseReason_eq_insufficientFunds_iff`), the facts of the entry from which the wallet
reads the values of the reason "insufficient funds"
(`SearchContext.chooseReason_insufficientFunds_facts`), the condition for `none`
(`SearchContext.chooseReason_eq_none_iff`), and the cases
(`SearchContext.chooseReason_ne_changeWouldBeDust`, `SearchContext.chooseReason_cases`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-- The reason "insufficient funds" for a list of entries. The argument `sc` is the fixed context,
`lists` is the lists of the search, and the last argument is the list of the entries. For the empty
list, the result is the reason with the sum 0 and the required amount `sc.noPairRequired? lists`.
For a non-empty list, the result is the reason with the values `AllNotesEntry.insufficientFunds?` of
the list, and `none` when these values are `none`. -/
def fundsReason? (sc : SearchContext) (lists : SearchLists) :
    List AllNotesEntry → Option FailureReason
  | [] => some (.insufficientFunds ⟨0, Nat.zero_le _⟩ (sc.noPairRequired? lists))
  | e :: rest =>
    (AllNotesEntry.insufficientFunds? (e :: rest)).map fun s => .insufficientFunds s.1 s.2

/-- The choice of the reason from the entries of the all-notes calls. The argument `sc` is the fixed
context, `lists` is the lists of the search, and `entries` is the list of the entries. The result is
the first of these values that is not `none`: the reason "limit exceeded" with
`sc.limitExceeded? entries`, the reason "the surplus has no destination" with
`AllNotesEntry.surplusHasNoDestination? entries` and the value `true`, the reason "closed value
pool" with `AllNotesEntry.closedValuePool? entries`, and `sc.fundsReason? lists entries`. The result
is `none` when all four are `none`. The constant `true` is right for the entries of a report of a
request, under the hypotheses of `SearchContext.runRequestReport_surplusHasNoDestination_facts`. -/
def chooseReason (sc : SearchContext) (lists : SearchLists) (entries : List AllNotesEntry) :
    Option FailureReason :=
  ((sc.limitExceeded? entries).map .limitExceeded).or
    (((AllNotesEntry.surplusHasNoDestination? entries).map (.surplusHasNoDestination · true)).or
      (((AllNotesEntry.closedValuePool? entries).map .closedValuePool).or
        (sc.fundsReason? lists entries)))

variable {sc : SearchContext} {lists : SearchLists} {entries : List AllNotesEntry}

/-- For a non-empty list, `sc.fundsReason?` is the reason with the values
`AllNotesEntry.insufficientFunds? entries`. -/
theorem fundsReason?_of_ne_nil (sc : SearchContext) (lists : SearchLists) (hne : entries ≠ []) :
    sc.fundsReason? lists entries =
      (AllNotesEntry.insufficientFunds? entries).map fun s => .insufficientFunds s.1 s.2 := by
  cases entries with
  | nil => exact absurd rfl hne
  | cons e rest => rfl

/-- Every reason that `sc.fundsReason?` returns is a reason "insufficient funds". -/
theorem exists_of_fundsReason?_eq_some {reason : FailureReason}
    (h : sc.fundsReason? lists entries = some reason) :
    ∃ a r, reason = .insufficientFunds a r := by
  cases entries with
  | nil => exact ⟨_, _, (Option.some.inj h).symm⟩
  | cons e rest =>
    obtain ⟨s, _, hs⟩ := Option.map_eq_some_iff.mp h
    exact ⟨s.1, s.2, hs.symm⟩

/-- The choice returns `reason` exactly when `(sc.limitExceeded? entries).map .limitExceeded` is
`some reason`, or `sc.limitExceeded? entries` is `none` and one of three cases holds:

* `(AllNotesEntry.surplusHasNoDestination? entries).map (.surplusHasNoDestination · true)` is
  `some reason`;
* `AllNotesEntry.surplusHasNoDestination? entries` is `none`, and
  `(AllNotesEntry.closedValuePool? entries).map .closedValuePool` is `some reason`;
* `AllNotesEntry.surplusHasNoDestination? entries` and `AllNotesEntry.closedValuePool? entries` are
  `none`, and `sc.fundsReason? lists entries` is `some reason`. -/
theorem chooseReason_eq_some_iff (sc : SearchContext) (lists : SearchLists)
    (entries : List AllNotesEntry) (reason : FailureReason) :
    sc.chooseReason lists entries = some reason ↔
      (sc.limitExceeded? entries).map .limitExceeded = some reason ∨
        (sc.limitExceeded? entries = none ∧
          ((AllNotesEntry.surplusHasNoDestination? entries).map (.surplusHasNoDestination · true) =
              some reason ∨
            (AllNotesEntry.surplusHasNoDestination? entries = none ∧
              ((AllNotesEntry.closedValuePool? entries).map .closedValuePool = some reason ∨
                (AllNotesEntry.closedValuePool? entries = none ∧
                  sc.fundsReason? lists entries = some reason))))) := by
  rw [chooseReason, Option.or_eq_some_iff, Option.or_eq_some_iff, Option.or_eq_some_iff,
    Option.map_eq_none_iff, Option.map_eq_none_iff, Option.map_eq_none_iff]

/-! ## Each reason -/

/-- The reason "limit exceeded". The choice returns `.limitExceeded k` exactly when the list is
`pre ++ e :: post`, the layout of every entry of `pre` that covers the payouts is within the limits,
`e` covers the payouts, and `k` is the first limit that the layout of `e` breaks. -/
theorem chooseReason_eq_limitExceeded_iff (sc : SearchContext) (lists : SearchLists)
    (entries : List AllNotesEntry) (k : Limit) :
    sc.chooseReason lists entries = some (.limitExceeded k) ↔
      ∃ pre e post, entries = pre ++ e :: post ∧
        (∀ e' ∈ pre, e'.CoversPayouts → sc.limits.WithinLimits sc.layout (sc.entryLayout e')) ∧
        e.CoversPayouts ∧ sc.limits.firstBreak? sc.layout (sc.entryLayout e) = some k := by
  rw [← sc.limitExceeded?_eq_some_iff, chooseReason_eq_some_iff]
  constructor
  · intro h
    rcases h with h | ⟨_, h | ⟨_, h | ⟨_, h⟩⟩⟩
    · obtain ⟨k', hk', heq⟩ := Option.map_eq_some_iff.mp h
      rw [FailureReason.limitExceeded.inj heq] at hk'
      exact hk'
    · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
      nomatch heq
    · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
      nomatch heq
    · obtain ⟨_, _, heq⟩ := exists_of_fundsReason?_eq_some h
      nomatch heq
  · intro h
    exact Or.inl (by rw [h]; rfl)

/-- The reason "the surplus has no destination". The choice returns
`.surplusHasNoDestination s listed` exactly when `listed = true`, the layout of every entry that
covers the payouts is within the limits, and the list is `pre ++ e :: post`, the result of no entry
of `pre` is an error `.changeBelowThreshold s'`, and the result of `e` is the error
`.changeBelowThreshold s`. -/
theorem chooseReason_eq_surplusHasNoDestination_iff (sc : SearchContext) (lists : SearchLists)
    (entries : List AllNotesEntry) (s : Zatoshis) (listed : Bool) :
    sc.chooseReason lists entries = some (.surplusHasNoDestination s listed) ↔
      listed = true ∧
        (∀ e ∈ entries, e.CoversPayouts →
          sc.limits.WithinLimits sc.layout (sc.entryLayout e)) ∧
        ∃ pre e post, entries = pre ++ e :: post ∧
          (∀ e' ∈ pre, ∀ s', e'.result ≠ .error (.changeBelowThreshold s')) ∧
          e.result = .error (.changeBelowThreshold s) := by
  rw [← sc.limitExceeded?_eq_none_iff, ← AllNotesEntry.surplusHasNoDestination?_eq_some_iff,
    chooseReason_eq_some_iff]
  constructor
  · intro h
    rcases h with h | ⟨hl, h | ⟨_, h | ⟨_, h⟩⟩⟩
    · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
      nomatch heq
    · obtain ⟨s', hs, heq⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨rfl, hlisted⟩ := FailureReason.surplusHasNoDestination.inj heq
      exact ⟨hlisted.symm, hl, hs⟩
    · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
      nomatch heq
    · obtain ⟨_, _, heq⟩ := exists_of_fundsReason?_eq_some h
      nomatch heq
  · intro ⟨hlisted, hl, hs⟩
    exact Or.inr ⟨hl, Or.inl (by rw [hs, hlisted]; rfl)⟩

/-- The reason "closed value pool". The choice returns `.closedValuePool x` exactly when the layout
of every entry that covers the payouts is within the limits, the result of no entry is an error
`.changeBelowThreshold s`, and the list is `pre ++ e :: post`, the result of no entry of `pre` is an
error `.closedPoolDeposit y r`, and the result of `e` is the error `.closedPoolDeposit x r` for some
amount `r`. -/
theorem chooseReason_eq_closedValuePool_iff (sc : SearchContext) (lists : SearchLists)
    (entries : List AllNotesEntry) (x : Pool) :
    sc.chooseReason lists entries = some (.closedValuePool x) ↔
      (∀ e ∈ entries, e.CoversPayouts → sc.limits.WithinLimits sc.layout (sc.entryLayout e)) ∧
        (∀ e ∈ entries, ∀ s, e.result ≠ .error (.changeBelowThreshold s)) ∧
        ∃ pre e post, entries = pre ++ e :: post ∧
          (∀ e' ∈ pre, ∀ y r, e'.result ≠ .error (.closedPoolDeposit y r)) ∧
          ∃ r, e.result = .error (.closedPoolDeposit x r) := by
  rw [← sc.limitExceeded?_eq_none_iff, ← AllNotesEntry.surplusHasNoDestination?_eq_none_iff,
    ← AllNotesEntry.closedValuePool?_eq_some_iff,
    chooseReason_eq_some_iff]
  constructor
  · intro h
    rcases h with h | ⟨hl, h | ⟨hn, h | ⟨_, h⟩⟩⟩
    · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
      nomatch heq
    · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
      nomatch heq
    · obtain ⟨x', hx', heq⟩ := Option.map_eq_some_iff.mp h
      rw [FailureReason.closedValuePool.inj heq] at hx'
      exact ⟨hl, hn, hx'⟩
    · obtain ⟨_, _, heq⟩ := exists_of_fundsReason?_eq_some h
      nomatch heq
  · intro ⟨hl, hn, hx⟩
    exact Or.inr ⟨hl, Or.inr ⟨hn, Or.inl (by rw [hx]; rfl)⟩⟩

/-- The reason "insufficient funds" without a pair. For the empty list, the choice returns the
reason "insufficient funds" with the sum 0 and the required amount `sc.noPairRequired? lists`. -/
theorem chooseReason_nil (sc : SearchContext) (lists : SearchLists) :
    sc.chooseReason lists [] = some
      (.insufficientFunds ⟨0, Nat.zero_le _⟩ (sc.noPairRequired? lists)) :=
  rfl

/-- The reason "insufficient funds" with entries. For a non-empty list, the choice returns
`.insufficientFunds a r` exactly when `e.shortfall?` is not `none` for every entry `e` of the list,
and the list is `pre ++ e :: post` with `e.shortfall? = some (a, r)`, the rank of `e` at most the
rank of every entry of the list, and less than the rank of every entry of `pre`. Then no entry
covers the payouts, and the result of no entry is an error `.closedPoolDeposit y r'`, so no earlier
reason applies. -/
theorem chooseReason_eq_insufficientFunds_iff (sc : SearchContext) (lists : SearchLists)
    {entries : List AllNotesEntry} (hne : entries ≠ []) (a : Zatoshis) (r : Option Zatoshis) :
    sc.chooseReason lists entries = some (.insufficientFunds a r) ↔
      (∀ e ∈ entries, e.shortfall?.isSome = true) ∧
        ∃ pre e post, entries = pre ++ e :: post ∧ e.shortfall? = some (a, r) ∧
          (∀ e' ∈ entries, e.rank ≤ e'.rank) ∧ ∀ e' ∈ pre, e.rank < e'.rank := by
  rw [← AllNotesEntry.insufficientFunds?_eq_some_iff, chooseReason_eq_some_iff,
    fundsReason?_of_ne_nil sc lists hne]
  constructor
  · intro h
    rcases h with h | ⟨_, h | ⟨_, h | ⟨_, h⟩⟩⟩
    · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
      nomatch heq
    · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
      nomatch heq
    · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
      nomatch heq
    · obtain ⟨s, hs, heq⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨ha, hr⟩ := FailureReason.insufficientFunds.inj heq
      rw [← ha, ← hr]
      exact hs
  · intro h
    obtain ⟨hall, _⟩ := (AllNotesEntry.insufficientFunds?_eq_some_iff entries (a, r)).mp h
    have hl : sc.limitExceeded? entries = none := (sc.limitExceeded?_eq_none_iff entries).mpr
      fun e he hc => absurd hc (AllNotesEntry.not_coversPayouts_of_shortfall?_isSome (hall e he))
    have hx : AllNotesEntry.closedValuePool? entries = none :=
      (AllNotesEntry.closedValuePool?_eq_none_iff entries).mpr
        fun e he => AllNotesEntry.result_ne_closedPoolDeposit_of_shortfall?_isSome (hall e he)
    have hn : AllNotesEntry.surplusHasNoDestination? entries = none :=
      (AllNotesEntry.surplusHasNoDestination?_eq_none_iff entries).mpr fun e he s hs =>
        AllNotesEntry.not_coversPayouts_of_shortfall?_isSome (hall e he) (Or.inr ⟨s, hs⟩)
    exact Or.inr ⟨hl, Or.inr ⟨hn, Or.inr ⟨hx, by rw [h]; rfl⟩⟩⟩

/-- The facts of the entry from which the wallet reads the values of the reason "insufficient
funds". Let the list be non-empty, and let the choice return `.insufficientFunds a r`. Then the list
is `pre ++ e :: post` with `e.shortfall? = some (a, r)`, and:

* no entry with a present required amount has a smaller excess of the required amount over the sum
  of the input totals than `e`, where the excess for the values `(a, some z)` is `z.val - a.val`;
* if the required amount `r` is absent, the required amount of every entry is absent;
* no entry of `pre` has the same excess and the same presence of the required amount. -/
theorem chooseReason_insufficientFunds_facts {entries : List AllNotesEntry} (hne : entries ≠ [])
    {a : Zatoshis} {r : Option Zatoshis}
    (h : sc.chooseReason lists entries = some (.insufficientFunds a r)) :
    ∃ pre e post, entries = pre ++ e :: post ∧ e.shortfall? = some (a, r) ∧
      (∀ e' ∈ entries, ∀ a' r', e'.shortfall? = some (a', some r') →
        ∀ rv, r = some rv → rv.val - a.val ≤ r'.val - a'.val) ∧
      (r = none → ∀ e' ∈ entries, ∀ a' r', e'.shortfall? = some (a', r') → r' = none) ∧
      ∀ e' ∈ pre, ∀ a' r', e'.shortfall? = some (a', r') →
        r'.map (fun z => z.val - a'.val) ≠ r.map (fun z => z.val - a.val) := by
  obtain ⟨_, pre, e, post, hl, hs, hle, hlt⟩ :=
    (sc.chooseReason_eq_insufficientFunds_iff lists hne a r).mp h
  refine ⟨pre, e, post, hl, hs, ?_, ?_, ?_⟩
  · intro e' he' a' r' hs' rv hr
    rw [hr] at hs
    have hrank := hle e' he'
    rw [AllNotesEntry.rank_of_present hs, AllNotesEntry.rank_of_present hs'] at hrank
    exact hrank
  · intro hr e' he' a' r' hs'
    rw [hr] at hs
    cases r' with
    | none => rfl
    | some rv' =>
      have hrank := hle e' he'
      rw [AllNotesEntry.rank_of_absent hs, AllNotesEntry.rank_of_present hs'] at hrank
      have hmax := rv'.le_max
      omega
  · intro e' he' a' r' hs' heq
    have hrank := hlt e' he'
    cases r with
    | none =>
      cases r' with
      | none =>
        rw [AllNotesEntry.rank_of_absent hs, AllNotesEntry.rank_of_absent hs'] at hrank
        exact Nat.lt_irrefl _ hrank
      | some rv' => nomatch heq
    | some rv =>
      cases r' with
      | none => nomatch heq
      | some rv' =>
        rw [AllNotesEntry.rank_of_present hs, AllNotesEntry.rank_of_present hs'] at hrank
        have hd : rv'.val - a'.val = rv.val - a.val := Option.some.inj heq
        omega

/-! ## No reason, and the cases -/

/-- No reason applies. The choice returns `none` exactly when the list is not empty, the layout of
every entry that covers the payouts is within the limits, the result of no entry is an error
`.changeBelowThreshold s` or `.closedPoolDeposit y r`, and `e.shortfall?` is `none` for some entry
`e`. -/
theorem chooseReason_eq_none_iff (sc : SearchContext) (lists : SearchLists)
    (entries : List AllNotesEntry) :
    sc.chooseReason lists entries = none ↔
      entries ≠ [] ∧
        (∀ e ∈ entries, e.CoversPayouts → sc.limits.WithinLimits sc.layout (sc.entryLayout e)) ∧
        (∀ e ∈ entries, ∀ s, e.result ≠ .error (.changeBelowThreshold s)) ∧
        (∀ e ∈ entries, ∀ y r, e.result ≠ .error (.closedPoolDeposit y r)) ∧
        ∃ e ∈ entries, e.shortfall? = none := by
  rw [← sc.limitExceeded?_eq_none_iff, ← AllNotesEntry.surplusHasNoDestination?_eq_none_iff,
    ← AllNotesEntry.closedValuePool?_eq_none_iff, chooseReason, Option.or_eq_none_iff,
    Option.or_eq_none_iff, Option.or_eq_none_iff, Option.map_eq_none_iff, Option.map_eq_none_iff,
    Option.map_eq_none_iff]
  cases entries with
  | nil =>
    refine ⟨fun ⟨_, _, _, h⟩ => (nomatch h), fun ⟨h, _⟩ => absurd rfl h⟩
  | cons e rest =>
    rw [fundsReason?_of_ne_nil sc lists (List.cons_ne_nil e rest), Option.map_eq_none_iff,
      AllNotesEntry.insufficientFunds?_eq_none_iff]
    constructor
    · intro ⟨hl, hn, hx, h⟩
      rcases h with h | h
      · nomatch h
      · exact ⟨List.cons_ne_nil e rest, hl, hn, hx, h⟩
    · intro ⟨_, hl, hn, hx, h⟩
      exact ⟨hl, hn, hx, Or.inr h⟩

/-- The choice never returns the reason "change would be dust". -/
theorem chooseReason_ne_changeWouldBeDust (sc : SearchContext) (lists : SearchLists)
    (entries : List AllNotesEntry) (s : Zatoshis) (t : Option Zatoshis) :
    sc.chooseReason lists entries ≠ some (.changeWouldBeDust s t) := by
  intro h
  rcases (chooseReason_eq_some_iff sc lists entries _).mp h with
    h | ⟨_, h | ⟨_, h | ⟨_, h⟩⟩⟩
  · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
    nomatch heq
  · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
    nomatch heq
  · obtain ⟨_, _, heq⟩ := Option.map_eq_some_iff.mp h
    nomatch heq
  · obtain ⟨_, _, heq⟩ := exists_of_fundsReason?_eq_some h
    nomatch heq

/-- The cases of the choice. The choice returns the reason "limit exceeded", the reason "the surplus
has no destination", the reason "closed value pool", the reason "insufficient funds", or `none`.
These five cases exclude one another, and the condition of each is in a theorem of this module. -/
theorem chooseReason_cases (sc : SearchContext) (lists : SearchLists)
    (entries : List AllNotesEntry) :
    (∃ k, sc.chooseReason lists entries = some (.limitExceeded k)) ∨
      (∃ s listed, sc.chooseReason lists entries = some (.surplusHasNoDestination s listed)) ∨
      (∃ x, sc.chooseReason lists entries = some (.closedValuePool x)) ∨
      (∃ a r, sc.chooseReason lists entries = some (.insufficientFunds a r)) ∨
      sc.chooseReason lists entries = none := by
  cases h : sc.chooseReason lists entries with
  | none => exact Or.inr (Or.inr (Or.inr (Or.inr rfl)))
  | some reason =>
    cases reason with
    | changeWouldBeDust s t =>
      exact absurd h (sc.chooseReason_ne_changeWouldBeDust lists entries s t)
    | surplusHasNoDestination s listed => exact Or.inr (Or.inl ⟨s, listed, rfl⟩)
    | limitExceeded k => exact Or.inl ⟨k, rfl⟩
    | closedValuePool x => exact Or.inr (Or.inr (Or.inl ⟨x, rfl⟩))
    | insufficientFunds a r => exact Or.inr (Or.inr (Or.inr (Or.inl ⟨a, r, rfl⟩)))

end SearchContext

end InputSelection
