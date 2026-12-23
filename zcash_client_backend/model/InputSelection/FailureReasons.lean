import InputSelection.ReportCalls
import InputSelection.RequestChecks
import InputSelection.ListMinOn

/-!
# The reasons of a failure, and the values of each reason

This module defines the reasons that the wallet reports when the search over the attempts of a
request has no result (`FailureReason`), and the values from which the wallet chooses a reason.

* "Change would be dust" holds the surplus of the record and the change threshold of its change
  mode, when that change mode has one.
* "Limit exceeded" holds a limit. The wallet reads it from the first entry of the all-notes calls
  that covers the payouts (`AllNotesEntry.CoversPayouts`) and whose layout breaks a limit
  (`SearchContext.entryBreak?`, `SearchContext.limitExceeded?`).
* "Closed value pool" holds a value pool. The wallet reads it from the first entry whose result is
  the error `ModeError.closedPoolDeposit` (`AllNotesEntry.closedPool?`,
  `AllNotesEntry.closedValuePool?`).
* "Insufficient funds" holds the sum of the input totals and the required amount of one entry with
  the error `ModeError.valueTooLow` (`AllNotesEntry.shortfall?`): the first entry with the least
  rank (`AllNotesEntry.rank`, `AllNotesEntry.insufficientFunds?`). Without a pair, it holds the sum
  0 and the least value of the payouts with the ZIP 233 amount plus the mode fee over the potential
  attempts (`SearchContext.potentialValues`, `SearchContext.noPairRequired?`).

The choice of the reason from these values is in the module `ReasonChoice`.

The module holds the value of each function in each case: for one entry
(`AllNotesEntry.closedPool?_eq_some_iff`, `AllNotesEntry.shortfall?_eq_some_iff`,
`AllNotesEntry.rank_of_present`, `AllNotesEntry.rank_of_absent`,
`SearchContext.entryBreak?_eq_some_iff`, `SearchContext.entryBreak?_eq_none_iff`), with the facts of
an entry with the error `ModeError.valueTooLow` (`AllNotesEntry.exists_result_eq_valueTooLow`,
`AllNotesEntry.not_coversPayouts_of_shortfall?_isSome`,
`AllNotesEntry.result_ne_closedPoolDeposit_of_shortfall?_isSome`); for a list of entries
(`SearchContext.limitExceeded?_eq_some_iff`, `SearchContext.limitExceeded?_eq_none_iff`,
`AllNotesEntry.closedValuePool?_eq_some_iff`, `AllNotesEntry.closedValuePool?_eq_none_iff`,
`AllNotesEntry.insufficientFunds?_eq_some_iff`, `AllNotesEntry.insufficientFunds?_eq_none_iff`); and
for the case without a pair (`SearchContext.potentialValue?_eq_some_iff`,
`SearchContext.mem_potentialValues_iff`, `SearchContext.noPairRequired?_eq_some_iff`,
`SearchContext.noPairRequired?_eq_none_iff`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The reasons -/

/-- The reason of a failure: why the search over the attempts of a request has no result. -/
inductive FailureReason where
  /-- Change would be dust: the wallet recorded a candidate whose surplus `surplus` rule V1 does not
  admit. The amount `changeThreshold` is the change threshold of the change mode of the record, when
  that change threshold is at most `MAX_MONEY`, and `none` otherwise. -/
  | changeWouldBeDust (surplus : Zatoshis) (changeThreshold : Option Zatoshis)
  /-- Limit exceeded. The wallet takes the first entry that covers the payouts and whose layout
  breaks a limit. `limit` is the first limit that the layout of that entry breaks. -/
  | limitExceeded (limit : Limit)
  /-- Closed value pool: an all-notes call fails rule V2, first at the value pool `valuePool`. -/
  | closedValuePool (valuePool : Pool)
  /-- Insufficient funds. With entries, every all-notes call fails rule V0: `available` is the sum
  of the input totals of the all-notes candidate of one entry, and `required` is the payouts with
  the ZIP 233 amount plus the mode fee of that entry, when that value is at most `MAX_MONEY`, and
  `none` otherwise. Without a pair, `available` is 0, and `required` is the least value, over the
  potential attempts, of the payouts with the ZIP 233 amount plus the mode fee, when that value is
  at most `MAX_MONEY`, and `none` otherwise. That least value can be 0, so the reason can hold the
  sum 0 and the required amount 0. -/
  | insufficientFunds (available : Zatoshis) (required : Option Zatoshis)
  deriving DecidableEq, Repr

/-- The spend counts with one spend in each source value pool of a potential attempt. The argument
`p` is the potential attempt. The result is 1 in the notes of each value pool `x` with
`p.sources x = true`, and 0 in every other input class. -/
def PotentialAttempt.oneSpendCounts (p : PotentialAttempt) : SpendCounts :=
  InputClass.ofPools (fun x => if p.sources x then 1 else 0) 0

namespace AllNotesEntry

/-! ## The values of an entry -/

/-- An entry covers the payouts. The argument `e` is the entry. The proposition is that the result
of `e` is a balance, or the error `.changeBelowThreshold s` for some amount `s`. -/
def CoversPayouts (e : AllNotesEntry) : Prop :=
  (∃ b, e.result = .ok b) ∨ ∃ s, e.result = .error (.changeBelowThreshold s)

/-- An entry whose result is an error other than `.changeBelowThreshold s` does not cover the
payouts. -/
theorem not_coversPayouts_of_error {e : AllNotesEntry} {err : ModeError}
    (h : e.result = .error err) (hne : ∀ s, err ≠ .changeBelowThreshold s) :
    ¬ e.CoversPayouts := by
  rintro (⟨b, hb⟩ | ⟨s, hs⟩)
  · rw [h] at hb
    nomatch hb
  · rw [h] at hs
    exact hne s (Except.error.inj hs)

/-- `CoversPayouts` is decidable. The instance is defined by cases on the result of the entry, so
`decide` can evaluate it. -/
instance instDecidableCoversPayouts (e : AllNotesEntry) : Decidable e.CoversPayouts :=
  match h : e.result with
  | .ok b => isTrue (.inl ⟨b, h⟩)
  | .error (.changeBelowThreshold s) => isTrue (.inr ⟨s, h⟩)
  | .error .changeModeNotPermitted => isFalse (not_coversPayouts_of_error h fun _ h' => nomatch h')
  | .error .feeUnavailable => isFalse (not_coversPayouts_of_error h fun _ h' => nomatch h')
  | .error .inputTotalOutOfRange => isFalse (not_coversPayouts_of_error h fun _ h' => nomatch h')
  | .error (.valueTooLow _) => isFalse (not_coversPayouts_of_error h fun _ h' => nomatch h')
  | .error (.closedPoolDeposit _ _) =>
    isFalse (not_coversPayouts_of_error h fun _ h' => nomatch h')

/-- The value pool of an entry for the reason "closed value pool". The argument `e` is the entry.
The result is `some x` when the result of `e` is the error `.closedPoolDeposit x r`, and `none`
otherwise. -/
def closedPool? (e : AllNotesEntry) : Option Pool :=
  match e.result with
  | .error (.closedPoolDeposit x _) => some x
  | _ => none

/-- `e.closedPool?` is `some x` exactly when the result of `e` is the error `.closedPoolDeposit x r`
for some amount `r`. -/
theorem closedPool?_eq_some_iff (e : AllNotesEntry) (x : Pool) :
    e.closedPool? = some x ↔ ∃ r, e.result = .error (.closedPoolDeposit x r) := by
  constructor
  · intro h
    unfold closedPool? at h
    split at h
    next y r hres =>
      rw [Option.some.injEq] at h
      exact ⟨r, by rw [hres, h]⟩
    next => nomatch h
  · intro ⟨r, h⟩
    rw [closedPool?, h]

/-- The values of an entry for the reason "insufficient funds". The argument `e` is the entry. When
the result of `e` is the error `.valueTooLow required` and the sum of the input totals of the
candidate of `e` is at most `MAX_MONEY`, the result is `some (available, required)`, with the
amount `available` of that sum. Otherwise the result is `none`. -/
def shortfall? (e : AllNotesEntry) : Option (Zatoshis × Option Zatoshis) :=
  match e.result with
  | .error (.valueTooLow required) =>
    (Zatoshis.ofNat? (sumClasses e.candidate.totals)).map fun available => (available, required)
  | _ => none

/-- `e.shortfall?` is `some (a, r)` exactly when the result of `e` is the error `.valueTooLow r` and
the value of `a` is the sum of the input totals of the candidate of `e`. -/
theorem shortfall?_eq_some_iff (e : AllNotesEntry) (a : Zatoshis) (r : Option Zatoshis) :
    e.shortfall? = some (a, r) ↔
      e.result = .error (.valueTooLow r) ∧ a.val = sumClasses e.candidate.totals := by
  constructor
  · intro h
    unfold shortfall? at h
    split at h
    next r' hres =>
      obtain ⟨a', ha', hpair⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨ha, hr⟩ := Prod.mk.inj hpair
      rw [← ha, ← hr]
      exact ⟨hres, Zatoshis.val_of_ofNat?_eq_some ha'⟩
    next => nomatch h
  · intro ⟨hr, ha⟩
    rw [shortfall?, hr]
    exact Option.map_eq_some_iff.mpr ⟨a, Zatoshis.ofNat?_eq_some_iff.mpr ha, rfl⟩

/-- An entry for which `e.shortfall?` is not `none` has a result `.error (.valueTooLow r)`. -/
theorem exists_result_eq_valueTooLow {e : AllNotesEntry} (h : e.shortfall?.isSome = true) :
    ∃ r, e.result = .error (.valueTooLow r) := by
  obtain ⟨⟨a, r⟩, hs⟩ := Option.isSome_iff_exists.mp h
  obtain ⟨hr, _⟩ := (e.shortfall?_eq_some_iff a r).mp hs
  exact ⟨r, hr⟩

/-- An entry for which `e.shortfall?` is not `none` does not cover the payouts. -/
theorem not_coversPayouts_of_shortfall?_isSome {e : AllNotesEntry}
    (h : e.shortfall?.isSome = true) : ¬ e.CoversPayouts := by
  obtain ⟨r, hr⟩ := exists_result_eq_valueTooLow h
  exact not_coversPayouts_of_error hr fun _ h' => nomatch h'

/-- The result of an entry for which `e.shortfall?` is not `none` is not an error
`.closedPoolDeposit y r'`. -/
theorem result_ne_closedPoolDeposit_of_shortfall?_isSome {e : AllNotesEntry}
    (h : e.shortfall?.isSome = true) (y : Pool) (r' : Option Zatoshis) :
    e.result ≠ .error (.closedPoolDeposit y r') := by
  obtain ⟨r, hr⟩ := exists_result_eq_valueTooLow h
  rw [hr]
  exact fun h' => nomatch h'

/-- The rank of an entry in the comparison of the reason "insufficient funds". The argument `e` is
the entry. When `e.shortfall?` is `some (a, some r)`, the result is `r.val - a.val`: the amount by
which the required amount exceeds the sum of the input totals, and 0 when it does not exceed the
sum. Otherwise the result is `MAX_MONEY + 1`. Every amount by which a required amount exceeds a sum
is at most `MAX_MONEY`, so an entry with an absent required amount has a greater rank than every
entry with a present required amount. An implementation can compare the pairs (the required amount
is absent, the excess) in lexicographic order, with `false` before `true`. It finds the same
entry. -/
def rank (e : AllNotesEntry) : Nat :=
  match e.shortfall? with
  | some (a, some r) => r.val - a.val
  | _ => MAX_MONEY + 1

/-- An entry with the values `(a, some r)` has the rank `r.val - a.val`. -/
theorem rank_of_present {e : AllNotesEntry} {a r : Zatoshis}
    (h : e.shortfall? = some (a, some r)) : e.rank = r.val - a.val := by
  rw [rank, h]

/-- An entry with the values `(a, none)` has the rank `MAX_MONEY + 1`. -/
theorem rank_of_absent {e : AllNotesEntry} {a : Zatoshis} (h : e.shortfall? = some (a, none)) :
    e.rank = MAX_MONEY + 1 := by
  rw [rank, h]

/-! ## The values of a list of entries -/

/-- The value pool of the reason "closed value pool" for a list of entries. The argument `entries`
is the list. The result is `e.closedPool?` for the first entry `e` of the list for which it is not
`none`, and `none` when there is no such entry. -/
def closedValuePool? (entries : List AllNotesEntry) : Option Pool :=
  entries.findSome? closedPool?

/-- The values of the reason "insufficient funds" for a non-empty list of entries. The argument
`entries` is the list. When `e.shortfall?` is not `none` for every entry `e` of the list, the result
is the value of `e.shortfall?` for the first entry `e` of the list with the least rank. Otherwise
the result is `none`. The result is `none` for the empty list. -/
def insufficientFunds? (entries : List AllNotesEntry) : Option (Zatoshis × Option Zatoshis) :=
  if entries.all fun e => e.shortfall?.isSome then
    (entries.minOn? rank).bind shortfall?
  else none

/-- The values of the reason "insufficient funds". `insufficientFunds? entries` is `some s` exactly
when `e.shortfall?` is not `none` for every entry `e` of the list, and the list is
`pre ++ e :: post` with `e.shortfall? = some s`, the rank of `e` at most the rank of every entry of
the list, and less than the rank of every entry of `pre`. -/
theorem insufficientFunds?_eq_some_iff (entries : List AllNotesEntry)
    (s : Zatoshis × Option Zatoshis) :
    insufficientFunds? entries = some s ↔
      (∀ e ∈ entries, e.shortfall?.isSome = true) ∧
        ∃ pre e post, entries = pre ++ e :: post ∧ e.shortfall? = some s ∧
          (∀ e' ∈ entries, e.rank ≤ e'.rank) ∧ ∀ e' ∈ pre, e.rank < e'.rank := by
  unfold insufficientFunds?
  by_cases hall : (entries.all fun e => e.shortfall?.isSome) = true
  · rw [ite_eq_left hall, Option.bind_eq_some_iff]
    have hall' := List.all_eq_true.mp hall
    constructor
    · intro ⟨e, he, hs⟩
      obtain ⟨pre, post, hl, hle, hlt⟩ := ListMinOn.minOn?_eq_some_iff.mp he
      exact ⟨hall', pre, e, post, hl, hs, hle, hlt⟩
    · intro ⟨_, pre, e, post, hl, hs, hle, hlt⟩
      exact ⟨e, ListMinOn.minOn?_eq_some_iff.mpr ⟨pre, post, hl, hle, hlt⟩, hs⟩
  · rw [ite_eq_right hall]
    refine ⟨fun h => (nomatch h), fun ⟨hsome, _⟩ => absurd (List.all_eq_true.mpr hsome) hall⟩

/-- The value pool of the reason "closed value pool" for a list of entries is `some x` exactly when
the list is `pre ++ e :: post`, the result of no entry of `pre` is an error
`.closedPoolDeposit y r`, and the result of `e` is the error `.closedPoolDeposit x r` for some
amount `r`. -/
theorem closedValuePool?_eq_some_iff (entries : List AllNotesEntry) (x : Pool) :
    closedValuePool? entries = some x ↔
      ∃ pre e post, entries = pre ++ e :: post ∧
        (∀ e' ∈ pre, ∀ y r, e'.result ≠ .error (.closedPoolDeposit y r)) ∧
        ∃ r, e.result = .error (.closedPoolDeposit x r) := by
  rw [closedValuePool?, List.findSome?_eq_some_iff]
  constructor
  · intro ⟨pre, e, post, hl, he, hpre⟩
    refine ⟨pre, e, post, hl, fun e' he' y r hr => ?_, (e.closedPool?_eq_some_iff x).mp he⟩
    have hsome := (e'.closedPool?_eq_some_iff y).mpr ⟨r, hr⟩
    rw [hpre e' he'] at hsome
    nomatch hsome
  · intro ⟨pre, e, post, hl, hpre, he⟩
    refine ⟨pre, e, post, hl, (e.closedPool?_eq_some_iff x).mpr he, fun e' he' => ?_⟩
    cases hc : e'.closedPool? with
    | none => rfl
    | some y =>
      obtain ⟨r, hr⟩ := (e'.closedPool?_eq_some_iff y).mp hc
      exact absurd hr (hpre e' he' y r)

/-- The value pool of the reason "closed value pool" for a list of entries is `none` exactly when
the result of no entry of the list is an error `.closedPoolDeposit y r`. -/
theorem closedValuePool?_eq_none_iff (entries : List AllNotesEntry) :
    closedValuePool? entries = none ↔
      ∀ e ∈ entries, ∀ y r, e.result ≠ .error (.closedPoolDeposit y r) := by
  rw [closedValuePool?, List.findSome?_eq_none_iff]
  constructor
  · intro h e he y r hr
    have hsome := (e.closedPool?_eq_some_iff y).mpr ⟨r, hr⟩
    rw [h e he] at hsome
    nomatch hsome
  · intro h e he
    cases hc : e.closedPool? with
    | none => rfl
    | some y =>
      obtain ⟨r, hr⟩ := (e.closedPool?_eq_some_iff y).mp hc
      exact absurd hr (h e he y r)

/-- The values of the reason "insufficient funds" for a list of entries are `none` exactly when the
list is empty or `e.shortfall?` is `none` for some entry `e` of the list. -/
theorem insufficientFunds?_eq_none_iff (entries : List AllNotesEntry) :
    insufficientFunds? entries = none ↔ entries = [] ∨ ∃ e ∈ entries, e.shortfall? = none := by
  unfold insufficientFunds?
  by_cases hall : (entries.all fun e => e.shortfall?.isSome) = true
  · rw [ite_eq_left hall]
    have hall' := List.all_eq_true.mp hall
    cases hmin : entries.minOn? rank with
    | none =>
      have hnil : entries = [] := Decidable.byContradiction fun hne => by
        have hsome := List.isSome_minOn?_iff (f := rank).mpr hne
        rw [hmin] at hsome
        nomatch hsome
      exact ⟨fun _ => Or.inl hnil, fun _ => rfl⟩
    | some e =>
      have he : e ∈ entries := List.minOn?_mem hmin
      obtain ⟨s, hs⟩ := Option.isSome_iff_exists.mp (hall' e he)
      rw [Option.bind_some, hs]
      refine ⟨fun h => (nomatch h), fun h => ?_⟩
      rcases h with hnil | ⟨e', he', hnone⟩
      · rw [hnil] at he
        exact absurd he List.not_mem_nil
      · have hsome := hall' e' he'
        rw [hnone] at hsome
        nomatch hsome
  · rw [ite_eq_right hall]
    refine ⟨fun _ => Or.inr ?_, fun _ => rfl⟩
    rw [Bool.not_eq_true, List.all_eq_false] at hall
    obtain ⟨e, he, hnot⟩ := hall
    exact ⟨e, he, Option.not_isSome_iff_eq_none.mp hnot⟩

end AllNotesEntry

namespace SearchContext

/-! ## The reason "limit exceeded" -/

/-- The layout of an entry. The argument `sc` is the fixed context, and `e` is the entry. The result
is the layout of the spend counts of the candidate of `e` in its change mode, in the rule context of
its attempt: `sc.layout.layout (sc.attemptContext e.attempt) e.changeMode e.candidate.counts`. -/
def entryLayout (sc : SearchContext) (e : AllNotesEntry) : TransactionLayout :=
  sc.layout.layout (sc.attemptContext e.attempt) e.changeMode e.candidate.counts

/-- The limit of an entry for the reason "limit exceeded". The argument `sc` is the fixed context,
and `e` is the entry. When `e` covers the payouts, the result is the first limit that the layout of
`e` breaks (`Limits.firstBreak?`), and `none` when the layout is within the limits. When `e` does
not cover the payouts, the result is `none`. -/
def entryBreak? (sc : SearchContext) (e : AllNotesEntry) : Option Limit :=
  if e.CoversPayouts then sc.limits.firstBreak? sc.layout (sc.entryLayout e) else none

/-- The limit of the reason "limit exceeded" for a list of entries. The argument `sc` is the fixed
context, and `entries` is the list. The result is `sc.entryBreak? e` for the first entry `e` of the
list for which it is not `none`, and `none` when there is no such entry. -/
def limitExceeded? (sc : SearchContext) (entries : List AllNotesEntry) : Option Limit :=
  entries.findSome? sc.entryBreak?

/-- `sc.entryBreak? e` is `some k` exactly when `e` covers the payouts and `k` is the first limit
that the layout of `e` breaks. -/
theorem entryBreak?_eq_some_iff (sc : SearchContext) (e : AllNotesEntry) (k : Limit) :
    sc.entryBreak? e = some k ↔
      e.CoversPayouts ∧ sc.limits.firstBreak? sc.layout (sc.entryLayout e) = some k := by
  unfold entryBreak?
  by_cases hc : e.CoversPayouts
  · rw [ite_eq_left hc]
    exact ⟨fun h => ⟨hc, h⟩, fun ⟨_, h⟩ => h⟩
  · rw [ite_eq_right hc]
    exact ⟨fun h => (nomatch h), fun ⟨h, _⟩ => absurd h hc⟩

/-- `sc.entryBreak? e` is `none` exactly when the layout of `e` is within the limits whenever `e`
covers the payouts. -/
theorem entryBreak?_eq_none_iff (sc : SearchContext) (e : AllNotesEntry) :
    sc.entryBreak? e = none ↔
      (e.CoversPayouts → sc.limits.WithinLimits sc.layout (sc.entryLayout e)) := by
  unfold entryBreak?
  by_cases hc : e.CoversPayouts
  · rw [ite_eq_left hc, Limits.firstBreak?_eq_none_iff]
    exact ⟨fun h _ => h, fun h => h hc⟩
  · rw [ite_eq_right hc]
    exact ⟨fun _ h => absurd h hc, fun _ => rfl⟩

/-- The limit of the reason "limit exceeded" for a list of entries is `some k` exactly when the list
is `pre ++ e :: post`, the layout of every entry of `pre` that covers the payouts is within the
limits, `e` covers the payouts, and `k` is the first limit that the layout of `e` breaks. -/
theorem limitExceeded?_eq_some_iff (sc : SearchContext) (entries : List AllNotesEntry) (k : Limit) :
    sc.limitExceeded? entries = some k ↔
      ∃ pre e post, entries = pre ++ e :: post ∧
        (∀ e' ∈ pre, e'.CoversPayouts → sc.limits.WithinLimits sc.layout (sc.entryLayout e')) ∧
        e.CoversPayouts ∧ sc.limits.firstBreak? sc.layout (sc.entryLayout e) = some k := by
  rw [limitExceeded?, List.findSome?_eq_some_iff]
  constructor
  · intro ⟨pre, e, post, hl, he, hpre⟩
    obtain ⟨hc, hk⟩ := (sc.entryBreak?_eq_some_iff e k).mp he
    exact ⟨pre, e, post, hl, fun e' he' => (sc.entryBreak?_eq_none_iff e').mp (hpre e' he'), hc, hk⟩
  · intro ⟨pre, e, post, hl, hpre, hc, hk⟩
    exact ⟨pre, e, post, hl, (sc.entryBreak?_eq_some_iff e k).mpr ⟨hc, hk⟩,
      fun e' he' => (sc.entryBreak?_eq_none_iff e').mpr (hpre e' he')⟩

/-- The limit of the reason "limit exceeded" for a list of entries is `none` exactly when the layout
of every entry of the list that covers the payouts is within the limits. -/
theorem limitExceeded?_eq_none_iff (sc : SearchContext) (entries : List AllNotesEntry) :
    sc.limitExceeded? entries = none ↔
      ∀ e ∈ entries, e.CoversPayouts → sc.limits.WithinLimits sc.layout (sc.entryLayout e) := by
  rw [limitExceeded?, List.findSome?_eq_none_iff]
  exact forall_congr' fun e => imp_congr_right fun _ => sc.entryBreak?_eq_none_iff e

/-! ## The reason "insufficient funds" without a pair -/

/-- The value of a potential attempt and a change mode for the reason "insufficient funds" without a
pair. The argument `sc` is the fixed context, `p` is the potential attempt, and `m` is the change
mode. When the checked mode fee of `m` and `p.oneSpendCounts`, in the rule context of the kind of
`p`, holds the amount `fee`, the result is `sc.payouts.total + fee.val`: the payouts with the ZIP
233 amount, plus the mode fee. When the checked mode fee is absent, the result is `none`. -/
def potentialValue? (sc : SearchContext) (p : PotentialAttempt) (m : ChangeMode) : Option Nat :=
  (sc.layout.modeFeeUnder? sc.feeRule (sc.ruleContext p.kind) m p.oneSpendCounts).map
    fun fee => sc.payouts.total + fee.val

/-- The values for the reason "insufficient funds" without a pair. The argument `sc` is the fixed
context. The result holds `sc.potentialValue? p m` for each potential attempt `p` of
`sc.potentialAttempts` and each change mode `m` of `sc.oneOutputModes p.kind p.sources` for which it
is not `none`. -/
def potentialValues (sc : SearchContext) : List Nat :=
  sc.potentialAttempts.flatMap fun p =>
    (sc.oneOutputModes p.kind p.sources).filterMap (sc.potentialValue? p)

/-- The required amount of the reason "insufficient funds" without a pair. The argument `sc` is the
fixed context. The result is the least value of `sc.potentialValues`, as an amount, when that value
is at most `MAX_MONEY`. The result is `none` when the list is empty, and when its least value
exceeds `MAX_MONEY`. -/
def noPairRequired? (sc : SearchContext) : Option Zatoshis :=
  sc.potentialValues.min?.bind Zatoshis.ofNat?

/-- `sc.potentialValue? p m` is `some v` exactly when the mode fee of `m` and `p.oneSpendCounts`
in the rule context of the kind of `p` is at most `MAX_MONEY`, and `v` is the payouts with the
ZIP 233 amount plus that mode fee. -/
theorem potentialValue?_eq_some_iff (sc : SearchContext) (p : PotentialAttempt) (m : ChangeMode)
    (v : Nat) :
    sc.potentialValue? p m = some v ↔
      sc.layout.modeFeeUnder sc.feeRule (sc.ruleContext p.kind) m p.oneSpendCounts ≤
          MAX_MONEY ∧
        v = sc.payouts.total +
          sc.layout.modeFeeUnder sc.feeRule (sc.ruleContext p.kind) m p.oneSpendCounts := by
  rw [potentialValue?, Option.map_eq_some_iff]
  constructor
  · intro ⟨fee, hfee, hv⟩
    have hval := LayoutContext.val_of_modeFeeUnder?_eq_some hfee
    rw [← hval, ← hv]
    exact ⟨fee.le_max, rfl⟩
  · intro ⟨hle, hv⟩
    exact ⟨_, Zatoshis.ofNat?_of_le hle, hv.symm⟩

/-- A value is in `sc.potentialValues` exactly when it is `sc.potentialValue? p m` for a potential
attempt `p` and a change mode `m` with one change output that the change strategy lists for the kind
and the source value pools of `p`. -/
theorem mem_potentialValues_iff (sc : SearchContext) (v : Nat) :
    v ∈ sc.potentialValues ↔
      ∃ p ∈ sc.potentialAttempts, ∃ m ∈ sc.oneOutputModes p.kind p.sources,
        sc.potentialValue? p m = some v := by
  rw [potentialValues, List.mem_flatMap]
  constructor
  · intro ⟨p, hp, hv⟩
    obtain ⟨m, hm, hmv⟩ := List.mem_filterMap.mp hv
    exact ⟨p, hp, m, hm, hmv⟩
  · intro ⟨p, hp, m, hm, hmv⟩
    exact ⟨p, hp, List.mem_filterMap.mpr ⟨m, hm, hmv⟩⟩

/-- `sc.noPairRequired?` is `some z` exactly when the value of `z` is a value of
`sc.potentialValues` and is at most every value of `sc.potentialValues`. -/
theorem noPairRequired?_eq_some_iff (sc : SearchContext) (z : Zatoshis) :
    sc.noPairRequired? = some z ↔
      z.val ∈ sc.potentialValues ∧ ∀ v ∈ sc.potentialValues, z.val ≤ v := by
  rw [noPairRequired?, Option.bind_eq_some_iff]
  constructor
  · intro ⟨t, ht, hz⟩
    rw [Zatoshis.val_of_ofNat?_eq_some hz]
    exact List.min?_eq_some_iff.mp ht
  · intro h
    exact ⟨z.val, List.min?_eq_some_iff.mpr h, Zatoshis.ofNat?_eq_some_iff.mpr rfl⟩

/-- `sc.noPairRequired?` is `none` exactly when every value of `sc.potentialValues` exceeds
`MAX_MONEY`. -/
theorem noPairRequired?_eq_none_iff (sc : SearchContext) :
    sc.noPairRequired? = none ↔ ∀ v ∈ sc.potentialValues, MAX_MONEY < v := by
  rw [noPairRequired?, Option.bind_eq_none_iff]
  cases hmin : sc.potentialValues.min? with
  | none =>
    rw [List.min?_eq_none_iff] at hmin
    rw [hmin]
    exact ⟨fun _ _ hv => absurd hv List.not_mem_nil, fun _ _ h => (nomatch h)⟩
  | some t =>
    obtain ⟨ht, hle⟩ := List.min?_eq_some_iff.mp hmin
    constructor
    · intro h v hv
      have hnone := h t rfl
      have hlt := (Zatoshis.ofNat?_eq_none_iff t).mp hnone
      have htv := hle v hv
      omega
    · intro h t' ht'
      rw [← Option.some.inj ht']
      exact (Zatoshis.ofNat?_eq_none_iff t).mpr (h t ht)

end SearchContext

end InputSelection
