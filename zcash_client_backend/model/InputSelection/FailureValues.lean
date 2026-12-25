import InputSelection.FailureReasons
import InputSelection.ListMinOn

/-!
# The values of each reason of a failure

This module defines the values from which the wallet chooses the reason of a failure
(`FailureReason`), for the list of the entries of the all-notes calls:

* "Limit exceeded" holds a limit. The wallet reads it from the first entry of the all-notes calls
  that covers the payouts (`AllNotesEntry.CoversPayouts`) and whose layout breaks a limit
  (`SearchContext.entryBreak?`, `SearchContext.limitExceeded?`).
* "The surplus has no destination" holds a surplus. The wallet reads it from the first entry whose
  result is the error `ModeError.changeBelowThreshold` (`AllNotesEntry.surplusHasNoDestination?`).
* "Closed value pool" holds a value pool. The wallet reads it from the first entry whose result is
  the error `ModeError.closedPoolDeposit` (`AllNotesEntry.closedValuePool?`).
* "Insufficient funds" holds the sum of the input totals and the required amount of one entry with
  the error `ModeError.valueTooLow`: the first entry with the least rank
  (`AllNotesEntry.insufficientFunds?`). Without a pair, it holds the sum 0 and the least value of
  the payouts with the ZIP 233 amount plus the mode fee over the potential attempts of whose
  transparent input classes the wallet knows the input size (`SearchContext.knowsSize`,
  `SearchContext.potentialValues`, `SearchContext.noPairRequired?`).

The module holds the value of each function in each case: for the layout of an entry
(`SearchContext.entryBreak?_eq_some_iff`, `SearchContext.entryBreak?_eq_none_iff`); for a list of
entries (`SearchContext.limitExceeded?_eq_some_iff`, `SearchContext.limitExceeded?_eq_none_iff`,
`AllNotesEntry.surplusHasNoDestination?_eq_some_iff`,
`AllNotesEntry.surplusHasNoDestination?_eq_none_iff`,
`AllNotesEntry.closedValuePool?_eq_some_iff`, `AllNotesEntry.closedValuePool?_eq_none_iff`,
`AllNotesEntry.insufficientFunds?_eq_some_iff`, `AllNotesEntry.insufficientFunds?_eq_none_iff`); and
for the case without a pair (`SearchContext.potentialValue?_eq_some_iff`,
`SearchContext.mem_potentialValues_iff`, `SearchContext.noPairRequired?_eq_some_iff`,
`SearchContext.noPairRequired?_eq_none_iff`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace AllNotesEntry

/-! ## The values of a list of entries -/

/-- The surplus of the reason "the surplus has no destination" for a list of entries. The argument
`entries` is the list. The result is `e.refusedSurplus?` for the first entry `e` of the list for
which it is not `none`, and `none` when there is no such entry. -/
def surplusHasNoDestination? (entries : List AllNotesEntry) : Option Zatoshis :=
  entries.findSome? refusedSurplus?

/-- The surplus of the reason "the surplus has no destination" for a list of entries is `some s`
exactly when the list is `pre ++ e :: post`, the result of no entry of `pre` is an error
`.changeBelowThreshold s'`, and the result of `e` is the error `.changeBelowThreshold s`. -/
theorem surplusHasNoDestination?_eq_some_iff (entries : List AllNotesEntry) (s : Zatoshis) :
    surplusHasNoDestination? entries = some s ↔
      ∃ pre e post, entries = pre ++ e :: post ∧
        (∀ e' ∈ pre, ∀ s', e'.result ≠ .error (.changeBelowThreshold s')) ∧
        e.result = .error (.changeBelowThreshold s) := by
  rw [surplusHasNoDestination?, List.findSome?_eq_some_iff]
  exact exists_congr fun pre => exists_congr fun e => exists_congr fun post =>
    and_congr_right fun _ => and_comm.trans (and_congr
      (forall_congr' fun e' => imp_congr_right fun _ => e'.refusedSurplus?_eq_none_iff)
      (e.refusedSurplus?_eq_some_iff s))

/-- The surplus of the reason "the surplus has no destination" for a list of entries is `none`
exactly when the result of no entry of the list is an error `.changeBelowThreshold s`. -/
theorem surplusHasNoDestination?_eq_none_iff (entries : List AllNotesEntry) :
    surplusHasNoDestination? entries = none ↔
      ∀ e ∈ entries, ∀ s, e.result ≠ .error (.changeBelowThreshold s) := by
  rw [surplusHasNoDestination?, List.findSome?_eq_none_iff]
  exact forall_congr' fun e => imp_congr_right fun _ => e.refusedSurplus?_eq_none_iff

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

/-- Whether the wallet knows the size of an input of a transparent input class. The argument `sc` is
the fixed context, `lists` is the lists of the search, and `t` is the class. The result is `true` in
two cases: the wallet knows the size without an output (`TransparentSources.sizeKnown`), or for the
lock classes of some attempt of the policy, the list of the class of the query with the least value
0 has an output. An output that is not worth more than the floor of the class counts. A remainder
gives no size, so an empty list of a class with the cap 0 gives none. -/
def knowsSize (sc : SearchContext) (lists : SearchLists) (t : TransparentClass) : Bool :=
  sc.transparentSources.sizeKnown t ||
    sc.policy.attemptLocks.any fun L => !(lists.outputs L t).isEmpty

/-- The value of a potential attempt and a change mode for the reason "insufficient funds" without a
pair. The argument `sc` is the fixed context, `lists` is the lists of the search, `p` is the
potential attempt, and `m` is the change mode. The result is `none` when the wallet does not know
the size of an input of some class of `p.classes` (`SearchContext.knowsSize`). When the checked mode
fee of `m` and `p.oneSpendCounts`, in the rule context of the kind of `p`, holds the amount `fee`,
the result is `sc.payouts.total + fee.val`: the payouts with the ZIP 233 amount, plus the mode fee.
When the checked mode fee is absent, the result is `none`. -/
def potentialValue? (sc : SearchContext) (lists : SearchLists) (p : PotentialAttempt)
    (m : ChangeMode) : Option Nat :=
  if ∀ t ∈ p.classes, sc.knowsSize lists t = true then
    (sc.layout.modeFeeUnder? sc.feeRule (sc.ruleContext p.kind) m p.oneSpendCounts).map
      fun fee => sc.payouts.total + fee.val
  else none

/-- The values for the reason "insufficient funds" without a pair. The argument `sc` is the fixed
context, and `lists` is the lists of the search. The result holds `sc.potentialValue? lists p m` for
each potential attempt `p` of `sc.potentialAttempts` and each change mode `m` of
`sc.baseModes p.kind p.sourceSummary` for which it is not `none`. -/
def potentialValues (sc : SearchContext) (lists : SearchLists) : List Nat :=
  sc.potentialAttempts.flatMap fun p =>
    (sc.baseModes p.kind p.sourceSummary).filterMap (sc.potentialValue? lists p)

/-- The required amount of the reason "insufficient funds" without a pair. The argument `sc` is the
fixed context, and `lists` is the lists of the search. The result is the least value of
`sc.potentialValues lists`, as an amount, when that value is at most `MAX_MONEY`. The result is
`none` when the list is empty, and when its least value exceeds `MAX_MONEY`. -/
def noPairRequired? (sc : SearchContext) (lists : SearchLists) : Option Zatoshis :=
  (sc.potentialValues lists).min?.bind Zatoshis.ofNat?

/-- `sc.potentialValue? lists p m` is `some v` exactly when the wallet knows the size of an input of
each class of `p.classes`, the mode fee of `m` and `p.oneSpendCounts` in the rule context of the
kind of `p` is at most `MAX_MONEY`, and `v` is the payouts with the ZIP 233 amount plus that mode
fee. -/
theorem potentialValue?_eq_some_iff (sc : SearchContext) (lists : SearchLists)
    (p : PotentialAttempt) (m : ChangeMode) (v : Nat) :
    sc.potentialValue? lists p m = some v ↔
      (∀ t ∈ p.classes, sc.knowsSize lists t = true) ∧
        sc.layout.modeFeeUnder sc.feeRule (sc.ruleContext p.kind) m p.oneSpendCounts ≤
          MAX_MONEY ∧
        v = sc.payouts.total +
          sc.layout.modeFeeUnder sc.feeRule (sc.ruleContext p.kind) m p.oneSpendCounts := by
  unfold potentialValue?
  by_cases hk : ∀ t ∈ p.classes, sc.knowsSize lists t = true
  case neg =>
    rw [ite_eq_right hk]
    exact ⟨fun h => (nomatch h), fun h => absurd h.1 hk⟩
  rw [ite_eq_left hk, Option.map_eq_some_iff]
  constructor
  · intro ⟨fee, hfee, hv⟩
    have hval := LayoutContext.val_of_modeFeeUnder?_eq_some hfee
    rw [← hval, ← hv]
    exact ⟨hk, fee.le_max, rfl⟩
  · intro ⟨_, hle, hv⟩
    exact ⟨_, Zatoshis.ofNat?_of_le hle, hv.symm⟩

/-- A value is in `sc.potentialValues lists` exactly when it is `sc.potentialValue? lists p m` for a
potential attempt `p` and a change mode `m` that is not a split that the change strategy lists for
the kind and the source summary of `p`. -/
theorem mem_potentialValues_iff (sc : SearchContext) (lists : SearchLists) (v : Nat) :
    v ∈ sc.potentialValues lists ↔
      ∃ p ∈ sc.potentialAttempts, ∃ m ∈ sc.baseModes p.kind p.sourceSummary,
        sc.potentialValue? lists p m = some v := by
  rw [potentialValues, List.mem_flatMap]
  constructor
  · intro ⟨p, hp, hv⟩
    obtain ⟨m, hm, hmv⟩ := List.mem_filterMap.mp hv
    exact ⟨p, hp, m, hm, hmv⟩
  · intro ⟨p, hp, m, hm, hmv⟩
    exact ⟨p, hp, List.mem_filterMap.mpr ⟨m, hm, hmv⟩⟩

/-- `sc.noPairRequired? lists` is `some z` exactly when the value of `z` is a value of
`sc.potentialValues lists` and is at most every value of `sc.potentialValues lists`. -/
theorem noPairRequired?_eq_some_iff (sc : SearchContext) (lists : SearchLists) (z : Zatoshis) :
    sc.noPairRequired? lists = some z ↔
      z.val ∈ sc.potentialValues lists ∧ ∀ v ∈ sc.potentialValues lists, z.val ≤ v := by
  rw [noPairRequired?, Option.bind_eq_some_iff]
  constructor
  · intro ⟨t, ht, hz⟩
    rw [Zatoshis.val_of_ofNat?_eq_some hz]
    exact List.min?_eq_some_iff.mp ht
  · intro h
    exact ⟨z.val, List.min?_eq_some_iff.mpr h, Zatoshis.ofNat?_eq_some_iff.mpr rfl⟩

/-- `sc.noPairRequired? lists` is `none` exactly when every value of `sc.potentialValues lists`
exceeds `MAX_MONEY`. -/
theorem noPairRequired?_eq_none_iff (sc : SearchContext) (lists : SearchLists) :
    sc.noPairRequired? lists = none ↔ ∀ v ∈ sc.potentialValues lists, MAX_MONEY < v := by
  rw [noPairRequired?, Option.bind_eq_none_iff]
  cases hmin : (sc.potentialValues lists).min? with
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
