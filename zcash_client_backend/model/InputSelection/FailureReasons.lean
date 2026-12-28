import InputSelection.ReportCalls
import InputSelection.RequestCheckOrder

/-!
# The reasons of a failure, and the values of one entry

This module defines the reasons that the wallet reports when the search over the attempts of a
request has no result (`FailureReason`), and the values of one entry of the all-notes calls from
which the wallet chooses a reason:

* the condition that an entry covers the payouts (`AllNotesEntry.CoversPayouts`);
* the surplus of an entry with the error `ModeError.changeBelowThreshold`
  (`AllNotesEntry.refusedSurplus?`);
* the value pool of an entry with the error `ModeError.closedPoolDeposit`
  (`AllNotesEntry.closedPool?`);
* the sum of the input totals and the required amount of an entry with the error
  `ModeError.valueTooLow` (`AllNotesEntry.shortfall?`), and the rank of an entry
  (`AllNotesEntry.rank`).

The values of a list of entries, and of a request without a pair, are in the module `FailureValues`.
The choice of the reason from these values is in the module `ReasonChoice`.

The module holds the value of each function in each case (`AllNotesEntry.closedPool?_eq_some_iff`,
`AllNotesEntry.shortfall?_eq_some_iff`, `AllNotesEntry.rank_of_present`,
`AllNotesEntry.rank_of_absent`), and the facts of an entry with the error `ModeError.valueTooLow`
(`AllNotesEntry.exists_result_eq_valueTooLow`,
`AllNotesEntry.not_coversPayouts_of_shortfall?_isSome`,
`AllNotesEntry.result_ne_closedPoolDeposit_of_shortfall?_isSome`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The reasons -/

/-- The reason of a failure: why the search over the attempts of a request has no result. -/
inductive FailureReason where
  /-- Change would be dust: the wallet recorded a candidate with the surplus `surplus` in a change
  mode with a change output, and the wallet does not admit that surplus. The amount
  `changeThreshold` is the change threshold of the change mode of the record, when that change
  threshold is at most `MAX_MONEY`, and `none` otherwise. -/
  | changeWouldBeDust (surplus : Zatoshis) (changeThreshold : Option Zatoshis)
  /-- The surplus has no destination: a candidate has the surplus `surplus` in a change mode without
  a change output, and the wallet does not admit that surplus. The candidate is that of a record, or
  the all-notes candidate of an entry. In a report of a request, under the hypotheses of
  `SearchContext.runRequestReport_surplusHasNoDestination_facts`, the value `changeOutputListed` is
  `true` when the change strategy lists, for the attempt of that candidate, a change mode with a
  change output. It is `false` when the change strategy lists the change mode without a change
  output alone. The value is about the list of that attempt. It is not about the request or the
  account: the change strategy can list a change mode with a change output for another attempt of
  the same request. -/
  | surplusHasNoDestination (surplus : Zatoshis) (changeOutputListed : Bool)
  /-- Limit exceeded. The wallet takes the first entry that covers the payouts and whose layout
  breaks a limit. `limit` is the first limit that the layout of that entry breaks. -/
  | limitExceeded (limit : Limit)
  /-- Closed value pool: an all-notes call fails rule V2, first at the value pool `valuePool`. -/
  | closedValuePool (valuePool : Pool)
  /-- Insufficient funds. With entries, every all-notes call fails rule V0: `available` is the sum
  of the input totals of the all-notes candidate of one entry, and `required` is the payouts with
  the ZIP 233 amount plus the mode fee of that entry, when that value is at most `MAX_MONEY`, and
  `none` otherwise. Without a pair, `available` is 0, and `required` is the least value, over the
  potential attempts of whose classes the wallet knows the input size, of the payouts with the ZIP
  233 amount plus the mode fee, when that value is at most `MAX_MONEY`, and `none` otherwise. That
  least value can be 0, so the reason can hold the sum 0 and the required amount 0. -/
  | insufficientFunds (available : Zatoshis) (required : Option Zatoshis)
  deriving DecidableEq, Repr

/-- The spend counts with one spend in each source class of a potential attempt. The argument `p` is
the potential attempt. The result is 1 in the notes of each value pool `x` with
`p.sources x = true`, 1 in each transparent input class of `p.classes`, and 0 in every other input
class. -/
def PotentialAttempt.oneSpendCounts (p : PotentialAttempt) : SpendCounts :=
  InputClass.ofParts (fun x => if p.sources x then 1 else 0) fun t => if t ∈ p.classes then 1 else 0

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

/-- The surplus of an entry for the reason "the surplus has no destination". The argument `e` is the
entry. The result is `some s` when the result of `e` is the error `.changeBelowThreshold s`, and
`none` otherwise. -/
def refusedSurplus? (e : AllNotesEntry) : Option Zatoshis :=
  match e.result with
  | .error (.changeBelowThreshold s) => some s
  | _ => none

/-- `e.refusedSurplus?` is `some s` exactly when the result of `e` is the error
`.changeBelowThreshold s`. -/
theorem refusedSurplus?_eq_some_iff (e : AllNotesEntry) (s : Zatoshis) :
    e.refusedSurplus? = some s ↔ e.result = .error (.changeBelowThreshold s) := by
  constructor
  · intro h
    unfold refusedSurplus? at h
    split at h
    next s' hres =>
      rw [Option.some.injEq] at h
      rw [hres, h]
    next => nomatch h
  · intro h
    rw [refusedSurplus?, h]

/-- `e.refusedSurplus?` is `none` exactly when the result of `e` is no error
`.changeBelowThreshold s`. -/
theorem refusedSurplus?_eq_none_iff (e : AllNotesEntry) :
    e.refusedSurplus? = none ↔ ∀ s, e.result ≠ .error (.changeBelowThreshold s) := by
  rw [Option.eq_none_iff_forall_ne_some]
  exact forall_congr' fun s => not_congr (e.refusedSurplus?_eq_some_iff s)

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

end AllNotesEntry

end InputSelection
