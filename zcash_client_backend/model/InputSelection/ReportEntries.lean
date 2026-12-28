import InputSelection.FailureReport
import InputSelection.RequestComplete

/-!
# The facts of an entry of the all-notes calls

This module holds the facts of the entries that the wallet keeps when the all-notes calls return no
error (`SearchContext.allNotesCalls`).

* The entries and the pairs: every entry holds an attempt of the report
  (`SearchContext.attempt_mem_reportAttempts_of_mem_allNotesCalls`), which is an attempt of the
  list, and a change mode that is not a split that the change strategy lists for that attempt
  (`SearchContext.entry_pair_of_mem_allNotesCalls`), and every pair has an entry
  (`SearchContext.exists_entry_of_mem_allNotesPairs`). The order of the entries is the order of the
  pairs (`SearchContext.allNotesCalls_eq_ok_iff` of the module `ReportCalls`). The result of an
  entry is the result of the call of the balance function for its candidate, in its change mode and
  the rule context of its attempt (`SearchContext.call_eq_balanceCall_of_mem_allNotesCalls`,
  `SearchContext.balanceCall_eq_ok_of_mem_allNotesCalls`,
  `SearchContext.balanceCall_eq_fails_of_mem_allNotesCalls`).
* The transparent inputs of the candidate of every entry are the transparent outputs that every
  candidate of its attempt spends (`SearchContext.counts_transparent_of_mem_allNotesCalls`).
* For lists that agree with the view and pass the test of the range: the candidate of an entry is
  the candidate of all eligible notes of its attempt in the view
  (`SearchContext.candidate_eq_of_mem_allNotesCalls`); its spend counts are positive exactly in the
  source value pools of the attempt (`SearchContext.counts_pos_iff_of_mem_allNotesCalls`); its input
  totals sum to at most `MAX_MONEY` (`SearchContext.sumClasses_le_of_mem_allNotesCalls`); and its
  result is a balance, or one of the errors `ModeError.changeBelowThreshold`,
  `ModeError.closedPoolDeposit` and `ModeError.valueTooLow`
  (`SearchContext.result_cases_of_mem_allNotesCalls`).
* An entry with the error `ModeError.valueTooLow`: a present required amount is the payouts with the
  ZIP 233 amount plus the mode fee, and exceeds the sum of the input totals; an absent required
  amount means that the payouts with the ZIP 233 amount plus the mode fee exceed `MAX_MONEY`
  (`SearchContext.valueTooLow_facts_of_mem_allNotesCalls`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {entries : List AllNotesEntry} {e : AllNotesEntry}

/-! ## The entries and the pairs -/

/-- The attempt of an entry is an attempt of the report. If the all-notes calls return the entries
`entries`, then every entry of `entries` holds an attempt of `sc.reportAttempts lists`. -/
theorem attempt_mem_reportAttempts_of_mem_allNotesCalls (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) : e.attempt ∈ sc.reportAttempts lists := by
  obtain ⟨hpairs, _⟩ := (sc.allNotesCalls_eq_ok_iff lists entries).mp h
  have hp : e.pair ∈ sc.allNotesPairs lists := by
    rw [← hpairs]
    exact List.mem_map_of_mem he
  exact ((sc.mem_allNotesPairs_iff lists e.pair).mp hp).1

/-- The pair of an entry. If the all-notes calls return the entries `entries`, then every entry `e`
of `entries` holds an attempt of the list, and a change mode that is not a split that the change
strategy lists for the kind and the source summary of that attempt. -/
theorem entry_pair_of_mem_allNotesCalls (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) :
    e.attempt ∈ sc.attempts lists ∧
      e.changeMode ∈ sc.listedModes e.attempt.kind e.attempt.sourceSummary ∧
      ¬ e.changeMode.IsSplit := by
  obtain ⟨hpairs, _⟩ := (sc.allNotesCalls_eq_ok_iff lists entries).mp h
  have hp : e.pair ∈ sc.allNotesPairs lists := by
    rw [← hpairs]
    exact List.mem_map_of_mem he
  obtain ⟨ha, hm⟩ := (sc.mem_allNotesPairs_iff lists e.pair).mp hp
  exact ⟨mem_attempts_of_mem_reportAttempts ha, hm⟩

/-- The entry of a pair. If the all-notes calls return the entries `entries`, then every pair `p`
of `sc.allNotesPairs lists` is the pair of an entry of `entries`. -/
theorem exists_entry_of_mem_allNotesPairs (h : sc.allNotesCalls lists = .ok entries)
    {p : Attempt × ChangeMode} (hp : p ∈ sc.allNotesPairs lists) : ∃ e ∈ entries, e.pair = p := by
  obtain ⟨hpairs, _⟩ := (sc.allNotesCalls_eq_ok_iff lists entries).mp h
  rw [← hpairs] at hp
  exact List.mem_map.mp hp

/-- The result of an entry. If the all-notes calls return the entries `entries`, then the result of
every entry `e` of `entries`, as a result of a call, is the call of the balance function for the
candidate of `e`, in the change mode of `e` and the rule context of the attempt of `e`. -/
theorem call_eq_balanceCall_of_mem_allNotesCalls (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) : e.call = sc.balanceCall e.attempt e.candidate e.changeMode := by
  obtain ⟨_, hall⟩ := (sc.allNotesCalls_eq_ok_iff lists entries).mp h
  obtain ⟨hcand, hcall⟩ := hall e he
  rw [← hcall, allNotesCall_of_eq_some sc hcand]

/-- An entry with a balance. If the all-notes calls return the entries `entries`, and the result of
an entry `e` of `entries` is the balance `b`, then the call of the balance function for the
candidate of `e`, in the change mode of `e` and the rule context of the attempt of `e`, returns
`.ok b`. -/
theorem balanceCall_eq_ok_of_mem_allNotesCalls (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) {b : TransactionBalance} (hr : e.result = .ok b) :
    sc.balanceCall e.attempt e.candidate e.changeMode = .ok b := by
  rw [← call_eq_balanceCall_of_mem_allNotesCalls h he, AllNotesEntry.call, hr]

/-- An entry with an error. If the all-notes calls return the entries `entries`, and the result of
an entry `e` of `entries` is the error `err`, then the call of the balance function for the
candidate of `e`, in the change mode of `e` and the rule context of the attempt of `e`, returns the
failed test `.fails err`. -/
theorem balanceCall_eq_fails_of_mem_allNotesCalls (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) {err : ModeError} (hr : e.result = .error err) :
    sc.balanceCall e.attempt e.candidate e.changeMode = .fails err := by
  rw [← call_eq_balanceCall_of_mem_allNotesCalls h he, AllNotesEntry.call, hr]

/-! ## The candidate of an entry -/

/-- The candidate of an entry. Let the lists agree with the view and pass the test of the range,
and let the all-notes calls return the entries `entries`. Then the candidate of every entry `e` of
`entries` is the candidate of all eligible notes of the attempt of `e` in the view. -/
theorem candidate_eq_of_mem_allNotesCalls (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) :
    e.candidate =
      (v.attemptEligible sc.params.floor e.attempt.sources e.attempt.locks
        e.attempt.outputs).allNotes.candidate := by
  obtain ⟨ha, _, _⟩ := entry_pair_of_mem_allNotesCalls h he
  obtain ⟨_, hall⟩ := (sc.allNotesCalls_eq_ok_iff lists entries).mp h
  obtain ⟨hcand, _⟩ := hall e he
  rw [allNotesCandidate?_of_mem_attempts hagree hpass ha] at hcand
  exact (Option.some.inj hcand).symm

/-- The spend counts of an entry. Let the lists agree with the view and pass the test of the range,
and let the all-notes calls return the entries `entries`. Then the spend count of the candidate of
an entry `e` of `entries` in a value pool `y` is positive exactly when `y` is a source value pool of
the attempt of `e`. -/
theorem counts_pos_iff_of_mem_allNotesCalls (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) (y : Pool) : 0 < e.candidate.counts (.notes
        y) ↔ e.attempt.sources y = true := by
  obtain ⟨ha, _, _⟩ := entry_pair_of_mem_allNotesCalls h he
  rw [candidate_eq_of_mem_allNotesCalls hagree hpass h he]
  exact Selection.counts_pos_iff_of_ne_nil
    (fun x hx => sc.attemptNotes_ne_nil_of_mem_attempts hagree ha hx) y

/-- The range of an entry. Let the lists agree with the view and pass the test of the range, and
let the all-notes calls return the entries `entries`. Then the input totals of the candidate of
every entry of `entries` sum to at most `MAX_MONEY`. -/
theorem sumClasses_le_of_mem_allNotesCalls (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) : sumClasses e.candidate.totals ≤ MAX_MONEY := by
  obtain ⟨ha, _, _⟩ := entry_pair_of_mem_allNotesCalls h he
  rw [candidate_eq_of_mem_allNotesCalls hagree hpass h he, EligibleNotes.sumClasses_allNotes_totals]
  exact sc.totalValue_le_of_mem_attempts hagree hpass ha

/-- The transparent inputs of the candidate of an entry. If the all-notes calls return the entries
`entries`, then the candidate of every entry `e` of `entries` has, in each transparent input class
`t`, as many spends as `e.attempt.outputs` has outputs of the class `t`. -/
theorem counts_transparent_of_mem_allNotesCalls (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) (t : TransparentClass) :
    e.candidate.counts (.transparent t) = SpendableOutput.countIn e.attempt.outputs t := by
  obtain ⟨_, hall⟩ := (sc.allNotesCalls_eq_ok_iff lists entries).mp h
  obtain ⟨hcand, _⟩ := hall e he
  exact SearchLists.counts_transparent_of_allNotesCandidate?_eq_some hcand t

/-- The four results of an entry. Let the lists agree with the view and pass the test of the range,
and let the all-notes calls return the entries `entries`. Then the result of every entry of
`entries` is a balance, or the error `.changeBelowThreshold s`, `.closedPoolDeposit x r` or
`.valueTooLow r`. It is none of the errors `.changeModeNotPermitted`, `.feeUnavailable` and
`.inputTotalOutOfRange`. -/
theorem result_cases_of_mem_allNotesCalls (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) :
    (∃ b, e.result = .ok b) ∨ (∃ s, e.result = .error (.changeBelowThreshold s)) ∨
      (∃ x r, e.result = .error (.closedPoolDeposit x r)) ∨
      ∃ r, e.result = .error (.valueTooLow r) := by
  obtain ⟨ha, hm, hns⟩ := entry_pair_of_mem_allNotesCalls h he
  cases hr : e.result with
  | ok b => exact Or.inl ⟨b, rfl⟩
  | error err =>
    have hs := searchError?_eq_none_of_mem_allNotesCalls h he hr
    cases err with
    | changeBelowThreshold s => exact Or.inr (Or.inl ⟨s, rfl⟩)
    | closedPoolDeposit x r => exact Or.inr (Or.inr (Or.inl ⟨x, r, rfl⟩))
    | valueTooLow r => exact Or.inr (Or.inr (Or.inr ⟨r, rfl⟩))
    | feeUnavailable => nomatch hs
    | inputTotalOutOfRange => nomatch hs
    | changeModeNotPermitted =>
      have hfails := balanceCall_eq_fails_of_mem_allNotesCalls h he hr
      rw [candidate_eq_of_mem_allNotesCalls hagree hpass h he] at hfails
      exact absurd hfails (balanceCall_ne_changeModeNotPermitted hns hm
        (Attempt.sourceSummary_ofNotes (Selection.sources_candidate_eq_of_ne_nil
          (s := (v.attemptEligible sc.params.floor e.attempt.sources e.attempt.locks
            e.attempt.outputs).allNotes)
          fun x hx => sc.attemptNotes_ne_nil_of_mem_attempts hagree ha hx)))

/-- An entry whose value is too low. Let the all-notes calls return the entries `entries`, and let
the result of an entry `e` of `entries` be the error `.valueTooLow r`. Write `F` for the mode fee of
the candidate of `e` in its change mode, in the rule context of its attempt. Then:

* when `r` is `some z`, the value of `z` is `sc.payouts.total + F`, and the sum of the input totals
  of the candidate is less than the value of `z`;
* when `r` is `none`, `sc.payouts.total + F` exceeds `MAX_MONEY`. -/
theorem valueTooLow_facts_of_mem_allNotesCalls (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) {r : Option Zatoshis} (hr : e.result = .error (.valueTooLow r)) :
    (∀ z, r = some z →
      z.val = sc.payouts.total + sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext e.attempt)
        e.changeMode e.candidate.counts ∧
      sumClasses e.candidate.totals < z.val) ∧
    (r = none →
      MAX_MONEY < sc.payouts.total + sc.layout.modeFeeUnder sc.feeRule
        (sc.attemptContext e.attempt) e.changeMode e.candidate.counts) := by
  have hfee := sc.ruleContext_hasModeFee e.attempt.kind
  obtain ⟨_, _, _, hv0, hreq⟩ := Candidate.balanceCall_eq_fails_valueTooLow hfee
    (balanceCall_eq_fails_of_mem_allNotesCalls h he hr)
  rw [ruleV0_iff, hfee.modeFee_eq, ruleContext_payouts] at hv0
  rw [ruleContext_payouts] at hreq
  refine ⟨fun z hz => ?_, fun hz => ?_⟩
  · rw [hz] at hreq
    have hval := Zatoshis.val_of_ofNat?_eq_some hreq.symm
    exact ⟨hval, by omega⟩
  · rw [hz] at hreq
    exact (Zatoshis.ofNat?_eq_none_iff _).mp hreq.symm

/-! ## The entries of a reason that the wallet reads from the calls -/

/-- The entries of a reported reason. Let the function for a request with its report return a
failure with a reason `reason` other than "change would be dust" and "the surplus has no
destination". Then the function for a request returns a value `run` of the search with no result and
no record, the lists pass the test of the range, the all-notes calls return entries `entries`, and
the choice of the reason from `entries` is `reason`. -/
theorem exists_entries_of_runRequestReport_eq_failure {reason : FailureReason}
    (hne : ∀ s t, reason ≠ .changeWouldBeDust s t)
    (hne' : ∀ s listed, reason ≠ .surplusHasNoDestination s listed)
    (h : sc.runRequestReport lists = .ok (.failure (some reason))) :
    ∃ run entries, sc.runRequest lists = .ok run ∧ run.outcome = .noResult ∧
      run.records = .empty ∧ sc.passesRange lists = true ∧
      sc.allNotesCalls lists = .ok entries ∧ sc.chooseReason lists entries = some reason := by
  obtain ⟨run, hrun, hno, hrep⟩ := (sc.runRequestReport_eq_failure_iff lists _).mp h
  rcases failureReport_cases sc lists run.records with ⟨_, _, hr⟩ | ⟨_, _, _, hr⟩ | hrec
  · rw [hr] at hrep
    exact absurd (Option.some.inj (Except.ok.inj hrep)).symm (hne _ _)
  · rw [hr] at hrep
    exact absurd (Option.some.inj (Except.ok.inj hrep)).symm (hne' _ _)
  · rw [hrec, failureReport_empty_eq_ok_iff] at hrep
    obtain ⟨entries, hcalls, hchoice⟩ := hrep
    obtain ⟨_, hpass, _⟩ := (sc.runRequest_eq_ok_iff lists run).mp hrun
    exact ⟨run, entries, hrun, hno, hrec, hpass, hcalls, hchoice⟩

end SearchContext

end InputSelection
