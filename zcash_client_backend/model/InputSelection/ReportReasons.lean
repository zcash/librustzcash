import InputSelection.ReportLimit

/-!
# One of the reasons applies

This module holds the theorems that the report of a search without a result is a reason or the
error of the fee rule, and never a failure with no reason.

* The choice from the entries: when the search has no result and no record and the all-notes calls
  return entries, the choice of the reason from the entries is not `none`
  (`SearchContext.chooseReason_ne_none`). When an entry covers the payouts and breaks a limit, the
  reason "limit exceeded" applies. When an entry covers the payouts and none of those breaks a
  limit, the reason "the surplus has no destination" applies: the wallet does not admit the surplus
  of such an entry (`SearchContext.noChangeOutput_of_entryLayout_withinLimits`). When no entry
  covers the payouts, the reason "closed value pool" applies when an entry has the error
  `ModeError.closedPoolDeposit`. In the remaining case every entry has the error
  `ModeError.valueTooLow`, with a sum of the input totals of at most `MAX_MONEY`, and the reason
  "insufficient funds" applies.
* The function for a request with its report never returns a failure with no reason
  (`SearchContext.runRequestReport_ne_failure_none`).
* An error of the function for a request with its report is the error of the fee rule. It is the
  error of the search, or the error of the all-notes call of the first pair whose call ends the
  reporting (`SearchContext.runRequestReport_error_facts`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {entries : List AllNotesEntry}

/-- One of the reasons applies to the entries.

Hypotheses: the lists agree with the view; the size estimate satisfies
`LayoutContext.ValidEstimate`; the function for a request returns the value `run` of a search with
no result and no record; and the all-notes calls return the entries `entries`.

Conclusion: the choice of the reason from `entries` is not `none`. -/
theorem chooseReason_ne_none (hagree : lists.AgreesWith v sc.params)
    (hvalid : sc.layout.ValidEstimate) {run : SearchRun} (hrun : sc.runRequest lists = .ok run)
    (hno : run.outcome = .noResult) (hrec : run.records = .empty)
    (h : sc.allNotesCalls lists = .ok entries) : sc.chooseReason lists entries ≠ none := by
  obtain ⟨_, hpass, _⟩ := (sc.runRequest_eq_ok_iff lists run).mp hrun
  intro hnone
  obtain ⟨_, hwithin, hnoSurplus, hclosed, e, he, hshort⟩ :=
    (sc.chooseReason_eq_none_iff lists entries).mp hnone
  rcases result_cases_of_mem_allNotesCalls hagree hpass h he with hb | hs | ⟨x, r, hr⟩ | ⟨r, hr⟩
  · obtain ⟨_, ⟨s, hs⟩, _⟩ := noChangeOutput_of_entryLayout_withinLimits hagree hvalid hrun hno hrec
      h he (Or.inl hb) (hwithin e he (Or.inl hb))
    exact hnoSurplus e he s hs
  · obtain ⟨s, hs⟩ := hs
    exact hnoSurplus e he s hs
  · exact hclosed e he x r hr
  · have hsome : e.shortfall? = some (⟨sumClasses e.candidate.totals,
        sumClasses_le_of_mem_allNotesCalls hagree hpass h he⟩, r) :=
      (e.shortfall?_eq_some_iff _ r).mpr ⟨hr, rfl⟩
    rw [hshort] at hsome
    nomatch hsome

/-- The function for a request with its report never returns a failure with no reason, for lists
that agree with the view and a size estimate that satisfies `LayoutContext.ValidEstimate`. -/
theorem runRequestReport_ne_failure_none (hagree : lists.AgreesWith v sc.params)
    (hvalid : sc.layout.ValidEstimate) : sc.runRequestReport lists ≠ .ok (.failure none) := by
  intro h
  obtain ⟨run, hrun, hno, hrep⟩ := (sc.runRequestReport_eq_failure_iff lists none).mp h
  rcases failureReport_cases sc lists run.records with ⟨_, _, hr⟩ | ⟨_, _, _, hr⟩ | hrec
  · rw [hr] at hrep
    nomatch hrep
  · rw [hr] at hrep
    nomatch hrep
  · rw [hrec, failureReport_empty_eq_ok_iff] at hrep
    obtain ⟨entries, hcalls, hchoice⟩ := hrep
    exact chooseReason_ne_none hagree hvalid hrun hno hrec hcalls hchoice

/-- An error of the function for a request with its report.

Hypotheses: the lists agree with the view, and the function for a request with its report returns
the error `e`.

Conclusion: `e` is `.feeUnavailable`, and the function for a request returns the value `run` of a
search for which one of two cases holds. In the first, the search ends with `e`
(`SearchContext.runRequest_error`). In the second, the search has no result and no record, the list
of the pairs is `pre ++ p :: post`, the all-notes call of no pair of `pre` ends the reporting, and
the all-notes call of `p` ends it with `e`. -/
theorem runRequestReport_error_facts (hagree : lists.AgreesWith v sc.params) {e : SearchError}
    (h : sc.runRequestReport lists = .ok (.error e)) :
    e = .feeUnavailable ∧ ∃ run, sc.runRequest lists = .ok run ∧
      (run.outcome = .error e ∨
        (run.outcome = .noResult ∧ run.records = .empty ∧
          ∃ pre p post, sc.allNotesPairs lists = pre ++ p :: post ∧
            (∀ q ∈ pre, ∀ e', sc.allNotesCall lists q.1 q.2 ≠ .ends e') ∧
            sc.allNotesCall lists p.1 p.2 = .ends e)) := by
  obtain ⟨run, hrun, hcases⟩ := (sc.runRequestReport_eq_searchError_iff lists e).mp h
  rcases hcases with herr | ⟨hno, hrec, hcalls⟩
  · obtain ⟨hfee, _⟩ := runRequest_error hagree hrun herr
    exact ⟨hfee, run, hrun, Or.inl herr⟩
  · obtain ⟨_, hpass, _⟩ := (sc.runRequest_eq_ok_iff lists run).mp hrun
    obtain ⟨pre, p, post, hl, hpre, hp⟩ := (sc.allNotesCalls_eq_error_iff lists e).mp hcalls
    have hmem : p ∈ sc.allNotesPairs lists := by
      rw [hl]
      exact List.mem_append_cons_self
    obtain ⟨ha, _, _⟩ := (sc.mem_allNotesPairs_iff lists p).mp hmem
    exact ⟨eq_feeUnavailable_of_allNotesCall_eq_ends hagree hpass
      (mem_attempts_of_mem_reportAttempts ha) hp, _, hrun,
      Or.inr ⟨hno, hrec, pre, p, post, hl, hpre, hp⟩⟩

end SearchContext

end InputSelection
