import InputSelection.ReportLimit
import InputSelection.Examples.RoundFixtures

/-!
# Examples for the attempts of the report

The attempts of the report of a request, as attempts of its list, and the pairs of its all-notes
calls; and the candidates of the all-notes calls within the limits, as candidates that the wallet
evaluated.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ReportAttemptCases

open InputSelection
open InputSelection.Examples.RoundFixtures (sizedSearch)

/-- The attempts of the report of a request without a transparent source are all its attempts, by
`SearchContext.reportAttempts_of_no_sources`. So the pairs of the all-notes calls are those of all
the attempts. -/
example (lists : SearchLists) :
    sizedSearch.allNotesPairs lists = sizedSearch.pairsFrom (sizedSearch.attempts lists) := by
  rw [SearchContext.allNotesPairs, SearchContext.reportAttempts_of_no_sources fun _ => rfl]

/-- The first pairs are those of the first attempt of the report, in the order of the change
strategy, by `SearchContext.allNotesPairs_eq_of_reportAttempts_eq`. -/
example {sc : SearchContext} {lists : SearchLists} {a : Attempt} {post : List Attempt}
    (h : sc.reportAttempts lists = a :: post) :
    sc.allNotesPairs lists =
      (sc.baseModes a.kind a.sourceSummary).map (Prod.mk a) ++ sc.pairsFrom post :=
  SearchContext.allNotesPairs_eq_of_reportAttempts_eq (pre := []) h

/-- Each attempt of the report is an attempt of the list, by
`SearchContext.mem_attempts_of_mem_reportAttempts`. -/
example (sc : SearchContext) (lists : SearchLists) :
    ∀ a ∈ sc.reportAttempts lists, a ∈ sc.attempts lists :=
  fun _ ha => SearchContext.mem_attempts_of_mem_reportAttempts ha

/-- The attempt of an entry is an attempt of the report. When the candidate of the entry is within
the limits, the wallet evaluated it in the search within that attempt. By
`SearchContext.attempt_mem_reportAttempts_of_mem_allNotesCalls` and
`SearchContext.candidate_evaluated_of_mem_allNotesCalls`. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView} {entries : List AllNotesEntry}
    {e : AllNotesEntry} (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (hvalid : sc.layout.ValidEstimate)
    (hno : (sc.search lists).outcome = .noResult) (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) (hlim : sc.PassesLimitTest e.attempt e.candidate e.changeMode) :
    e.attempt ∈ sc.reportAttempts lists ∧
      ∃ notes ∈ sc.runEvaluated e.attempt (sc.attemptCandidates lists e.attempt),
        Candidate.ofNotes notes e.attempt.outputs = e.candidate :=
  ⟨SearchContext.attempt_mem_reportAttempts_of_mem_allNotesCalls h he,
    let ⟨notes, hmem, hc, _⟩ :=
      SearchContext.candidate_evaluated_of_mem_allNotesCalls hagree hpass hvalid hno h he hlim
    ⟨notes, hmem, hc⟩⟩

end InputSelection.Examples.ReportAttemptCases
