import InputSelection.ReportLimit
import InputSelection.Examples.RoundFixtures

/-!
# Examples for the attempts of the report

The attempts of the report of a request and the pairs of its all-notes calls; the pairs of the last
rounds of two groups, for rounds with transparent outputs that the example writes out; the records
of a search without a result; and the candidates of the all-notes calls within the limits.

The rounds of this module are for tests of the general functions. In a request, the wallet always
makes the search of the notes in the last round of a group. The rounds of the example have no search
of the notes, so that each round has one attempt. The outputs of 6,000 and 7,000 are worth less than
the floor of their class.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ReportAttemptCases

open InputSelection
open InputSelection.Examples.Fixtures (unlockedFirst)
open InputSelection.Examples.RoundFixtures (sizedSearch p2pkhOutput unlockedRound ironwoodPools)

/-- The attempts of the report of a request without a transparent source are all its attempts, by
`SearchContext.reportAttempts_of_no_sources`. So the pairs of the all-notes calls are those of all
the attempts. -/
example (lists : SearchLists) :
    sizedSearch.allNotesPairs lists = sizedSearch.pairsFrom (sizedSearch.attempts lists) := by
  rw [SearchContext.allNotesPairs, SearchContext.reportAttempts_of_no_sources fun _ => rfl]

/-- The pairs of the last rounds of two groups. Each group has a round with one output and then a
round with two. The pairs have the two outputs alone. The change strategy lists two change modes,
and each round with two outputs has no notes, so there are two pairs for each group. -/
example :
    let one := [p2pkhOutput 6_000 0]
    let two := one ++ [p2pkhOutput 7_000 1]
    let rounds := [unlockedRound one false, unlockedRound two false,
      { locks := unlockedFirst, outputs := one, withNotes := false },
      { locks := unlockedFirst, outputs := two, withNotes := false }]
    (sizedSearch.pairsFrom (sizedSearch.attemptsFrom ironwoodPools
        (Round.lastRounds rounds))).map (fun p => (p.1.locks.both, p.1.outputs.length)) =
      [(false, 2), (false, 2), (true, 2), (true, 2)] := by
  decide

/-- The first pairs are those of the first attempt of the report, in the order of the change
strategy, by `SearchContext.allNotesPairs_eq_of_reportAttempts_eq`. -/
example {sc : SearchContext} {lists : SearchLists} {a : Attempt} {post : List Attempt}
    (h : sc.reportAttempts lists = a :: post) :
    sc.allNotesPairs lists =
      (sc.baseModes a.kind a.sourceSummary).map (Prod.mk a) ++ sc.pairsFrom post :=
  SearchContext.allNotesPairs_eq_of_reportAttempts_eq (pre := []) h

/-- After a search without a result, the records are those of the search over the attempts of the
report, and each of these attempts is an attempt of the list, by
`SearchContext.search_noResult_reportAttempts` and
`SearchContext.mem_attempts_of_mem_reportAttempts`. -/
example (lists : SearchLists) (h : (sizedSearch.search lists).outcome = .noResult) :
    (sizedSearch.search lists).records =
        (sizedSearch.searchFrom lists (sizedSearch.reportAttempts lists)).records ∧
      ∀ a ∈ sizedSearch.reportAttempts lists, a ∈ sizedSearch.attempts lists :=
  ⟨(SearchContext.search_noResult_reportAttempts h).2.2,
    fun _ ha => SearchContext.mem_attempts_of_mem_reportAttempts ha⟩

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
