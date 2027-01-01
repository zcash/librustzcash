import InputSelection.SearchOrder
import InputSelection.AttemptOutputs
import InputSelection.ReportEntries
import InputSelection.Examples.OutputSetFixtures

/-!
# Examples for the rounds of a request with transparent sources

The rounds of a request with legacy and post-quantum sources, for two groups of lock classes; the
round of a group in which no legacy output fits the byte budget; the last round of each group, also
when it has no attempt; and the same request with a transparent source and without one. The module
also has the theorems about the rounds and the attempts of a request, instantiated.

The lists of this module are written by hand, for the lock classes of every attempt. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.OutputRoundCases

open InputSelection
open InputSelection.Examples.Fixtures (unlockedAlone unlockedFirst zat ironwoodOne)
open InputSelection.Examples.TransparentFixtures (p2pkh pqSingle output)
open InputSelection.Examples.OutputSetFixtures

/-- The lock classes, the outpoints of the outputs and the flag for the notes of each round. -/
def roundFacts (rs : List Round) : List (AttemptLocks × List Nat × Bool) :=
  rs.map fun r => (r.locks, r.outputs.map SpendableOutput.outpoint, r.withNotes)

/-- The lists with the three legacy outputs, and two post-quantum outputs worth 90,000 and 80,000.
-/
def fiveOutputLists : SearchLists :=
  outputLists (output pqSingle 90_000 7 :: output pqSingle 80_000 8 :: threeOutputs)

/-! ## The rounds -/

/-- The rounds with a byte budget of 500, without the class with 200 bytes as a source. The legacy
outputs 1 and 3 fit, and the post-quantum outputs 7 and 8 fit beside them. The wallet evaluates the
output 1 alone, without notes. The last legacy set, 1 and 3, occurs once, with notes. Each set with
post-quantum outputs has notes too. All rounds of the unlocked class alone come before those of both
lock classes. -/
example :
    roundFacts ((outputSearch [p2pkh, pqSingle] 500).rounds fiveOutputLists) =
      [(unlockedAlone, [1], false), (unlockedAlone, [1, 3], true), (unlockedAlone, [1, 3, 7], true),
        (unlockedAlone, [1, 3, 7, 8], true), (unlockedFirst, [1], false),
        (unlockedFirst, [1, 3], true), (unlockedFirst, [1, 3, 7], true),
        (unlockedFirst, [1, 3, 7, 8], true)] := by
  decide

/-- With a byte budget of 149, no legacy output fits, and one post-quantum output does. The first
round has the empty set, with notes. The outputs that the wallet passes over give no round. Without
a legacy source, the rounds are the same. -/
example :
    let sc := { outputSearch [p2pkh, pqSingle] 149 with policy := .exclude }
    roundFacts (sc.rounds fiveOutputLists) =
        [(unlockedAlone, [], true), (unlockedAlone, [7], true)] ∧
      { outputSearch [pqSingle] 149 with policy := .exclude }.rounds fiveOutputLists =
        sc.rounds fiveOutputLists := by
  decide

/-! ## The last rounds -/

/-- The last round of each group (`SearchContext.lastRound`), of which the report has the attempts.
Here the change strategy lists no change mode for a source summary with post-quantum outputs, and
the wallet has no note. So the last round of each group has no attempt, and the report has none. The
list of the attempts has the four attempts with the legacy sets. -/
example :
    let sc := { outputSearch [p2pkh, pqSingle] 500 with
      listedModes := fun _ src => if src.postQuantum then [] else [ironwoodOne] }
    roundFacts (sc.policy.attemptLocks.map (sc.lastRound fiveOutputLists)) =
        [(unlockedAlone, [1, 3, 7, 8], true), (unlockedFirst, [1, 3, 7, 8], true)] ∧
      sc.reportAttempts fiveOutputLists = [] ∧ (sc.attempts fiveOutputLists).length = 4 := by
  decide

/-- For every request, the last round of a group is a round of that group, by
`SearchContext.lastRound_mem_groupRounds`, and it has `withNotes = true`. -/
example (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    sc.lastRound lists L ∈ sc.groupRounds lists L ∧ (sc.lastRound lists L).withNotes = true :=
  ⟨sc.lastRound_mem_groupRounds lists L, rfl⟩

/-! ## A request with a transparent source and without one -/

/-- One P2PKH output worth 60,000 and no note. With P2PKH outputs as a source, the output alone pays
the payment of 40,000 and the fee 10,000, with 10,000 of change in Ironwood. Without a transparent
source, the same lists give no attempt and no result. -/
example :
    let lists := outputLists [output p2pkh 60_000 1]
    ((outputSearch [p2pkh] 300).runRequest lists).map SearchRun.outcome =
        .ok (.result
          { sources := fun _ => false, locks := unlockedAlone, kind := .general
            outputs := [output p2pkh 60_000 1] }
          (fun _ => []) ironwoodOne { changeValues := [zat 10_000], feePaid := zat 10_000 }) ∧
      (outputSearch [] 300).attempts lists = [] ∧
      ((outputSearch [] 300).runRequest lists).map SearchRun.outcome = .ok .noResult := by
  decide

/-! ## The theorems about the rounds and the attempts -/

/-- For lists that agree with a view, no outpoint occurs twice in a round and among the outputs of
an attempt, by `SearchContext.outpoints_nodup_of_mem_rounds` and
`SearchContext.outpoints_nodup_of_mem_attempts`; and the input bytes of the outputs of an attempt
are within the byte budget, by `SearchContext.isOutputSet_of_mem_attempts`. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView}
    (hagree : lists.AgreesWith v sc.params) :
    (∀ r ∈ sc.rounds lists, (r.outputs.map SpendableOutput.outpoint).Nodup) ∧
      ∀ a ∈ sc.attempts lists, (a.outputs.map SpendableOutput.outpoint).Nodup ∧
        SpendableOutput.inputBytes sc.layout.classSize a.outputs ≤
          sc.limits.transparentInputBudget :=
  ⟨fun _ hr => SearchContext.outpoints_nodup_of_mem_rounds hagree hr, fun _ ha =>
    ⟨SearchContext.outpoints_nodup_of_mem_attempts hagree ha,
      (SearchContext.isOutputSet_of_mem_attempts ha).bytes⟩⟩

/-- Every attempt has a source value pool or a transparent output, by
`SearchContext.exists_source_or_outputs_ne_nil_of_mem_attempts`. An attempt with notes has the last
first set of its group or a later set, or is a further attempt, by
`SearchContext.outputs_of_source_of_mem_attempts`. -/
example {sc : SearchContext} {lists : SearchLists} {a : Attempt} (ha : a ∈ sc.attempts lists) :
    a.outputs ≠ [] ∨ a.outputs = sc.lastFirstSet lists a.locks ∨
      a.outputs ∈ sc.laterSets lists a.locks ∨ a ∈ sc.furtherAttempts lists a.locks :=
  (SearchContext.exists_source_or_outputs_ne_nil_of_mem_attempts ha).elim
    (fun h => .inr (SearchContext.outputs_of_source_of_mem_attempts ha h)) .inl

/-- Each attempt with a transparent output has the outputs of a round of its group, by
`SearchContext.mem_ordinaryAttempts_of_outputs_ne_nil` and
`SearchContext.exists_round_of_mem_ordinaryAttempts`. -/
example {sc : SearchContext} {lists : SearchLists} {a : Attempt} (ha : a ∈ sc.attempts lists)
    (hne : a.outputs ≠ []) : ∃ r ∈ sc.groupRounds lists a.locks, a.outputs = r.outputs :=
  have ⟨r, hr, _, houtputs⟩ := SearchContext.exists_round_of_mem_ordinaryAttempts
    (SearchContext.mem_ordinaryAttempts_of_outputs_ne_nil ha hne)
  ⟨r, hr, houtputs⟩

/-- Within a group, a later round has more outputs, by `SearchContext.rounds_pairwise_grow`, and a
later ordinary attempt has as many outputs or more, by `SearchContext.attempts_pairwise_outputs`. -/
example (sc : SearchContext) (lists : SearchLists) :
    ((sc.rounds lists).Pairwise fun r r' =>
        r.locks = r'.locks → r.outputs.length < r'.outputs.length) ∧
      (sc.attempts lists).Pairwise fun a b =>
        a.locks = b.locks → b ∈ sc.ordinaryAttempts lists b.locks →
          a.outputs.length ≤ b.outputs.length := by
  refine ⟨(sc.rounds_pairwise_grow lists).imp fun h hl => ?_,
    (sc.attempts_pairwise_outputs lists).imp fun h hl hord => ?_⟩
  · obtain ⟨s, hs, hout⟩ := h hl
    have := List.length_pos_iff.mpr hs
    rw [hout, List.length_append]
    omega
  · obtain ⟨s, hout⟩ := h hl hord
    rw [hout, List.length_append]
    omega

/-- An attempt without a source value pool has one candidate, the outputs without a note, by
`SearchContext.candidatesWithoutNotes_of_mem_attempts`; and every selection of its eligible notes is
without a note, by `SearchContext.notes_eq_nil_of_no_source`. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt}
    (ha : a ∈ sc.attempts lists) (hmembers : a.sources.members = [])
    (s : Selection (v.attemptEligible 5_000 a.sources a.locks a.outputs)) :
    a.candidatesWithoutNotes = [s.notes] := by
  rw [SearchContext.notes_eq_nil_of_no_source hmembers s]
  exact SearchContext.candidatesWithoutNotes_of_mem_attempts ha hmembers

/-- The transparent inputs of an all-notes candidate from the lists are the outputs of its argument,
by `SearchLists.counts_transparent_of_allNotesCandidate?_eq_some`; so are those of an entry of the
all-notes calls, by `SearchContext.counts_transparent_of_mem_allNotesCalls`. A layout with these
inputs is within the byte budget, by
`SearchContext.IsOutputSet.respects_transparentInputBytes`. -/
example {sc : SearchContext} {lists : SearchLists} {entries : List AllNotesEntry}
    {e : AllNotesEntry} (h : sc.allNotesCalls lists = .ok entries) (he : e ∈ entries)
    (hX : sc.IsOutputSet lists e.attempt.locks e.attempt.outputs) {U : PoolSet} {L : AttemptLocks}
    {c : Candidate} (hc : lists.allNotesCandidate? U L threeOutputs = some c) :
    c.counts (.transparent p2pkh) = 2 ∧
      sc.limits.Respects sc.layout (sc.entryLayout e) .transparentInputBytes :=
  ⟨SearchLists.counts_transparent_of_allNotesCandidate?_eq_some hc p2pkh,
    hX.respects_transparentInputBytes
      (SearchContext.counts_transparent_of_mem_allNotesCalls h he) _ _⟩

/-- The input bytes of the three legacy outputs are 500, also as a sum over the classes, by
`SpendableOutput.sum_countIn_mul`. -/
example :
    (TransparentClass.all.map fun t =>
      SpendableOutput.countIn threeOutputs t * sizes150And200.classSize t).sum = 500 :=
  SpendableOutput.sum_countIn_mul sizes150And200.classSize threeOutputs

/-- Completeness for the output alone, by `SearchContext.runRequest_ne_noResult_of_outputsAlone`.
Let the last first set of the unlocked class be sufficient in Ironwood change and within the limits,
in a request that passes the checks and the test of the range. Then the search does not return "no
result". -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView} (hg : sc.Guarantees)
    (hc : sc.PassesChecks) (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (hvalid : sc.layout.ValidEstimate)
    (hL : unlockedAlone ∈ sc.policy.attemptLocks)
    (hne : sc.lastFirstSet lists unlockedAlone ≠ [])
    (hsuff : Sufficient (sc.ruleContext .general)
      (Candidate.ofNotes (fun _ => []) (sc.lastFirstSet lists unlockedAlone)) ironwoodOne)
    (hwithin : sc.limits.WithinLimits sc.layout (sc.layout.layout (sc.ruleContext .general)
      ironwoodOne
        (Candidate.ofNotes (fun _ => []) (sc.lastFirstSet lists unlockedAlone)).counts)) :
    ∃ run, sc.runRequest lists = .ok run ∧ run.outcome ≠ .noResult :=
  SearchContext.runRequest_ne_noResult_of_outputsAlone hg hc hagree hpass hvalid
    (r := { locks := unlockedAlone, outputs := sc.lastFirstSet lists unlockedAlone
            withNotes := true })
    (List.mem_flatMap.mpr ⟨unlockedAlone, hL,
      (sc.mem_groupRounds_iff lists _ _).mpr ⟨rfl, .inr ⟨rfl, .inl rfl⟩⟩⟩)
    hne (by decide) hsuff hwithin

/-- The round of a request with the last first set has notes, by `SearchContext.mem_groupRounds_iff`
and `SearchContext.groupRounds_pairwise`: it is the only round of its group with that set. -/
example (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    { locks := L, outputs := sc.lastFirstSet lists L, withNotes := true } ∈
        sc.groupRounds lists L ∧
      (sc.groupRounds lists L).Pairwise fun r r' => r.outputs ≠ r'.outputs :=
  ⟨(sc.mem_groupRounds_iff lists L _).mpr ⟨rfl, .inr ⟨rfl, .inl rfl⟩⟩,
    (sc.groupRounds_pairwise lists L).imp fun ⟨_, hs, hout⟩ heq =>
      hs (List.append_right_eq_self.mp (hout.symm.trans heq.symm))⟩

/-- When the search returns a result with two outputs, the attempt with the first output alone had
no result, by `SearchContext.search_result_earlierOutputs`. -/
example {sc : SearchContext} {lists : SearchLists} {a a' : Attempt} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} {o o' : SpendableOutput}
    (h : (sc.search lists).outcome = .result a notes m b) (ha' : a' ∈ sc.attempts lists)
    (hlocks : a'.locks = a.locks) (ho : a.outputs = [o, o']) (ho' : a'.outputs = [o]) :
    sc.attemptOutcome lists a' = .noResult :=
  SearchContext.search_result_earlierOutputs h ha'
    (SearchContext.mem_ordinaryAttempts_of_outputs_ne_nil ha' (ho' ▸ List.cons_ne_nil o []))
    hlocks (List.cons_ne_nil o' [])
    (by rw [ho, ho']; rfl)

end InputSelection.Examples.OutputRoundCases
