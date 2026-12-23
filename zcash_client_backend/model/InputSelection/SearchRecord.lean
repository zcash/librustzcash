import InputSelection.AttemptsSearch

/-!
# The record of the search over the attempts

This module holds the theorems about the record of the search over the attempts
(`SearchContext.searchFrom` of the module `AttemptsSearch`).

* The record of the search over a list of attempts is the record of the first attempt that the
  wallet searches, in the order of the list, whose search sets one, with that attempt
  (`SearchContext.searchFrom_record`, `SearchContext.searchFrom_record_eq_some_iff`,
  `SearchContext.attemptRecord_eq_some_iff`). When the search over the attempts of a request has no
  result, and a listed change mode sets a record for a candidate that the wallet evaluated, the
  search ends with a record (`SearchContext.search_record_isSome_of_setsRecord`).
* The search over the attempts is the sequence of the searches within the attempts with the record
  carried through, without the attempt of the result and of the record
  (`SearchContext.seq_map_attemptSearch`). The wallet runs the search within each attempt with no
  record given, and the outcome is the same, because the outcome of the search within an attempt
  does not depend on the record that it is given.
* The record of the search over the attempts of a request names an attempt of the list that the
  wallet searched. Its candidate is a candidate that the wallet evaluated in that attempt, and the
  facts of `SearchContext.evaluate_record_facts` hold for it in the rule context of that attempt
  (`SearchContext.search_record_facts`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists}

/-! ## The record of the search over the attempts -/

/-- The record of the search over a list of attempts is the record of the first attempt that the
wallet searches, in the order of the list, whose search sets one, with that attempt:
`(sc.searchedFrom lists l).findSome? (sc.attemptRecord lists)`. -/
theorem searchFrom_record (sc : SearchContext) (lists : SearchLists) :
    ∀ l : List Attempt,
      (sc.searchFrom lists l).record =
        (sc.searchedFrom lists l).findSome? (sc.attemptRecord lists)
  | [] => rfl
  | a :: rest => by
    by_cases ha : sc.attemptOutcome lists a = .noResult
    · rw [searchFrom_cons_of_noResult ha, searchedFrom_cons_of_noResult ha, ← List.singleton_append,
        List.findSome?_append, List.findSome?_singleton, ← searchFrom_record sc lists rest]
      rfl
    · rw [searchFrom_cons_of_ne ha, searchedFrom_cons_of_ne ha, List.findSome?_singleton]

/-- The record that the search within `a` sets, with `a`, is `rec` exactly when `rec` holds the
attempt `a` and the search within `a` with no record given ends with the record `rec.record`. -/
theorem attemptRecord_eq_some_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (rec : AttemptRecord) :
    sc.attemptRecord lists a = some rec ↔
      rec.attempt = a ∧ (sc.attemptSearch lists a none).record = some rec.record := by
  rw [attemptRecord, Option.map_eq_some_iff]
  constructor
  · intro ⟨d, hd, hrec⟩
    rw [← hrec]
    exact ⟨rfl, hd⟩
  · intro ⟨ha, hd⟩
    exact ⟨rec.record, hd, by rw [← ha]⟩

/-- The record of the search over a list of attempts is `rec` exactly when the attempts that the
wallet searches are `pre ++ rec.attempt :: post`, the search within no attempt of `pre` sets a
record, and the search within `rec.attempt` with no record given ends with the record
`rec.record`. -/
theorem searchFrom_record_eq_some_iff (sc : SearchContext) (lists : SearchLists)
    (l : List Attempt) (rec : AttemptRecord) :
    (sc.searchFrom lists l).record = some rec ↔
      ∃ pre post, sc.searchedFrom lists l = pre ++ rec.attempt :: post ∧
        (∀ a ∈ pre, sc.attemptRecord lists a = none) ∧
        (sc.attemptSearch lists rec.attempt none).record = some rec.record := by
  rw [searchFrom_record, List.findSome?_eq_some_iff]
  constructor
  · intro ⟨pre, a, post, hl, ha, hpre⟩
    obtain ⟨heq, hd⟩ := (attemptRecord_eq_some_iff ..).mp ha
    rw [heq]
    exact ⟨pre, post, hl, hpre, hd⟩
  · intro ⟨pre, post, hl, hpre, hd⟩
    exact ⟨pre, rec.attempt, post, hl, (attemptRecord_eq_some_iff ..).mpr ⟨rfl, hd⟩, hpre⟩

/-! ## The record carried through the searches within the attempts -/

/-- The search over the attempts is the sequence of the searches within the attempts with the record
carried through (`AttemptRun.seq`), without the attempt of the result and of the record. For a list
`l` of attempts and a record `r` before the first attempt, the sequence of the searches
`sc.attemptSearch lists a`, for `a` in `l`, has the outcome of `sc.searchFrom lists l` without its
attempt, and its record is `r` when `r` holds a record, and otherwise the record of
`sc.searchFrom lists l` without its attempt. -/
theorem seq_map_attemptSearch (sc : SearchContext) (lists : SearchLists) :
    ∀ (l : List Attempt) (r : Option DustRecord),
      (AttemptRun.seq (l.map (sc.attemptSearch lists)) r).outcome =
          (sc.searchFrom lists l).outcome.toAttemptOutcome ∧
        (AttemptRun.seq (l.map (sc.attemptSearch lists)) r).record =
          r.or ((sc.searchFrom lists l).record.map AttemptRecord.record)
  | [], r => ⟨rfl, by rw [searchFrom_nil, Option.map_none, Option.or_none]; rfl⟩
  | a :: rest, r => by
    have hout := sc.attemptSearch_outcome_eq lists a r none
    have hrec : (sc.attemptSearch lists a r).record =
        r.or (sc.attemptSearch lists a none).record := by
      rw [attemptSearch_record, attemptSearch_record, Option.none_or]
    have hmap : (sc.attemptRecord lists a).map AttemptRecord.record =
        (sc.attemptSearch lists a none).record := by
      rw [attemptRecord, Option.map_map]
      exact Option.map_id'
    rw [List.map_cons, AttemptRun.seq_cons]
    by_cases ha : sc.attemptOutcome lists a = .noResult
    · rw [AttemptRun.andThen_of_noResult (hout.trans ha), searchFrom_cons_of_noResult ha]
      obtain ⟨ho, hr⟩ := seq_map_attemptSearch sc lists rest (sc.attemptSearch lists a r).record
      refine ⟨ho, ?_⟩
      rw [hr, SearchRun.afterRecord, Option.map_or, hmap, hrec, Option.or_assoc]
    · rw [AttemptRun.andThen_of_ne (fun h => ha (hout.symm.trans h)), searchFrom_cons_of_ne ha,
        SearchOutcome.toAttemptOutcome_ofAttempt, hmap]
      exact ⟨hout, hrec⟩


/-! ## The record of the search over the attempts of a request -/

/-- The facts of the record of the search over the attempts of a request. If the record of the
search is `rec`, then:

* `rec.attempt` is an attempt that the wallet searched, and an attempt of the list;
* the search within `rec.attempt` with no record given ends with the record `rec.record`;
* some candidate `notes` that the wallet evaluated in the search within `rec.attempt` has an
  evaluation, with no record before it, that sets the record `rec.record`;
* the facts of `SearchContext.evaluate_record_facts` hold for that evaluation, in the rule context
  of `rec.attempt`: the record holds the candidate of `notes` and a listed change mode that passes
  the limit test; rule V3 holds, the sum of the input totals is at most `MAX_MONEY`, rules V0 and V2
  hold, rule V1 does not admit the surplus, and the surplus of the record is the surplus of the
  candidate in that change mode. -/
theorem search_record_facts {rec : AttemptRecord} (h : (sc.search lists).record = some rec) :
    rec.attempt ∈ sc.searched lists ∧ rec.attempt ∈ sc.attempts lists ∧
      (sc.attemptSearch lists rec.attempt none).record = some rec.record ∧
      ∃ notes ∈ sc.runEvaluated rec.attempt (sc.attemptCandidates lists rec.attempt),
        (sc.evaluate rec.attempt (Candidate.ofNotes notes) none).record = some rec.record ∧
        rec.record.candidate = Candidate.ofNotes notes ∧
        rec.record.changeMode ∈ sc.changeModes rec.attempt.kind rec.attempt.sources ∧
        sc.PassesLimitTest rec.attempt (Candidate.ofNotes notes) rec.record.changeMode ∧
        RuleV3 (sc.attemptContext rec.attempt) (Candidate.ofNotes notes) rec.record.changeMode ∧
        sumClasses (Candidate.ofNotes notes).totals ≤ MAX_MONEY ∧
        RuleV0 (sc.attemptContext rec.attempt) (Candidate.ofNotes notes) rec.record.changeMode ∧
        (sc.attemptContext rec.attempt).RuleV2Holds (Candidate.ofNotes notes)
          rec.record.changeMode ∧
        ¬ rec.record.changeMode.RuleV1Admits
          (sc.attemptContext rec.attempt).settings.dustPolicy
          ((sc.attemptContext rec.attempt).surplus (Candidate.ofNotes notes)
            rec.record.changeMode) ∧
        rec.record.surplus.val =
          (sc.attemptContext rec.attempt).surplus (Candidate.ofNotes notes)
            rec.record.changeMode := by
  rw [search_eq] at h
  obtain ⟨pre, post, hsearched, _, hd⟩ := (searchFrom_record_eq_some_iff ..).mp h
  have hmem : rec.attempt ∈ sc.searched lists := by
    rw [searched_eq, hsearched]
    exact List.mem_append_cons_self
  refine ⟨hmem, mem_of_mem_searchedFrom hmem, hd, ?_⟩
  rw [attemptSearch_record, Option.none_or] at hd
  obtain ⟨notes, hnotes, hrec⟩ := List.exists_of_findSome?_eq_some hd
  exact ⟨notes, hnotes, hrec, evaluate_record_facts hrec⟩

/-- The search over the attempts ends with a record when a change mode sets a record for an
evaluated candidate. Let the search over the attempts of a request return no result, and let `a` be
an attempt of the list. Let the wallet evaluate the candidate of `notes` in the search within `a`,
with no change mode that passes. If a change mode that the change strategy lists for `a` sets a
record for that candidate (`SearchContext.SetsRecord`), then the search over the attempts ends with
a record. -/
theorem search_record_isSome_of_setsRecord (hno : (sc.search lists).outcome = .noResult)
    {a : Attempt} (ha : a ∈ sc.attempts lists) {notes : Pool → List Note}
    (hmem : notes ∈ sc.runEvaluated a (sc.attemptCandidates lists a))
    (hnc : sc.candidateOutcome a notes = .noChangeMode) {m : ChangeMode}
    (hm : m ∈ sc.changeModes a.kind a.sources)
    (hs : sc.SetsRecord a (Candidate.ofNotes notes) m) :
    (sc.search lists).record.isSome = true := by
  have hcand : (sc.candidateRecord a notes).isSome = true :=
    evaluate_record_isSome_of_setsRecord hnc hm hs
  have hatt : (sc.attemptRecord lists a).isSome = true := by
    rw [attemptRecord, Option.isSome_map, attemptSearch_record, Option.none_or]
    exact List.findSome?_isSome_iff.mpr ⟨notes, hmem, hcand⟩
  obtain ⟨_, hsearched⟩ := search_noResult hno
  rw [searched_eq] at hsearched
  rw [search_eq, searchFrom_record, hsearched]
  exact List.findSome?_isSome_iff.mpr ⟨a, ha, hatt⟩

end SearchContext

end InputSelection
