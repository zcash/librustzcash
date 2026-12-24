import InputSelection.AttemptsSearch

/-!
# The records of the search over the attempts

This module holds the theorems about the records of the search over the attempts
(`SearchContext.searchFrom` of the module `AttemptsSearch`).

* The record of a kind of the search over a list of attempts is the record of that kind of the first
  attempt that the wallet searches, in the order of the list, whose search sets one, with that
  attempt (`SearchContext.searchFrom_record`, `SearchContext.searchFrom_record_eq_some_iff`,
  `SearchContext.attemptRecords_get_eq_some_iff`). When the search over the attempts of a request
  has no result, and a listed change mode sets a record of a kind for a candidate that the wallet
  evaluated, the search ends with a record of that kind
  (`SearchContext.search_record_isSome_of_setsRecord`).
* The search over the attempts is the sequence of the searches within the attempts with the records
  carried through, without the attempts of the result and of the records
  (`SearchContext.seq_map_attemptSearch`). The wallet runs the search within each attempt with no
  record given, and the outcome is the same, because the outcome of the search within an attempt
  does not depend on the records before that search.
* A record of the search over the attempts of a request names an attempt of the list that the wallet
  searched. The candidate of the record is a candidate that the wallet evaluated in that attempt,
  and the facts of `SearchContext.evaluate_record_facts` hold for the record in the rule context of
  that attempt (`SearchContext.search_record_facts`). No record has the kind
  `RecordKind.withoutChange` (`SearchContext.search_withoutChange_eq_none`,
  `SearchContext.search_records_eq_empty`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists}

/-! ## The records of the search over the attempts -/

/-- The record of a kind of the search over a list of attempts is the record of that kind of the
first attempt that the wallet searches, in the order of the list, whose search sets one, with that
attempt. -/
theorem searchFrom_record (sc : SearchContext) (lists : SearchLists) (k : RecordKind) :
    ∀ l : List Attempt,
      (sc.searchFrom lists l).records.get k =
        (sc.searchedFrom lists l).findSome? fun a => (sc.attemptRecords lists a).get k
  | [] => Records.get_empty k
  | a :: rest => by
    by_cases ha : sc.attemptOutcome lists a = .noResult
    · rw [searchFrom_cons_of_noResult ha, searchedFrom_cons_of_noResult ha, ← List.singleton_append,
        List.findSome?_append, List.findSome?_singleton, ← searchFrom_record sc lists k rest]
      exact Records.get_or _ _ k
    · rw [searchFrom_cons_of_ne ha, searchedFrom_cons_of_ne ha, List.findSome?_singleton]

/-- The record of the kind `k` that the search within `a` sets, with `a`, is `rec` exactly when
`rec` holds the attempt `a` and the search within `a` with no record given ends with the record
`rec.record` of the kind `k`. -/
theorem attemptRecords_get_eq_some_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (k : RecordKind) (rec : AttemptRecord) :
    (sc.attemptRecords lists a).get k = some rec ↔
      rec.attempt = a ∧ (sc.attemptSearch lists a .empty).records.get k = some rec.record := by
  rw [attemptRecords, Records.get_map, Option.map_eq_some_iff]
  constructor
  · intro ⟨d, hd, hrec⟩
    rw [← hrec]
    exact ⟨rfl, hd⟩
  · intro ⟨ha, hd⟩
    exact ⟨rec.record, hd, by rw [← ha]⟩

/-- The record of the kind `k` of the search over a list of attempts is `rec` exactly when the
attempts that the wallet searches are `pre ++ rec.attempt :: post`, the search within no attempt of
`pre` sets a record of the kind `k`, and the search within `rec.attempt` with no record given ends
with the record `rec.record` of the kind `k`. -/
theorem searchFrom_record_eq_some_iff (sc : SearchContext) (lists : SearchLists)
    (l : List Attempt) (k : RecordKind) (rec : AttemptRecord) :
    (sc.searchFrom lists l).records.get k = some rec ↔
      ∃ pre post, sc.searchedFrom lists l = pre ++ rec.attempt :: post ∧
        (∀ a ∈ pre, (sc.attemptRecords lists a).get k = none) ∧
        (sc.attemptSearch lists rec.attempt .empty).records.get k = some rec.record := by
  rw [searchFrom_record, List.findSome?_eq_some_iff]
  constructor
  · intro ⟨pre, a, post, hl, ha, hpre⟩
    obtain ⟨heq, hd⟩ := (attemptRecords_get_eq_some_iff ..).mp ha
    rw [heq]
    exact ⟨pre, post, hl, hpre, hd⟩
  · intro ⟨pre, post, hl, hpre, hd⟩
    exact ⟨pre, rec.attempt, post, hl, (attemptRecords_get_eq_some_iff ..).mpr ⟨rfl, hd⟩, hpre⟩

/-! ## The records carried through the searches within the attempts -/

/-- The search over the attempts is the sequence of the searches within the attempts with the
records carried through (`AttemptRun.seq`), without the attempts of the result and of the records.
For a list `l` of attempts and the records `r` before the first attempt, the sequence of the
searches `sc.attemptSearch lists a`, for `a` in `l`, has the outcome of `sc.searchFrom lists l`
without its attempt, and its records are those of `r`, completed with the records of
`sc.searchFrom lists l` without their attempts. -/
theorem seq_map_attemptSearch (sc : SearchContext) (lists : SearchLists) :
    ∀ (l : List Attempt) (r : Records DustRecord),
      (AttemptRun.seq (l.map (sc.attemptSearch lists)) r).outcome =
          (sc.searchFrom lists l).outcome.toAttemptOutcome ∧
        (AttemptRun.seq (l.map (sc.attemptSearch lists)) r).records =
          r.or ((sc.searchFrom lists l).records.map AttemptRecord.record)
  | [], r => ⟨rfl, by rw [searchFrom_nil]; exact (Records.or_empty r).symm⟩
  | a :: rest, r => by
    have hout := sc.attemptSearch_outcome_eq lists a r .empty
    have hrec : (sc.attemptSearch lists a r).records =
        r.or (sc.attemptSearch lists a .empty).records :=
      Records.ext_get fun k => by
        rw [Records.get_or, attemptSearch_record, attemptSearch_record, Records.get_empty,
          Option.none_or]
    have hmap : (sc.attemptRecords lists a).map AttemptRecord.record =
        (sc.attemptSearch lists a .empty).records :=
      Records.ext_get fun k => by
        rw [Records.get_map, attemptRecords, Records.get_map, Option.map_map]
        exact Option.map_id'
    rw [List.map_cons, AttemptRun.seq_cons]
    by_cases ha : sc.attemptOutcome lists a = .noResult
    · rw [AttemptRun.andThen_of_noResult (hout.trans ha), searchFrom_cons_of_noResult ha]
      obtain ⟨ho, hr⟩ := seq_map_attemptSearch sc lists rest (sc.attemptSearch lists a r).records
      refine ⟨ho, ?_⟩
      rw [hr, SearchRun.afterRecords, hrec, Records.or_assoc, ← hmap]
      refine congrArg r.or (Records.ext_get fun k => ?_)
      rw [Records.get_or, Records.get_map, Records.get_map, Records.get_map, Records.get_or,
        Option.map_or]
    · rw [AttemptRun.andThen_of_ne (fun h => ha (hout.symm.trans h)), searchFrom_cons_of_ne ha,
        SearchOutcome.toAttemptOutcome_ofAttempt, hmap]
      exact ⟨hout, hrec⟩

/-! ## The records of the search over the attempts of a request -/

/-- The facts of a record of the search over the attempts of a request. If the record of the kind
`k` of the search is `rec`, then:

* `rec.attempt` is an attempt that the wallet searched, and an attempt of the list;
* the search within `rec.attempt` with no record given ends with the record `rec.record` of the kind
  `k`;
* some candidate `notes` that the wallet evaluated in the search within `rec.attempt` has an
  evaluation, with no record before it, that sets the record `rec.record` of the kind `k`;
* the facts of `SearchContext.evaluate_record_facts` hold for that evaluation, in the rule context
  of `rec.attempt`: the record holds the candidate of `notes` and a listed change mode that has the
  kind `k` and passes the limit test; rule V3 holds, the sum of the input totals is at most
  `MAX_MONEY`, rules V0 and V2 hold, rule V1 does not admit the surplus, and the surplus of the
  record is the surplus of the candidate in that change mode. -/
theorem search_record_facts {k : RecordKind} {rec : AttemptRecord}
    (h : (sc.search lists).records.get k = some rec) :
    rec.attempt ∈ sc.searched lists ∧ rec.attempt ∈ sc.attempts lists ∧
      (sc.attemptSearch lists rec.attempt .empty).records.get k = some rec.record ∧
      ∃ notes ∈ sc.runEvaluated rec.attempt (sc.attemptCandidates lists rec.attempt),
        (sc.evaluate rec.attempt (Candidate.ofNotes notes) .empty).records.get k =
          some rec.record ∧
        rec.record.candidate = Candidate.ofNotes notes ∧ rec.record.changeMode.recordKind = k ∧
        rec.record.changeMode ∈ sc.changeModes rec.attempt.kind rec.attempt.sources ∧
        sc.PassesLimitTest rec.attempt (Candidate.ofNotes notes) rec.record.changeMode ∧
        RuleV3 (sc.attemptContext rec.attempt) (Candidate.ofNotes notes) rec.record.changeMode ∧
        sumClasses (Candidate.ofNotes notes).totals ≤ MAX_MONEY ∧
        RuleV0 (sc.attemptContext rec.attempt) (Candidate.ofNotes notes) rec.record.changeMode ∧
        (sc.attemptContext rec.attempt).RuleV2Holds (Candidate.ofNotes notes)
          rec.record.changeMode ∧
        ¬ (sc.attemptContext rec.attempt).RuleV1Holds (Candidate.ofNotes notes)
          rec.record.changeMode ∧
        rec.record.surplus.val =
          (sc.attemptContext rec.attempt).surplus (Candidate.ofNotes notes)
            rec.record.changeMode := by
  rw [search_eq] at h
  obtain ⟨pre, post, hsearched, _, hd⟩ := (searchFrom_record_eq_some_iff ..).mp h
  have hmem : rec.attempt ∈ sc.searched lists := by
    rw [searched_eq, hsearched]
    exact List.mem_append_cons_self
  refine ⟨hmem, mem_of_mem_searchedFrom hmem, hd, ?_⟩
  rw [attemptSearch_record, Records.get_empty, Option.none_or] at hd
  obtain ⟨notes, hnotes, hrec⟩ := List.exists_of_findSome?_eq_some hd
  exact ⟨notes, hnotes, hrec, evaluate_record_facts hrec⟩

/-- The search over the attempts ends with a record of a kind when a change mode sets one for an
evaluated candidate. Let the search over the attempts of a request return no result, and let `a` be
an attempt of the list. Let the wallet evaluate the candidate of `notes` in the search within `a`,
with no change mode that passes. If a change mode that the change strategy lists for `a` sets a
record of the kind `k` for that candidate (`SearchContext.SetsRecord`), then the search over the
attempts ends with a record of the kind `k`. -/
theorem search_record_isSome_of_setsRecord (hno : (sc.search lists).outcome = .noResult)
    {a : Attempt} (ha : a ∈ sc.attempts lists) {notes : Pool → List Note}
    (hmem : notes ∈ sc.runEvaluated a (sc.attemptCandidates lists a))
    (hnc : sc.candidateOutcome a notes = .noChangeMode) {m : ChangeMode}
    (hm : m ∈ sc.changeModes a.kind a.sources)
    {k : RecordKind} (hs : sc.SetsRecord a (Candidate.ofNotes notes) k m) :
    ((sc.search lists).records.get k).isSome = true := by
  have hcand : ((sc.candidateRecords a notes).get k).isSome = true :=
    evaluate_record_isSome_of_setsRecord hnc hm hs
  have hatt : ((sc.attemptRecords lists a).get k).isSome = true := by
    rw [attemptRecords, Records.get_map, Option.isSome_map, attemptSearch_record,
      Records.get_empty, Option.none_or]
    exact List.findSome?_isSome_iff.mpr ⟨notes, hmem, hcand⟩
  obtain ⟨_, hsearched⟩ := search_noResult hno
  rw [searched_eq] at hsearched
  rw [search_eq, searchFrom_record, hsearched]
  exact List.findSome?_isSome_iff.mpr ⟨a, ha, hatt⟩

/-- The search over the attempts of a request sets no record of the kind `withoutChange`: every
change mode has the kind `withChange` (`ChangeMode.recordKind`). -/
theorem search_withoutChange_eq_none (sc : SearchContext) (lists : SearchLists) :
    (sc.search lists).records.withoutChange = none := by
  cases h : (sc.search lists).records.withoutChange with
  | none => rfl
  | some rec =>
    have hget : (sc.search lists).records.get .withoutChange = some rec := h
    obtain ⟨_, _, _, _, _, _, _, hk, _⟩ := search_record_facts hget
    rw [ChangeMode.recordKind_eq] at hk
    nomatch hk

/-- A search over the attempts of a request without a record of the kind `withChange` has no
record. -/
theorem search_records_eq_empty (h : (sc.search lists).records.withChange = none) :
    (sc.search lists).records = .empty :=
  Records.ext_get fun k => by
    rw [Records.get_empty]
    cases k with
    | withChange => exact h
    | withoutChange => exact search_withoutChange_eq_none sc lists

end SearchContext

end InputSelection
