import InputSelection.EvaluationTheorems

/-!
# The records of an evaluation of a candidate of an attempt

This module holds the theorems about the records of the evaluation `SearchContext.evaluate` of a
candidate of an attempt: for each kind of record, one optional record of a candidate that fails rule
V1.

* The records over a list of change modes: an evaluation keeps each record that it starts with
  (`SearchContext.evaluateFrom_records_eq_or`); the record of a kind for a first change mode that
  sets one and for a first change mode that sets none
  (`SearchContext.evaluateFrom_cons_record_of_setsRecord`,
  `SearchContext.evaluateFrom_cons_record_of_not_setsRecord`); an evaluation over change modes that
  fail a test and set no record of a kind ends without a record of that kind
  (`SearchContext.evaluateFrom_record_eq_none`); and the record of a kind of an evaluation that
  starts with no record (`SearchContext.evaluateFrom_record_eq_some_iff`).
* The change modes after the one that sets a record (`SearchContext.laterModes_of_setsRecord`), the
  records of an evaluation (`SearchContext.evaluate_records_eq_or`,
  `SearchContext.evaluate_record_eq_some_iff`, `SearchContext.evaluate_record_facts`), and the
  outcome, which does not depend on the records before the evaluation
  (`SearchContext.evaluateFrom_outcome_eq`, `SearchContext.evaluate_outcome_eq`). A second
  evaluation of a candidate, with the records that the first returns, has the value of the first
  (`SearchContext.evaluate_evaluate_records`). When no change mode passes, the evaluation ends with
  a record of a kind when a listed change mode sets one and, for a change mode without a change
  output, no change mode after it breaks a limit
  (`SearchContext.evaluateFrom_record_isSome_of_setsRecord`,
  `SearchContext.evaluate_record_isSome_of_setsRecord`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {a : Attempt} {c : Candidate} {m : ChangeMode} {k : RecordKind}

/-! ## The records of an evaluation over a list of change modes -/

/-- The records after an evaluation over a list that starts with the records `r` are those of `r`,
completed with the records of the evaluation that starts with no record. -/
theorem evaluateFrom_records_eq_or (sc : SearchContext) (a : Attempt) (c : Candidate) :
    ∀ (l : List ChangeMode) (r : Records SurplusRecord),
      (sc.evaluateFrom a c l r).records = r.or (sc.evaluateFrom a c l .empty).records
  | [], r => (Records.or_empty r).symm
  | m :: rest, r => by
    by_cases hlim : sc.PassesLimitTest a c m
    · cases hc : sc.balanceCall a c m with
      | ok b =>
        rw [evaluateFrom_cons_of_ok hlim hc, evaluateFrom_cons_of_ok hlim hc]
        exact (Records.or_empty r).symm
      | ends e =>
        rw [evaluateFrom_cons_of_ends hlim hc, evaluateFrom_cons_of_ends hlim hc]
        exact (Records.or_empty r).symm
      | fails err =>
        rw [evaluateFrom_cons_of_fails hlim hc, evaluateFrom_cons_of_fails hlim hc,
          evaluateFrom_records_eq_or sc a c rest, evaluateFrom_records_eq_or sc a c rest
            (Records.empty.or _), Records.empty_or, Records.or_assoc]
    · rw [evaluateFrom_cons_of_not_passesLimitTest hlim,
        evaluateFrom_cons_of_not_passesLimitTest hlim]
      exact evaluateFrom_records_eq_or sc a c rest r

/-- A change mode that sets a record of the kind `k`: the evaluation over a list that starts with
that change mode, with no record before it, ends with the record of the candidate, the change mode
and the surplus of the failed test as its record of the kind `k`. -/
theorem evaluateFrom_cons_record_of_setsRecord {s : Zatoshis} (hk : m.recordKind = k)
    (hlim : sc.PassesLimitTest a c m)
    (hc : sc.balanceCall a c m = .fails (.changeBelowThreshold s)) (rest : List ChangeMode) :
    (sc.evaluateFrom a c (m :: rest) .empty).records.get k =
      some { candidate := c, changeMode := m, surplus := s } := by
  rw [evaluateFrom_cons_of_fails hlim hc, evaluateFrom_records_eq_or, Records.empty_or,
    Records.get_or, ← hk, Records.get_single_self]
  rfl

/-- A change mode that fails a test without an error that ends the search and sets no record of the
kind `k`: the record of the kind `k` is that of the evaluation over the rest of the list. -/
theorem evaluateFrom_cons_record_of_not_setsRecord (hfails : sc.FailsTests a c m)
    (hnot : ¬ sc.SetsRecord a c k m) (rest : List ChangeMode) :
    (sc.evaluateFrom a c (m :: rest) .empty).records.get k =
      (sc.evaluateFrom a c rest .empty).records.get k := by
  cases hfails with
  | inl hn => rw [evaluateFrom_cons_of_not_passesLimitTest hn]
  | inr hr =>
    obtain ⟨hlim, hf⟩ := hr
    obtain ⟨err, herr⟩ := (BalanceCall.isFails_eq_true_iff _).mp hf
    have hsingle : (Records.single m.recordKind (SurplusRecord.ofError? c m err)).get k = none := by
      by_cases hk : m.recordKind = k
      · rw [← hk, Records.get_single_self]
        cases hof : SurplusRecord.ofError? c m err with
        | none => rfl
        | some d =>
          obtain ⟨s, hs, _⟩ := (SurplusRecord.ofError?_eq_some_iff ..).mp hof
          rw [hs] at herr
          exact absurd ⟨hk, hlim, s, herr⟩ hnot
      · exact Records.get_single_of_ne (fun h => hk h.symm) _
    rw [evaluateFrom_cons_of_fails hlim herr, evaluateFrom_records_eq_or, Records.empty_or,
      Records.get_or, hsingle, Option.none_or]

/-- An evaluation over a list whose change modes fail a test without an error that ends the search
and set no record of the kind `k`, with no record before it, ends without a record of the kind
`k`. -/
theorem evaluateFrom_record_eq_none :
    ∀ {l : List ChangeMode}, (∀ m ∈ l, sc.FailsTests a c m ∧ ¬ sc.SetsRecord a c k m) →
      (sc.evaluateFrom a c l .empty).records.get k = none
  | [], _ => Records.get_empty k
  | m :: rest, hl => by
    obtain ⟨hfails, hnot⟩ := hl m List.mem_cons_self
    rw [evaluateFrom_cons_record_of_not_setsRecord hfails hnot]
    exact evaluateFrom_record_eq_none fun m' hm' => hl m' (List.mem_cons_of_mem m hm')

/-- An evaluation over a list that starts with no record returns the record `d` of the kind `k`
exactly when the list is `pre ++ m :: post`, every change mode of `pre` fails a test without an
error that ends the search and sets no record of the kind `k`, `m` has the kind `k`
(`ChangeMode.recordKind`) and passes the limit test, the call for `m` returns the failed test
`.changeBelowThreshold s`, and `d` is the record of the candidate, `m` and `s`. -/
theorem evaluateFrom_record_eq_some_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (k : RecordKind) (d : SurplusRecord) : ∀ l : List ChangeMode,
      (sc.evaluateFrom a c l .empty).records.get k = some d ↔
      ∃ pre m post s, l = pre ++ m :: post ∧
        (∀ m' ∈ pre, sc.FailsTests a c m' ∧ ¬ sc.SetsRecord a c k m') ∧ m.recordKind = k ∧
        sc.PassesLimitTest a c m ∧ sc.balanceCall a c m = .fails (.changeBelowThreshold s) ∧
        d = { candidate := c, changeMode := m, surplus := s }
  | [] => by
    constructor
    · intro h
      have h : (Records.empty : Records SurplusRecord).get k = some d := h
      rw [Records.get_empty] at h
      nomatch h
    · intro ⟨pre, _, _, _, hl, _⟩
      have hlen := congrArg List.length hl
      rw [List.length_append, List.length_cons, List.length_nil] at hlen
      omega
  | m0 :: rest => by
    constructor
    · intro h
      by_cases hset : sc.SetsRecord a c k m0
      · obtain ⟨hk, hlim, s, hc⟩ := hset
        rw [evaluateFrom_cons_record_of_setsRecord hk hlim hc] at h
        exact ⟨[], m0, rest, s, rfl, fun _ hm => absurd hm List.not_mem_nil, hk, hlim, hc,
          (Option.some.inj h).symm⟩
      · have hfails : sc.FailsTests a c m0 := Decidable.byContradiction fun hnot => by
          obtain ⟨hlim, hcall⟩ := (not_failsTests_iff ..).mp hnot
          have hnone : (Records.empty : Records SurplusRecord).get k = some d := by
            rcases hcall with ⟨b, hb⟩ | ⟨e, he⟩
            · rw [evaluateFrom_cons_of_ok hlim hb] at h
              exact h
            · rw [evaluateFrom_cons_of_ends hlim he] at h
              exact h
          rw [Records.get_empty] at hnone
          nomatch hnone
        rw [evaluateFrom_cons_record_of_not_setsRecord hfails hset] at h
        obtain ⟨pre, m, post, s, hl, hpre, hr⟩ :=
          (evaluateFrom_record_eq_some_iff sc a c k d rest).mp h
        exact ⟨m0 :: pre, m, post, s, by rw [hl]; rfl,
          List.forall_mem_cons.mpr ⟨⟨hfails, hset⟩, hpre⟩, hr⟩
    · intro ⟨pre, m, post, s, hl, hpre, hk, hlim, hcm, hd⟩
      rw [hl, evaluateFrom_append fun m' hm' => (hpre m' hm').1, evaluateFrom_records_eq_or,
        Records.get_or, evaluateFrom_record_eq_none hpre, Option.none_or,
        evaluateFrom_cons_record_of_setsRecord hk hlim hcm, hd]

/-! ## The records of an evaluation -/

/-- The outcome of an evaluation over a list does not depend on the records before it. -/
theorem evaluateFrom_outcome_eq (sc : SearchContext) (a : Attempt) (c : Candidate) :
    ∀ (l : List ChangeMode) (r r' : Records SurplusRecord),
      (sc.evaluateFrom a c l r).outcome = (sc.evaluateFrom a c l r').outcome
  | [], _, _ => rfl
  | m :: rest, r, r' => by
    by_cases hlim : sc.PassesLimitTest a c m
    · cases hc : sc.balanceCall a c m with
      | ok b => rw [evaluateFrom_cons_of_ok hlim hc, evaluateFrom_cons_of_ok hlim hc]
      | ends e => rw [evaluateFrom_cons_of_ends hlim hc, evaluateFrom_cons_of_ends hlim hc]
      | fails err =>
        rw [evaluateFrom_cons_of_fails hlim hc, evaluateFrom_cons_of_fails hlim hc]
        exact evaluateFrom_outcome_eq sc a c rest _ _
    · rw [evaluateFrom_cons_of_not_passesLimitTest hlim,
        evaluateFrom_cons_of_not_passesLimitTest hlim]
      exact evaluateFrom_outcome_eq sc a c rest r r'

/-- The outcome of an evaluation does not depend on the records before it: the evaluations of `c`
with the records `r` and `r'` have the same outcome. -/
theorem evaluate_outcome_eq (sc : SearchContext) (a : Attempt) (c : Candidate)
    (r r' : Records SurplusRecord) : (sc.evaluate a c r).outcome = (sc.evaluate a c r').outcome :=
  rfl

/-- The records after an evaluation that starts with the records `r` are those of `r`, completed
with the records of the evaluation that starts with no record. -/
theorem evaluate_records_eq_or (sc : SearchContext) (a : Attempt) (c : Candidate)
    (r : Records SurplusRecord) :
    (sc.evaluate a c r).records = r.or (sc.evaluate a c .empty).records :=
  congrArg r.or (Records.empty_or _).symm

/-- A repeated evaluation changes nothing. The evaluation of `c` with the records that the
evaluation of `c` with `r` returns has the value of the evaluation of `c` with `r`: the same outcome
and the same records. -/
theorem evaluate_evaluate_records (sc : SearchContext) (a : Attempt) (c : Candidate)
    (r : Records SurplusRecord) :
    sc.evaluate a c (sc.evaluate a c r).records = sc.evaluate a c r := by
  have ho := evaluate_outcome_eq sc a c (sc.evaluate a c r).records r
  have hr : (sc.evaluate a c (sc.evaluate a c r).records).records =
      (sc.evaluate a c r).records := by
    rw [evaluate_records_eq_or sc a c (sc.evaluate a c r).records, evaluate_records_eq_or sc a c r,
      Records.or_assoc, Records.or_self]
  show Evaluation.mk (sc.evaluate a c (sc.evaluate a c r).records).outcome
      (sc.evaluate a c (sc.evaluate a c r).records).records =
    Evaluation.mk (sc.evaluate a c r).outcome (sc.evaluate a c r).records
  rw [ho, hr]

/-- The change modes after the change mode that sets a record. Let `m` set a record of the kind `k`
(`SearchContext.SetsRecord`), and let no change mode of `pre` set one. Then the change modes after
`m` in `pre ++ m :: post` are those of `post`. -/
theorem laterModes_of_setsRecord {pre : List ChangeMode} (hm : sc.SetsRecord a c k m)
    (hpre : ∀ m' ∈ pre, sc.FailsTests a c m' ∧ ¬ sc.SetsRecord a c k m') (post : List ChangeMode) :
    laterModes m (pre ++ m :: post) = post :=
  laterModes_append (fun h => (hpre m h).2 hm) post

/-- The record of a kind after an evaluation that starts with no record. The evaluation of `c` with
no record returns the record `d` of the kind `k` exactly when the list of the change strategy for
the attempt is `pre ++ m :: post`, every change mode of `pre` fails a test without an error that
ends the search and sets no record of the kind `k`, `m` has the kind `k` and passes the limit test,
the call for `m` returns the failed test `.changeBelowThreshold s`, and `d` holds `c`, `m` and `s`;
and, for the kind `withoutChange`, every change mode of `post` passes the limit test. So, among the
change modes of the kind `k` that the wallet reaches, `m` is the first one that passes the limit
test and fails rule V1. -/
theorem evaluate_record_eq_some_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (k : RecordKind) (d : SurplusRecord) :
    (sc.evaluate a c .empty).records.get k = some d ↔
      ∃ pre m post s, sc.listedModes a.kind a.sourceSummary = pre ++ m :: post ∧
        (∀ m' ∈ pre, sc.FailsTests a c m' ∧ ¬ sc.SetsRecord a c k m') ∧ m.recordKind = k ∧
        sc.PassesLimitTest a c m ∧ sc.balanceCall a c m = .fails (.changeBelowThreshold s) ∧
        (k = .withoutChange → ∀ m' ∈ post, sc.PassesLimitTest a c m') ∧
        d = { candidate := c, changeMode := m, surplus := s } := by
  have hget : (sc.evaluate a c .empty).records.get k = (sc.keptRecords a c
      (sc.listedModes a.kind a.sourceSummary) (sc.evaluateFrom a c
        (sc.listedModes a.kind a.sourceSummary) .empty).records).get k :=
    congrArg (Records.get · k) (Records.empty_or _)
  rw [hget]
  cases k with
  | withChange =>
    refine (evaluateFrom_record_eq_some_iff sc a c .withChange d _).trans ?_
    refine exists_congr fun pre => exists_congr fun m => exists_congr fun post =>
      exists_congr fun s => ?_
    exact ⟨fun ⟨h1, h2, h3, h4, h5, h6⟩ => ⟨h1, h2, h3, h4, h5, fun h => (nomatch h), h6⟩,
      fun ⟨h1, h2, h3, h4, h5, _, h6⟩ => ⟨h1, h2, h3, h4, h5, h6⟩⟩
  | withoutChange =>
    refine Option.filter_eq_some_iff.trans ?_
    rw [decide_eq_true_iff]
    constructor
    · intro ⟨h, hkeep⟩
      obtain ⟨pre, m, post, s, hl, hpre, hk, hlim, hcm, hd⟩ :=
        (evaluateFrom_record_eq_some_iff sc a c .withoutChange d _).mp h
      rw [hd, hl, laterModes_of_setsRecord ⟨hk, hlim, s, hcm⟩ hpre] at hkeep
      exact ⟨pre, m, post, s, hl, hpre, hk, hlim, hcm, fun _ => hkeep, hd⟩
    · intro ⟨pre, m, post, s, hl, hpre, hk, hlim, hcm, hkeep, hd⟩
      refine ⟨(evaluateFrom_record_eq_some_iff sc a c .withoutChange d _).mpr
        ⟨pre, m, post, s, hl, hpre, hk, hlim, hcm, hd⟩, ?_⟩
      rw [hd, hl, laterModes_of_setsRecord ⟨hk, hlim, s, hcm⟩ hpre]
      exact hkeep rfl

/-- The facts of a record. If the evaluation of `c` with no record returns the record `d` of the
kind `k`, then `d` holds the candidate `c` and a listed change mode that has the kind `k` and passes
the limit test. In the rule context of the attempt, rule V3 holds for `c` in that change mode, the
sum of the input totals is at most `MAX_MONEY`, rules V0 and V2 hold, rule V1 does not admit the
surplus, and the surplus of the record is the surplus of `c` in that change mode. -/
theorem evaluate_record_facts {d : SurplusRecord}
    (h : (sc.evaluate a c .empty).records.get k = some d) :
    d.candidate = c ∧ d.changeMode.recordKind = k ∧
      d.changeMode ∈ sc.listedModes a.kind a.sourceSummary ∧
      sc.PassesLimitTest a c d.changeMode ∧ RuleV3 (sc.attemptContext a) c d.changeMode ∧
      sumClasses c.totals ≤ MAX_MONEY ∧ RuleV0 (sc.attemptContext a) c d.changeMode ∧
      (sc.attemptContext a).RuleV2Holds c d.changeMode ∧
      ¬ (sc.attemptContext a).RuleV1Holds c d.changeMode ∧
      d.surplus.val = (sc.attemptContext a).surplus c d.changeMode := by
  obtain ⟨pre, m, post, s, hl, _, hk, hlim, hcm, _, hd⟩ := (evaluate_record_eq_some_iff ..).mp h
  obtain ⟨hv3, hmax, hv0, hv2, hv1, hs⟩ :=
    Candidate.balanceCall_eq_fails_changeBelowThreshold (sc.ruleContext_hasModeFee a.kind) hcm
  have hm : m ∈ sc.listedModes a.kind a.sourceSummary := by
    rw [hl]
    exact List.mem_append_right pre List.mem_cons_self
  rw [hd]
  exact ⟨rfl, hk, hm, hlim, hv3, hmax, hv0, hv2, hv1, hs⟩

/-- The evaluation over a list ends with a record of the kind `k` when a change mode sets one. Let
every change mode of the list `l` fail a test without an error that ends the search, and let `m` be
a change mode of `l` that sets a record of the kind `k` (`SearchContext.SetsRecord`). Then the
evaluation of `c` over `l` with no record ends with a record of the kind `k`. -/
theorem evaluateFrom_record_isSome_of_setsRecord (hs : sc.SetsRecord a c k m) :
    ∀ {l : List ChangeMode}, (∀ m' ∈ l, sc.FailsTests a c m') → m ∈ l →
      ((sc.evaluateFrom a c l .empty).records.get k).isSome = true
  | [], _, hm => absurd hm List.not_mem_nil
  | m0 :: rest, hall, hm => by
    by_cases hset : sc.SetsRecord a c k m0
    · obtain ⟨hk, hlim, s, hc⟩ := hset
      rw [evaluateFrom_cons_record_of_setsRecord hk hlim hc]
      rfl
    · rw [evaluateFrom_cons_record_of_not_setsRecord (hall m0 List.mem_cons_self) hset]
      cases List.mem_cons.mp hm with
      | inl heq => exact absurd (heq ▸ hs) hset
      | inr hmem =>
        exact evaluateFrom_record_isSome_of_setsRecord hs
          (fun m' hm' => hall m' (List.mem_cons_of_mem m0 hm')) hmem

/-- No change mode passes, and a listed change mode sets a record. Let the evaluation of `c`
return `.noChangeMode`, and let a change mode `m` that the change strategy lists for the attempt set
a record of the kind `k` (`SearchContext.SetsRecord`). For the kind `withoutChange`, let every
change mode after a listed change mode without a change output pass the limit test. Then the
evaluation of `c` with no record ends with a record of the kind `k`. -/
theorem evaluate_record_isSome_of_setsRecord {records : Records SurplusRecord}
    (h : (sc.evaluate a c records).outcome = .noChangeMode)
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary) (hs : sc.SetsRecord a c k m)
    (hlater : k = .withoutChange → ∀ m₀ ∈ sc.listedModes a.kind a.sourceSummary,
      ¬ m₀.HasChangeOutput → ∀ m' ∈ laterModes m₀ (sc.listedModes a.kind a.sourceSummary),
        sc.PassesLimitTest a c m') :
    ((sc.evaluate a c .empty).records.get k).isSome = true := by
  obtain ⟨hall, _⟩ := evaluate_noChangeMode h
  have hsome := evaluateFrom_record_isSome_of_setsRecord hs (fun m' hm' => (hall m' hm').1) hm
  obtain ⟨d, hd⟩ := Option.isSome_iff_exists.mp hsome
  obtain ⟨pre, m₀, post, s, hl, hpre, hk, hlim, hcm, hd'⟩ :=
    (evaluateFrom_record_eq_some_iff ..).mp hd
  have hm₀ : m₀ ∈ sc.listedModes a.kind a.sourceSummary := by
    rw [hl]
    exact List.mem_append_cons_self
  refine Option.isSome_iff_exists.mpr ⟨d, (evaluate_record_eq_some_iff ..).mpr
    ⟨pre, m₀, post, s, hl, hpre, hk, hlim, hcm, fun hk' => ?_, hd'⟩⟩
  have hpost := laterModes_of_setsRecord ⟨hk, hlim, s, hcm⟩ hpre post
  rw [← hl] at hpost
  rw [← hpost]
  exact hlater hk' m₀ hm₀ ((ChangeMode.recordKind_eq_withoutChange_iff _).mp (hk.trans hk'))

end SearchContext

end InputSelection
