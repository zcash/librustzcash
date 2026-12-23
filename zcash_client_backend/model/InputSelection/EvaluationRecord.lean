import InputSelection.EvaluationTheorems

/-!
# The record of an evaluation of a candidate of an attempt

This module holds the theorems about the record of the evaluation `SearchContext.evaluate` of a
candidate of an attempt: the record of a candidate whose change would be dust.

* The record over a list of change modes: an evaluation that starts with a record ends with that
  record (`SearchContext.evaluateFrom_record_of_some`), an evaluation over change modes that fail a
  test and set no record ends without a record (`SearchContext.evaluateFrom_record_eq_none`), and
  the record of an evaluation that starts without one
  (`SearchContext.evaluateFrom_record_eq_some_iff`).
* The record of an evaluation (`SearchContext.evaluate_record_of_some`,
  `SearchContext.evaluate_record_eq_or`, `SearchContext.evaluate_record_eq_some_iff`,
  `SearchContext.evaluate_record_facts`), and the outcome, which does not depend on the record
  before the evaluation (`SearchContext.evaluateFrom_outcome_eq`,
  `SearchContext.evaluate_outcome_eq`). A second evaluation of a candidate, with the record that
  the first returns, has the value of the first (`SearchContext.evaluate_evaluate_record`). When no
  change mode passes, the evaluation ends with a record when a listed change mode sets a record
  (`SearchContext.evaluateFrom_record_isSome_of_setsRecord`,
  `SearchContext.evaluate_record_isSome_of_setsRecord`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {a : Attempt} {c : Candidate} {m : ChangeMode}

/-! ## The record over a list -/

/-- An evaluation over a list that starts with the record `some d` ends with the record
`some d`. -/
theorem evaluateFrom_record_of_some (sc : SearchContext) (a : Attempt) (c : Candidate)
    (d : DustRecord) :
    ∀ l : List ChangeMode, (sc.evaluateFrom a c l (some d)).record = some d
  | [] => rfl
  | m :: rest => by
    by_cases hlim : sc.PassesLimitTest a c m
    · cases hc : sc.balanceCall a c m with
      | ok b => rw [evaluateFrom_cons_of_ok hlim hc]
      | ends e => rw [evaluateFrom_cons_of_ends hlim hc]
      | fails err =>
        rw [evaluateFrom_cons_of_fails hlim hc]
        exact evaluateFrom_record_of_some sc a c d rest
    · rw [evaluateFrom_cons_of_not_passesLimitTest hlim]
      exact evaluateFrom_record_of_some sc a c d rest

/-- An evaluation over a list whose change modes fail a test without an error that ends the search
and set no record ends with the empty record. -/
theorem evaluateFrom_record_eq_none :
    ∀ {l : List ChangeMode}, (∀ m ∈ l, sc.FailsTests a c m ∧ ¬ sc.SetsRecord a c m) →
      (sc.evaluateFrom a c l none).record = none
  | [], _ => rfl
  | m :: rest, hl => by
    have hrest : ∀ m' ∈ rest, sc.FailsTests a c m' ∧ ¬ sc.SetsRecord a c m' :=
      fun m' hm' => hl m' (List.mem_cons_of_mem m hm')
    obtain ⟨hfails, hnot⟩ := hl m List.mem_cons_self
    cases hfails with
    | inl hn =>
      rw [evaluateFrom_cons_of_not_passesLimitTest hn]
      exact evaluateFrom_record_eq_none hrest
    | inr hr =>
      obtain ⟨hlim, hf⟩ := hr
      obtain ⟨err, herr⟩ := (BalanceCall.isFails_eq_true_iff _).mp hf
      rw [evaluateFrom_cons_of_fails hlim herr]
      cases hof : DustRecord.ofError? c m err with
      | none => exact evaluateFrom_record_eq_none hrest
      | some d =>
        obtain ⟨s, hs, _⟩ := (DustRecord.ofError?_eq_some_iff ..).mp hof
        rw [hs] at herr
        exact absurd ⟨hlim, s, herr⟩ hnot

/-- An evaluation over a list that starts with no record returns the record `d` exactly when the
list is `pre ++ m :: post`, every change mode of `pre` fails a test without an error that ends the
search and sets no record, `m` passes the limit test, the call for `m` returns the failed test
`.changeBelowThreshold s`, and `d` is the record of the candidate, `m` and `s`. -/
theorem evaluateFrom_record_eq_some_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (d : DustRecord) : ∀ l : List ChangeMode, (sc.evaluateFrom a c l none).record = some d ↔
      ∃ pre m post s, l = pre ++ m :: post ∧
        (∀ m' ∈ pre, sc.FailsTests a c m' ∧ ¬ sc.SetsRecord a c m') ∧
        sc.PassesLimitTest a c m ∧ sc.balanceCall a c m = .fails (.changeBelowThreshold s) ∧
        d = { candidate := c, changeMode := m, surplus := s }
  | [] => by
    constructor
    · intro h
      nomatch h
    · intro ⟨pre, _, _, _, hl, _⟩
      have hlen := congrArg List.length hl
      rw [List.length_append, List.length_cons, List.length_nil] at hlen
      omega
  | m0 :: rest => by
    constructor
    · intro h
      by_cases hlim : sc.PassesLimitTest a c m0
      · cases hc : sc.balanceCall a c m0 with
        | ok b =>
          rw [evaluateFrom_cons_of_ok hlim hc] at h
          nomatch h
        | ends e =>
          rw [evaluateFrom_cons_of_ends hlim hc] at h
          nomatch h
        | fails err =>
          rw [evaluateFrom_cons_of_fails hlim hc] at h
          cases hof : DustRecord.ofError? c m0 err with
          | some d0 =>
            have hrec : (sc.evaluateFrom a c rest (Option.or none (some d0))).record = some d0 :=
              evaluateFrom_record_of_some sc a c d0 rest
            rw [hof, hrec, Option.some.injEq] at h
            obtain ⟨s, hs, hd0⟩ := (DustRecord.ofError?_eq_some_iff ..).mp hof
            rw [hs] at hc
            exact ⟨[], m0, rest, s, rfl, fun _ hm => absurd hm List.not_mem_nil, hlim, hc,
              h ▸ hd0⟩
          | none =>
            rw [hof] at h
            obtain ⟨pre, m, post, s, hl, hpre, hlimm, hcm, hd⟩ :=
              (evaluateFrom_record_eq_some_iff sc a c d rest).mp h
            refine ⟨m0 :: pre, m, post, s, by rw [hl]; rfl, ?_, hlimm, hcm, hd⟩
            intro m' hm'
            cases List.mem_cons.mp hm' with
            | inl heq =>
              rw [heq]
              refine ⟨Or.inr ⟨hlim, by rw [hc]; rfl⟩, ?_⟩
              intro ⟨_, s', hs'⟩
              rw [hc, BalanceCall.fails.injEq] at hs'
              rw [hs'] at hof
              nomatch hof
            | inr hmem => exact hpre m' hmem
      · rw [evaluateFrom_cons_of_not_passesLimitTest hlim] at h
        obtain ⟨pre, m, post, s, hl, hpre, hlimm, hcm, hd⟩ :=
          (evaluateFrom_record_eq_some_iff sc a c d rest).mp h
        refine ⟨m0 :: pre, m, post, s, by rw [hl]; rfl, ?_, hlimm, hcm, hd⟩
        intro m' hm'
        cases List.mem_cons.mp hm' with
        | inl heq =>
          rw [heq]
          exact ⟨Or.inl hlim, fun ⟨hl', _⟩ => hlim hl'⟩
        | inr hmem => exact hpre m' hmem
    · intro ⟨pre, m, post, s, hl, hpre, hlim, hcm, hd⟩
      have hfails : ∀ m' ∈ pre, sc.FailsTests a c m' := fun m' hm' => by
        obtain ⟨hf, _⟩ := hpre m' hm'
        exact hf
      rw [hl, evaluateFrom_append hfails,
        evaluateFrom_record_eq_none hpre, evaluateFrom_cons_of_fails hlim hcm, hd]
      exact evaluateFrom_record_of_some sc a c _ post

/-! ## The record -/

/-- An evaluation that starts with the record `some d` ends with the record `some d`. -/
theorem evaluate_record_of_some (sc : SearchContext) (a : Attempt) (c : Candidate)
    (d : DustRecord) :
    (sc.evaluate a c (some d)).record = some d :=
  evaluateFrom_record_of_some sc a c d _

/-- The outcome of an evaluation over a list does not depend on the record before it. -/
theorem evaluateFrom_outcome_eq (sc : SearchContext) (a : Attempt) (c : Candidate) :
    ∀ (l : List ChangeMode) (r r' : Option DustRecord),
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

/-- The outcome of an evaluation does not depend on the record before it: the evaluations of `c`
with the records `r` and `r'` have the same outcome. -/
theorem evaluate_outcome_eq (sc : SearchContext) (a : Attempt) (c : Candidate)
    (r r' : Option DustRecord) : (sc.evaluate a c r).outcome = (sc.evaluate a c r').outcome :=
  evaluateFrom_outcome_eq sc a c _ r r'

/-- The record after an evaluation that starts with the record `r` is `r` when `r` holds a record,
and otherwise the record after the evaluation that starts with no record:
`(sc.evaluate a c r).record = r.or (sc.evaluate a c none).record`. -/
theorem evaluate_record_eq_or (sc : SearchContext) (a : Attempt) (c : Candidate)
    (r : Option DustRecord) : (sc.evaluate a c r).record = r.or (sc.evaluate a c none).record := by
  cases r with
  | none => rfl
  | some d =>
    rw [evaluate_record_of_some]
    rfl

/-- A repeated evaluation changes nothing. The evaluation of `c` with the record that the evaluation
of `c` with `r` returns has the value of the evaluation of `c` with `r`: the same outcome and the
same record. -/
theorem evaluate_evaluate_record (sc : SearchContext) (a : Attempt) (c : Candidate)
    (r : Option DustRecord) : sc.evaluate a c (sc.evaluate a c r).record = sc.evaluate a c r := by
  have ho := evaluate_outcome_eq sc a c (sc.evaluate a c r).record r
  have hr : (sc.evaluate a c (sc.evaluate a c r).record).record = (sc.evaluate a c r).record := by
    rw [evaluate_record_eq_or sc a c (sc.evaluate a c r).record, evaluate_record_eq_or sc a c r,
      Option.or_assoc, Option.or_self]
  show Evaluation.mk (sc.evaluate a c (sc.evaluate a c r).record).outcome
      (sc.evaluate a c (sc.evaluate a c r).record).record =
    Evaluation.mk (sc.evaluate a c r).outcome (sc.evaluate a c r).record
  rw [ho, hr]

/-- The record of an evaluation without a record. The evaluation of `c` with no record returns the
record `d` exactly when the list of the change strategy for the attempt is `pre ++ m :: post`, every
change mode of `pre` fails a test without an error that ends the search and sets no record, `m`
passes the limit test, the call for `m` returns the failed test `.changeBelowThreshold s`, and `d`
holds `c`, `m` and `s`. So `m` is the first change mode that the wallet reaches that passes the
limit test and fails rule V1. -/
theorem evaluate_record_eq_some_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (d : DustRecord) :
    (sc.evaluate a c none).record = some d ↔
      ∃ pre m post s, sc.changeModes a.kind a.sources = pre ++ m :: post ∧
        (∀ m' ∈ pre, sc.FailsTests a c m' ∧ ¬ sc.SetsRecord a c m') ∧
        sc.PassesLimitTest a c m ∧ sc.balanceCall a c m = .fails (.changeBelowThreshold s) ∧
        d = { candidate := c, changeMode := m, surplus := s } :=
  evaluateFrom_record_eq_some_iff sc a c d _

/-- The facts of a record. If the evaluation of `c` with no record returns the record `d`, then `d`
holds the candidate `c` and a listed change mode that passes the limit test. In the rule context of
the attempt, rule V3 holds for `c` in that change mode, the sum of the input totals is at most
`MAX_MONEY`, rules V0 and V2 hold, rule V1 does not admit the surplus, and the surplus of the record
is the surplus of `c` in that change mode. -/
theorem evaluate_record_facts {d : DustRecord} (h : (sc.evaluate a c none).record = some d) :
    d.candidate = c ∧ d.changeMode ∈ sc.changeModes a.kind a.sources ∧
      sc.PassesLimitTest a c d.changeMode ∧ RuleV3 (sc.attemptContext a) c d.changeMode ∧
      sumClasses c.totals ≤ MAX_MONEY ∧ RuleV0 (sc.attemptContext a) c d.changeMode ∧
      (sc.attemptContext a).RuleV2Holds c d.changeMode ∧
      ¬ d.changeMode.RuleV1Admits (sc.attemptContext a).settings.dustPolicy
        ((sc.attemptContext a).surplus c d.changeMode) ∧
      d.surplus.val = (sc.attemptContext a).surplus c d.changeMode := by
  obtain ⟨pre, m, post, s, hl, _, hlim, hcm, hd⟩ := (evaluate_record_eq_some_iff ..).mp h
  obtain ⟨hv3, hmax, hv0, hv2, hv1, hs⟩ :=
    Candidate.balanceCall_eq_fails_changeBelowThreshold (sc.ruleContext_hasModeFee a.kind) hcm
  have hm : m ∈ sc.changeModes a.kind a.sources := by
    rw [hl]
    exact List.mem_append_right pre List.mem_cons_self
  rw [hd]
  exact ⟨rfl, hm, hlim, hv3, hmax, hv0, hv2, hv1, hs⟩

/-- The evaluation ends with a record when a change mode sets a record. Let every change mode of
the list `l` fail a test without an error that ends the search, and let `m` be a change mode of `l`
that sets a record (`SearchContext.SetsRecord`). Then the evaluation of `c` over `l` ends with a
record, whatever the record before it. -/
theorem evaluateFrom_record_isSome_of_setsRecord (hs : sc.SetsRecord a c m) :
    ∀ {l : List ChangeMode} (record : Option DustRecord), (∀ m' ∈ l, sc.FailsTests a c m') →
      m ∈ l → (sc.evaluateFrom a c l record).record.isSome = true
  | [], _, _, hm => absurd hm List.not_mem_nil
  | m0 :: rest, record, hall, hm => by
    have hrest : ∀ m' ∈ rest, sc.FailsTests a c m' :=
      fun m' hm' => hall m' (List.mem_cons_of_mem m0 hm')
    cases List.mem_cons.mp hm with
    | inl heq =>
      obtain ⟨hlim, s, hc⟩ := hs
      rw [heq] at hlim hc
      rw [evaluateFrom_cons_of_fails hlim hc]
      cases record with
      | none => exact congrArg Option.isSome (evaluateFrom_record_of_some sc a c _ rest)
      | some d => exact congrArg Option.isSome (evaluateFrom_record_of_some sc a c d rest)
    | inr hmem =>
      cases hall m0 List.mem_cons_self with
      | inl hn =>
        rw [evaluateFrom_cons_of_not_passesLimitTest hn]
        exact evaluateFrom_record_isSome_of_setsRecord hs record hrest hmem
      | inr hr =>
        obtain ⟨hlim, hf⟩ := hr
        obtain ⟨err, herr⟩ := (BalanceCall.isFails_eq_true_iff _).mp hf
        rw [evaluateFrom_cons_of_fails hlim herr]
        exact evaluateFrom_record_isSome_of_setsRecord hs _ hrest hmem

/-- No change mode passes, and a listed change mode sets a record. If the evaluation of `c` returns
`.noChangeMode`, and a change mode `m` that the change strategy lists for the attempt sets a record
(`SearchContext.SetsRecord`), then the evaluation of `c` with no record ends with a record. -/
theorem evaluate_record_isSome_of_setsRecord {record : Option DustRecord}
    (h : (sc.evaluate a c record).outcome = .noChangeMode)
    (hm : m ∈ sc.changeModes a.kind a.sources) (hs : sc.SetsRecord a c m) :
    (sc.evaluate a c none).record.isSome = true := by
  obtain ⟨hall, _⟩ := evaluate_noChangeMode h
  exact evaluateFrom_record_isSome_of_setsRecord hs none (fun m' hm' => (hall m' hm').1) hm

end SearchContext

end InputSelection
