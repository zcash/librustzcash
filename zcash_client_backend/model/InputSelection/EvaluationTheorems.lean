import InputSelection.Evaluation

/-!
# Theorems about the evaluation of a candidate of an attempt

This module holds the theorems about the evaluation `SearchContext.evaluate` of a candidate of an
attempt, over the change modes `sc.changeModes a.kind a.sources` that the change strategy lists for
the attempt.

* A passing evaluation (`SearchContext.evaluate_passes` and the theorems after it). The change mode
  is in the list, passes the limit test, and the candidate is admissible in it. The balance is the
  result of `balanceInModeUnder` for the inputs of the candidate, so the value is conserved and rule
  V2 holds for the change. Every change mode before it fails a test without an error that ends the
  search, so it is the first change mode of the list in which the candidate is within the limits
  and admissible. The wallet calls the balance function for no change mode after it, and the record
  after the evaluation depends only on the change modes before it.
* No change mode passes (`SearchContext.evaluate_noChangeMode`,
  `SearchContext.evaluate_noChangeMode_or_error`).
* Exactness without an error of the fee rule (`SearchContext.evaluate_ne_error_of_le`,
  `SearchContext.evaluate_ne_error_of_calls`, `SearchContext.evaluate_passes_iff_of_le`), and the
  form for one change output and a sufficient candidate
  (`SearchContext.evaluate_passes_or_error_of_sufficient`,
  `SearchContext.evaluate_passes_of_sufficient`).
* An error (`SearchContext.evaluate_error`): the change mode of the error passes the limit test.
  A called change mode whose call ends the search ends the evaluation with that error
  (`SearchContext.evaluate_outcome_of_mem_calls`).
* The record (`SearchContext.evaluate_record_of_some`, `SearchContext.evaluate_record_eq_or`,
  `SearchContext.evaluate_record_eq_some_iff`, `SearchContext.evaluate_record_facts`), and the
  outcome, which does not depend on the record before the evaluation
  (`SearchContext.evaluate_outcome_eq`). A second evaluation of a candidate, with the record that
  the first returns, has the value of the first (`SearchContext.evaluate_evaluate_record`).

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

/-! ## A passing evaluation -/

/-- A passing evaluation. If the evaluation of `c` returns the change mode `m` and the balance `b`,
then the list of the change strategy for the attempt is `pre ++ m :: post`, and:

* every change mode of `pre` fails the limit test or the balance test, without an error that ends
  the search;
* `m` passes the limit test, and the call of the balance function for `m` returns `b`;
* the wallet calls the balance function for the change modes of `pre` that pass the limit test and
  for `m`, and for no change mode after `m`;
* the record after the evaluation is the record after the evaluation of `pre`: no change mode
  after `m` sets a record. -/
theorem evaluate_passes {record : Option DustRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c record).outcome = .passes m b) :
    ∃ pre post, sc.changeModes a.kind a.sources = pre ++ m :: post ∧
      (∀ m' ∈ pre, sc.FailsTests a c m') ∧ sc.PassesLimitTest a c m ∧
      sc.balanceCall a c m = .ok b ∧
      sc.calls a c = pre.filter (fun m' => decide (sc.PassesLimitTest a c m')) ++ [m] ∧
      (sc.evaluate a c record).record = (sc.evaluateFrom a c pre record).record := by
  obtain ⟨pre, post, hl, hpre, hlim, hb⟩ := (evaluateFrom_outcome_eq_passes_iff ..).mp h
  have hnot : ¬ sc.FailsTests a c m := (not_failsTests_iff ..).mpr ⟨hlim, Or.inl ⟨b, hb⟩⟩
  refine ⟨pre, post, hl, hpre, hlim, hb, ?_, ?_⟩
  · unfold calls
    rw [hl]
    exact calledModes_of_not_failsTests hpre hnot post
  · unfold evaluate
    rw [hl, evaluateFrom_append hpre, evaluateFrom_cons_of_ok hlim hb]

/-- The change mode of a passing evaluation is in the list of the change strategy for the
attempt. -/
theorem evaluate_passes_mem {record : Option DustRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c record).outcome = .passes m b) : m ∈ sc.changeModes a.kind a.sources := by
  obtain ⟨pre, post, hl, _⟩ := evaluate_passes h
  rw [hl]
  exact List.mem_append_right pre List.mem_cons_self

/-- The change mode of a passing evaluation passes the limit test. -/
theorem evaluate_passes_passesLimitTest {record : Option DustRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c record).outcome = .passes m b) : sc.PassesLimitTest a c m := by
  obtain ⟨_, _, _, _, hlim, _⟩ := evaluate_passes h
  exact hlim

/-- The balance of a passing evaluation is the result of the balance function: `c.inputs?` returns
inputs whose candidate is `c`, and `balanceInModeUnder` returns `b` for them. -/
theorem evaluate_passes_balance {record : Option DustRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c record).outcome = .passes m b) :
    ∃ inputs, c.inputs? = some inputs ∧ inputs.toCandidate = c ∧
      balanceInModeUnder sc.layout sc.feeRule (sc.attemptContext a) m inputs = .ok b := by
  obtain ⟨_, _, _, _, _, hb, _⟩ := evaluate_passes h
  obtain ⟨inputs, hin, hbal⟩ :=
    (Candidate.evaluate_eq_some_iff ..).mp ((Candidate.balanceCall_eq_ok_iff ..).mp hb)
  exact ⟨inputs, hin, Candidate.toCandidate_of_inputs?_eq_some hin, hbal⟩

/-- The candidate of a passing evaluation is admissible in its change mode, for the rule context of
the attempt. -/
theorem evaluate_passes_admissible {record : Option DustRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c record).outcome = .passes m b) :
    Admissible (sc.attemptContext a) c m := by
  obtain ⟨_, _, _, _, _, hb, _⟩ := evaluate_passes h
  exact (Candidate.balanceCall_isOk_iff (sc.ruleContext_hasModeFee a.kind) c m).mp ⟨b, hb⟩

/-- Conservation. The sum of the input totals of the candidate of a passing evaluation equals the
payouts with the ZIP 233 amount, plus the fee of the balance, plus the sum of the values of its
change outputs. -/
theorem evaluate_passes_conservation {record : Option DustRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c record).outcome = .passes m b) :
    sumPools c.totals =
      sc.payouts.total + b.feePaid.val + (b.changeValues.map Zatoshis.val).sum := by
  obtain ⟨inputs, _, hcand, hbal⟩ := evaluate_passes_balance h
  have hcons := balanceInMode_ok_conservation hbal
  rw [hcand] at hcons
  exact hcons

/-- The closure rules for the change of a passing evaluation. Rule V2 holds for the transaction of
the candidate whose change outputs together are worth the sum of the change values of the
balance. -/
theorem evaluate_passes_ruleV2 {record : Option DustRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c record).outcome = .passes m b) :
    RuleV2 sc.closures c.counts c.totals sc.payouts m.destination
      (b.changeValues.map Zatoshis.val).sum := by
  obtain ⟨inputs, _, hcand, hbal⟩ := evaluate_passes_balance h
  have hv2 := balanceInMode_ok_ruleV2 hbal
  rw [hcand] at hv2
  exact hv2

/-- The first change mode. The change mode of a passing evaluation is the first change mode of the
list in which the candidate is within the limits and admissible: the list is `pre ++ m :: post`,
and for no change mode of `pre` is the candidate both within the limits and admissible. -/
theorem evaluate_passes_first {record : Option DustRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c record).outcome = .passes m b) :
    ∃ pre post, sc.changeModes a.kind a.sources = pre ++ m :: post ∧
      ∀ m' ∈ pre, ¬ (sc.PassesLimitTest a c m' ∧ Admissible (sc.attemptContext a) c m') := by
  obtain ⟨pre, post, hl, hpre, _⟩ := evaluate_passes h
  exact ⟨pre, post, hl, fun m' hm' => (hpre m' hm').not_admissible⟩

/-! ## No change mode passes -/

/-- No change mode passes. If the evaluation returns `.noChangeMode`, then every listed change mode
fails a test without an error that ends the search, so the candidate is not both within the limits
and admissible in it. The wallet calls the balance function for exactly the listed change modes
that pass the limit test. -/
theorem evaluate_noChangeMode {record : Option DustRecord}
    (h : (sc.evaluate a c record).outcome = .noChangeMode) :
    (∀ m ∈ sc.changeModes a.kind a.sources, sc.FailsTests a c m ∧
      ¬ (sc.PassesLimitTest a c m ∧ Admissible (sc.attemptContext a) c m)) ∧
    sc.calls a c =
      (sc.changeModes a.kind a.sources).filter (fun m => decide (sc.PassesLimitTest a c m)) := by
  have hall := (evaluateFrom_outcome_eq_noChangeMode_iff ..).mp h
  refine ⟨fun m hm => ⟨hall m hm, (hall m hm).not_admissible⟩, ?_⟩
  have happ := calledModes_append hall []
  rw [List.append_nil, calledModes, List.append_nil] at happ
  exact happ

/-- The converse for a run without an error. If for no listed change mode the candidate is both
within the limits and admissible, then the evaluation returns `.noChangeMode` or an error. -/
theorem evaluate_noChangeMode_or_error (record : Option DustRecord)
    (h : ∀ m ∈ sc.changeModes a.kind a.sources,
      ¬ (sc.PassesLimitTest a c m ∧ Admissible (sc.attemptContext a) c m)) :
    (sc.evaluate a c record).outcome = .noChangeMode ∨
      ∃ e, (sc.evaluate a c record).outcome = .error e := by
  cases hout : (sc.evaluate a c record).outcome with
  | noChangeMode => exact Or.inl rfl
  | error e => exact Or.inr ⟨e, rfl⟩
  | passes m b =>
    exact absurd ⟨evaluate_passes_passesLimitTest hout, evaluate_passes_admissible hout⟩
      (h m (evaluate_passes_mem hout))

/-! ## An error -/

/-- An error. If the evaluation returns `.error e`, then the list of the change strategy for the
attempt is `pre ++ m :: post`, every change mode of `pre` fails a test without an error that ends
the search, `m` passes the limit test, and the call of the balance function for `m` ends the search
with `e` (`Candidate.balanceCall_eq_ends_iff`). The wallet calls the balance function for the change
modes of `pre` that pass the limit test and for `m`, and for no change mode after `m`. The record
after the evaluation is the record after the evaluation of `pre`. A change mode that does not pass
the limit test never ends the evaluation with an error. -/
theorem evaluate_error {record : Option DustRecord} {e : SearchError}
    (h : (sc.evaluate a c record).outcome = .error e) :
    ∃ pre m post, sc.changeModes a.kind a.sources = pre ++ m :: post ∧
      (∀ m' ∈ pre, sc.FailsTests a c m') ∧ sc.PassesLimitTest a c m ∧
      sc.balanceCall a c m = .ends e ∧
      sc.calls a c = pre.filter (fun m' => decide (sc.PassesLimitTest a c m')) ++ [m] ∧
      (sc.evaluate a c record).record = (sc.evaluateFrom a c pre record).record := by
  obtain ⟨pre, m, post, hl, hpre, hlim, he⟩ := (evaluateFrom_outcome_eq_error_iff ..).mp h
  have hnot : ¬ sc.FailsTests a c m := (not_failsTests_iff ..).mpr ⟨hlim, Or.inr ⟨e, he⟩⟩
  refine ⟨pre, m, post, hl, hpre, hlim, he, ?_, ?_⟩
  · unfold calls
    rw [hl]
    exact calledModes_of_not_failsTests hpre hnot post
  · unfold evaluate
    rw [hl, evaluateFrom_append hpre, evaluateFrom_cons_of_ends hlim he]

/-- A call that ends the search ends the evaluation. If the wallet calls the balance function for
`m` in the evaluation of `c` (`m ∈ sc.calls a c`), and that call ends the search with `e`, then the
evaluation returns `.error e`, for every record before it. -/
theorem evaluate_outcome_of_mem_calls {record : Option DustRecord} {e : SearchError}
    (hm : m ∈ sc.calls a c) (he : sc.balanceCall a c m = .ends e) :
    (sc.evaluate a c record).outcome = .error e := by
  have hnot : sc.PassesLimitTest a c m → ¬ sc.FailsTests a c m := fun hlim =>
    (not_failsTests_iff ..).mpr ⟨hlim, Or.inr ⟨e, he⟩⟩
  have hfilter : ∀ {pre : List ChangeMode}, (∀ m' ∈ pre, sc.FailsTests a c m') →
      m ∉ pre.filter (fun m' => decide (sc.PassesLimitTest a c m')) := fun hpre hmem => by
    obtain ⟨hmpre, hlim⟩ := List.mem_filter.mp hmem
    exact hnot (of_decide_eq_true hlim) (hpre m hmpre)
  cases hout : (sc.evaluate a c record).outcome with
  | passes m' b =>
    obtain ⟨pre, _, _, hpre, _, hb, hcalls, _⟩ := evaluate_passes hout
    rw [hcalls, List.mem_append, List.mem_singleton] at hm
    rcases hm with hmem | heq
    · exact absurd hmem (hfilter hpre)
    · rw [heq, hb] at he
      nomatch he
  | noChangeMode =>
    obtain ⟨hall, hcalls⟩ := evaluate_noChangeMode hout
    rw [hcalls] at hm
    obtain ⟨hlisted, hlim⟩ := List.mem_filter.mp hm
    obtain ⟨hfails, _⟩ := hall m hlisted
    exact absurd hfails (hnot (of_decide_eq_true hlim))
  | error e' =>
    obtain ⟨pre, m', _, _, hpre, _, he', hcalls, _⟩ := evaluate_error hout
    rw [hcalls, List.mem_append, List.mem_singleton] at hm
    rcases hm with hmem | heq
    · exact absurd hmem (hfilter hpre)
    · rw [heq, he'] at he
      rw [BalanceCall.ends.inj he]

/-! ## Exactness without an error of the fee rule -/

/-- No error. Let the sum of the input totals of `c` be at most `MAX_MONEY`, and let the mode fee of
every listed change mode that passes the limit test be at most `MAX_MONEY`. Then the evaluation
does not end with an error. -/
theorem evaluate_ne_error_of_le (record : Option DustRecord) (hsum : sumPools c.totals ≤ MAX_MONEY)
    (hfee : ∀ m ∈ sc.changeModes a.kind a.sources, sc.PassesLimitTest a c m →
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts ≤ MAX_MONEY)
    (e : SearchError) : (sc.evaluate a c record).outcome ≠ .error e := by
  intro h
  obtain ⟨pre, m, post, hl, _, hlim, he, _⟩ := evaluate_error h
  have hm : m ∈ sc.changeModes a.kind a.sources := by
    rw [hl]
    exact List.mem_append_right pre List.mem_cons_self
  exact Candidate.balanceCall_ne_ends e hsum (hfee m hm hlim) he

/-- Exactness without an error of the fee rule. Under the hypotheses of
`SearchContext.evaluate_ne_error_of_le`, the evaluation returns a change mode exactly when for some
listed change mode the candidate is within the limits and admissible. The returned change mode is
the first such change mode (`SearchContext.evaluate_passes_first`). -/
theorem evaluate_passes_iff_of_le (record : Option DustRecord)
    (hsum : sumPools c.totals ≤ MAX_MONEY)
    (hfee : ∀ m ∈ sc.changeModes a.kind a.sources, sc.PassesLimitTest a c m →
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts ≤ MAX_MONEY) :
    (∃ m b, (sc.evaluate a c record).outcome = .passes m b) ↔
      ∃ m ∈ sc.changeModes a.kind a.sources,
        sc.PassesLimitTest a c m ∧ Admissible (sc.attemptContext a) c m := by
  constructor
  · intro ⟨m, b, h⟩
    exact ⟨m, evaluate_passes_mem h, evaluate_passes_passesLimitTest h,
      evaluate_passes_admissible h⟩
  · intro ⟨m, hm, hboth⟩
    cases hout : (sc.evaluate a c record).outcome with
    | passes m' b => exact ⟨m', b, rfl⟩
    | noChangeMode =>
      obtain ⟨hall, _⟩ := evaluate_noChangeMode hout
      obtain ⟨_, hnot⟩ := hall m hm
      exact absurd hboth hnot
    | error e => exact absurd hout (evaluate_ne_error_of_le record hsum hfee e)

/-- No error at the calls. Let the sum of the input totals of `c` be at most `MAX_MONEY`, and let
the checked mode fee be present for every change mode of `sc.calls a c`, the change modes for which
the wallet calls the balance function. Then the evaluation does not end with an error. -/
theorem evaluate_ne_error_of_calls (record : Option DustRecord)
    (hsum : sumPools c.totals ≤ MAX_MONEY)
    (hfee : ∀ m ∈ sc.calls a c,
      (sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m c.counts).isSome)
    (e : SearchError) : (sc.evaluate a c record).outcome ≠ .error e := by
  intro h
  obtain ⟨pre, m, _, _, _, _, he, hcalls, _⟩ := evaluate_error h
  have hm : m ∈ sc.calls a c := by
    rw [hcalls]
    exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
  have hle := hfee m hm
  rw [LayoutContext.modeFeeUnder?_isSome_iff] at hle
  exact Candidate.balanceCall_ne_ends e hsum hle he

/-- Sufficient and within the limits. Let the fixed context have the guarantees, let `c` have the
source value pools of the attempt, and let `m` have one change output. If `c` is within the limits
and sufficient in `m`, then the evaluation returns a change mode, or it ends with an error. -/
theorem evaluate_passes_or_error_of_sufficient (hg : sc.Guarantees) (hc : c.sources = a.sources)
    (hone : m.IsOneOutput) (record : Option DustRecord) (hlim : sc.PassesLimitTest a c m)
    (hsuff : Sufficient (sc.attemptContext a) c m) :
    (∃ m' b, (sc.evaluate a c record).outcome = .passes m' b) ∨
      ∃ e, (sc.evaluate a c record).outcome = .error e := by
  have hm : m ∈ sc.changeModes a.kind a.sources :=
    (ruleV3_attemptContext_iff_mem hg hc hone).mp hsuff.admissible.v3
  cases hout : (sc.evaluate a c record).outcome with
  | passes m' b => exact Or.inl ⟨m', b, rfl⟩
  | noChangeMode =>
    obtain ⟨hall, _⟩ := evaluate_noChangeMode hout
    obtain ⟨_, hnot⟩ := hall m hm
    exact absurd ⟨hlim, hsuff.admissible⟩ hnot
  | error e => exact Or.inr ⟨e, rfl⟩

/-- Sufficient and within the limits, without an error. Under the hypotheses of
`SearchContext.evaluate_passes_or_error_of_sufficient`, if the evaluation does not end with an
error, then the evaluation returns a change mode. -/
theorem evaluate_passes_of_sufficient (hg : sc.Guarantees) (hc : c.sources = a.sources)
    (hone : m.IsOneOutput) (record : Option DustRecord) (hlim : sc.PassesLimitTest a c m)
    (hsuff : Sufficient (sc.attemptContext a) c m)
    (hnoerr : ∀ e, (sc.evaluate a c record).outcome ≠ .error e) :
    ∃ m' b, (sc.evaluate a c record).outcome = .passes m' b := by
  cases evaluate_passes_or_error_of_sufficient hg hc hone record hlim hsuff with
  | inl hpass => exact hpass
  | inr herr =>
    obtain ⟨e, he⟩ := herr
    exact absurd he (hnoerr e)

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
      sumPools c.totals ≤ MAX_MONEY ∧ RuleV0 (sc.attemptContext a) c d.changeMode ∧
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

end SearchContext

end InputSelection
