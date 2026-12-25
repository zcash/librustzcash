import InputSelection.Evaluation

/-!
# Theorems about the evaluation of a candidate of an attempt

This module holds the theorems about the evaluation `SearchContext.evaluate` of a candidate of an
attempt, over the change modes `sc.listedModes a.kind a.sourceSummary` that the change strategy
lists for the attempt. The theorems about the records of an evaluation are in the module
`EvaluationRecord`.

* A call of the balance function that returns a balance: the value is conserved, and rule V2
  holds for the change (`SearchContext.conservation_of_balanceCall`,
  `SearchContext.ruleV2_of_balanceCall`).
* A passing evaluation (`SearchContext.evaluate_passes` and the theorems after it). The change mode
  is in the list, passes the limit test, and the candidate is admissible in it. The balance is the
  result of `balanceInModeUnder` for the inputs of the candidate, so the value is conserved and rule
  V2 holds for the change. Every change mode before it fails a test without an error that ends the
  search, so it is the first change mode of the list in which the candidate is within the limits
  and admissible. The wallet calls the balance function for no change mode after it.
* No change mode passes (`SearchContext.evaluate_noChangeMode`,
  `SearchContext.evaluate_noChangeMode_or_error`).
* Exactness without an error of the fee rule (`SearchContext.evaluate_ne_error_of_le`,
  `SearchContext.evaluate_ne_error_of_calls`, `SearchContext.evaluate_passes_iff_of_le`), and the
  form for a change mode that is not a split and a sufficient candidate
  (`SearchContext.evaluate_passes_or_error_of_sufficient`,
  `SearchContext.evaluate_passes_of_sufficient`).
* An error (`SearchContext.evaluate_error`): the change mode of the error passes the limit test.
  A called change mode whose call ends the search ends the evaluation with that error
  (`SearchContext.evaluate_outcome_of_mem_calls`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {a : Attempt} {c : Candidate} {m : ChangeMode}

/-! ## A call that returns a balance -/

/-- Conservation for a call that returns a balance. If the call of the balance function for the
candidate `c` in the change mode `m`, in the rule context of the attempt `a`, returns `b`, then the
input totals of `c` sum to the payouts with the ZIP 233 amount, plus the fee of `b`, plus the sum of
the values of the change outputs of `b`. -/
theorem conservation_of_balanceCall {b : TransactionBalance} (hb : sc.balanceCall a c m = .ok b) :
    sumClasses c.totals =
      sc.payouts.total + b.feePaid.val + (b.changeValues.map Zatoshis.val).sum := by
  obtain ⟨inputs, hcand, _, hbal⟩ :=
    Candidate.exists_balanceInMode_of_balanceCall_eq_ok (sc.ruleContext_hasModeFee a.kind) hb
  have hcons := balanceInMode_ok_conservation hbal
  rw [hcand] at hcons
  exact hcons

/-- Rule V2 for a call that returns a balance. If the call of the balance function for the
candidate `c` in the change mode `m`, in the rule context of the attempt `a`, returns `b`, then rule
V2 holds for the spend counts and the input totals of `c`, the change destination of `m`, and the
sum of the values of the change outputs of `b`. -/
theorem ruleV2_of_balanceCall {b : TransactionBalance} (hb : sc.balanceCall a c m = .ok b) :
    RuleV2 sc.closures c.counts c.totals sc.payouts m.destination
      (b.changeValues.map Zatoshis.val).sum := by
  obtain ⟨inputs, hcand, _, hbal⟩ :=
    Candidate.exists_balanceInMode_of_balanceCall_eq_ok (sc.ruleContext_hasModeFee a.kind) hb
  have hv2 := balanceInMode_ok_ruleV2 hbal
  rw [hcand] at hv2
  exact hv2

/-! ## A passing evaluation -/

/-- A passing evaluation. If the evaluation of `c` returns the change mode `m` and the balance `b`,
then the list of the change strategy for the attempt is `pre ++ m :: post`, and:

* every change mode of `pre` fails the limit test or the balance test, without an error that ends
  the search;
* `m` passes the limit test, and the call of the balance function for `m` returns `b`;
* the wallet calls the balance function for the change modes of `pre` that pass the limit test and
  for `m`, and for no change mode after `m`;
* the records after the evaluation are `records`, completed with those that the wallet keeps
  (`SearchContext.keptRecords`) of the evaluation over `pre` with no record before it: no change
  mode after `m` sets a record. -/
theorem evaluate_passes {records : Records SurplusRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c records).outcome = .passes m b) :
    ∃ pre post, sc.listedModes a.kind a.sourceSummary = pre ++ m :: post ∧
      (∀ m' ∈ pre, sc.FailsTests a c m') ∧ sc.PassesLimitTest a c m ∧
      sc.balanceCall a c m = .ok b ∧
      sc.calls a c = pre.filter (fun m' => decide (sc.PassesLimitTest a c m')) ++ [m] ∧
      (sc.evaluate a c records).records = records.or (sc.keptRecords a c
        (sc.listedModes a.kind a.sourceSummary) (sc.evaluateFrom a c pre .empty).records) := by
  obtain ⟨pre, post, hl, hpre, hlim, hb⟩ := (evaluateFrom_outcome_eq_passes_iff ..).mp h
  have hnot : ¬ sc.FailsTests a c m := (not_failsTests_iff ..).mpr ⟨hlim, Or.inl ⟨b, hb⟩⟩
  refine ⟨pre, post, hl, hpre, hlim, hb, ?_, ?_⟩
  · unfold calls
    rw [hl]
    exact calledModes_of_not_failsTests hpre hnot post
  · have he : (sc.evaluateFrom a c (sc.listedModes a.kind a.sourceSummary) .empty).records =
        (sc.evaluateFrom a c pre .empty).records := by
      rw [hl, evaluateFrom_append hpre, evaluateFrom_cons_of_ok hlim hb]
    show records.or (sc.keptRecords a c _ _) = _
    rw [he]

/-- The change mode of a passing evaluation is in the list of the change strategy for the
attempt. -/
theorem evaluate_passes_mem {records : Records SurplusRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c records).outcome = .passes m b) :
    m ∈ sc.listedModes a.kind a.sourceSummary := by
  obtain ⟨pre, post, hl, _⟩ := evaluate_passes h
  rw [hl]
  exact List.mem_append_right pre List.mem_cons_self

/-- The change mode of a passing evaluation passes the limit test. -/
theorem evaluate_passes_passesLimitTest {records : Records SurplusRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c records).outcome = .passes m b) : sc.PassesLimitTest a c m := by
  obtain ⟨_, _, _, _, hlim, _⟩ := evaluate_passes h
  exact hlim

/-- The balance of a passing evaluation is the result of the balance function: `c.inputs?` returns
inputs whose candidate is `c`, and `balanceInModeUnder` returns `b` for them. -/
theorem evaluate_passes_balance {records : Records SurplusRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c records).outcome = .passes m b) :
    ∃ inputs, c.inputs? = some inputs ∧ inputs.toCandidate = c ∧
      balanceInModeUnder sc.layout sc.feeRule (sc.attemptContext a) m inputs = .ok b := by
  obtain ⟨_, _, _, _, _, hb, _⟩ := evaluate_passes h
  obtain ⟨inputs, hin, hbal⟩ :=
    (Candidate.evaluate_eq_some_iff ..).mp ((Candidate.balanceCall_eq_ok_iff ..).mp hb)
  exact ⟨inputs, hin, Candidate.toCandidate_of_inputs?_eq_some hin, hbal⟩

/-- The candidate of a passing evaluation is admissible in its change mode, for the rule context of
the attempt. -/
theorem evaluate_passes_admissible {records : Records SurplusRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c records).outcome = .passes m b) :
    Admissible (sc.attemptContext a) c m := by
  obtain ⟨_, _, _, _, _, hb, _⟩ := evaluate_passes h
  exact (Candidate.balanceCall_isOk_iff (sc.ruleContext_hasModeFee a.kind) c m).mp ⟨b, hb⟩

/-- Conservation. The sum of the input totals of the candidate of a passing evaluation equals the
payouts with the ZIP 233 amount, plus the fee of the balance, plus the sum of the values of its
change outputs. -/
theorem evaluate_passes_conservation {records : Records SurplusRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c records).outcome = .passes m b) :
    sumClasses c.totals =
      sc.payouts.total + b.feePaid.val + (b.changeValues.map Zatoshis.val).sum := by
  obtain ⟨_, _, _, _, _, hb, _⟩ := evaluate_passes h
  exact conservation_of_balanceCall hb

/-- The closure rules for the change of a passing evaluation. Rule V2 holds for the transaction of
the candidate whose change outputs together are worth the sum of the change values of the
balance. -/
theorem evaluate_passes_ruleV2 {records : Records SurplusRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c records).outcome = .passes m b) :
    RuleV2 sc.closures c.counts c.totals sc.payouts m.destination
      (b.changeValues.map Zatoshis.val).sum := by
  obtain ⟨_, _, _, _, _, hb, _⟩ := evaluate_passes h
  exact ruleV2_of_balanceCall hb

/-- The first change mode. The change mode of a passing evaluation is the first change mode of the
list in which the candidate is within the limits and admissible: the list is `pre ++ m :: post`,
and for no change mode of `pre` is the candidate both within the limits and admissible. -/
theorem evaluate_passes_first {records : Records SurplusRecord} {b : TransactionBalance}
    (h : (sc.evaluate a c records).outcome = .passes m b) :
    ∃ pre post, sc.listedModes a.kind a.sourceSummary = pre ++ m :: post ∧
      ∀ m' ∈ pre, ¬ (sc.PassesLimitTest a c m' ∧ Admissible (sc.attemptContext a) c m') := by
  obtain ⟨pre, post, hl, hpre, _⟩ := evaluate_passes h
  exact ⟨pre, post, hl, fun m' hm' => (hpre m' hm').not_admissible⟩

/-! ## No change mode passes -/

/-- No change mode passes. If the evaluation returns `.noChangeMode`, then every listed change mode
fails a test without an error that ends the search, so the candidate is not both within the limits
and admissible in it. The wallet calls the balance function for exactly the listed change modes
that pass the limit test. -/
theorem evaluate_noChangeMode {records : Records SurplusRecord}
    (h : (sc.evaluate a c records).outcome = .noChangeMode) :
    (∀ m ∈ sc.listedModes a.kind a.sourceSummary, sc.FailsTests a c m ∧
      ¬ (sc.PassesLimitTest a c m ∧ Admissible (sc.attemptContext a) c m)) ∧
    sc.calls a c =
      (sc.listedModes a.kind a.sourceSummary).filter
        (fun m => decide (sc.PassesLimitTest a c m)) := by
  have hall := (evaluateFrom_outcome_eq_noChangeMode_iff ..).mp h
  refine ⟨fun m hm => ⟨hall m hm, (hall m hm).not_admissible⟩, ?_⟩
  have happ := calledModes_append hall []
  rw [List.append_nil, calledModes, List.append_nil] at happ
  exact happ

/-- The converse for a run without an error. If for no listed change mode the candidate is both
within the limits and admissible, then the evaluation returns `.noChangeMode` or an error. -/
theorem evaluate_noChangeMode_or_error (records : Records SurplusRecord)
    (h : ∀ m ∈ sc.listedModes a.kind a.sourceSummary,
      ¬ (sc.PassesLimitTest a c m ∧ Admissible (sc.attemptContext a) c m)) :
    (sc.evaluate a c records).outcome = .noChangeMode ∨
      ∃ e, (sc.evaluate a c records).outcome = .error e := by
  cases hout : (sc.evaluate a c records).outcome with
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
modes of `pre` that pass the limit test and for `m`, and for no change mode after `m`. The records
after the evaluation are `records`, completed with those that the wallet keeps
(`SearchContext.keptRecords`) of the evaluation over `pre` with no record before it. A change mode
that does not pass the limit test never ends the evaluation with an error. -/
theorem evaluate_error {records : Records SurplusRecord} {e : SearchError}
    (h : (sc.evaluate a c records).outcome = .error e) :
    ∃ pre m post, sc.listedModes a.kind a.sourceSummary = pre ++ m :: post ∧
      (∀ m' ∈ pre, sc.FailsTests a c m') ∧ sc.PassesLimitTest a c m ∧
      sc.balanceCall a c m = .ends e ∧
      sc.calls a c = pre.filter (fun m' => decide (sc.PassesLimitTest a c m')) ++ [m] ∧
      (sc.evaluate a c records).records = records.or (sc.keptRecords a c
        (sc.listedModes a.kind a.sourceSummary) (sc.evaluateFrom a c pre .empty).records) := by
  obtain ⟨pre, m, post, hl, hpre, hlim, he⟩ := (evaluateFrom_outcome_eq_error_iff ..).mp h
  have hnot : ¬ sc.FailsTests a c m := (not_failsTests_iff ..).mpr ⟨hlim, Or.inr ⟨e, he⟩⟩
  refine ⟨pre, m, post, hl, hpre, hlim, he, ?_, ?_⟩
  · unfold calls
    rw [hl]
    exact calledModes_of_not_failsTests hpre hnot post
  · have he' : (sc.evaluateFrom a c (sc.listedModes a.kind a.sourceSummary) .empty).records =
        (sc.evaluateFrom a c pre .empty).records := by
      rw [hl, evaluateFrom_append hpre, evaluateFrom_cons_of_ends hlim he]
    show records.or (sc.keptRecords a c _ _) = _
    rw [he']

/-- A call that ends the search ends the evaluation. If the wallet calls the balance function for
`m` in the evaluation of `c` (`m ∈ sc.calls a c`), and that call ends the search with `e`, then the
evaluation returns `.error e`, whatever the records before it. -/
theorem evaluate_outcome_of_mem_calls {records : Records SurplusRecord} {e : SearchError}
    (hm : m ∈ sc.calls a c) (he : sc.balanceCall a c m = .ends e) :
    (sc.evaluate a c records).outcome = .error e := by
  have hnot : sc.PassesLimitTest a c m → ¬ sc.FailsTests a c m := fun hlim =>
    (not_failsTests_iff ..).mpr ⟨hlim, Or.inr ⟨e, he⟩⟩
  have hfilter : ∀ {pre : List ChangeMode}, (∀ m' ∈ pre, sc.FailsTests a c m') →
      m ∉ pre.filter (fun m' => decide (sc.PassesLimitTest a c m')) := fun hpre hmem => by
    obtain ⟨hmpre, hlim⟩ := List.mem_filter.mp hmem
    exact hnot (of_decide_eq_true hlim) (hpre m hmpre)
  cases hout : (sc.evaluate a c records).outcome with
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
theorem evaluate_ne_error_of_le (records : Records SurplusRecord)
    (hsum : sumClasses c.totals ≤ MAX_MONEY)
    (hfee : ∀ m ∈ sc.listedModes a.kind a.sourceSummary, sc.PassesLimitTest a c m →
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts ≤ MAX_MONEY)
    (e : SearchError) : (sc.evaluate a c records).outcome ≠ .error e := by
  intro h
  obtain ⟨pre, m, post, hl, _, hlim, he, _⟩ := evaluate_error h
  have hm : m ∈ sc.listedModes a.kind a.sourceSummary := by
    rw [hl]
    exact List.mem_append_right pre List.mem_cons_self
  exact Candidate.balanceCall_ne_ends e hsum (hfee m hm hlim) he

/-- Exactness without an error of the fee rule. Under the hypotheses of
`SearchContext.evaluate_ne_error_of_le`, the evaluation returns a change mode exactly when for some
listed change mode the candidate is within the limits and admissible. The returned change mode is
the first such change mode (`SearchContext.evaluate_passes_first`). -/
theorem evaluate_passes_iff_of_le (records : Records SurplusRecord)
    (hsum : sumClasses c.totals ≤ MAX_MONEY)
    (hfee : ∀ m ∈ sc.listedModes a.kind a.sourceSummary, sc.PassesLimitTest a c m →
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts ≤ MAX_MONEY) :
    (∃ m b, (sc.evaluate a c records).outcome = .passes m b) ↔
      ∃ m ∈ sc.listedModes a.kind a.sourceSummary,
        sc.PassesLimitTest a c m ∧ Admissible (sc.attemptContext a) c m := by
  constructor
  · intro ⟨m, b, h⟩
    exact ⟨m, evaluate_passes_mem h, evaluate_passes_passesLimitTest h,
      evaluate_passes_admissible h⟩
  · intro ⟨m, hm, hboth⟩
    cases hout : (sc.evaluate a c records).outcome with
    | passes m' b => exact ⟨m', b, rfl⟩
    | noChangeMode =>
      obtain ⟨hall, _⟩ := evaluate_noChangeMode hout
      obtain ⟨_, hnot⟩ := hall m hm
      exact absurd hboth hnot
    | error e => exact absurd hout (evaluate_ne_error_of_le records hsum hfee e)

/-- No error at the calls. Let the sum of the input totals of `c` be at most `MAX_MONEY`, and let
the checked mode fee be present for every change mode of `sc.calls a c`, the change modes for which
the wallet calls the balance function. Then the evaluation does not end with an error. -/
theorem evaluate_ne_error_of_calls (records : Records SurplusRecord)
    (hsum : sumClasses c.totals ≤ MAX_MONEY)
    (hfee : ∀ m ∈ sc.calls a c,
      (sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m c.counts).isSome)
    (e : SearchError) : (sc.evaluate a c records).outcome ≠ .error e := by
  intro h
  obtain ⟨pre, m, _, _, _, _, he, hcalls, _⟩ := evaluate_error h
  have hm : m ∈ sc.calls a c := by
    rw [hcalls]
    exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
  have hle := hfee m hm
  rw [LayoutContext.modeFeeUnder?_isSome_iff] at hle
  exact Candidate.balanceCall_ne_ends e hsum hle he

/-- Sufficient and within the limits. Let `c` be a candidate with the source summary of the attempt,
and let `m` not be a split. If `c` is within the limits and sufficient in `m`, then the
evaluation returns a change mode, or it ends with an error. -/
theorem evaluate_passes_or_error_of_sufficient (hc : c.sourceSummary = a.sourceSummary)
    (hns : ¬ m.IsSplit) (records : Records SurplusRecord)
    (hlim : sc.PassesLimitTest a c m) (hsuff : Sufficient (sc.attemptContext a) c m) :
    (∃ m' b, (sc.evaluate a c records).outcome = .passes m' b) ∨
      ∃ e, (sc.evaluate a c records).outcome = .error e := by
  have hm : m ∈ sc.listedModes a.kind a.sourceSummary :=
    (ruleV3_attemptContext_iff_mem hc hns).mp hsuff.admissible.v3
  cases hout : (sc.evaluate a c records).outcome with
  | passes m' b => exact Or.inl ⟨m', b, rfl⟩
  | noChangeMode =>
    obtain ⟨hall, _⟩ := evaluate_noChangeMode hout
    obtain ⟨_, hnot⟩ := hall m hm
    exact absurd ⟨hlim, hsuff.admissible⟩ hnot
  | error e => exact Or.inr ⟨e, rfl⟩

/-- Sufficient and within the limits, without an error. Under the hypotheses of
`SearchContext.evaluate_passes_or_error_of_sufficient`, if the evaluation does not end with an
error, then the evaluation returns a change mode. -/
theorem evaluate_passes_of_sufficient (hc : c.sourceSummary = a.sourceSummary)
    (hns : ¬ m.IsSplit) (records : Records SurplusRecord)
    (hlim : sc.PassesLimitTest a c m) (hsuff : Sufficient (sc.attemptContext a) c m)
    (hnoerr : ∀ e, (sc.evaluate a c records).outcome ≠ .error e) :
    ∃ m' b, (sc.evaluate a c records).outcome = .passes m' b := by
  cases evaluate_passes_or_error_of_sufficient hc hns records hlim hsuff with
  | inl hpass => exact hpass
  | inr herr =>
    obtain ⟨e, he⟩ := herr
    exact absurd he (hnoerr e)

end SearchContext

end InputSelection
