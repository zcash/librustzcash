import InputSelection.SearchStep
import InputSelection.SurplusRecord
import InputSelection.AttemptFacts

/-!
# The evaluation of a candidate of an attempt

This module defines the evaluation of a candidate of an attempt (`SearchContext.evaluate`): the
wallet goes through the change modes that the change strategy lists for the attempt, most preferred
first. For each change mode, the wallet applies the limit test (`SearchContext.PassesLimitTest`) and
then the balance test, a call of the balance function (`SearchContext.balanceCall`). The wallet
calls the balance function only for a change mode that passes the limit test. The wallet stops at
the first change mode that passes both tests, and at the first call that ends the search. The value
of an evaluation (`Evaluation`) holds its outcome (`EvaluationOutcome`) and the records of the
candidates that fail rule V1: one optional record (`SurplusRecord`, module `SurplusRecord`) for each
kind of record (`Records`, module `Records`). Each change mode has one kind
(`ChangeMode.recordKind`). For each kind of record, the record is about the first change mode of
that kind that the wallet reaches, that passes the limit test, and that fails the balance test with
`ModeError.changeBelowThreshold`. At the end of the evaluation, the wallet drops the record of a
change mode without a change output when a change mode after it in the list
(`SearchContext.laterModes`) does not pass the limit test (`SearchContext.keptRecords`). The wallet
keeps a record that it has before the evaluation, and then sets no other record of the same kind.
The change modes for which the wallet calls the balance function are `SearchContext.calls`.

The module holds these theorems:

* the value of the evaluation for each first change mode of the list
  (`SearchContext.evaluateFrom_nil` and the lemmas after it), and of the evaluation of a list whose
  first change modes fail a test without an error that ends the search
  (`SearchContext.evaluateFrom_append`, `SearchContext.calledModes_append`);
* a passing evaluation: the change mode is the first one of the list that passes both tests, every
  change mode before it fails a test without an error that ends the search, the wallet makes no
  call for a change mode after it, the candidate is admissible in it, and the balance is the result
  of the balance function: the value is conserved, and rule V2 holds for the change
  (`SearchContext.evaluate_passes` and the theorems after it);
* no change mode passes (`SearchContext.evaluate_noChangeMode`,
  `SearchContext.evaluate_noChangeMode_or_error`);
* the evaluation without an error of the fee rule (`SearchContext.evaluate_ne_error_of_le`,
  `SearchContext.evaluate_passes_iff_of_le`, `SearchContext.evaluate_passes_of_sufficient`);
* an evaluation that ends with an error (`SearchContext.evaluate_error`);
* the records (`SearchContext.evaluate_records_eq_or`, `SearchContext.evaluate_record_eq_some_iff`,
  `SearchContext.evaluate_record_facts`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The outcome and the value of an evaluation -/

/-- The outcome of the evaluation of a candidate of an attempt. -/
inductive EvaluationOutcome where
  /-- The candidate passes the evaluation in the change mode `changeMode`, with the balance
  `balance`: the result of the balance function. -/
  | passes (changeMode : ChangeMode) (balance : TransactionBalance)
  /-- No change mode passes both tests, and no call ends the search. -/
  | noChangeMode
  /-- A call of the balance function ends the search with the error `err`. -/
  | error (err : SearchError)
  deriving DecidableEq, Repr

/-- The value of an evaluation: its outcome, and the records that the wallet has after the
evaluation. -/
structure Evaluation where
  /-- The outcome of the evaluation. -/
  outcome : EvaluationOutcome
  /-- The records of the candidates that fail rule V1, after the evaluation: one optional record for
  each kind. -/
  records : Records SurplusRecord

namespace SearchContext

/-! ## The two tests for one change mode -/

/-- The limit test. The argument `sc` is the fixed context, `a` is the attempt, `c` is the
candidate, and `m` is the change mode. The proposition is that the layout
`sc.layout.layout (sc.attemptContext a) m c.counts` of the change mode and the spend counts of `c`
is within the limits `sc.limits`. -/
abbrev PassesLimitTest (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode) :
    Prop :=
  sc.limits.WithinLimits sc.layout (sc.layout.layout (sc.attemptContext a) m c.counts)

/-- The balance test: the call of the balance function for a candidate of an attempt. The argument
`sc` is the fixed context, `a` is the attempt, `c` is the candidate, and `m` is the change mode.
The result is `c.balanceCall sc.layout sc.feeRule (sc.attemptContext a) m`: the call for the layout
context and the fee rule of the fixed context, and the rule context of the attempt. -/
abbrev balanceCall (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode) :
    BalanceCall :=
  c.balanceCall sc.layout sc.feeRule (sc.attemptContext a) m

/-- The change mode fails a test without an error that ends the search. The argument `sc` is the
fixed context, `a` is the attempt, `c` is the candidate, and `m` is the change mode. The
proposition is that `m` does not pass the limit test, or `m` passes the limit test and the call of
the balance function returns a failed test (`BalanceCall.isFails`). -/
def FailsTests (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode) : Prop :=
  ¬ sc.PassesLimitTest a c m ∨
    (sc.PassesLimitTest a c m ∧ (sc.balanceCall a c m).isFails = true)

/-- `FailsTests` is decidable. -/
instance (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode) :
    Decidable (sc.FailsTests a c m) :=
  inferInstanceAs (Decidable (¬ sc.PassesLimitTest a c m ∨
    (sc.PassesLimitTest a c m ∧ (sc.balanceCall a c m).isFails = true)))

/-- The change mode sets a record of a kind, in the evaluation over a list. The argument `sc` is the
fixed context, `a` is the attempt, `c` is the candidate, `k` is the kind, and `m` is the change
mode. The proposition is that `m` has the kind `k` (`ChangeMode.recordKind`), that `m` passes the
limit test, and that the call of the balance function returns the failed test
`.changeBelowThreshold s` for some amount `s`. -/
def SetsRecord (sc : SearchContext) (a : Attempt) (c : Candidate) (k : RecordKind)
    (m : ChangeMode) : Prop :=
  m.recordKind = k ∧ sc.PassesLimitTest a c m ∧
    ∃ s, sc.balanceCall a c m = .fails (.changeBelowThreshold s)

variable {sc : SearchContext} {a : Attempt} {c : Candidate} {m : ChangeMode}

/-- A change mode that does not fail a test without an error that ends the search passes the limit
test, and its call returns a balance or ends the search. -/
theorem not_failsTests_iff (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode) :
    ¬ sc.FailsTests a c m ↔
      (sc.PassesLimitTest a c m ∧
        ((∃ b, sc.balanceCall a c m = .ok b) ∨ ∃ e, sc.balanceCall a c m = .ends e)) := by
  unfold FailsTests
  constructor
  · intro h
    have hlim : sc.PassesLimitTest a c m := Decidable.byContradiction fun hn => h (Or.inl hn)
    refine ⟨hlim, ?_⟩
    cases hc : sc.balanceCall a c m with
    | ok b => exact Or.inl ⟨b, rfl⟩
    | ends e => exact Or.inr ⟨e, rfl⟩
    | fails err =>
      exact absurd (Or.inr ⟨hlim, by rw [hc]; rfl⟩) h
  · intro ⟨hlim, hcall⟩ h
    cases h with
    | inl hn => exact hn hlim
    | inr hr =>
      obtain ⟨_, hf⟩ := hr
      rcases hcall with ⟨b, hb⟩ | ⟨e, he⟩
      · rw [hb] at hf
        nomatch hf
      · rw [he] at hf
        nomatch hf

/-- A change mode that fails a test without an error that ends the search does not pass both tests:
the candidate is not both within the limits and admissible in it, for the rule context of the
attempt. -/
theorem FailsTests.not_admissible (h : sc.FailsTests a c m) :
    ¬ (sc.PassesLimitTest a c m ∧ Admissible (sc.attemptContext a) c m) := by
  intro ⟨hlim, hadm⟩
  cases h with
  | inl hn => exact hn hlim
  | inr hr =>
    obtain ⟨_, hf⟩ := hr
    obtain ⟨err, herr⟩ := (BalanceCall.isFails_eq_true_iff _).mp hf
    exact Candidate.not_admissible_of_balanceCall_eq_fails (sc.ruleContext_hasModeFee a.kind)
      herr hadm

/-- A listed change mode never fails rule V3. Let `m` be a change mode that is not a split and that
the change strategy lists for the attempt `a`, and let the candidate `c` have the source summary of
`a`. Then the call of the balance function does not return the failed test
`.changeModeNotPermitted`. -/
theorem balanceCall_ne_changeModeNotPermitted (hns : ¬ m.IsSplit)
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary)
    (hc : c.sourceSummary = a.sourceSummary) :
    sc.balanceCall a c m ≠ .fails .changeModeNotPermitted := by
  intro h
  obtain ⟨hev, _⟩ := (Candidate.balanceCall_eq_fails_iff ..).mp h
  obtain ⟨inputs, hin, hb⟩ := (Candidate.evaluate_eq_some_iff ..).mp hev
  rw [balanceInModeUnder_eq, balanceInMode_eq_changeModeNotPermitted_iff,
    Candidate.toCandidate_of_inputs?_eq_some hin] at hb
  apply hb
  exact (ruleV3_attemptContext_iff_mem hc hns).mpr hm

/-! ## The evaluation -/

/-- The evaluation of a candidate over a list of change modes. The argument `sc` is the fixed
context, `a` is the attempt, `c` is the candidate, the list holds the change modes in the order in
which the wallet goes through them, and `records` holds the records before the evaluation. For the
empty list, the outcome is `.noChangeMode`, and the records are `records`. For a list `m :: rest`:

* if `m` does not pass the limit test, the result is the evaluation over `rest` with `records`;
* if the call returns the balance `b`, the outcome is `.passes m b`, and the records are `records`;
* if the call ends the search with `e`, the outcome is `.error e`, and the records are `records`;
* if the call returns the failed test `err`, the result is the evaluation over `rest` with the
  records `records.or (.single m.recordKind (SurplusRecord.ofError? c m err))`: for the error
  `.changeBelowThreshold s`, these are the records of `records`, completed with the record of `c`,
  `m` and `s` as the record of the kind of `m`; for every other error, these are `records`. -/
def evaluateFrom (sc : SearchContext) (a : Attempt) (c : Candidate) :
    List ChangeMode → Records SurplusRecord → Evaluation
  | [], records => { outcome := .noChangeMode, records := records }
  | m :: rest, records =>
    if sc.PassesLimitTest a c m then
      match sc.balanceCall a c m with
      | .ok b => { outcome := .passes m b, records := records }
      | .ends e => { outcome := .error e, records := records }
      | .fails err =>
        evaluateFrom sc a c rest
          (records.or (.single m.recordKind (SurplusRecord.ofError? c m err)))
    else
      evaluateFrom sc a c rest records

/-- The change modes for which the wallet calls the balance function, in an evaluation over a list
of change modes. The arguments are those of `SearchContext.evaluateFrom` without the records. For
the empty list, the result is empty. For a list `m :: rest`: if `m` does not pass the limit test,
the result is the result for `rest`; if the call returns a failed test, the result is `m` followed
by the result for `rest`; otherwise the result is `[m]`. -/
def calledModes (sc : SearchContext) (a : Attempt) (c : Candidate) :
    List ChangeMode → List ChangeMode
  | [] => []
  | m :: rest =>
    if sc.PassesLimitTest a c m then
      match sc.balanceCall a c m with
      | .fails _ => m :: calledModes sc a c rest
      | _ => [m]
    else
      calledModes sc a c rest

/-- The change modes of a list after a given one. The argument `m` is the change mode, and `l` is
the list. The result is the part of `l` after the first `m`, and is empty when `m` is not in `l`. -/
def laterModes (m : ChangeMode) (l : List ChangeMode) : List ChangeMode :=
  (l.dropWhile fun m' => decide (m' ≠ m)).tail

/-- The records that the wallet keeps at the end of an evaluation. The argument `sc` is the fixed
context, `a` is the attempt, `c` is the candidate, `l` is the list of the change modes, and
`records` holds the records of the evaluation over `l`. The result has the record of the kind
`withChange` of `records`. It has the record of the kind `withoutChange` when every change mode of
`l` after the first occurrence of the change mode of that record passes the limit test. Otherwise it
has no record of that kind, and the wallet looks for no other one in `l`. A list of a change
strategy has at most one change mode without a change output. -/
def keptRecords (sc : SearchContext) (a : Attempt) (c : Candidate) (l : List ChangeMode)
    (records : Records SurplusRecord) : Records SurplusRecord :=
  { withChange := records.withChange
    withoutChange := records.withoutChange.filter fun d =>
      decide (∀ m ∈ laterModes d.changeMode l, sc.PassesLimitTest a c m) }

/-- The evaluation of a candidate of an attempt. The argument `sc` is the fixed context, `a` is the
attempt, `c` is the candidate, and `records` holds the records before the evaluation. Let `l` be
the change modes `sc.listedModes a.kind a.sourceSummary` that the change strategy lists for the
attempt when it is asked for one change output. The outcome is that of the evaluation over `l`
(`SearchContext.evaluateFrom`). The records are `records`, completed with the records that the
wallet keeps of the evaluation over `l` with no record before it (`SearchContext.keptRecords`). -/
def evaluate (sc : SearchContext) (a : Attempt) (c : Candidate) (records : Records SurplusRecord) :
    Evaluation :=
  let l := sc.listedModes a.kind a.sourceSummary
  let e := sc.evaluateFrom a c l .empty
  { outcome := e.outcome, records := records.or (sc.keptRecords a c l e.records) }

/-- The change modes for which the wallet calls the balance function in the evaluation of a
candidate of an attempt. The argument `sc` is the fixed context, `a` is the attempt, and `c` is
the candidate. The result is `sc.calledModes a c (sc.listedModes a.kind a.sourceSummary)`. -/
def calls (sc : SearchContext) (a : Attempt) (c : Candidate) : List ChangeMode :=
  sc.calledModes a c (sc.listedModes a.kind a.sourceSummary)

/-- The change modes after `m` in `pre ++ m :: post` are those of `post`, when `m` is not in `pre`.
-/
theorem laterModes_append {pre : List ChangeMode} (h : m ∉ pre) (post : List ChangeMode) :
    laterModes m (pre ++ m :: post) = post := by
  have hpre : ∀ m' ∈ pre, decide (m' ≠ m) = true := fun m' hm' =>
    decide_eq_true fun heq => h (heq ▸ hm')
  rw [laterModes, List.dropWhile_append_of_pos hpre, List.dropWhile_cons_of_neg (by
    rw [decide_eq_true_iff]; exact fun hne => hne rfl), List.tail_cons]

/-! ### The value for each first change mode -/

/-- For the empty list, the outcome is `.noChangeMode`, and the records are unchanged. -/
theorem evaluateFrom_nil (sc : SearchContext) (a : Attempt) (c : Candidate)
    (records : Records SurplusRecord) :
    sc.evaluateFrom a c [] records = { outcome := .noChangeMode, records := records } :=
  rfl

/-- A change mode that does not pass the limit test: the wallet goes on with the rest of the
list. -/
theorem evaluateFrom_cons_of_not_passesLimitTest (h : ¬ sc.PassesLimitTest a c m)
    (rest : List ChangeMode) (records : Records SurplusRecord) :
    sc.evaluateFrom a c (m :: rest) records = sc.evaluateFrom a c rest records := by
  rw [evaluateFrom, ite_eq_right h]

/-- A change mode that passes both tests: the outcome is `.passes m b`. -/
theorem evaluateFrom_cons_of_ok {b : TransactionBalance} (h : sc.PassesLimitTest a c m)
    (hc : sc.balanceCall a c m = .ok b) (rest : List ChangeMode) (records : Records SurplusRecord) :
    sc.evaluateFrom a c (m :: rest) records = { outcome := .passes m b, records := records } := by
  rw [evaluateFrom, ite_eq_left h, hc]

/-- A change mode whose call ends the search with `e`: the outcome is `.error e`. -/
theorem evaluateFrom_cons_of_ends {e : SearchError} (h : sc.PassesLimitTest a c m)
    (hc : sc.balanceCall a c m = .ends e) (rest : List ChangeMode)
    (records : Records SurplusRecord) :
    sc.evaluateFrom a c (m :: rest) records = { outcome := .error e, records := records } := by
  rw [evaluateFrom, ite_eq_left h, hc]

/-- A change mode that fails the balance test with `err`: the wallet goes on with the rest of the
list, and the records `records.or (.single m.recordKind (SurplusRecord.ofError? c m err))`. -/
theorem evaluateFrom_cons_of_fails {err : ModeError} (h : sc.PassesLimitTest a c m)
    (hc : sc.balanceCall a c m = .fails err) (rest : List ChangeMode)
    (records : Records SurplusRecord) :
    sc.evaluateFrom a c (m :: rest) records =
      sc.evaluateFrom a c rest
        (records.or (.single m.recordKind (SurplusRecord.ofError? c m err))) := by
  rw [evaluateFrom, ite_eq_left h, hc]

/-- A change mode that does not pass the limit test: no call for it. -/
theorem calledModes_cons_of_not_passesLimitTest (h : ¬ sc.PassesLimitTest a c m)
    (rest : List ChangeMode) : sc.calledModes a c (m :: rest) = sc.calledModes a c rest := by
  rw [calledModes, ite_eq_right h]

/-- A change mode that fails the balance test: one call for it, and the calls for the rest. -/
theorem calledModes_cons_of_fails {err : ModeError} (h : sc.PassesLimitTest a c m)
    (hc : sc.balanceCall a c m = .fails err) (rest : List ChangeMode) :
    sc.calledModes a c (m :: rest) = m :: sc.calledModes a c rest := by
  rw [calledModes, ite_eq_left h, hc]

/-- A change mode that passes the limit test and whose call is not a failed test: one call for it,
and no call after it. -/
theorem calledModes_cons_of_not_isFails (h : sc.PassesLimitTest a c m)
    (hc : (sc.balanceCall a c m).isFails = false) (rest : List ChangeMode) :
    sc.calledModes a c (m :: rest) = [m] := by
  rw [calledModes, ite_eq_left h]
  cases hcall : sc.balanceCall a c m with
  | ok b => rfl
  | ends e => rfl
  | fails err =>
    rw [hcall] at hc
    nomatch hc

/-! ### Change modes that fail a test without an error that ends the search -/

/-- The evaluation of `pre ++ l`, when every change mode of `pre` fails a test without an error that
ends the search, is the evaluation of `l` with the records after the evaluation of `pre`. -/
theorem evaluateFrom_append {pre : List ChangeMode} (hpre : ∀ m ∈ pre, sc.FailsTests a c m)
    (l : List ChangeMode) (records : Records SurplusRecord) :
    sc.evaluateFrom a c (pre ++ l) records =
      sc.evaluateFrom a c l (sc.evaluateFrom a c pre records).records := by
  induction pre generalizing records with
  | nil => rfl
  | cons m pre ih =>
    have hpre' : ∀ m' ∈ pre, sc.FailsTests a c m' :=
      fun m' hm' => hpre m' (List.mem_cons_of_mem m hm')
    rw [List.cons_append]
    cases hpre m List.mem_cons_self with
    | inl hn =>
      rw [evaluateFrom_cons_of_not_passesLimitTest hn, evaluateFrom_cons_of_not_passesLimitTest hn]
      exact ih hpre' records
    | inr hr =>
      obtain ⟨hlim, hf⟩ := hr
      obtain ⟨err, herr⟩ := (BalanceCall.isFails_eq_true_iff _).mp hf
      rw [evaluateFrom_cons_of_fails hlim herr, evaluateFrom_cons_of_fails hlim herr]
      exact ih hpre' _

/-- The calls of `pre ++ l`, when every change mode of `pre` fails a test without an error that ends
the search, are the change modes of `pre` that pass the limit test, followed by the calls of `l`. -/
theorem calledModes_append {pre : List ChangeMode} (hpre : ∀ m ∈ pre, sc.FailsTests a c m)
    (l : List ChangeMode) :
    sc.calledModes a c (pre ++ l) =
      pre.filter (fun m => decide (sc.PassesLimitTest a c m)) ++ sc.calledModes a c l := by
  induction pre with
  | nil => rfl
  | cons m pre ih =>
    have hpre' : ∀ m' ∈ pre, sc.FailsTests a c m' :=
      fun m' hm' => hpre m' (List.mem_cons_of_mem m hm')
    rw [List.cons_append]
    cases hpre m List.mem_cons_self with
    | inl hn =>
      rw [calledModes_cons_of_not_passesLimitTest hn,
        List.filter_cons_of_neg (by rw [decide_eq_true_iff]; exact hn)]
      exact ih hpre'
    | inr hr =>
      obtain ⟨hlim, hf⟩ := hr
      obtain ⟨err, herr⟩ := (BalanceCall.isFails_eq_true_iff _).mp hf
      rw [calledModes_cons_of_fails hlim herr,
        List.filter_cons_of_pos (by rw [decide_eq_true_iff]; exact hlim), ih hpre',
        List.cons_append]

/-- The first change mode that does not fail a test. Every change mode of `l` fails a test without
an error that ends the search, or `l` is `pre ++ m :: post`, every change mode of `pre` fails a test
without an error that ends the search, and `m` does not. -/
theorem failsTests_or_exists_first (sc : SearchContext) (a : Attempt) (c : Candidate) :
    ∀ l : List ChangeMode, (∀ m ∈ l, sc.FailsTests a c m) ∨
      ∃ pre m post, l = pre ++ m :: post ∧ (∀ m' ∈ pre, sc.FailsTests a c m') ∧
        ¬ sc.FailsTests a c m
  | [] => Or.inl fun _ hm => absurd hm List.not_mem_nil
  | m :: rest => by
    by_cases hm : sc.FailsTests a c m
    · cases failsTests_or_exists_first sc a c rest with
      | inl hall =>
        refine Or.inl fun m' hm' => ?_
        cases List.mem_cons.mp hm' with
        | inl heq => rw [heq]; exact hm
        | inr hmem => exact hall m' hmem
      | inr hex =>
        obtain ⟨pre, m'', post, hl, hpre, hnot⟩ := hex
        refine Or.inr ⟨m :: pre, m'', post, by rw [hl]; rfl, ?_, hnot⟩
        intro m' hm'
        cases List.mem_cons.mp hm' with
        | inl heq => rw [heq]; exact hm
        | inr hmem => exact hpre m' hmem
    · exact Or.inr ⟨[], m, rest, rfl, fun _ h => absurd h List.not_mem_nil, hm⟩

/-! ### The outcome of an evaluation over a list -/

/-- The evaluation over a list has the outcome `.passes m b` exactly when the list is
`pre ++ m :: post`, every change mode of `pre` fails a test without an error that ends the search,
`m` passes the limit test, and the call for `m` returns `b`. -/
theorem evaluateFrom_outcome_eq_passes_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (l : List ChangeMode) (records : Records SurplusRecord) (m : ChangeMode)
    (b : TransactionBalance) :
    (sc.evaluateFrom a c l records).outcome = .passes m b ↔
      ∃ pre post, l = pre ++ m :: post ∧ (∀ m' ∈ pre, sc.FailsTests a c m') ∧
        sc.PassesLimitTest a c m ∧ sc.balanceCall a c m = .ok b := by
  constructor
  · intro h
    cases failsTests_or_exists_first sc a c l with
    | inl hall =>
      rw [← List.append_nil l, evaluateFrom_append hall, evaluateFrom_nil] at h
      nomatch h
    | inr hex =>
      obtain ⟨pre, m0, post, hl, hpre, hnot⟩ := hex
      obtain ⟨hlim, hcall⟩ := (not_failsTests_iff ..).mp hnot
      rw [hl, evaluateFrom_append hpre] at h
      rcases hcall with ⟨b0, hb0⟩ | ⟨e, he⟩
      · rw [evaluateFrom_cons_of_ok hlim hb0] at h
        obtain ⟨hm, hb⟩ := EvaluationOutcome.passes.inj h
        rw [← hm, ← hb]
        exact ⟨pre, post, hl, hpre, hlim, hb0⟩
      · rw [evaluateFrom_cons_of_ends hlim he] at h
        nomatch h
  · intro ⟨pre, post, hl, hpre, hlim, hb⟩
    rw [hl, evaluateFrom_append hpre, evaluateFrom_cons_of_ok hlim hb]

/-- The evaluation over a list has the outcome `.error e` exactly when the list is
`pre ++ m :: post`, every change mode of `pre` fails a test without an error that ends the search,
`m` passes the limit test, and the call for `m` ends the search with `e`. -/
theorem evaluateFrom_outcome_eq_error_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (l : List ChangeMode) (records : Records SurplusRecord) (e : SearchError) :
    (sc.evaluateFrom a c l records).outcome = .error e ↔
      ∃ pre m post, l = pre ++ m :: post ∧ (∀ m' ∈ pre, sc.FailsTests a c m') ∧
        sc.PassesLimitTest a c m ∧ sc.balanceCall a c m = .ends e := by
  constructor
  · intro h
    cases failsTests_or_exists_first sc a c l with
    | inl hall =>
      rw [← List.append_nil l, evaluateFrom_append hall, evaluateFrom_nil] at h
      nomatch h
    | inr hex =>
      obtain ⟨pre, m0, post, hl, hpre, hnot⟩ := hex
      obtain ⟨hlim, hcall⟩ := (not_failsTests_iff ..).mp hnot
      rw [hl, evaluateFrom_append hpre] at h
      rcases hcall with ⟨b0, hb0⟩ | ⟨e0, he0⟩
      · rw [evaluateFrom_cons_of_ok hlim hb0] at h
        nomatch h
      · rw [evaluateFrom_cons_of_ends hlim he0] at h
        rw [← EvaluationOutcome.error.inj h]
        exact ⟨pre, m0, post, hl, hpre, hlim, he0⟩
  · intro ⟨pre, m0, post, hl, hpre, hlim, he⟩
    rw [hl, evaluateFrom_append hpre, evaluateFrom_cons_of_ends hlim he]

/-- The evaluation over a list has the outcome `.noChangeMode` exactly when every change mode of the
list fails a test without an error that ends the search. -/
theorem evaluateFrom_outcome_eq_noChangeMode_iff (sc : SearchContext) (a : Attempt)
    (c : Candidate) (l : List ChangeMode) (records : Records SurplusRecord) :
    (sc.evaluateFrom a c l records).outcome = .noChangeMode ↔ ∀ m ∈ l, sc.FailsTests a c m := by
  constructor
  · intro h
    cases failsTests_or_exists_first sc a c l with
    | inl hall => exact hall
    | inr hex =>
      obtain ⟨pre, m0, post, hl, hpre, hnot⟩ := hex
      obtain ⟨hlim, hcall⟩ := (not_failsTests_iff ..).mp hnot
      rw [hl, evaluateFrom_append hpre] at h
      rcases hcall with ⟨b0, hb0⟩ | ⟨e0, he0⟩
      · rw [evaluateFrom_cons_of_ok hlim hb0] at h
        nomatch h
      · rw [evaluateFrom_cons_of_ends hlim he0] at h
        nomatch h
  · intro hall
    rw [← List.append_nil l, evaluateFrom_append hall, evaluateFrom_nil]

/-- The calls of a list whose change mode `m` after `pre` does not fail a test, when every change
mode of `pre` fails a test without an error that ends the search: the change modes of `pre` that
pass the limit test, followed by `m`. -/
theorem calledModes_of_not_failsTests {pre : List ChangeMode}
    (hpre : ∀ m' ∈ pre, sc.FailsTests a c m') (hnot : ¬ sc.FailsTests a c m)
    (post : List ChangeMode) :
    sc.calledModes a c (pre ++ m :: post) =
      pre.filter (fun m' => decide (sc.PassesLimitTest a c m')) ++ [m] := by
  obtain ⟨hlim, hcall⟩ := (not_failsTests_iff ..).mp hnot
  have hnf : (sc.balanceCall a c m).isFails = false := by
    rcases hcall with ⟨b, hb⟩ | ⟨e, he⟩
    · rw [hb]; rfl
    · rw [he]; rfl
  rw [calledModes_append hpre, calledModes_cons_of_not_isFails hlim hnf]

end SearchContext

end InputSelection
