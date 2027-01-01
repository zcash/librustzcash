import InputSelection.LeastCountErr
import InputSelection.BalanceCallFacts

/-!
# The step of a binary search with errors

This module defines the step of a binary search of the wallet for a candidate
(`Candidate.searchStep`). The step calls the balance function without a limit test
(`Candidate.balanceCall`). A call that ends the search gives the step its error. Otherwise, the
value of the step depends on the change mode:

* for a change mode with a change output, the step returns `.ok false` for a failed test, and for a
  balance `.ok true` exactly when the surplus is at least the change threshold;
* for a change mode without a change output, the step returns `.ok true` exactly when rule V0 holds
  (`Candidate.covers`), for a balance and for a failed test. So the value is `.ok true` also for a
  candidate for which rule V0 holds and rule V1, V2 or V3 fails in that change mode.

The step tests no limit, and holds no record of a candidate that fails rule V1: its type is
`Except SearchError Bool`.

The module holds these theorems:

* the value of the step for each value of the call (`Candidate.searchStep_of_balanceCall_eq_ok`,
  `Candidate.searchStep_of_balanceCall_eq_fails` and `Candidate.searchStep_of_not_hasChangeOutput`,
  and `Candidate.searchStep_of_balanceCall_eq_ends` for every change mode);
* for a change mode with a change output, the step returns `.ok true` exactly when the candidate is
  sufficient (`Candidate.searchStep_eq_ok_true_iff`), and `.ok b` only for `b` equal to the probe of
  the candidate (`Candidate.eq_probe_of_searchStep_eq_ok`, `Candidate.okTrue_searchStep`);
* for a change mode without a change output, the step returns `.ok true` exactly when rule V0 holds,
  for a candidate whose input totals sum to at most `MAX_MONEY`
  (`Candidate.okTrue_searchStep_iff_ruleV0`);
* for every change mode, the step returns an error exactly when an input total exceeds `MAX_MONEY`,
  or rule V3 holds and the mode fee or the sum of the input totals exceeds `MAX_MONEY`
  (`Candidate.searchStep_error_iff`, `Candidate.searchStep_eq_error_iff`,
  `Candidate.searchStep_isOk_of_le`).
-/

namespace InputSelection

namespace Candidate

variable {c : Candidate} {lctx : LayoutContext} {rule : FeeRule} {ctx : RuleContext}
  {m : ChangeMode}

/-! ## The step of a binary search with errors -/

/-- The step of a binary search of the wallet for a candidate. The argument `c` is the candidate,
`lctx` is the layout context, `rule` is the fee rule, `ctx` is the context of the rules, and `m` is
the change mode. The wallet calls the balance function without a limit test
(`Candidate.balanceCall`). When the call ends the search with the error `e`, the result is
`.error e`. For a change mode with a change output, the result is otherwise:

* `.ok (c.meetsThreshold lctx rule ctx m)` when the call returns a balance: `.ok true` exactly when
  the surplus is at least the change threshold of `m`;
* `.ok false` when the call returns a failed test.

For a change mode without a change output, the result is otherwise `.ok (c.covers lctx rule ctx m)`,
the test of rule V0, also when the call returns a failed test.

The result holds no record of a candidate that fails rule V1. -/
def searchStep (c : Candidate) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) : Except SearchError Bool :=
  if m.HasChangeOutput then
    match c.balanceCall lctx rule ctx m with
    | .ok _ => .ok (c.meetsThreshold lctx rule ctx m)
    | .fails _ => .ok false
    | .ends e => .error e
  else
    match c.balanceCall lctx rule ctx m with
    | .ends e => .error e
    | _ => .ok (c.covers lctx rule ctx m)

/-- For a change mode with a change output and a call that returns a balance, the step returns
`.ok (c.meetsThreshold lctx rule ctx m)`. -/
theorem searchStep_of_balanceCall_eq_ok (hchange : m.HasChangeOutput) {b : TransactionBalance}
    (h : c.balanceCall lctx rule ctx m = .ok b) :
    c.searchStep lctx rule ctx m = .ok (c.meetsThreshold lctx rule ctx m) := by
  rw [searchStep, ite_eq_left hchange, h]

/-- For a change mode with a change output and a call that returns a failed test, the step returns
`.ok false`. -/
theorem searchStep_of_balanceCall_eq_fails (hchange : m.HasChangeOutput) {err : ModeError}
    (h : c.balanceCall lctx rule ctx m = .fails err) :
    c.searchStep lctx rule ctx m = .ok false := by
  rw [searchStep, ite_eq_left hchange, h]

/-- For a change mode without a change output and a call that does not end the search, the step
returns the test of rule V0, `.ok (c.covers lctx rule ctx m)`. -/
theorem searchStep_of_not_hasChangeOutput (hno : ¬ m.HasChangeOutput)
    (h : ∀ e, c.balanceCall lctx rule ctx m ≠ .ends e) :
    c.searchStep lctx rule ctx m = .ok (c.covers lctx rule ctx m) := by
  rw [searchStep, ite_eq_right hno]
  cases hc : c.balanceCall lctx rule ctx m with
  | ok b => rfl
  | fails err => rfl
  | ends e => exact absurd hc (h e)

/-- For a call that ends the search with `e`, the step returns `.error e`, for every change mode. -/
theorem searchStep_of_balanceCall_eq_ends {e : SearchError}
    (h : c.balanceCall lctx rule ctx m = .ends e) : c.searchStep lctx rule ctx m = .error e := by
  by_cases hchange : m.HasChangeOutput
  · rw [searchStep, ite_eq_left hchange, h]
  · rw [searchStep, ite_eq_right hchange, h]

/-- The step returns the error `e` exactly when the call ends the search with `e`. -/
theorem searchStep_eq_error_iff (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (e : SearchError) :
    c.searchStep lctx rule ctx m = .error e ↔ c.balanceCall lctx rule ctx m = .ends e := by
  refine ⟨fun h => ?_, searchStep_of_balanceCall_eq_ends⟩
  by_cases hchange : m.HasChangeOutput
  · cases hc : c.balanceCall lctx rule ctx m with
    | ok b =>
      rw [searchStep_of_balanceCall_eq_ok hchange hc] at h
      nomatch h
    | fails err =>
      rw [searchStep_of_balanceCall_eq_fails hchange hc] at h
      nomatch h
    | ends e' =>
      rw [searchStep_of_balanceCall_eq_ends hc, Except.error.injEq] at h
      rw [h]
  · apply Decidable.byContradiction
    intro hne
    rw [searchStep_of_not_hasChangeOutput hchange fun e' he' => ?_] at h
    · nomatch h
    · rw [searchStep_of_balanceCall_eq_ends he', Except.error.injEq] at h
      exact hne (h ▸ he')

/-! ## A change mode with a change output -/

/-- For a change mode with a change output, the value `true` of the step is the probe:
`LeastCount.okTrue (c.searchStep lctx rule ctx m)` is `c.probe lctx rule ctx m`. -/
theorem okTrue_searchStep (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) {m : ChangeMode} (hchange : m.HasChangeOutput) :
    LeastCount.okTrue (c.searchStep lctx rule ctx m) = c.probe lctx rule ctx m := by
  cases hev : c.evaluate lctx rule ctx m with
  | none =>
    rw [searchStep_of_balanceCall_eq_ends (balanceCall_of_evaluate_eq_none hev),
      LeastCount.okTrue_error]
    unfold probe
    rw [hev]
  | some r =>
    cases r with
    | ok b =>
      rw [searchStep_of_balanceCall_eq_ok hchange (balanceCall_of_evaluate_eq_ok hev),
        LeastCount.okTrue_ok]
      unfold probe
      rw [hev]
    | error err =>
      have hprobe : c.probe lctx rule ctx m = false := by
        unfold probe
        rw [hev]
      rw [hprobe]
      cases hs : err.searchError? with
      | none =>
        rw [searchStep_of_balanceCall_eq_fails hchange (balanceCall_of_searchError?_eq_none hev hs),
          LeastCount.okTrue_ok]
      | some e =>
        rw [searchStep_of_balanceCall_eq_ends (balanceCall_of_searchError?_eq_some hev hs),
          LeastCount.okTrue_error]

/-- For a change mode with a change output, a step that returns `.ok b` returns the probe:
`b = c.probe lctx rule ctx m`. -/
theorem eq_probe_of_searchStep_eq_ok (hchange : m.HasChangeOutput) {b : Bool}
    (h : c.searchStep lctx rule ctx m = .ok b) :
    b = c.probe lctx rule ctx m := by
  rw [← okTrue_searchStep _ _ _ _ hchange, h, LeastCount.okTrue_ok]

/-- For a change mode with a change output, the step returns `.ok true` exactly when the probe
returns `true`. -/
theorem searchStep_eq_ok_true_iff_probe (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) {m : ChangeMode} (hchange : m.HasChangeOutput) :
    c.searchStep lctx rule ctx m = .ok true ↔ c.probe lctx rule ctx m = true := by
  rw [← okTrue_searchStep _ _ _ _ hchange]
  constructor
  · intro h
    rw [h]
    rfl
  · intro h
    cases hs : c.searchStep lctx rule ctx m with
    | ok b =>
      rw [hs, LeastCount.okTrue_ok] at h
      rw [h]
    | error e =>
      rw [hs, LeastCount.okTrue_error] at h
      nomatch h

/-- The step returns `.ok true` exactly when the candidate is sufficient. Let `ctx` have the mode
fee under `rule`, and let `m` have a change output. Then `c.searchStep lctx rule ctx m` is
`.ok true` exactly when `c` is sufficient in `m`. -/
theorem searchStep_eq_ok_true_iff (hfee : ctx.HasModeFee lctx rule) (c : Candidate)
    {m : ChangeMode} (hchange : m.HasChangeOutput) :
    c.searchStep lctx rule ctx m = .ok true ↔ Sufficient ctx c m := by
  rw [searchStep_eq_ok_true_iff_probe _ _ _ _ hchange, probe_eq_true_iff hfee]

/-! ## A change mode without a change output -/

/-- For a change mode without a change output, the step returns `.ok true` exactly when rule V0
holds. Let `ctx` have the mode fee under `rule`, let the input totals of `c` sum to at most
`MAX_MONEY`, and let `m` have no change output. Then `c.searchStep lctx rule ctx m` is `.ok true`
exactly when rule V0 holds for `c` in `m`. When rule V0 holds, the mode fee is at most the sum of
the input totals, so the step returns no error. -/
theorem okTrue_searchStep_iff_ruleV0 (hfee : ctx.HasModeFee lctx rule)
    (hsum : sumClasses c.totals ≤ MAX_MONEY) (hno : ¬ m.HasChangeOutput) :
    LeastCount.okTrue (c.searchStep lctx rule ctx m) = true ↔ RuleV0 ctx c m := by
  rw [← covers_eq_true_iff hfee]
  cases hs : c.searchStep lctx rule ctx m with
  | ok b =>
    rw [searchStep_of_not_hasChangeOutput hno fun e he => ?_, Except.ok.injEq] at hs
    · rw [LeastCount.okTrue_ok, hs]
    · rw [searchStep_of_balanceCall_eq_ends he] at hs
      nomatch hs
  | error e =>
    rw [LeastCount.okTrue_error]
    refine ⟨fun h => (nomatch h), fun h => ?_⟩
    rw [covers, decide_eq_true_iff] at h
    exact absurd ((searchStep_eq_error_iff ..).mp hs) (balanceCall_ne_ends e hsum (by omega))

/-! ## The errors of the step -/

/-- The step returns an error exactly when some input total of `c` exceeds `MAX_MONEY`, or rule V3
holds and the mode fee under `rule` or the sum of the input totals exceeds `MAX_MONEY`. -/
theorem searchStep_error_iff (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    (∃ e, c.searchStep lctx rule ctx m = .error e) ↔
      ((∃ k, MAX_MONEY < c.totals k) ∨
        (RuleV3 ctx c m ∧ (MAX_MONEY < lctx.modeFeeUnder rule ctx m c.counts ∨
          MAX_MONEY < sumClasses c.totals))) := by
  rw [← balanceCall_ends_iff]
  exact ⟨fun ⟨e, h⟩ => ⟨e, (searchStep_eq_error_iff ..).mp h⟩,
    fun ⟨e, h⟩ => ⟨e, (searchStep_eq_error_iff ..).mpr h⟩⟩

/-- No error. If the sum of the input totals of `c` is at most `MAX_MONEY`, and the mode fee under
`rule` is at most `MAX_MONEY`, then the step returns no error. -/
theorem searchStep_isOk_of_le (hsum : sumClasses c.totals ≤ MAX_MONEY)
    (hfee : lctx.modeFeeUnder rule ctx m c.counts ≤ MAX_MONEY) :
    (c.searchStep lctx rule ctx m).isOk = true := by
  cases hs : c.searchStep lctx rule ctx m with
  | ok b => rfl
  | error e => exact absurd ((searchStep_eq_error_iff ..).mp hs) (balanceCall_ne_ends e hsum hfee)

end Candidate

end InputSelection
