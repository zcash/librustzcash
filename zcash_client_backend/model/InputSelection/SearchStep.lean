import InputSelection.LeastCountErr
import InputSelection.BalanceCallFacts

/-!
# The step of a binary search with errors

This module defines the step of a binary search of the wallet for a candidate
(`Candidate.searchStep`). The step calls the balance function without a limit test
(`Candidate.balanceCall`). The step returns the error that ends the search, `.ok false` for a
failed test, and for a balance `.ok true` exactly when the surplus is at least the change threshold.
The step holds no record of a candidate whose change would be dust: its type is
`Except SearchError Bool`.

The module holds these theorems:

* the value of the step for each value of the call (`Candidate.searchStep_of_balanceCall_eq_ok` and
  the lemmas after it);
* the step returns `.ok true` exactly when the candidate is sufficient
  (`Candidate.searchStep_eq_ok_true_iff`), and `.ok b` only for `b` equal to the probe of the
  candidate (`Candidate.eq_probe_of_searchStep_eq_ok`, `Candidate.okTrue_searchStep`);
* the step returns an error exactly when an input total exceeds `MAX_MONEY`, or rule V3 holds and
  the mode fee or the sum of the input totals exceeds `MAX_MONEY` (`Candidate.searchStep_error_iff`,
  `Candidate.searchStep_eq_error_iff`, `Candidate.searchStep_isOk_of_le`).
-/

namespace InputSelection

namespace Candidate

variable {c : Candidate} {lctx : LayoutContext} {rule : FeeRule} {ctx : RuleContext}
  {m : ChangeMode}

/-! ## The step of a binary search with errors -/

/-- The step of a binary search of the wallet for a candidate. The argument `c` is the candidate,
`lctx` is the layout context, `rule` is the fee rule, `ctx` is the context of the rules, and `m` is
the change mode. The wallet calls the balance function without a limit test
(`Candidate.balanceCall`). The result is:

* `.ok (c.meetsThreshold lctx rule ctx m)` when the call returns a balance: `.ok true` exactly when
  the surplus is at least the change threshold of `m`;
* `.ok false` when the call returns a failed test;
* `.error e` when the call ends the search with the error `e`.

The result holds no record of a candidate whose change would be dust. -/
def searchStep (c : Candidate) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) : Except SearchError Bool :=
  match c.balanceCall lctx rule ctx m with
  | .ok _ => .ok (c.meetsThreshold lctx rule ctx m)
  | .fails _ => .ok false
  | .ends e => .error e

/-- For a call that returns a balance, the step returns `.ok (c.meetsThreshold lctx rule ctx m)`. -/
theorem searchStep_of_balanceCall_eq_ok {b : TransactionBalance}
    (h : c.balanceCall lctx rule ctx m = .ok b) :
    c.searchStep lctx rule ctx m = .ok (c.meetsThreshold lctx rule ctx m) := by
  unfold searchStep
  rw [h]

/-- For a call that returns a failed test, the step returns `.ok false`. -/
theorem searchStep_of_balanceCall_eq_fails {err : ModeError}
    (h : c.balanceCall lctx rule ctx m = .fails err) :
    c.searchStep lctx rule ctx m = .ok false := by
  unfold searchStep
  rw [h]

/-- For a call that ends the search with `e`, the step returns `.error e`. -/
theorem searchStep_of_balanceCall_eq_ends {e : SearchError}
    (h : c.balanceCall lctx rule ctx m = .ends e) : c.searchStep lctx rule ctx m = .error e := by
  unfold searchStep
  rw [h]

/-- The step returns the error `e` exactly when the call ends the search with `e`. -/
theorem searchStep_eq_error_iff (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (e : SearchError) :
    c.searchStep lctx rule ctx m = .error e ↔ c.balanceCall lctx rule ctx m = .ends e := by
  constructor
  · intro h
    cases hc : c.balanceCall lctx rule ctx m with
    | ok b =>
      rw [searchStep_of_balanceCall_eq_ok hc] at h
      nomatch h
    | fails err =>
      rw [searchStep_of_balanceCall_eq_fails hc] at h
      nomatch h
    | ends e' =>
      rw [searchStep_of_balanceCall_eq_ends hc, Except.error.injEq] at h
      rw [h]
  · exact searchStep_of_balanceCall_eq_ends

/-- The value `true` of the step is the probe: `LeastCount.okTrue (c.searchStep lctx rule ctx m)`
is `c.probe lctx rule ctx m`. -/
theorem okTrue_searchStep (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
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
      rw [searchStep_of_balanceCall_eq_ok (balanceCall_of_evaluate_eq_ok hev),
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
        rw [searchStep_of_balanceCall_eq_fails (balanceCall_of_searchError?_eq_none hev hs),
          LeastCount.okTrue_ok]
      | some e =>
        rw [searchStep_of_balanceCall_eq_ends (balanceCall_of_searchError?_eq_some hev hs),
          LeastCount.okTrue_error]

/-- A step that returns `.ok b` returns the probe: `b = c.probe lctx rule ctx m`. -/
theorem eq_probe_of_searchStep_eq_ok {b : Bool} (h : c.searchStep lctx rule ctx m = .ok b) :
    b = c.probe lctx rule ctx m := by
  rw [← okTrue_searchStep, h, LeastCount.okTrue_ok]

/-- The step returns `.ok true` exactly when the probe returns `true`. -/
theorem searchStep_eq_ok_true_iff_probe (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    c.searchStep lctx rule ctx m = .ok true ↔ c.probe lctx rule ctx m = true := by
  rw [← okTrue_searchStep]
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
fee under `rule`. Then `c.searchStep lctx rule ctx m` is `.ok true` exactly when `c` is sufficient
in `m`. -/
theorem searchStep_eq_ok_true_iff (hfee : ctx.HasModeFee lctx rule) (c : Candidate)
    (m : ChangeMode) :
    c.searchStep lctx rule ctx m = .ok true ↔ Sufficient ctx c m := by
  rw [searchStep_eq_ok_true_iff_probe, probe_eq_true_iff hfee]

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
