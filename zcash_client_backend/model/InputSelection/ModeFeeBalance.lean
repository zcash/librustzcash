import InputSelection.ModeFee
import InputSelection.BalanceErrors

/-!
# The balance of a candidate under a fee rule

This module defines the function `balanceInModeUnder`: the function `balanceInMode` with
the checked mode fee under a fee rule as its fee argument. The wallet calls this function
each time it evaluates a candidate during input selection. The module holds two equivalences for
it. With a context that has the mode fee under the rule, the function returns a result
exactly when the candidate is admissible. The function returns the error for an
unavailable fee exactly when rule V3 holds and the mode fee exceeds `MAX_MONEY`.
-/

namespace InputSelection

/-- The checked mode fee agrees with the mode fee of a context that has the mode fee under
`rule`. If `ctx` has the mode fee under `rule`, then
`ctx.FeeAgrees m counts (lctx.modeFeeUnder? rule ctx m counts)` holds for every change mode
`m` and all spend counts `counts`. -/
theorem RuleContext.feeAgrees_of_hasModeFee {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} (hfee : ctx.HasModeFee lctx rule) (m : ChangeMode)
    (counts : SpendCounts) : ctx.FeeAgrees m counts (lctx.modeFeeUnder? rule ctx m counts) :=
  fun _ hsome => (LayoutContext.val_of_modeFeeUnder?_eq_some hsome).trans
    (hfee.modeFee_eq m counts).symm

/-- The balance of a candidate in a change mode under a fee rule. The argument `lctx` is
the layout context, `rule` is the fee rule, `ctx` is the context of the rules, `m` is the
change mode, and `inputs` holds the spend counts and the input totals of the candidate.
The result is `balanceInMode ctx m inputs (lctx.modeFeeUnder? rule ctx m inputs.counts)`:
the function `balanceInMode` with the checked mode fee under `rule` as its fee
argument. -/
def balanceInModeUnder (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (inputs : BalanceInputs) : Except ModeError TransactionBalance :=
  balanceInMode ctx m inputs (lctx.modeFeeUnder? rule ctx m inputs.counts)

/-- `balanceInModeUnder lctx rule ctx m inputs` is `balanceInMode` with the checked mode
fee under `rule` as its fee argument. -/
theorem balanceInModeUnder_eq (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (inputs : BalanceInputs) :
    balanceInModeUnder lctx rule ctx m inputs =
      balanceInMode ctx m inputs (lctx.modeFeeUnder? rule ctx m inputs.counts) :=
  rfl

/-- Success. Let `ctx` have the mode fee under `rule`. Then `balanceInModeUnder` returns a
result exactly when the candidate is admissible in `ctx`. -/
theorem balanceInModeUnder_isOk_iff {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} (hfee : ctx.HasModeFee lctx rule) (m : ChangeMode)
    (inputs : BalanceInputs) :
    (∃ b, balanceInModeUnder lctx rule ctx m inputs = .ok b) ↔
      Admissible ctx inputs.toCandidate m := by
  rw [balanceInModeUnder_eq,
    balanceInMode_isOk_iff (ctx.feeAgrees_of_hasModeFee hfee m inputs.counts)]
  constructor
  · intro ⟨_, hadm⟩
    exact hadm
  · intro hadm
    have hsome := admissible_modeFeeUnder?_isSome hfee hadm
    rw [BalanceInputs.toCandidate_counts] at hsome
    exact ⟨hsome, hadm⟩

/-- An unavailable fee. `balanceInModeUnder` returns `.error .feeUnavailable` exactly when
rule V3 holds and the mode fee under `rule` exceeds `MAX_MONEY`. -/
theorem balanceInModeUnder_eq_feeUnavailable_iff (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (inputs : BalanceInputs) :
    balanceInModeUnder lctx rule ctx m inputs = .error .feeUnavailable ↔
      (RuleV3 ctx inputs.toCandidate m ∧
        MAX_MONEY < lctx.modeFeeUnder rule ctx m inputs.counts) := by
  rw [balanceInModeUnder_eq, balanceInMode_eq_feeUnavailable_iff,
    LayoutContext.modeFeeUnder?_eq_none_iff]

end InputSelection
