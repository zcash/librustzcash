import InputSelection.ModeFeeContext
import InputSelection.BalanceErrors

/-!
# The balance of a candidate under a fee rule

This module defines the function `balanceInModeUnder`: the function `balanceInMode` with
the checked mode fee under a fee rule as its fee argument. The wallet calls this function
each time it evaluates a candidate during input selection. The module holds two equivalences for
it. With a context that has the mode fee under the rule, the function returns a result
exactly when the candidate is admissible. The function returns the error for an
unavailable fee exactly when rule V3 holds and the mode fee exceeds `MAX_MONEY`.

The module also holds the surplus for the mode fee under a fee rule
(`RuleContext.surplusWith_modeFeeUnder`), and defines the evaluation of a candidate that the wallet
runs in a binary search: the inputs of `balanceInMode` for a candidate (`Candidate.inputs?`, with
`Candidate.inputs?_eq_none_iff`), the evaluation with `balanceInModeUnder` (`Candidate.evaluate`,
with `Candidate.evaluate_eq_none_iff` and `Candidate.evaluate_eq_some_iff`), the test of the
change threshold (`Candidate.meetsThreshold`), and the probe as their composition
(`Candidate.probe`). Under a fee rule that the context has as its mode fee, the probe returns `true`
exactly when the candidate is sufficient (`Candidate.probe_eq_true_iff`). For a change mode without
a change output, the wallet tests rule V0 alone (`Candidate.covers`, with
`Candidate.covers_eq_true_iff`).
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

/-- The balance of a candidate in a change mode under a fee rule. The argument `lctx` is the layout
context, `rule` is the fee rule, `ctx` is the context of the rules, `m` is the change mode, and
`inputs` holds the spend counts and the input totals of the candidate. The result is the function
`balanceInMode` with the checked mode fee under `rule`,
`lctx.modeFeeUnder? rule ctx m inputs.counts`, as its fee argument, and with the auxiliary fee under
`rule`, `(ctx.withModeFee lctx rule).auxiliaryFee? m inputs.counts`. The auxiliary fee is an
argument whenever `m` has a successor, whatever the dust action and the surplus. The model has the
effect of the auxiliary fee on the result, and has no notion of when the wallet asks the fee rule
for it. Whether the wallet admits a surplus depends on the auxiliary fee only for a positive surplus
of at most `maxSurplusToFee` (`ChangeMode.ruleV1Admits_iff_of_auxiliaryFee`). -/
def balanceInModeUnder (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (inputs : BalanceInputs) : Except ModeError TransactionBalance :=
  balanceInMode ctx m inputs (lctx.modeFeeUnder? rule ctx m inputs.counts)
    ((ctx.withModeFee lctx rule).auxiliaryFee? m inputs.counts)

/-- `balanceInModeUnder lctx rule ctx m inputs` is `balanceInMode` with the checked mode fee under
`rule` as its fee argument, and the auxiliary fee under `rule`. -/
theorem balanceInModeUnder_eq (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (inputs : BalanceInputs) :
    balanceInModeUnder lctx rule ctx m inputs =
      balanceInMode ctx m inputs (lctx.modeFeeUnder? rule ctx m inputs.counts)
        ((ctx.withModeFee lctx rule).auxiliaryFee? m inputs.counts) :=
  rfl

/-- Success. Let `ctx` have the mode fee under `rule`. Then `balanceInModeUnder` returns a
result exactly when the candidate is admissible in `ctx`. -/
theorem balanceInModeUnder_isOk_iff {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} (hfee : ctx.HasModeFee lctx rule) (m : ChangeMode)
    (inputs : BalanceInputs) :
    (∃ b, balanceInModeUnder lctx rule ctx m inputs = .ok b) ↔
      Admissible ctx inputs.toCandidate m := by
  rw [balanceInModeUnder_eq,
    balanceInMode_isOk_iff (ctx.feeAgrees_of_hasModeFee hfee m inputs.counts)
      (by rw [RuleContext.withModeFee_eq_self hfee])]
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

/-! ## The probe of a candidate -/

/-- The surplus for the mode fee under `rule` is the surplus, when `ctx` has the mode fee under
`rule`. -/
theorem RuleContext.surplusWith_modeFeeUnder {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} (hfee : ctx.HasModeFee lctx rule) (c : Candidate) (m : ChangeMode) :
    ctx.surplusWith c (lctx.modeFeeUnder rule ctx m c.counts) = ctx.surplus c m := by
  rw [← RuleContext.surplusWith_modeFee, hfee.modeFee_eq]

namespace Candidate

/-- The inputs of `balanceInMode` for a candidate. The argument `c` is the candidate. When each
input total of `c` is at most `MAX_MONEY`, the result holds the spend counts of `c` and its input
totals as amounts of type `Zatoshis`. Otherwise the input totals of `c` cannot be represented as
amounts, and the result is `none`. -/
def inputs? (c : Candidate) : Option BalanceInputs :=
  if h : ∀ k, c.totals k ≤ MAX_MONEY then
    some
      { counts := c.counts
        totals := fun k => ⟨c.totals k, h k⟩ }
  else
    none

/-- Inputs that `c.inputs?` returns have the candidate `c`. -/
theorem toCandidate_of_inputs?_eq_some {c : Candidate} {inputs : BalanceInputs}
    (h : c.inputs? = some inputs) : inputs.toCandidate = c := by
  unfold inputs? at h
  by_cases hle : ∀ k, c.totals k ≤ MAX_MONEY
  · rw [dite_eq_left hle, Option.some.injEq] at h
    rw [← h]
    rfl
  · rw [dite_eq_right hle] at h
    nomatch h

/-- If each input total of `c` is at most `MAX_MONEY`, then `c.inputs?` returns inputs. -/
theorem exists_inputs?_eq_some_of_le {c : Candidate} (h : ∀ k, c.totals k ≤ MAX_MONEY) :
    ∃ inputs, c.inputs? = some inputs :=
  ⟨_, dite_eq_left h⟩

/-- `c.inputs?` returns `none` exactly when some input total of `c` exceeds `MAX_MONEY`. -/
theorem inputs?_eq_none_iff (c : Candidate) :
    c.inputs? = none ↔ ∃ k, MAX_MONEY < c.totals k := by
  unfold inputs?
  by_cases hle : ∀ k, c.totals k ≤ MAX_MONEY
  · rw [dite_eq_left hle]
    constructor
    · intro h
      nomatch h
    · intro ⟨k, hx⟩
      have := hle k
      omega
  · rw [dite_eq_right hle]
    refine ⟨fun _ => ?_, fun _ => rfl⟩
    apply Decidable.byContradiction
    intro hnone
    exact hle fun x => Nat.le_of_not_lt fun hx => hnone ⟨x, hx⟩

/-- The evaluation of a candidate. The argument `c` is the candidate, `lctx` is the layout
context, `rule` is the fee rule, `ctx` is the context of the rules, and `m` is the change mode.
The result is `c.inputs?.map (balanceInModeUnder lctx rule ctx m)`, with three kinds of value:

* `none`: an input total of `c` is above `MAX_MONEY`, so the inputs of `balanceInModeUnder`
  cannot be formed;
* `some (.error err)`: `balanceInModeUnder` returns the error `err` for the inputs of `c`, the
  error of an unavailable fee included;
* `some (.ok res)`: `balanceInModeUnder` returns the balance `res`. -/
def evaluate (c : Candidate) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) : Option (Except ModeError TransactionBalance) :=
  c.inputs?.map (balanceInModeUnder lctx rule ctx m)

/-- The evaluation of a candidate returns `none` exactly when `c.inputs?` returns `none`. -/
theorem evaluate_eq_none_iff (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) : c.evaluate lctx rule ctx m = none ↔ c.inputs? = none :=
  Option.map_eq_none_iff

/-- The evaluation of a candidate returns `some r` exactly when `c.inputs?` returns inputs for
which `balanceInModeUnder` returns `r`. -/
theorem evaluate_eq_some_iff (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (r : Except ModeError TransactionBalance) :
    c.evaluate lctx rule ctx m = some r ↔
      ∃ inputs, c.inputs? = some inputs ∧ balanceInModeUnder lctx rule ctx m inputs = r :=
  Option.map_eq_some_iff

/-- The test of the change threshold for a candidate. The arguments are those of
`Candidate.evaluate`. The result is `true` exactly when the surplus of `c` for the mode fee under
`rule` is at least the change threshold of `m`. -/
def meetsThreshold (c : Candidate) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) : Bool :=
  decide (m.MeetsThreshold ctx.settings
    (ctx.surplusWith c (lctx.modeFeeUnder rule ctx m c.counts)))

/-- The test of rule V0 for a candidate. The arguments are those of `Candidate.evaluate`. The result
is `true` exactly when the payouts of `ctx` and the mode fee of `m` under `rule` are together at
most the sum of the input totals of `c`. The function tests no other rule and no limit. -/
def covers (c : Candidate) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) : Bool :=
  decide (ctx.payouts.total + lctx.modeFeeUnder rule ctx m c.counts ≤ sumClasses c.totals)

/-- The test of rule V0 returns `true` exactly when rule V0 holds. Let `ctx` have the mode fee under
`rule`. Then `c.covers lctx rule ctx m` is `true` exactly when rule V0 holds for `c` in `m`. -/
theorem covers_eq_true_iff {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    (hfee : ctx.HasModeFee lctx rule) (c : Candidate) (m : ChangeMode) :
    c.covers lctx rule ctx m = true ↔ RuleV0 ctx c m := by
  rw [covers, decide_eq_true_iff, ← hfee.modeFee_eq]
  exact Iff.rfl

/-- The probe of a binary search for a candidate, for a change mode with a change output: the
predicate of the search for a sufficient member. For a change mode without a change output, the
wallet tests rule V0 instead (`Candidate.covers`), and the probe is `false`. The arguments are those
of `Candidate.evaluate`. The result is `true` when the evaluation of `c` returns a balance
(`some (.ok res)`) and `c` passes the test of the change threshold (`Candidate.meetsThreshold`). The
result is `false` when the input totals of `c` cannot be represented as amounts, and when
`balanceInModeUnder` returns an error, the error of an unavailable fee included. -/
def probe (c : Candidate) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) : Bool :=
  match c.evaluate lctx rule ctx m with
  | some (.ok _) => c.meetsThreshold lctx rule ctx m
  | _ => false

/-- The probe returns `true` exactly when the candidate is sufficient. Let `ctx` have the mode fee
under `rule`. Then `c.probe lctx rule ctx m` is `true` exactly when `c` is sufficient in `m`. -/
theorem probe_eq_true_iff {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    (hfee : ctx.HasModeFee lctx rule) (c : Candidate) (m : ChangeMode) :
    c.probe lctx rule ctx m = true ↔ Sufficient ctx c m := by
  have hs := RuleContext.surplusWith_modeFeeUnder hfee c m
  constructor
  · intro h
    cases hin : c.inputs? with
    | none => simp only [probe, evaluate, hin, Option.map_none, Bool.false_eq_true] at h
    | some inputs =>
      have hcand := toCandidate_of_inputs?_eq_some hin
      cases hb : balanceInModeUnder lctx rule ctx m inputs with
      | error err =>
        simp only [probe, evaluate, hin, Option.map_some, hb, Bool.false_eq_true] at h
      | ok res =>
        simp only [probe, evaluate, hin, Option.map_some, hb, meetsThreshold,
          decide_eq_true_eq] at h
        have hadm := (balanceInModeUnder_isOk_iff hfee m inputs).mp ⟨res, hb⟩
        rw [hcand] at hadm
        rw [hs] at h
        exact ⟨hadm, h⟩
  · intro hsuff
    obtain ⟨inputs, hin⟩ :=
      exists_inputs?_eq_some_of_le (le_maxMoney_of_sumClasses_le hsuff.admissible.inRange)
    have hcand := toCandidate_of_inputs?_eq_some hin
    have hadm : Admissible ctx inputs.toCandidate m := by
      rw [hcand]
      exact hsuff.admissible
    obtain ⟨res, hb⟩ := (balanceInModeUnder_isOk_iff hfee m inputs).mpr hadm
    simp only [probe, evaluate, hin, Option.map_some, hb, meetsThreshold, decide_eq_true_eq]
    rw [hs]
    exact hsuff.meetsThreshold

end Candidate

end InputSelection
