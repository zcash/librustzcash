import InputSelection.Admissible

/-!
# The balance of a candidate in a change mode, with checked amounts

This module defines the function `balanceInMode`. The wallet uses the function to apply rules V3,
V0, V2 and V1 to a candidate in a change mode. The arguments of the function are the spend counts,
the input totals as amounts of type `Zatoshis`, and two results of the fee rule of the wallet: the
fee, and the auxiliary fee (`RuleContext.auxiliaryFee?`). The result of the function is the values
of the change outputs and the fee that the transaction pays, or an error (`ModeError`).

The wallet applies the tests in this order, and reports the first failure:

1. rule V3;
2. the fee: the wallet stops when it cannot compute the fee under its fee rule;
3. the sum of the input totals is at most `MAX_MONEY`;
4. rule V0;
5. rule V2 at the surplus, for each value pool in the pool order;
6. rule V1 at the surplus.

The result of `balanceInMode` does not depend on the mode fee `ctx.modeFee` of the context. The two
results of the fee rule are arguments of the function instead. The theorems that compare the
function with `Admissible` have two hypotheses: a fee that the fee argument holds equals the mode
fee of the context (`RuleContext.FeeAgrees`), and the argument of the auxiliary fee is the auxiliary
fee of the context.

The result of `balanceInMode` does not include the dummy outputs of the layout of the
transaction.

The module also defines the comparison of the fee that a transaction pays with an amount
(`TransactionBalance.PaysAtMost`).
-/

namespace InputSelection

/-! ## Equality of results -/

/-- Decidable equality of values of `Except ε α`, for types `ε` and `α` with decidable
equality. Core Lean has no decidable equality for `Except`. The scoped instance below is
such an equality. The instance is scoped to the namespace `InputSelection`. It is defined by
cases, so `decide` can evaluate an equation between two results of `balanceInMode`. -/
scoped instance instDecidableEqExcept {ε α : Type} [DecidableEq ε] [DecidableEq α] :
    DecidableEq (Except ε α)
  | .error a, .error b =>
    if h : a = b then isTrue (h ▸ rfl) else isFalse (fun he => h (Except.error.inj he))
  | .ok a, .ok b =>
    if h : a = b then isTrue (h ▸ rfl) else isFalse (fun he => h (Except.ok.inj he))
  | .error _, .ok _ => isFalse (by intro e; cases e)
  | .ok _, .error _ => isFalse (by intro e; cases e)

/-! ## Inputs, errors and results -/

/-- The inputs of `balanceInMode` for a candidate: the spend counts, and the input total of
each input class as an amount of type `Zatoshis`. Each input total is at most `MAX_MONEY`.
The sum of the input totals can exceed `MAX_MONEY`. -/
structure BalanceInputs where
  /-- For each input class, the number of inputs of the candidate in that input class. -/
  counts : SpendCounts
  /-- For each input class, the total value of the inputs of the candidate in that input
  class. -/
  totals : InputClass → Zatoshis

/-- The candidate of the inputs `inputs`. The spend counts are `inputs.counts`. The input
total of each input class `k` is `(inputs.totals k).val`. -/
def BalanceInputs.toCandidate (inputs : BalanceInputs) : Candidate :=
  { counts := inputs.counts, totals := fun k => (inputs.totals k).val }

/-- The spend counts of `inputs.toCandidate` are `inputs.counts`. -/
@[simp]
theorem BalanceInputs.toCandidate_counts (inputs : BalanceInputs) :
    inputs.toCandidate.counts = inputs.counts :=
  rfl

/-- The input total of the input class `k` of `inputs.toCandidate` is
`(inputs.totals k).val`. -/
@[simp]
theorem BalanceInputs.toCandidate_totals (inputs : BalanceInputs) (k : InputClass) :
    inputs.toCandidate.totals k = (inputs.totals k).val :=
  rfl

/-- The errors of `balanceInMode`. Each constructor stands for the failure of one test.
The constructors are listed in the order in which the wallet applies the tests. -/
inductive ModeError where
  /-- Rule V3 fails: the change strategy of the wallet does not list, for the source value pools of
  the candidate, the change mode without a split (`ChangeMode.withoutSplit`). -/
  | changeModeNotPermitted
  /-- The wallet could not compute the fee under its fee rule. The model does not hold the
  reason. -/
  | feeUnavailable
  /-- The sum of the input totals exceeds `MAX_MONEY`. -/
  | inputTotalOutOfRange
  /-- Rule V0 fails: the payouts with the ZIP 233 amount, plus the fee, are worth more
  than the sum of the input totals. The amount `required` is the payouts with the ZIP 233
  amount plus the fee, when that sum is at most `MAX_MONEY`, and `none` otherwise. -/
  | valueTooLow (required : Option Zatoshis)
  /-- Rule V2 fails. The value pool `valuePool` is the first value pool in the pool order
  for which the rule of its closure state fails under rule V2. The amount `required` is
  the value of the payments in `valuePool` plus 1, when three conditions hold:
  `valuePool` is in the first stage of closure, the change does not go to `valuePool`,
  and that value is at most `MAX_MONEY`. Otherwise `required` is `none`. -/
  | closedPoolDeposit (valuePool : Pool) (required : Option Zatoshis)
  /-- Rule V1 fails: the wallet does not admit the surplus `surplus`, for a change mode with or
  without a change output. -/
  | changeBelowThreshold (surplus : Zatoshis)
  deriving DecidableEq, Repr

/-- The result of `balanceInMode` for an admissible candidate: the values of the change
outputs and the fee that the transaction pays, as amounts of type `Zatoshis`. -/
structure TransactionBalance where
  /-- The value of each change output, in the order of the outputs. -/
  changeValues : List Zatoshis
  /-- The fee that the transaction pays. -/
  feePaid : Zatoshis
  deriving DecidableEq, Repr

/-- The transaction of a balance pays at most an amount. The argument `b` is the balance, and `n` is
the amount in zatoshis, a natural number. The proposition is `b.feePaid.val ≤ n`. -/
def TransactionBalance.PaysAtMost (b : TransactionBalance) (n : Nat) : Prop :=
  b.feePaid.val ≤ n

/-- `TransactionBalance.PaysAtMost` is decidable. -/
instance (b : TransactionBalance) (n : Nat) : Decidable (b.PaysAtMost n) :=
  inferInstanceAs (Decidable (b.feePaid.val ≤ n))

/-- Conversion of a result of rule V1 to amounts. The argument `res` is the result of rule
V1. The argument `hfee` is a proof that `res.feePaid` is at most `MAX_MONEY`, and
`hvalues` is a proof that each value of `res.changeValues` is at most `MAX_MONEY`. The
result holds the values `res.changeValues`, in the same order, and the fee
`res.feePaid`, as amounts of type `Zatoshis`. -/
def RuleV1Result.toBalance (res : RuleV1Result) (hfee : res.feePaid ≤ MAX_MONEY)
    (hvalues : ∀ v ∈ res.changeValues, v ≤ MAX_MONEY) : TransactionBalance :=
  { changeValues := res.changeValues.attach.map fun v => ⟨v.val, hvalues v.val v.property⟩
    feePaid := ⟨res.feePaid, hfee⟩ }

/-- The values of the change outputs of `res.toBalance hfee hvalues` are
`res.changeValues`. -/
@[simp]
theorem RuleV1Result.toBalance_changeValues (res : RuleV1Result)
    (hfee : res.feePaid ≤ MAX_MONEY) (hvalues : ∀ v ∈ res.changeValues, v ≤ MAX_MONEY) :
    (res.toBalance hfee hvalues).changeValues.map Zatoshis.val = res.changeValues := by
  simp [toBalance]

/-- The value of the fee of `res.toBalance hfee hvalues` is `res.feePaid`. -/
@[simp]
theorem RuleV1Result.toBalance_feePaid (res : RuleV1Result)
    (hfee : res.feePaid ≤ MAX_MONEY) (hvalues : ∀ v ∈ res.changeValues, v ≤ MAX_MONEY) :
    (res.toBalance hfee hvalues).feePaid.val = res.feePaid :=
  rfl

/-- The result of rule V1 for a change mode, as amounts of type `Zatoshis`. The argument
`hmax` is a proof that `fee + surplus` is at most `MAX_MONEY`, and `hres` is a proof that
`m.applyRuleV1 settings aux? fee surplus` is `some res`. The result is
`res.toBalance`: the change values and the fee of `res` as amounts. Each of these values
is at most `MAX_MONEY` by `ChangeMode.applyRuleV1_feePaid_le_maxMoney` and
`ChangeMode.applyRuleV1_le_maxMoney_of_mem_changeValues`. -/
def ChangeMode.applyRuleV1_toBalance {settings : ChangeSettings} {m : ChangeMode}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hmax : fee + surplus ≤ MAX_MONEY)
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) : TransactionBalance :=
  res.toBalance (ChangeMode.applyRuleV1_feePaid_le_maxMoney hmax hres)
    (ChangeMode.applyRuleV1_le_maxMoney_of_mem_changeValues hmax hres)

/-! ## The values that the errors carry, and the fee argument -/

namespace RuleContext

/-- The amount that the error `closedPoolDeposit` carries for the value pool `x`. The
argument `ctx` is the context, `m` is the change mode, and `x` is the value pool. The
result is `Zatoshis.ofNat? (ctx.payouts.paymentValue x + 1)` when `x` is in the first stage
of closure and the change of `m` does not go to `x`. Otherwise the result is `none`. -/
def depositRequired? (ctx : RuleContext) (m : ChangeMode) (x : Pool) : Option Zatoshis :=
  if ctx.closures x = .firstStage ∧ changePool m.destination ≠ some x then
    Zatoshis.ofNat? (ctx.payouts.paymentValue x + 1)
  else
    none

/-- `ctx.depositRequired? m x` is `some z` exactly when `x` is in the first stage of
closure, the change of `m` does not go to `x`, and the value of `z` is
`ctx.payouts.paymentValue x + 1`. -/
theorem depositRequired?_eq_some_iff {ctx : RuleContext} {m : ChangeMode} {x : Pool}
    {z : Zatoshis} :
    ctx.depositRequired? m x = some z ↔
      (ctx.closures x = .firstStage ∧ changePool m.destination ≠ some x ∧
        z.val = ctx.payouts.paymentValue x + 1) := by
  unfold depositRequired?
  by_cases hcond : ctx.closures x = .firstStage ∧ changePool m.destination ≠ some x
  · rw [ite_eq_left hcond, Zatoshis.ofNat?_eq_some_iff]
    exact ⟨fun h => ⟨hcond.1, hcond.2, h⟩, fun ⟨_, _, h⟩ => h⟩
  · rw [ite_eq_right hcond]
    exact ⟨fun h => (nomatch h), fun ⟨h1, h2, _⟩ => absurd ⟨h1, h2⟩ hcond⟩

/-- `ctx.depositRequired? m x` is `none` exactly when `x` is not in the first stage of
closure, the change of `m` goes to `x`, or
`MAX_MONEY < ctx.payouts.paymentValue x + 1`. -/
theorem depositRequired?_eq_none_iff (ctx : RuleContext) (m : ChangeMode) (x : Pool) :
    ctx.depositRequired? m x = none ↔
      (ctx.closures x ≠ .firstStage ∨ changePool m.destination = some x ∨
        MAX_MONEY < ctx.payouts.paymentValue x + 1) := by
  unfold depositRequired?
  by_cases hfirst : ctx.closures x = .firstStage
  · by_cases hdest : changePool m.destination = some x
    · have hcond : ¬ (ctx.closures x = .firstStage ∧ changePool m.destination ≠ some x) :=
        fun h => h.2 hdest
      rw [ite_eq_right hcond]
      exact ⟨fun _ => Or.inr (Or.inl hdest), fun _ => rfl⟩
    · rw [ite_eq_left ⟨hfirst, hdest⟩, Zatoshis.ofNat?_eq_none_iff]
      constructor
      · exact fun h => Or.inr (Or.inr h)
      · intro h
        rcases h with hne | hd | hlt
        · exact absurd hfirst hne
        · exact absurd hd hdest
        · exact hlt
  · have hcond : ¬ (ctx.closures x = .firstStage ∧ changePool m.destination ≠ some x) :=
      fun h => hfirst h.1
    rw [ite_eq_right hcond]
    exact ⟨fun _ => Or.inl hfirst, fun _ => rfl⟩

/-- The fee argument of `balanceInMode` agrees with the mode fee of the context. The
argument `ctx` is the context, `m` is the change mode, `counts` is the spend counts, and
`fee?` is the result of the fee rule of the wallet. The proposition is that every fee
`fee` with `fee? = some fee` has the value `ctx.modeFee m counts`. When `fee?` is `none`,
the proposition holds. -/
def FeeAgrees (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts)
    (fee? : Option Zatoshis) : Prop :=
  ∀ fee, fee? = some fee → fee.val = ctx.modeFee m counts

/-- The context `ctx.withDustAction action` has the mode fee of `ctx`. So the fee argument
agrees with the mode fee of `ctx.withDustAction action` exactly when the fee argument
agrees with the mode fee of `ctx`. -/
theorem feeAgrees_withDustAction_iff (ctx : RuleContext) (action : DustAction)
    (m : ChangeMode) (counts : SpendCounts) (fee? : Option Zatoshis) :
    (ctx.withDustAction action).FeeAgrees m counts fee? ↔ ctx.FeeAgrees m counts fee? :=
  Iff.rfl

end RuleContext

/-! ## The function -/

/-- The balance of a candidate in a change mode, with checked amounts.

The argument `ctx` is the context, and `m` is the change mode. The argument `inputs` holds the spend
counts and the input totals of the candidate. The argument `fee?` is the result of the fee rule of
the wallet for `m` and `inputs.counts`: `some fee` for the fee `fee`, and `none` when the wallet
could not compute the fee. The argument `aux?` is the auxiliary fee: the result of the fee rule for
the successor of `m` and `inputs.counts`, and `none` without a successor or when the wallet could
not compute that fee. An auxiliary fee that is `none` never gives the error `.feeUnavailable`. Write
`c` for `inputs.toCandidate`, and `r` for `ctx.surplusWith c fee.val`.

The result is the value of the first of these cases whose condition holds:

* `.error .changeModeNotPermitted` if `RuleV3 ctx c m` does not hold;
* `.error .feeUnavailable` if `fee?` is `none`;
* `.error .inputTotalOutOfRange` if `MAX_MONEY < sumClasses c.totals`;
* `.error (.valueTooLow (Zatoshis.ofNat? (ctx.payouts.total + fee.val)))` if
  `sumClasses c.totals < ctx.payouts.total + fee.val`;
* `.error (.closedPoolDeposit x (ctx.depositRequired? m x))` if
  `ctx.firstRuleV2Failure? c m r` is `some x`;
* `.error (.changeBelowThreshold s)` if `m.applyRuleV1 ctx.settings aux? fee.val r` is `none`,
  with `s` the amount of the value `r`;
* `.ok (ChangeMode.applyRuleV1_toBalance hmax hres)` if
  `m.applyRuleV1 ctx.settings aux? fee.val r` is `some res`: the change values and the fee of
  `res` as amounts of type `Zatoshis`.

In the last case, `fee.val + r` is at most `MAX_MONEY`, because the range test and the
test of rule V0 passed. The proof `hmax` of this bound is
`RuleContext.fee_add_surplusWith_le_maxMoney`, and `hres` is the proof that
`m.applyRuleV1 ctx.settings aux? fee.val r` is `some res`. -/
def balanceInMode (ctx : RuleContext) (m : ChangeMode) (inputs : BalanceInputs)
    (fee? aux? : Option Zatoshis) : Except ModeError TransactionBalance :=
  if ¬ RuleV3 ctx inputs.toCandidate m then
    .error .changeModeNotPermitted
  else
  match fee? with
  | none => .error .feeUnavailable
  | some fee =>
  if hrange : MAX_MONEY < sumClasses inputs.toCandidate.totals then
    .error .inputTotalOutOfRange
  else
  if hv0 : sumClasses inputs.toCandidate.totals < ctx.payouts.total + fee.val then
    .error (.valueTooLow (Zatoshis.ofNat? (ctx.payouts.total + fee.val)))
  else
  match ctx.firstRuleV2Failure? inputs.toCandidate m
      (ctx.surplusWith inputs.toCandidate fee.val) with
  | some x => .error (.closedPoolDeposit x (ctx.depositRequired? m x))
  | none =>
  match hres : m.applyRuleV1 ctx.settings aux? fee.val
      (ctx.surplusWith inputs.toCandidate fee.val) with
  | none =>
    .error (.changeBelowThreshold
      ⟨ctx.surplusWith inputs.toCandidate fee.val,
        Nat.le_trans (ctx.surplusWith_le_sumClasses _ _) (Nat.le_of_not_lt hrange)⟩)
  | some _ =>
    .ok (ChangeMode.applyRuleV1_toBalance
      (RuleContext.fee_add_surplusWith_le_maxMoney (Nat.le_of_not_lt hrange)
        (Nat.le_of_not_lt hv0)) hres)

/-! ## The value of the function in each case -/

/-- If rule V3 fails, then `balanceInMode` returns `.error .changeModeNotPermitted`. -/
theorem balanceInMode_of_not_ruleV3 {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} (fee? aux? : Option Zatoshis)
    (hv3 : ¬ RuleV3 ctx inputs.toCandidate m) :
    balanceInMode ctx m inputs fee? aux? = .error .changeModeNotPermitted := by
  unfold balanceInMode
  rw [ite_eq_left hv3]

/-- If rule V3 holds and the fee argument is `none`, then `balanceInMode` returns
`.error .feeUnavailable`. -/
theorem balanceInMode_of_fee_none {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} (aux? : Option Zatoshis) (hv3 : RuleV3 ctx inputs.toCandidate m) :
    balanceInMode ctx m inputs none aux? = .error .feeUnavailable := by
  unfold balanceInMode
  rw [ite_eq_right (not_not_intro hv3)]

/-- If rule V3 holds and the sum of the input totals exceeds `MAX_MONEY`, then
`balanceInMode` returns `.error .inputTotalOutOfRange` for every fee `fee`. -/
theorem balanceInMode_of_lt_sumClasses {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} (fee : Zatoshis) (aux? : Option Zatoshis)
    (hv3 : RuleV3 ctx inputs.toCandidate m)
    (hmax : MAX_MONEY < sumClasses inputs.toCandidate.totals) :
    balanceInMode ctx m inputs (some fee) aux? = .error .inputTotalOutOfRange := by
  unfold balanceInMode
  rw [ite_eq_right (not_not_intro hv3)]
  dsimp only
  rw [dite_eq_left hmax]

/-- If rule V3 holds, the sum of the input totals is at most `MAX_MONEY`, and the sum is
less than `ctx.payouts.total + fee.val`, then `balanceInMode` returns
`.error (.valueTooLow (Zatoshis.ofNat? (ctx.payouts.total + fee.val)))`. -/
theorem balanceInMode_of_sumClasses_lt {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee : Zatoshis} (aux? : Option Zatoshis)
    (hv3 : RuleV3 ctx inputs.toCandidate m)
    (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
    (hv0 : sumClasses inputs.toCandidate.totals < ctx.payouts.total + fee.val) :
    balanceInMode ctx m inputs (some fee) aux? =
      .error (.valueTooLow (Zatoshis.ofNat? (ctx.payouts.total + fee.val))) := by
  unfold balanceInMode
  rw [ite_eq_right (not_not_intro hv3)]
  dsimp only
  rw [dite_eq_right (Nat.not_lt_of_le hmax), dite_eq_left hv0]

/-- Let rule V3 hold, let the sum of the input totals be at most `MAX_MONEY`, and let
`ctx.payouts.total + fee.val` be at most that sum. If rule V2 for the surplus
`ctx.surplusWith inputs.toCandidate fee.val` fails first at the value pool `x`, then
`balanceInMode` returns `.error (.closedPoolDeposit x (ctx.depositRequired? m x))`. -/
theorem balanceInMode_of_firstRuleV2Failure? {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee : Zatoshis} {x : Pool} (aux? : Option Zatoshis)
    (hv3 : RuleV3 ctx inputs.toCandidate m)
    (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
    (hv0 : ctx.payouts.total + fee.val ≤ sumClasses inputs.toCandidate.totals)
    (hfirst : ctx.firstRuleV2Failure? inputs.toCandidate m
      (ctx.surplusWith inputs.toCandidate fee.val) = some x) :
    balanceInMode ctx m inputs (some fee) aux? =
      .error (.closedPoolDeposit x (ctx.depositRequired? m x)) := by
  unfold balanceInMode
  rw [ite_eq_right (not_not_intro hv3)]
  dsimp only
  rw [dite_eq_right (Nat.not_lt_of_le hmax), dite_eq_right (Nat.not_lt_of_le hv0), hfirst]

/-- Let rule V3 hold, let the sum of the input totals be at most `MAX_MONEY`, let
`ctx.payouts.total + fee.val` be at most that sum, and let rule V2 hold for the surplus
`r = ctx.surplusWith inputs.toCandidate fee.val`. If `m.applyRuleV1 ctx.settings aux? fee.val r`
is `none`, then `balanceInMode` returns `.error (.changeBelowThreshold s)` for the amount
`s` with the value `r`. -/
theorem balanceInMode_of_applyRuleV1_eq_none {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee s : Zatoshis} {aux? : Option Zatoshis}
    (hv3 : RuleV3 ctx inputs.toCandidate m)
    (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
    (hv0 : ctx.payouts.total + fee.val ≤ sumClasses inputs.toCandidate.totals)
    (hv2 : ctx.firstRuleV2Failure? inputs.toCandidate m
      (ctx.surplusWith inputs.toCandidate fee.val) = none)
    (hv1 : m.applyRuleV1 ctx.settings aux? fee.val (ctx.surplusWith inputs.toCandidate fee.val) =
      none)
    (hs : s.val = ctx.surplusWith inputs.toCandidate fee.val) :
    balanceInMode ctx m inputs (some fee) aux? = .error (.changeBelowThreshold s) := by
  unfold balanceInMode
  rw [ite_eq_right (not_not_intro hv3)]
  dsimp only
  rw [dite_eq_right (Nat.not_lt_of_le hmax), dite_eq_right (Nat.not_lt_of_le hv0), hv2]
  dsimp only
  split
  next =>
    exact congrArg (fun z => Except.error (ModeError.changeBelowThreshold z))
      (Zatoshis.ext hs.symm)
  next res hres =>
    rw [hv1] at hres
    cases hres

/-- Let rule V3 hold, let the sum of the input totals be at most `MAX_MONEY`, let
`ctx.payouts.total + fee.val` be at most that sum, and let rule V2 hold for the surplus
`r = ctx.surplusWith inputs.toCandidate fee.val`. If `m.applyRuleV1 ctx.settings aux? fee.val r`
is `some res`, then `balanceInMode` returns `.ok b` for a value `b` whose change values
are `res.changeValues` and whose fee is `res.feePaid`. -/
theorem balanceInMode_of_applyRuleV1_eq_some {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee : Zatoshis} {aux? : Option Zatoshis} {res : RuleV1Result}
    (hv3 : RuleV3 ctx inputs.toCandidate m)
    (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
    (hv0 : ctx.payouts.total + fee.val ≤ sumClasses inputs.toCandidate.totals)
    (hv2 : ctx.firstRuleV2Failure? inputs.toCandidate m
      (ctx.surplusWith inputs.toCandidate fee.val) = none)
    (hv1 : m.applyRuleV1 ctx.settings aux? fee.val (ctx.surplusWith inputs.toCandidate fee.val) =
      some res) :
    ∃ b, balanceInMode ctx m inputs (some fee) aux? = .ok b ∧
      b.changeValues.map Zatoshis.val = res.changeValues ∧ b.feePaid.val = res.feePaid := by
  unfold balanceInMode
  rw [ite_eq_right (not_not_intro hv3)]
  dsimp only
  rw [dite_eq_right (Nat.not_lt_of_le hmax), dite_eq_right (Nat.not_lt_of_le hv0), hv2]
  dsimp only
  split
  next hres =>
    rw [hv1] at hres
    cases hres
  next res' hres =>
    rw [hv1] at hres
    cases hres
    exact ⟨_, rfl, RuleV1Result.toBalance_changeValues _ _ _,
      RuleV1Result.toBalance_feePaid _ _ _⟩

end InputSelection
