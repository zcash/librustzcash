import InputSelection.Balance

/-!
# Theorems about the results of `balanceInMode`

This module holds the theorems that compare `balanceInMode` with `Admissible`, and the
theorems about a result of the function: its values are those of rule V1; the sum of the
input totals equals the payouts with the ZIP 233 amount, plus the fee paid, plus the sum
of the change values; rule V2 holds for the change; and the number of change values is
the number of change outputs.

The theorems that read the mode fee of the context have the hypothesis
`RuleContext.FeeAgrees`: a fee that the fee argument holds equals the mode fee of the
context.
-/

namespace InputSelection

/-! ## The outcomes of the function -/

namespace BalanceInMode

/-- The outcomes of `balanceInMode`, each with the conditions under which it occurs. The
proofs of the theorems about `balanceInMode` use this relation. The relation is not part
of the interface of the model.

The arguments `ctx`, `m`, `inputs` and `aux?` are the context, the change mode, the inputs of
the candidate and the auxiliary fee. The first index is the fee argument, and the second index is
the result. Write `c` for `inputs.toCandidate` and `r` for `ctx.surplusWith c fee.val`. Each
constructor holds the conditions of one case of `balanceInMode`, in terms of the fee argument. -/
inductive Outcome (ctx : RuleContext) (m : ChangeMode) (inputs : BalanceInputs)
    (aux? : Option Zatoshis) :
    Option Zatoshis → Except ModeError TransactionBalance → Prop where
  /-- Rule V3 fails. -/
  | changeModeNotPermitted {fee? : Option Zatoshis}
      (hv3 : ¬ RuleV3 ctx inputs.toCandidate m) :
      Outcome ctx m inputs aux? fee? (.error .changeModeNotPermitted)
  /-- Rule V3 holds, and the fee argument is `none`. -/
  | feeUnavailable (hv3 : RuleV3 ctx inputs.toCandidate m) :
      Outcome ctx m inputs aux? none (.error .feeUnavailable)
  /-- Rule V3 holds, and the sum of the input totals exceeds `MAX_MONEY`. -/
  | inputTotalOutOfRange {fee : Zatoshis} (hv3 : RuleV3 ctx inputs.toCandidate m)
      (hmax : MAX_MONEY < sumClasses inputs.toCandidate.totals) :
      Outcome ctx m inputs aux? (some fee) (.error .inputTotalOutOfRange)
  /-- Rule V3 holds, the sum of the input totals is at most `MAX_MONEY`, and the sum is
  less than `ctx.payouts.total + fee.val`. -/
  | valueTooLow {fee : Zatoshis} (hv3 : RuleV3 ctx inputs.toCandidate m)
      (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
      (hv0 : sumClasses inputs.toCandidate.totals < ctx.payouts.total + fee.val) :
      Outcome ctx m inputs aux? (some fee)
        (.error (.valueTooLow (Zatoshis.ofNat? (ctx.payouts.total + fee.val))))
  /-- Rule V3 holds, the sum of the input totals is at most `MAX_MONEY`, the sum is at
  least `ctx.payouts.total + fee.val`, and rule V2 for the surplus `r` fails first at the
  value pool `x`. -/
  | closedPoolDeposit {fee : Zatoshis} {x : Pool} (hv3 : RuleV3 ctx inputs.toCandidate m)
      (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
      (hv0 : ctx.payouts.total + fee.val ≤ sumClasses inputs.toCandidate.totals)
      (hfirst : ctx.firstRuleV2Failure? inputs.toCandidate m
        (ctx.surplusWith inputs.toCandidate fee.val) = some x) :
      Outcome ctx m inputs aux? (some fee)
        (.error (.closedPoolDeposit x (ctx.depositRequired? m x)))
  /-- Rule V3 holds, the sum of the input totals is at most `MAX_MONEY`, the sum is at
  least `ctx.payouts.total + fee.val`, rule V2 holds for the surplus `r`, and rule V1 does
  not admit `r`. The amount `s` has the value `r`. -/
  | changeBelowThreshold {fee s : Zatoshis} (hv3 : RuleV3 ctx inputs.toCandidate m)
      (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
      (hv0 : ctx.payouts.total + fee.val ≤ sumClasses inputs.toCandidate.totals)
      (hv2 : ctx.firstRuleV2Failure? inputs.toCandidate m
        (ctx.surplusWith inputs.toCandidate fee.val) = none)
      (hv1 : m.applyRuleV1 ctx.settings aux? fee.val
        (ctx.surplusWith inputs.toCandidate fee.val) = none)
      (hs : s.val = ctx.surplusWith inputs.toCandidate fee.val) :
      Outcome ctx m inputs aux? (some fee) (.error (.changeBelowThreshold s))
  /-- Rule V3 holds, the sum of the input totals is at most `MAX_MONEY`, the sum is at
  least `ctx.payouts.total + fee.val`, rule V2 holds for the surplus `r`, and rule V1
  returns `res` for `r`. The value `b` holds the change values and the fee of `res` as
  amounts of type `Zatoshis`. -/
  | ok {fee : Zatoshis} {res : RuleV1Result} {b : TransactionBalance}
      (hv3 : RuleV3 ctx inputs.toCandidate m)
      (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
      (hv0 : ctx.payouts.total + fee.val ≤ sumClasses inputs.toCandidate.totals)
      (hv2 : ctx.firstRuleV2Failure? inputs.toCandidate m
        (ctx.surplusWith inputs.toCandidate fee.val) = none)
      (hv1 : m.applyRuleV1 ctx.settings aux? fee.val
        (ctx.surplusWith inputs.toCandidate fee.val) = some res)
      (hvalues : b.changeValues.map Zatoshis.val = res.changeValues)
      (hfeePaid : b.feePaid.val = res.feePaid) :
      Outcome ctx m inputs aux? (some fee) (.ok b)

/-- Every result of `balanceInMode` is one of the outcomes of `BalanceInMode.Outcome`, with
its conditions. -/
theorem outcome (ctx : RuleContext) (m : ChangeMode) (inputs : BalanceInputs)
    (fee? aux? : Option Zatoshis) :
    Outcome ctx m inputs aux? fee? (balanceInMode ctx m inputs fee? aux?) := by
  by_cases hv3 : RuleV3 ctx inputs.toCandidate m
  · cases fee? with
    | none =>
      rw [balanceInMode_of_fee_none aux? hv3]
      exact .feeUnavailable hv3
    | some fee =>
      by_cases hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY
      · by_cases hv0 : ctx.payouts.total + fee.val ≤ sumClasses inputs.toCandidate.totals
        · cases hfirst : ctx.firstRuleV2Failure? inputs.toCandidate m
              (ctx.surplusWith inputs.toCandidate fee.val) with
          | some x =>
            rw [balanceInMode_of_firstRuleV2Failure? aux? hv3 hmax hv0 hfirst]
            exact .closedPoolDeposit hv3 hmax hv0 hfirst
          | none =>
            cases hv1 : m.applyRuleV1 ctx.settings aux? fee.val
                (ctx.surplusWith inputs.toCandidate fee.val) with
            | none =>
              have hle : ctx.surplusWith inputs.toCandidate fee.val ≤ MAX_MONEY :=
                Nat.le_trans (ctx.surplusWith_le_sumClasses _ _) hmax
              rw [balanceInMode_of_applyRuleV1_eq_none (s := ⟨_, hle⟩) hv3 hmax hv0 hfirst hv1
                rfl]
              exact .changeBelowThreshold hv3 hmax hv0 hfirst hv1 rfl
            | some res =>
              obtain ⟨b, heq, hvalues, hfeePaid⟩ :=
                balanceInMode_of_applyRuleV1_eq_some hv3 hmax hv0 hfirst hv1
              rw [heq]
              exact .ok hv3 hmax hv0 hfirst hv1 hvalues hfeePaid
        · have hlt : sumClasses inputs.toCandidate.totals < ctx.payouts.total + fee.val := by
            omega
          rw [balanceInMode_of_sumClasses_lt aux? hv3 hmax hlt]
          exact .valueTooLow hv3 hmax hlt
      · have hlt : MAX_MONEY < sumClasses inputs.toCandidate.totals := by omega
        rw [balanceInMode_of_lt_sumClasses fee aux? hv3 hlt]
        exact .inputTotalOutOfRange hv3 hlt
  · rw [balanceInMode_of_not_ruleV3 fee? aux? hv3]
    exact .changeModeNotPermitted hv3

end BalanceInMode

/-! ## The fee argument and the mode fee -/

namespace RuleContext

variable {ctx : RuleContext} {m : ChangeMode} {inputs : BalanceInputs} {fee : Zatoshis}

/-- If the fee `fee` agrees with the mode fee, then the surplus of the candidate is the
surplus for `fee`. -/
theorem surplus_eq_surplusWith (hfee : ctx.FeeAgrees m inputs.counts (some fee)) :
    ctx.surplus inputs.toCandidate m = ctx.surplusWith inputs.toCandidate fee.val := by
  have hf : fee.val = ctx.modeFee m inputs.toCandidate.counts := hfee fee rfl
  rw [hf, surplusWith_modeFee]

/-- If the fee `fee` agrees with the mode fee, then rule V0 holds exactly when
`ctx.payouts.total + fee.val` is at most the sum of the input totals. -/
theorem ruleV0_iff_of_feeAgrees (hfee : ctx.FeeAgrees m inputs.counts (some fee)) :
    RuleV0 ctx inputs.toCandidate m ↔
      ctx.payouts.total + fee.val ≤ sumClasses inputs.toCandidate.totals := by
  have hf : fee.val = ctx.modeFee m inputs.toCandidate.counts := hfee fee rfl
  unfold RuleV0
  rw [hf]

/-- If the fee `fee` agrees with the mode fee, then rule V2 at the surplus holds exactly
when rule V2 has no first failure for the surplus for `fee`. -/
theorem ruleV2Holds_iff_of_feeAgrees (hfee : ctx.FeeAgrees m inputs.counts (some fee)) :
    ctx.RuleV2Holds inputs.toCandidate m ↔
      ctx.firstRuleV2Failure? inputs.toCandidate m
        (ctx.surplusWith inputs.toCandidate fee.val) = none := by
  rw [firstRuleV2Failure?_eq_none_iff, ← surplus_eq_surplusWith hfee]
  rfl

/-- If the fee `fee` agrees with the mode fee, and `aux?` is the auxiliary fee, then the result of
rule V1 at the mode fee and the surplus is that of `m.applyRuleV1` for `aux?`, `fee` and the surplus
for `fee`. -/
theorem ruleV1Result?_eq_of_agrees {aux? : Option Zatoshis}
    (hfee : ctx.FeeAgrees m inputs.counts (some fee))
    (haux : aux? = ctx.auxiliaryFee? m inputs.counts) :
    ctx.ruleV1Result? inputs.toCandidate m =
      m.applyRuleV1 ctx.settings aux? fee.val (ctx.surplusWith inputs.toCandidate fee.val) := by
  have hF : ctx.modeFee m inputs.toCandidate.counts = fee.val := (hfee fee rfl).symm
  rw [ruleV1Result?_eq, surplus_eq_surplusWith hfee, hF, haux]
  rfl

end RuleContext

/-! ## Success and the result -/

/-- Success. Let the fee argument agree with the mode fee, and let `aux?` be the auxiliary fee. Then
`balanceInMode` returns a result exactly when the fee argument holds a fee and the candidate is
admissible. -/
theorem balanceInMode_isOk_iff {ctx : RuleContext} {m : ChangeMode} {inputs : BalanceInputs}
    {fee? aux? : Option Zatoshis} (hfee : ctx.FeeAgrees m inputs.counts fee?)
    (haux : aux? = ctx.auxiliaryFee? m inputs.counts) :
    (∃ b, balanceInMode ctx m inputs fee? aux? = .ok b) ↔
      (fee?.isSome ∧ Admissible ctx inputs.toCandidate m) := by
  constructor
  · intro ⟨b, h⟩
    have ho := BalanceInMode.outcome ctx m inputs fee? aux?
    rw [h] at ho
    cases ho with
    | ok hv3 hmax hv0 hv2 hv1 _ _ =>
      refine ⟨rfl, hv3, hmax, (RuleContext.ruleV0_iff_of_feeAgrees hfee).mpr hv0,
        (RuleContext.ruleV2Holds_iff_of_feeAgrees hfee).mpr hv2, ?_⟩
      rw [← RuleContext.ruleV1Result?_isSome_iff,
        RuleContext.ruleV1Result?_eq_of_agrees hfee haux, hv1]
      rfl
  · intro ⟨hsome, hadm⟩
    cases fee? with
    | none => cases hsome
    | some fee =>
      have hv0 := (RuleContext.ruleV0_iff_of_feeAgrees hfee).mp hadm.v0
      have hv2 := (RuleContext.ruleV2Holds_iff_of_feeAgrees hfee).mp hadm.v2
      have hv1 := (ctx.ruleV1Result?_isSome_iff inputs.toCandidate m).mpr hadm.v1
      rw [RuleContext.ruleV1Result?_eq_of_agrees hfee haux] at hv1
      cases hres : m.applyRuleV1 ctx.settings aux? fee.val
          (ctx.surplusWith inputs.toCandidate fee.val) with
      | none =>
        rw [hres] at hv1
        cases hv1
      | some res =>
        obtain ⟨b, heq, _, _⟩ :=
          balanceInMode_of_applyRuleV1_eq_some hadm.v3 hadm.inRange hv0 hv2 hres
        exact ⟨b, heq⟩

/-- The result. Let the fee argument agree with the mode fee, and let `aux?` be the auxiliary fee.
If `balanceInMode` returns `.ok b`, then rule V1 at the mode fee and the surplus returns the values
of `b`: the same change values in the same order, and the same fee that the transaction pays. -/
theorem balanceInMode_ok_applyRuleV1 {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {b : TransactionBalance}
    (hfee : ctx.FeeAgrees m inputs.counts fee?)
    (haux : aux? = ctx.auxiliaryFee? m inputs.counts)
    (h : balanceInMode ctx m inputs fee? aux? = .ok b) :
    ctx.ruleV1Result? inputs.toCandidate m =
      some { changeValues := b.changeValues.map Zatoshis.val, feePaid := b.feePaid.val } := by
  have ho := BalanceInMode.outcome ctx m inputs fee? aux?
  rw [h] at ho
  cases ho with
  | @ok fee res _ _ _ _ _ hv1 hvalues hfeePaid =>
    rw [RuleContext.ruleV1Result?_eq_of_agrees hfee haux, hv1, hvalues, hfeePaid]

/-- Conservation. If `balanceInMode` returns `.ok b`, then the sum of the input totals
equals the payouts with the ZIP 233 amount (`ctx.payouts.total`), plus the fee that the
transaction pays, plus the sum of the values of the change outputs. -/
theorem balanceInMode_ok_conservation {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {b : TransactionBalance}
    (h : balanceInMode ctx m inputs fee? aux? = .ok b) :
    sumClasses inputs.toCandidate.totals =
      ctx.payouts.total + b.feePaid.val + (b.changeValues.map Zatoshis.val).sum := by
  have ho := BalanceInMode.outcome ctx m inputs fee? aux?
  rw [h] at ho
  cases ho with
  | ok _ _ hv0 _ hv1 hvalues hfeePaid =>
    have hsum := ChangeMode.applyRuleV1_sum_add_feePaid hv1
    rw [hvalues, hfeePaid]
    unfold RuleContext.surplusWith at hsum
    omega

/-- The closure rules for the result. If `balanceInMode` returns `.ok b`, then rule V2
holds for the transaction whose change outputs together are worth the sum of the values
of `b.changeValues`. For every value pool, the rule of its closure state then holds for
the spends and the outputs of that transaction in the value pool. -/
theorem balanceInMode_ok_ruleV2 {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {b : TransactionBalance}
    (h : balanceInMode ctx m inputs fee? aux? = .ok b) :
    RuleV2 ctx.closures inputs.toCandidate.counts inputs.toCandidate.totals ctx.payouts
      m.destination (b.changeValues.map Zatoshis.val).sum := by
  have ho := BalanceInMode.outcome ctx m inputs fee? aux?
  rw [h] at ho
  cases ho with
  | ok _ _ _ hv2 hv1 hvalues _ =>
    have hle := ChangeMode.applyRuleV1_sum_changeValues_le hv1
    rw [RuleContext.firstRuleV2Failure?_eq_none_iff] at hv2
    rw [hvalues]
    exact ruleV2_of_change_le hv2 hle

/-- The number of change values. If `balanceInMode` returns `.ok b`, then `b` has one change value
for each change output of `m`: the length of `b.changeValues` is `m.outputCount`. -/
theorem balanceInMode_ok_length {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {b : TransactionBalance}
    (h : balanceInMode ctx m inputs fee? aux? = .ok b) :
    b.changeValues.length = m.outputCount := by
  have ho := BalanceInMode.outcome ctx m inputs fee? aux?
  rw [h] at ho
  cases ho with
  | ok _ _ _ _ hv1 hvalues _ =>
    rw [← List.length_map (f := Zatoshis.val), hvalues]
    exact ChangeMode.applyRuleV1_length_changeValues hv1

/-- The change threshold. Let the fee argument agree with the mode fee, and let `aux?` be the
auxiliary fee. Let rule V3 hold, let the fee argument hold a fee, let the sum of the input totals be
at most `MAX_MONEY`, and let rules V0 and V2 hold. If the change threshold has the value `z` of type
`Zatoshis`, and the surplus is at least `z`, then `balanceInMode` returns a result. -/
theorem balanceInMode_isOk_of_changeThreshold?_le {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {z : Zatoshis}
    (hfee : ctx.FeeAgrees m inputs.counts fee?)
    (haux : aux? = ctx.auxiliaryFee? m inputs.counts) (hv3 : RuleV3 ctx inputs.toCandidate m)
    (hsome : fee?.isSome) (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx inputs.toCandidate m) (hv2 : ctx.RuleV2Holds inputs.toCandidate m)
    (hz : m.changeThreshold? ctx.settings.dustPolicy = some z)
    (hle : z.val ≤ ctx.surplus inputs.toCandidate m) :
    ∃ b, balanceInMode ctx m inputs fee? aux? = .ok b := by
  have hval : z.val = m.changeThreshold ctx.settings.dustPolicy :=
    Zatoshis.val_of_ofNat?_eq_some hz
  have hmeets : m.MeetsThreshold ctx.settings.dustPolicy (ctx.surplus inputs.toCandidate m) :=
    Nat.le_trans (Nat.le_of_eq hval.symm) hle
  exact (balanceInMode_isOk_iff hfee haux).mpr
    ⟨hsome, hv3, hmax, hv0, hv2, hmeets.ruleV1Admits _ _⟩

end InputSelection
