import InputSelection.BalanceTheorems
import InputSelection.AdmissibleFacts

/-!
# The errors of `balanceInMode`

For each error of `balanceInMode`, this module holds a theorem with the conditions under
which the value of the function is that error. The module also holds theorems about the
meaning of the values that the errors carry.

The wallet applies the tests in the order rule V3, the fee, the range of the sum of the
input totals, rule V0, rule V2 and rule V1. The value of the function is an error exactly
when every test before the test of that error passes and the test of that error fails.
The theorems about the last three errors have the hypothesis `RuleContext.FeeAgrees`: a
fee that the fee argument holds equals the mode fee of the context.

Under the guarantees of the context, and when every source value pool of the candidate is usable,
the value pool of the error `closedPoolDeposit` is the value pool of the change, and the error holds
no required amount (`balanceInMode_closedPoolDeposit_changePool`).
-/

namespace InputSelection

/-! ## The result is a value or one of the six errors -/

/-- The result of `balanceInMode` is a value `.ok b`, or exactly one of the six errors.
The six errors are distinct values of `ModeError`. -/
theorem balanceInMode_cases (ctx : RuleContext) (m : ChangeMode) (inputs : BalanceInputs)
    (fee? aux? : Option Zatoshis) :
    (∃ b, balanceInMode ctx m inputs fee? aux? = .ok b) ∨
      balanceInMode ctx m inputs fee? aux? = .error .changeModeNotPermitted ∨
      balanceInMode ctx m inputs fee? aux? = .error .feeUnavailable ∨
      balanceInMode ctx m inputs fee? aux? = .error .inputTotalOutOfRange ∨
      (∃ required, balanceInMode ctx m inputs fee? aux? = .error (.valueTooLow required)) ∨
      (∃ x required,
        balanceInMode ctx m inputs fee? aux? = .error (.closedPoolDeposit x required)) ∨
      (∃ s, balanceInMode ctx m inputs fee? aux? = .error (.changeBelowThreshold s)) := by
  have ho := BalanceInMode.outcome ctx m inputs fee? aux?
  generalize balanceInMode ctx m inputs fee? aux? = out at ho ⊢
  cases ho with
  | changeModeNotPermitted => exact Or.inr (Or.inl rfl)
  | feeUnavailable => exact Or.inr (Or.inr (Or.inl rfl))
  | inputTotalOutOfRange => exact Or.inr (Or.inr (Or.inr (Or.inl rfl)))
  | valueTooLow => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨_, rfl⟩))))
  | closedPoolDeposit =>
    exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨_, _, rfl⟩)))))
  | changeBelowThreshold =>
    exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr ⟨_, rfl⟩)))))
  | ok => exact Or.inl ⟨_, rfl⟩

/-! ## Each error exactly in its case -/

/-- `balanceInMode` returns `.error .changeModeNotPermitted` exactly when rule V3
fails. -/
theorem balanceInMode_eq_changeModeNotPermitted_iff (ctx : RuleContext) (m : ChangeMode)
    (inputs : BalanceInputs) (fee? aux? : Option Zatoshis) :
    balanceInMode ctx m inputs fee? aux? = .error .changeModeNotPermitted ↔
      ¬ RuleV3 ctx inputs.toCandidate m := by
  constructor
  · intro h
    have ho := BalanceInMode.outcome ctx m inputs fee? aux?
    rw [h] at ho
    cases ho with
    | changeModeNotPermitted hv3 => exact hv3
  · exact balanceInMode_of_not_ruleV3 fee? aux?

/-- `balanceInMode` returns `.error .feeUnavailable` exactly when rule V3 holds and the fee
argument is `none`: the wallet could not compute the fee under its fee rule. -/
theorem balanceInMode_eq_feeUnavailable_iff (ctx : RuleContext) (m : ChangeMode)
    (inputs : BalanceInputs) (fee? aux? : Option Zatoshis) :
    balanceInMode ctx m inputs fee? aux? = .error .feeUnavailable ↔
      (RuleV3 ctx inputs.toCandidate m ∧ fee? = none) := by
  constructor
  · intro h
    have ho := BalanceInMode.outcome ctx m inputs fee? aux?
    rw [h] at ho
    cases ho with
    | feeUnavailable hv3 => exact ⟨hv3, rfl⟩
  · intro ⟨hv3, hnone⟩
    subst hnone
    exact balanceInMode_of_fee_none aux? hv3

/-- `balanceInMode` returns `.error .inputTotalOutOfRange` exactly when rule V3 holds, the
fee argument holds a fee, and the sum of the input totals exceeds `MAX_MONEY`. -/
theorem balanceInMode_eq_inputTotalOutOfRange_iff (ctx : RuleContext) (m : ChangeMode)
    (inputs : BalanceInputs) (fee? aux? : Option Zatoshis) :
    balanceInMode ctx m inputs fee? aux? = .error .inputTotalOutOfRange ↔
      (RuleV3 ctx inputs.toCandidate m ∧ fee?.isSome ∧
        MAX_MONEY < sumClasses inputs.toCandidate.totals) := by
  constructor
  · intro h
    have ho := BalanceInMode.outcome ctx m inputs fee? aux?
    rw [h] at ho
    cases ho with
    | inputTotalOutOfRange hv3 hmax => exact ⟨hv3, rfl, hmax⟩
  · intro ⟨hv3, hsome, hmax⟩
    cases fee? with
    | none => cases hsome
    | some fee => exact balanceInMode_of_lt_sumClasses fee aux? hv3 hmax

/-- Let the fee argument agree with the mode fee. `balanceInMode` returns
`.error (.valueTooLow required)` exactly when rule V3 holds, the fee argument holds a fee,
the sum of the input totals is at most `MAX_MONEY`, rule V0 fails, and `required` is
`Zatoshis.ofNat? (ctx.payouts.total + ctx.modeFee m inputs.counts)`. -/
theorem balanceInMode_eq_valueTooLow_iff {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis}
    (hfee : ctx.FeeAgrees m inputs.counts fee?) (required : Option Zatoshis) :
    balanceInMode ctx m inputs fee? aux? = .error (.valueTooLow required) ↔
      (RuleV3 ctx inputs.toCandidate m ∧ fee?.isSome ∧
        sumClasses inputs.toCandidate.totals ≤ MAX_MONEY ∧ ¬ RuleV0 ctx inputs.toCandidate m ∧
        required = Zatoshis.ofNat? (ctx.payouts.total + ctx.modeFee m inputs.counts)) := by
  constructor
  · intro h
    have ho := BalanceInMode.outcome ctx m inputs fee? aux?
    rw [h] at ho
    cases ho with
    | @valueTooLow fee hv3 hmax hv0 =>
      have hv0' : ¬ RuleV0 ctx inputs.toCandidate m := by
        rw [RuleContext.ruleV0_iff_of_feeAgrees hfee]
        omega
      refine ⟨hv3, rfl, hmax, hv0', ?_⟩
      rw [← hfee fee rfl]
  · intro ⟨hv3, hsome, hmax, hv0, hreq⟩
    cases fee? with
    | none => cases hsome
    | some fee =>
      rw [RuleContext.ruleV0_iff_of_feeAgrees hfee] at hv0
      rw [hreq, ← hfee fee rfl]
      exact balanceInMode_of_sumClasses_lt aux? hv3 hmax (by omega)

/-- Let the fee argument agree with the mode fee. `balanceInMode` returns
`.error (.closedPoolDeposit x required)` exactly when these conditions hold:

* rule V3 holds, the fee argument holds a fee, and the sum of the input totals is at most
  `MAX_MONEY`;
* rule V0 holds;
* rule V2 at the surplus fails at `x`, and holds at every value pool before `x` in the
  pool order;
* `required` is `ctx.depositRequired? m x`. -/
theorem balanceInMode_eq_closedPoolDeposit_iff {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis}
    (hfee : ctx.FeeAgrees m inputs.counts fee?) (x : Pool) (required : Option Zatoshis) :
    balanceInMode ctx m inputs fee? aux? = .error (.closedPoolDeposit x required) ↔
      (RuleV3 ctx inputs.toCandidate m ∧ fee?.isSome ∧
        sumClasses inputs.toCandidate.totals ≤ MAX_MONEY ∧ RuleV0 ctx inputs.toCandidate m ∧
        ¬ RuleV2At ctx.closures inputs.toCandidate.counts inputs.toCandidate.totals
          ctx.payouts m.destination (ctx.surplus inputs.toCandidate m) x ∧
        (∀ y, y.index < x.index →
          RuleV2At ctx.closures inputs.toCandidate.counts inputs.toCandidate.totals
            ctx.payouts m.destination (ctx.surplus inputs.toCandidate m) y) ∧
        required = ctx.depositRequired? m x) := by
  constructor
  · intro h
    have ho := BalanceInMode.outcome ctx m inputs fee? aux?
    rw [h] at ho
    cases ho with
    | closedPoolDeposit hv3 hmax hv0 hfirst =>
      rw [RuleContext.firstRuleV2Failure?_eq_some_iff,
        ← RuleContext.surplus_eq_surplusWith hfee] at hfirst
      obtain ⟨hfail, hbefore⟩ := hfirst
      exact ⟨hv3, rfl, hmax, (RuleContext.ruleV0_iff_of_feeAgrees hfee).mpr hv0, hfail,
        hbefore, rfl⟩
  · intro ⟨hv3, hsome, hmax, hv0, hfail, hbefore, hreq⟩
    cases fee? with
    | none => cases hsome
    | some fee =>
      rw [RuleContext.ruleV0_iff_of_feeAgrees hfee] at hv0
      have hfirst : ctx.firstRuleV2Failure? inputs.toCandidate m
          (ctx.surplusWith inputs.toCandidate fee.val) = some x := by
        rw [RuleContext.firstRuleV2Failure?_eq_some_iff,
          ← RuleContext.surplus_eq_surplusWith hfee]
        exact ⟨hfail, hbefore⟩
      rw [hreq]
      exact balanceInMode_of_firstRuleV2Failure? aux? hv3 hmax hv0 hfirst

/-- Let the fee argument agree with the mode fee, and let `aux?` be the auxiliary fee.
`balanceInMode` returns `.error (.changeBelowThreshold s)` exactly when rule V3 holds, the fee
argument holds a fee, the sum of the input totals is at most `MAX_MONEY`, rules V0 and V2 hold, rule
V1 does not admit the surplus, and the value of `s` is the surplus. -/
theorem balanceInMode_eq_changeBelowThreshold_iff {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis}
    (hfee : ctx.FeeAgrees m inputs.counts fee?)
    (haux : aux? = ctx.auxiliaryFee? m inputs.counts) (s : Zatoshis) :
    balanceInMode ctx m inputs fee? aux? = .error (.changeBelowThreshold s) ↔
      (RuleV3 ctx inputs.toCandidate m ∧ fee?.isSome ∧
        sumClasses inputs.toCandidate.totals ≤ MAX_MONEY ∧ RuleV0 ctx inputs.toCandidate m ∧
        ctx.RuleV2Holds inputs.toCandidate m ∧
        ¬ ctx.RuleV1Holds inputs.toCandidate m ∧
        s.val = ctx.surplus inputs.toCandidate m) := by
  constructor
  · intro h
    have ho := BalanceInMode.outcome ctx m inputs fee? aux?
    rw [h] at ho
    cases ho with
    | @changeBelowThreshold fee _ hv3 hmax hv0 hv2 hv1 hs =>
      have hv1' : ¬ ctx.RuleV1Holds inputs.toCandidate m := by
        rw [← RuleContext.ruleV1Result?_isSome_iff,
          RuleContext.ruleV1Result?_eq_of_agrees hfee haux, hv1]
        exact Bool.false_ne_true
      exact ⟨hv3, rfl, hmax, (RuleContext.ruleV0_iff_of_feeAgrees hfee).mpr hv0,
        (RuleContext.ruleV2Holds_iff_of_feeAgrees hfee).mpr hv2, hv1',
        hs.trans (RuleContext.surplus_eq_surplusWith hfee).symm⟩
  · intro ⟨hv3, hsome, hmax, hv0, hv2, hv1, hs⟩
    cases fee? with
    | none => cases hsome
    | some fee =>
      rw [RuleContext.ruleV0_iff_of_feeAgrees hfee] at hv0
      rw [RuleContext.ruleV2Holds_iff_of_feeAgrees hfee] at hv2
      rw [← RuleContext.ruleV1Result?_isSome_iff,
        RuleContext.ruleV1Result?_eq_of_agrees hfee haux] at hv1
      rw [RuleContext.surplus_eq_surplusWith hfee] at hs
      cases hres : m.applyRuleV1 ctx.settings aux? fee.val
          (ctx.surplusWith inputs.toCandidate fee.val) with
      | none => exact balanceInMode_of_applyRuleV1_eq_none hv3 hmax hv0 hv2 hres hs
      | some res =>
        rw [hres] at hv1
        exact absurd rfl hv1

/-! ## The value that the error "value too low" carries -/

/-- Let the fee argument agree with the mode fee, and let `balanceInMode` return
`.error (.valueTooLow (some z))`. Then the value of `z` is
`ctx.payouts.total + ctx.modeFee m inputs.counts`. For every candidate `c` with the spend
counts `inputs.counts`, rule V0 holds exactly when the sum of the input totals of `c` is
at least the value of `z`. If that sum equals the value of `z`, then rule V0 holds and the
surplus of `c` is 0. -/
theorem balanceInMode_valueTooLow_some {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {z : Zatoshis}
    (hfee : ctx.FeeAgrees m inputs.counts fee?)
    (h : balanceInMode ctx m inputs fee? aux? = .error (.valueTooLow (some z))) :
    z.val = ctx.payouts.total + ctx.modeFee m inputs.counts ∧
      ∀ c : Candidate, c.counts = inputs.counts →
        (RuleV0 ctx c m ↔ z.val ≤ sumClasses c.totals) ∧
        (sumClasses c.totals = z.val → RuleV0 ctx c m ∧ ctx.surplus c m = 0) := by
  obtain ⟨_, _, _, _, hreq⟩ := (balanceInMode_eq_valueTooLow_iff hfee (some z)).mp h
  have hz : z.val = ctx.payouts.total + ctx.modeFee m inputs.counts :=
    Zatoshis.val_of_ofNat?_eq_some hreq.symm
  refine ⟨hz, ?_⟩
  intro c hc
  unfold RuleV0 RuleContext.surplus
  rw [hc]
  constructor
  · omega
  · intro hsum
    omega

/-- Let the fee argument agree with the mode fee, and let `balanceInMode` return
`.error (.valueTooLow none)`. Then `ctx.payouts.total + ctx.modeFee m inputs.counts`
exceeds `MAX_MONEY`. For every candidate `c` with the spend counts `inputs.counts` whose
input totals sum to at most `MAX_MONEY`, rule V0 fails. No candidate with the spend counts
`inputs.counts` is admissible in `m`. -/
theorem balanceInMode_valueTooLow_none {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis}
    (hfee : ctx.FeeAgrees m inputs.counts fee?)
    (h : balanceInMode ctx m inputs fee? aux? = .error (.valueTooLow none)) :
    MAX_MONEY < ctx.payouts.total + ctx.modeFee m inputs.counts ∧
      (∀ c : Candidate, c.counts = inputs.counts → sumClasses c.totals ≤ MAX_MONEY →
        ¬ RuleV0 ctx c m) ∧
      ∀ c : Candidate, c.counts = inputs.counts → ¬ Admissible ctx c m := by
  obtain ⟨_, _, _, _, hreq⟩ := (balanceInMode_eq_valueTooLow_iff hfee none).mp h
  have hlt := (Zatoshis.ofNat?_eq_none_iff _).mp hreq.symm
  have hv0 : ∀ c : Candidate, c.counts = inputs.counts → sumClasses c.totals ≤ MAX_MONEY →
      ¬ RuleV0 ctx c m := by
    intro c hc hmax
    unfold RuleV0
    rw [hc]
    omega
  exact ⟨hlt, hv0, fun c hc hadm => hv0 c hc hadm.inRange hadm.v0⟩

/-! ## The values that the error "closed pool deposit" carries -/

/-- If `balanceInMode` returns `.error (.closedPoolDeposit x required)`, then `required`
is `ctx.depositRequired? m x`, and for some fee `fee` of the fee argument, rule V2 for the
surplus `ctx.surplusWith inputs.toCandidate fee.val` fails at `x`. -/
theorem balanceInMode_closedPoolDeposit_fails {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {x : Pool}
    {required : Option Zatoshis}
    (h : balanceInMode ctx m inputs fee? aux? = .error (.closedPoolDeposit x required)) :
    required = ctx.depositRequired? m x ∧
      ∃ fee, fee? = some fee ∧
        ¬ RuleV2At ctx.closures inputs.toCandidate.counts inputs.toCandidate.totals
          ctx.payouts m.destination (ctx.surplusWith inputs.toCandidate fee.val) x := by
  have ho := BalanceInMode.outcome ctx m inputs fee? aux?
  rw [h] at ho
  cases ho with
  | @closedPoolDeposit fee _ _ _ _ hfirst =>
    rw [RuleContext.firstRuleV2Failure?_eq_some_iff] at hfirst
    exact ⟨rfl, fee, rfl, hfirst.1⟩

/-- The first failure in the pool order. Let the fee argument agree with the mode fee. If
`balanceInMode` returns `.error (.closedPoolDeposit x required)`, then rule V2 at the
surplus fails at `x`, and holds at every value pool before `x` in the pool order. -/
theorem balanceInMode_closedPoolDeposit_first {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {x : Pool}
    {required : Option Zatoshis} (hfee : ctx.FeeAgrees m inputs.counts fee?)
    (h : balanceInMode ctx m inputs fee? aux? = .error (.closedPoolDeposit x required)) :
    ¬ RuleV2At ctx.closures inputs.toCandidate.counts inputs.toCandidate.totals
        ctx.payouts m.destination (ctx.surplus inputs.toCandidate m) x ∧
      ∀ y, y.index < x.index →
        RuleV2At ctx.closures inputs.toCandidate.counts inputs.toCandidate.totals
          ctx.payouts m.destination (ctx.surplus inputs.toCandidate m) y := by
  obtain ⟨_, _, _, _, hfail, hbefore, _⟩ :=
    (balanceInMode_eq_closedPoolDeposit_iff hfee x required).mp h
  exact ⟨hfail, hbefore⟩

/-- The least input total for which the rule of the closure state of the value pool holds.
Let `balanceInMode` return `.error (.closedPoolDeposit x (some z))`. Then the value of `z` is
`ctx.payouts.paymentValue x + 1`. The rule of the closure state of `x` holds for an input
total of `x` exactly when that input total is at least the value of `z`.

The closure states `ctx.closures`, the payouts `ctx.payouts` and the change destination
`m.destination` stay fixed. The spend counts `n`, the input totals `t` and the surplus `r`
are arbitrary. A change of the input total of `x` changes the sum of the input totals,
and so the surplus. The rule of `x` does not depend on the surplus, on the spend counts,
or on the input totals of the other input classes. -/
theorem balanceInMode_closedPoolDeposit_some {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {x : Pool} {z : Zatoshis}
    (h : balanceInMode ctx m inputs fee? aux? = .error (.closedPoolDeposit x (some z))) :
    z.val = ctx.payouts.paymentValue x + 1 ∧
      ∀ (n : SpendCounts) (t : InputTotals) (r : Nat),
        RuleV2At ctx.closures n t ctx.payouts m.destination r x ↔ z.val ≤ t (.notes x) := by
  obtain ⟨hreq, fee, _, hfail⟩ := balanceInMode_closedPoolDeposit_fails h
  obtain ⟨hfirst, hdest, hz⟩ := RuleContext.depositRequired?_eq_some_iff.mp hreq.symm
  rw [ruleV2At_form1_iff hfirst hdest] at hfail
  refine ⟨hz, ?_⟩
  intro n t r
  rw [ruleV2At_form1_iff hfirst hdest]
  constructor
  · intro hrule
    omega
  · intro hle
    omega

/-- No input total within the range. Let `balanceInMode` return
`.error (.closedPoolDeposit x none)`, let `x` be in the first stage of closure, and let
the change of `m` not go to `x`. Then `ctx.payouts.paymentValue x + 1` exceeds
`MAX_MONEY`. For every input total of `x` that is at most `MAX_MONEY`, the rule of the
closure state of `x` fails, for all spend counts `n`, input totals `t` and surplus `r`. -/
theorem balanceInMode_closedPoolDeposit_none_of_form1 {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {x : Pool}
    (h : balanceInMode ctx m inputs fee? aux? = .error (.closedPoolDeposit x none))
    (hx : ctx.closures x = .firstStage) (hdest : changePool m.destination ≠ some x) :
    MAX_MONEY < ctx.payouts.paymentValue x + 1 ∧
      ∀ (n : SpendCounts) (t : InputTotals) (r : Nat), t (.notes x) ≤ MAX_MONEY →
        ¬ RuleV2At ctx.closures n t ctx.payouts m.destination r x := by
  obtain ⟨hreq, _⟩ := balanceInMode_closedPoolDeposit_fails h
  have hlt : MAX_MONEY < ctx.payouts.paymentValue x + 1 := by
    rcases (RuleContext.depositRequired?_eq_none_iff ctx m x).mp hreq.symm with
      hne | hd | hlt
    · exact absurd hx hne
    · exact absurd hd hdest
    · exact hlt
  refine ⟨hlt, ?_⟩
  intro n t r hmax
  have hpos : 0 < MAX_MONEY := by decide
  rw [ruleV2At_form1_iff hx hdest]
  omega

/-- The value pool of the error under the guarantees. Let `ctx.Guarantees` hold for the context
`ctx`, and let every source value pool of the candidate `inputs.toCandidate` be usable. If
`balanceInMode` returns `.error (.closedPoolDeposit x required)`, then `x` is in the first stage of
closure, the change of `m` goes to `x`, and `required` is `none`. -/
theorem balanceInMode_closedPoolDeposit_changePool {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {x : Pool} {required : Option Zatoshis}
    (hguar : ctx.Guarantees) (husable : ctx.SourcesUsable inputs.toCandidate)
    (h : balanceInMode ctx m inputs fee? aux? = .error (.closedPoolDeposit x required)) :
    ctx.closures x = .firstStage ∧ changePool m.destination = some x ∧ required = none := by
  have ho := BalanceInMode.outcome ctx m inputs fee? aux?
  rw [h] at ho
  cases ho with
  | closedPoolDeposit hv3 _ _ hfirst =>
    have hfail := ((RuleContext.firstRuleV2Failure?_eq_some_iff ..).mp hfirst).1
    have hdest : changePool m.destination = some x := Decidable.byContradiction fun hne =>
      hfail (ruleV2At_of_changePool_ne hguar husable hv3 hne _)
    exact ⟨closures_eq_firstStage_of_not_ruleV2At hguar husable hv3 hfail, hdest,
      (RuleContext.depositRequired?_eq_none_iff ctx m x).mpr (Or.inr (Or.inl hdest))⟩

/-! ## The two consequences of the order of the tests -/

/-- A candidate whose value is too low. Let the fee argument agree with the mode fee. Let
rule V3 hold, let the fee argument hold a fee, let the sum of the input totals be at most
`MAX_MONEY`, and let rule V0 fail. Then `balanceInMode` returns
`.error (.valueTooLow required)` for some `required`, whatever holds for rules V2 and
V1. -/
theorem balanceInMode_valueTooLow_of_not_ruleV0 {ctx : RuleContext} {m : ChangeMode}
    {inputs : BalanceInputs} {fee? aux? : Option Zatoshis}
    (hfee : ctx.FeeAgrees m inputs.counts fee?) (hv3 : RuleV3 ctx inputs.toCandidate m)
    (hsome : fee?.isSome) (hmax : sumClasses inputs.toCandidate.totals ≤ MAX_MONEY)
    (hv0 : ¬ RuleV0 ctx inputs.toCandidate m) :
    ∃ required, balanceInMode ctx m inputs fee? aux? = .error (.valueTooLow required) :=
  ⟨_, (balanceInMode_eq_valueTooLow_iff hfee _).mpr ⟨hv3, hsome, hmax, hv0, rfl⟩⟩

/-- A failure of rule V1. Let the fee argument agree with the mode fee, let `aux?` be the auxiliary
fee, and let `balanceInMode` return `.error (.changeBelowThreshold s)`. Then rule V3 holds, the sum
of the input totals is at most `MAX_MONEY`, and rules V0 and V2 hold. If `m` has one shielded change
output, and `s` is positive or the caller gave a change memo, then `balanceInMode` returns a result
in the context `ctx.withDustAction .allowDustChange`, which differs from `ctx` only in the dust
action. -/
theorem balanceInMode_changeBelowThreshold_consequences {ctx : RuleContext}
    {m : ChangeMode} {inputs : BalanceInputs} {fee? aux? : Option Zatoshis} {s : Zatoshis}
    (hfee : ctx.FeeAgrees m inputs.counts fee?)
    (haux : aux? = ctx.auxiliaryFee? m inputs.counts)
    (h : balanceInMode ctx m inputs fee? aux? = .error (.changeBelowThreshold s)) :
    RuleV3 ctx inputs.toCandidate m ∧ sumClasses inputs.toCandidate.totals ≤ MAX_MONEY ∧
      RuleV0 ctx inputs.toCandidate m ∧ ctx.RuleV2Holds inputs.toCandidate m ∧
      (m.IsOneShieldedOutput → ctx.settings.AllowsChangeValue s.val →
        ∃ b, balanceInMode (ctx.withDustAction .allowDustChange) m inputs fee? aux? = .ok b) := by
  obtain ⟨hv3, hsome, hmax, hv0, hv2, _, hs⟩ :=
    (balanceInMode_eq_changeBelowThreshold_iff hfee haux s).mp h
  refine ⟨hv3, hmax, hv0, hv2, ?_⟩
  intro hone hvalue
  rw [hs] at hvalue
  have hfee' := (RuleContext.feeAgrees_withDustAction_iff ctx .allowDustChange m
    inputs.counts fee?).mpr hfee
  obtain ⟨x, hm⟩ := hone.exists_eq
  subst hm
  exact (balanceInMode_isOk_iff hfee' haux).mpr
    ⟨hsome, admissible_withDustAction_allowDustChange hv3 hmax hv0 hv2 hvalue⟩

end InputSelection
