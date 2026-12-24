import InputSelection.BalanceCall

/-!
# The facts of a call of the balance function

This module holds the facts of a call of the balance function (`Candidate.balanceCall`) in terms
of the candidate:

* the conditions of each error that ends a search
  (`Candidate.balanceCall_eq_ends_poolTotalOutOfRange_iff`,
  `Candidate.balanceCall_eq_ends_feeUnavailable_iff`,
  `Candidate.balanceCall_eq_ends_inputTotalOutOfRange_iff`): a call ends the search exactly when an
  input total exceeds `MAX_MONEY`, or rule V3 holds and the mode fee or the sum of the input totals
  exceeds `MAX_MONEY` (`Candidate.balanceCall_ends_iff`, `Candidate.balanceCall_ne_ends`); when
  the sum of the input totals is at most `MAX_MONEY`, only the error of the fee rule ends the
  search (`Candidate.eq_feeUnavailable_of_balanceCall_eq_ends`);
* a failed test and a balance of a call as a value of `balanceInMode` for inputs with the
  candidate (`Candidate.exists_balanceInMode_of_balanceCall_eq_fails`,
  `Candidate.exists_balanceInMode_of_balanceCall_eq_ok`);
* a call returns a balance exactly when the candidate is admissible
  (`Candidate.balanceCall_isOk_iff`); a failed test means that the candidate is not admissible
  (`Candidate.not_admissible_of_balanceCall_eq_fails`); and the facts of the failed tests
  `.changeBelowThreshold s`, `.valueTooLow required` and `.closedPoolDeposit x required`
  (`Candidate.balanceCall_eq_fails_changeBelowThreshold`,
  `Candidate.balanceCall_eq_fails_valueTooLow`, `Candidate.balanceCall_eq_fails_closedPoolDeposit`).
-/

namespace InputSelection

namespace Candidate

variable {c : Candidate} {lctx : LayoutContext} {rule : FeeRule} {ctx : RuleContext}
  {m : ChangeMode}

/-! ### Each error that ends a search, in terms of the candidate -/

/-- A call ends the search with `.poolTotalOutOfRange` exactly when some input total of `c` exceeds
`MAX_MONEY`. -/
theorem balanceCall_eq_ends_poolTotalOutOfRange_iff (c : Candidate) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    c.balanceCall lctx rule ctx m = .ends .poolTotalOutOfRange ↔
      ∃ k, MAX_MONEY < c.totals k := by
  rw [balanceCall_eq_ends_iff, ← inputs?_eq_none_iff, ← evaluate_eq_none_iff c lctx rule ctx m]
  constructor
  · intro h
    cases h with
    | inl hl =>
      obtain ⟨h, _⟩ := hl
      exact h
    | inr hr =>
      obtain ⟨err, _, hs⟩ := hr
      exact absurd hs (ModeError.searchError?_ne_poolTotalOutOfRange err)
  · intro h
    exact Or.inl ⟨h, rfl⟩

/-- A call ends the search with `.ends e` for an error `err` of the balance function with
`err.searchError? = some e`, exactly when each input total of `c` is at most `MAX_MONEY` and
`balanceInModeUnder` returns `err` for the inputs of `c`. -/
theorem balanceCall_eq_ends_of_balance_iff {err : ModeError} {e : SearchError}
    (hse : err.searchError? = some e) (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    c.balanceCall lctx rule ctx m = .ends e ↔
      ∃ inputs, c.inputs? = some inputs ∧
        balanceInModeUnder lctx rule ctx m inputs = .error err := by
  rw [balanceCall_eq_ends_iff]
  constructor
  · intro h
    cases h with
    | inl hl =>
      obtain ⟨_, he⟩ := hl
      rw [he] at hse
      exact absurd hse (ModeError.searchError?_ne_poolTotalOutOfRange err)
    | inr hr =>
      obtain ⟨err', hev, hs⟩ := hr
      obtain ⟨inputs, hin, hb⟩ := (evaluate_eq_some_iff ..).mp hev
      rw [ModeError.eq_of_searchError?_eq_some hs hse] at hb
      exact ⟨inputs, hin, hb⟩
  · intro ⟨inputs, hin, hb⟩
    exact Or.inr ⟨err, (evaluate_eq_some_iff ..).mpr ⟨inputs, hin, hb⟩, hse⟩

/-- A call ends the search with `.feeUnavailable` exactly when each input total of `c` is at most
`MAX_MONEY`, rule V3 holds, and the mode fee under `rule` exceeds `MAX_MONEY`. -/
theorem balanceCall_eq_ends_feeUnavailable_iff (c : Candidate) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    c.balanceCall lctx rule ctx m = .ends .feeUnavailable ↔
      ((∀ k, c.totals k ≤ MAX_MONEY) ∧ RuleV3 ctx c m ∧
        MAX_MONEY < lctx.modeFeeUnder rule ctx m c.counts) := by
  rw [balanceCall_eq_ends_of_balance_iff (err := .feeUnavailable) rfl]
  constructor
  · intro ⟨inputs, hin, hb⟩
    have hcand := toCandidate_of_inputs?_eq_some hin
    obtain ⟨hv3, hgt⟩ := (balanceInModeUnder_eq_feeUnavailable_iff lctx rule ctx m inputs).mp hb
    rw [hcand] at hv3
    have hcounts : inputs.counts = c.counts := congrArg Candidate.counts hcand
    rw [hcounts] at hgt
    refine ⟨fun x => ?_, hv3, hgt⟩
    rw [← hcand]
    exact (inputs.totals x).le_max
  · intro ⟨hle, hv3, hgt⟩
    obtain ⟨inputs, hin⟩ := exists_inputs?_eq_some_of_le hle
    have hcand := toCandidate_of_inputs?_eq_some hin
    have hcounts : inputs.counts = c.counts := congrArg Candidate.counts hcand
    refine ⟨inputs, hin, (balanceInModeUnder_eq_feeUnavailable_iff lctx rule ctx m inputs).mpr ?_⟩
    rw [hcand, hcounts]
    exact ⟨hv3, hgt⟩

/-- A call ends the search with `.inputTotalOutOfRange` exactly when each input total of `c` is at
most `MAX_MONEY`, rule V3 holds, the mode fee under `rule` is at most `MAX_MONEY`, and the sum of
the input totals exceeds `MAX_MONEY`. -/
theorem balanceCall_eq_ends_inputTotalOutOfRange_iff (c : Candidate) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    c.balanceCall lctx rule ctx m = .ends .inputTotalOutOfRange ↔
      ((∀ k, c.totals k ≤ MAX_MONEY) ∧ RuleV3 ctx c m ∧
        lctx.modeFeeUnder rule ctx m c.counts ≤ MAX_MONEY ∧ MAX_MONEY < sumClasses c.totals) := by
  rw [balanceCall_eq_ends_of_balance_iff (err := .inputTotalOutOfRange) rfl]
  constructor
  · intro ⟨inputs, hin, hb⟩
    have hcand := toCandidate_of_inputs?_eq_some hin
    have hcounts : inputs.counts = c.counts := congrArg Candidate.counts hcand
    rw [balanceInModeUnder_eq, balanceInMode_eq_inputTotalOutOfRange_iff,
      LayoutContext.modeFeeUnder?_isSome_iff, hcand, hcounts] at hb
    obtain ⟨hv3, hfee, hgt⟩ := hb
    refine ⟨fun x => ?_, hv3, hfee, hgt⟩
    rw [← hcand]
    exact (inputs.totals x).le_max
  · intro ⟨hle, hv3, hfee, hgt⟩
    obtain ⟨inputs, hin⟩ := exists_inputs?_eq_some_of_le hle
    have hcand := toCandidate_of_inputs?_eq_some hin
    have hcounts : inputs.counts = c.counts := congrArg Candidate.counts hcand
    refine ⟨inputs, hin, ?_⟩
    rw [balanceInModeUnder_eq, balanceInMode_eq_inputTotalOutOfRange_iff,
      LayoutContext.modeFeeUnder?_isSome_iff, hcand, hcounts]
    exact ⟨hv3, hfee, hgt⟩

/-- A call ends the search exactly when some input total of `c` exceeds `MAX_MONEY`, or rule V3
holds and the mode fee under `rule` or the sum of the input totals exceeds `MAX_MONEY`. -/
theorem balanceCall_ends_iff (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    (∃ e, c.balanceCall lctx rule ctx m = .ends e) ↔
      ((∃ k, MAX_MONEY < c.totals k) ∨
        (RuleV3 ctx c m ∧ (MAX_MONEY < lctx.modeFeeUnder rule ctx m c.counts ∨
          MAX_MONEY < sumClasses c.totals))) := by
  constructor
  · intro ⟨e, h⟩
    cases e with
    | poolTotalOutOfRange => exact Or.inl ((balanceCall_eq_ends_poolTotalOutOfRange_iff ..).mp h)
    | feeUnavailable =>
      obtain ⟨_, hv3, hgt⟩ := (balanceCall_eq_ends_feeUnavailable_iff ..).mp h
      exact Or.inr ⟨hv3, Or.inl hgt⟩
    | inputTotalOutOfRange =>
      obtain ⟨_, hv3, _, hgt⟩ := (balanceCall_eq_ends_inputTotalOutOfRange_iff ..).mp h
      exact Or.inr ⟨hv3, Or.inr hgt⟩
  · intro h
    by_cases hle : ∀ k, c.totals k ≤ MAX_MONEY
    · cases h with
      | inl hx =>
        obtain ⟨x, hx⟩ := hx
        have := hle x
        omega
      | inr hr =>
        obtain ⟨hv3, hgt⟩ := hr
        by_cases hfee : MAX_MONEY < lctx.modeFeeUnder rule ctx m c.counts
        · exact ⟨_, (balanceCall_eq_ends_feeUnavailable_iff ..).mpr ⟨hle, hv3, hfee⟩⟩
        · have hsum : MAX_MONEY < sumClasses c.totals := by
            cases hgt with
            | inl hf => exact absurd hf hfee
            | inr hs => exact hs
          exact ⟨_, (balanceCall_eq_ends_inputTotalOutOfRange_iff ..).mpr
            ⟨hle, hv3, Nat.le_of_not_lt hfee, hsum⟩⟩
    · refine ⟨_, (balanceCall_eq_ends_poolTotalOutOfRange_iff ..).mpr ?_⟩
      apply Decidable.byContradiction
      intro hnone
      exact hle fun x => Nat.le_of_not_lt fun hx => hnone ⟨x, hx⟩

/-- No error that ends the search. If the sum of the input totals of `c` is at most `MAX_MONEY`,
and the mode fee under `rule` is at most `MAX_MONEY`, then a call does not end the search. -/
theorem balanceCall_ne_ends (e : SearchError) (hsum : sumClasses c.totals ≤ MAX_MONEY)
    (hfee : lctx.modeFeeUnder rule ctx m c.counts ≤ MAX_MONEY) :
    c.balanceCall lctx rule ctx m ≠ .ends e := by
  intro h
  rcases (balanceCall_ends_iff ..).mp ⟨e, h⟩ with hx | ⟨_, hgt⟩
  · obtain ⟨x, hx⟩ := hx
    have := le_maxMoney_of_sumClasses_le hsum x
    omega
  · omega

/-- Only the error of the fee rule. If the sum of the input totals of `c` is at most `MAX_MONEY`,
and a call ends the search with `e`, then `e` is `.feeUnavailable`, and the mode fee under `rule`
exceeds `MAX_MONEY`. -/
theorem eq_feeUnavailable_of_balanceCall_eq_ends {e : SearchError}
    (hsum : sumClasses c.totals ≤ MAX_MONEY) (h : c.balanceCall lctx rule ctx m = .ends e) :
    e = .feeUnavailable ∧ MAX_MONEY < lctx.modeFeeUnder rule ctx m c.counts := by
  cases e with
  | feeUnavailable =>
    obtain ⟨_, _, hgt⟩ := (balanceCall_eq_ends_feeUnavailable_iff ..).mp h
    exact ⟨rfl, hgt⟩
  | inputTotalOutOfRange =>
    obtain ⟨_, _, _, hgt⟩ := (balanceCall_eq_ends_inputTotalOutOfRange_iff ..).mp h
    omega
  | poolTotalOutOfRange =>
    obtain ⟨x, hx⟩ := (balanceCall_eq_ends_poolTotalOutOfRange_iff ..).mp h
    have hle := le_maxMoney_of_sumClasses_le hsum x
    omega

/-! ### Results and failed tests -/

/-- Let `ctx` have the mode fee under `rule`. A call returns a balance exactly when `c` is
admissible in `m`. -/
theorem balanceCall_isOk_iff (hfee : ctx.HasModeFee lctx rule) (c : Candidate) (m : ChangeMode) :
    (∃ b, c.balanceCall lctx rule ctx m = .ok b) ↔ Admissible ctx c m := by
  constructor
  · intro ⟨b, h⟩
    obtain ⟨inputs, hin, hb⟩ := (evaluate_eq_some_iff ..).mp ((balanceCall_eq_ok_iff ..).mp h)
    have hadm := (balanceInModeUnder_isOk_iff hfee m inputs).mp ⟨b, hb⟩
    rw [toCandidate_of_inputs?_eq_some hin] at hadm
    exact hadm
  · intro hadm
    obtain ⟨inputs, hin⟩ := exists_inputs?_eq_some_of_le (le_maxMoney_of_sumClasses_le hadm.inRange)
    have hcand := toCandidate_of_inputs?_eq_some hin
    have hadm' : Admissible ctx inputs.toCandidate m := by
      rw [hcand]
      exact hadm
    obtain ⟨b, hb⟩ := (balanceInModeUnder_isOk_iff hfee m inputs).mpr hadm'
    exact ⟨b, (balanceCall_eq_ok_iff ..).mpr ((evaluate_eq_some_iff ..).mpr ⟨inputs, hin, hb⟩)⟩

/-- Let `ctx` have the mode fee under `rule`. If a call returns a failed test, then `c` is not
admissible in `m`. -/
theorem not_admissible_of_balanceCall_eq_fails {err : ModeError} (hfee : ctx.HasModeFee lctx rule)
    (h : c.balanceCall lctx rule ctx m = .fails err) : ¬ Admissible ctx c m := by
  intro hadm
  obtain ⟨b, hb⟩ := (balanceCall_isOk_iff hfee c m).mpr hadm
  rw [hb] at h
  nomatch h

/-- A failed test of the balance function. Let `ctx` have the mode fee under `rule`. If a call
returns `.fails err`, then for some inputs `inputs` with the candidate `c`, `balanceInMode` with the
checked mode fee under `rule` as its fee argument, and the auxiliary fee of `ctx`, returns
`.error err`, and that fee argument agrees with the mode fee of `ctx`. -/
theorem exists_balanceInMode_of_balanceCall_eq_fails {err : ModeError}
    (hfee : ctx.HasModeFee lctx rule) (h : c.balanceCall lctx rule ctx m = .fails err) :
    ∃ inputs : BalanceInputs, inputs.toCandidate = c ∧
      ctx.FeeAgrees m inputs.counts (lctx.modeFeeUnder? rule ctx m inputs.counts) ∧
      balanceInMode ctx m inputs (lctx.modeFeeUnder? rule ctx m inputs.counts)
        (ctx.auxiliaryFee? m inputs.counts) = .error err := by
  obtain ⟨hev, _⟩ := (balanceCall_eq_fails_iff ..).mp h
  obtain ⟨inputs, hin, hb⟩ := (evaluate_eq_some_iff ..).mp hev
  rw [balanceInModeUnder_eq, RuleContext.withModeFee_eq_self hfee] at hb
  exact ⟨inputs, toCandidate_of_inputs?_eq_some hin,
    ctx.feeAgrees_of_hasModeFee hfee m inputs.counts, hb⟩

/-- A balance of the balance function. Let `ctx` have the mode fee under `rule`. If a call returns
`.ok b`, then for some inputs `inputs` with the candidate `c`, `balanceInMode` with the checked mode
fee under `rule` as its fee argument, and the auxiliary fee of `ctx`, returns `.ok b`, and that fee
argument agrees with the mode fee of `ctx`. -/
theorem exists_balanceInMode_of_balanceCall_eq_ok {b : TransactionBalance}
    (hfee : ctx.HasModeFee lctx rule) (h : c.balanceCall lctx rule ctx m = .ok b) :
    ∃ inputs : BalanceInputs, inputs.toCandidate = c ∧
      ctx.FeeAgrees m inputs.counts (lctx.modeFeeUnder? rule ctx m inputs.counts) ∧
      balanceInMode ctx m inputs (lctx.modeFeeUnder? rule ctx m inputs.counts)
        (ctx.auxiliaryFee? m inputs.counts) = .ok b := by
  obtain ⟨inputs, hin, hb⟩ := (evaluate_eq_some_iff ..).mp ((balanceCall_eq_ok_iff ..).mp h)
  rw [balanceInModeUnder_eq, RuleContext.withModeFee_eq_self hfee] at hb
  exact ⟨inputs, toCandidate_of_inputs?_eq_some hin,
    ctx.feeAgrees_of_hasModeFee hfee m inputs.counts, hb⟩

/-- Let `ctx` have the mode fee under `rule`. If a call returns `.fails (.changeBelowThreshold s)`,
then rule V3 holds, the sum of the input totals is at most `MAX_MONEY`, rules V0 and V2 hold, rule
V1 does not admit the surplus of `c` in `m`, and the value of `s` is that surplus. -/
theorem balanceCall_eq_fails_changeBelowThreshold {s : Zatoshis}
    (hfee : ctx.HasModeFee lctx rule)
    (h : c.balanceCall lctx rule ctx m = .fails (.changeBelowThreshold s)) :
    RuleV3 ctx c m ∧ sumClasses c.totals ≤ MAX_MONEY ∧ RuleV0 ctx c m ∧ ctx.RuleV2Holds c m ∧
      ¬ ctx.RuleV1Holds c m ∧ s.val = ctx.surplus c m := by
  obtain ⟨inputs, hcand, hagree, hb⟩ := exists_balanceInMode_of_balanceCall_eq_fails hfee h
  rw [balanceInMode_eq_changeBelowThreshold_iff hagree rfl, hcand] at hb
  obtain ⟨hv3, _, hmax, hv0, hv2, hv1, hs⟩ := hb
  exact ⟨hv3, hmax, hv0, hv2, hv1, hs⟩

/-- Let `ctx` have the mode fee under `rule`. If a call returns `.fails (.valueTooLow required)`,
then rule V3 holds, the mode fee under `rule` is at most `MAX_MONEY`, the sum of the input totals
is at most `MAX_MONEY`, rule V0 fails, and `required` is the payouts with the ZIP 233 amount plus
the mode fee, as an amount:
`Zatoshis.ofNat? (ctx.payouts.total + lctx.modeFeeUnder rule ctx m c.counts)`. -/
theorem balanceCall_eq_fails_valueTooLow {required : Option Zatoshis}
    (hfee : ctx.HasModeFee lctx rule)
    (h : c.balanceCall lctx rule ctx m = .fails (.valueTooLow required)) :
    RuleV3 ctx c m ∧ lctx.modeFeeUnder rule ctx m c.counts ≤ MAX_MONEY ∧
      sumClasses c.totals ≤ MAX_MONEY ∧ ¬ RuleV0 ctx c m ∧
      required = Zatoshis.ofNat? (ctx.payouts.total + lctx.modeFeeUnder rule ctx m c.counts) := by
  obtain ⟨inputs, hcand, hagree, hb⟩ := exists_balanceInMode_of_balanceCall_eq_fails hfee h
  rw [balanceInMode_eq_valueTooLow_iff hagree] at hb
  obtain ⟨hv3, hsome, hmax, hv0, hreq⟩ := hb
  rw [← hcand]
  rw [LayoutContext.modeFeeUnder?_isSome_iff] at hsome
  rw [hfee.modeFee_eq] at hreq
  exact ⟨hv3, hsome, hmax, hv0, hreq⟩

/-- Let `ctx` have the mode fee under `rule`. If a call returns
`.fails (.closedPoolDeposit x required)`, then rule V3 holds, the sum of the input totals is at
most `MAX_MONEY`, rule V0 holds, rule V2 at the surplus of `c` in `m` fails at `x` and holds at
every value pool before `x` in the pool order, and `required` is `ctx.depositRequired? m x`. -/
theorem balanceCall_eq_fails_closedPoolDeposit {x : Pool} {required : Option Zatoshis}
    (hfee : ctx.HasModeFee lctx rule)
    (h : c.balanceCall lctx rule ctx m = .fails (.closedPoolDeposit x required)) :
    RuleV3 ctx c m ∧ sumClasses c.totals ≤ MAX_MONEY ∧ RuleV0 ctx c m ∧
      ¬ RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination (ctx.surplus c m) x ∧
      (∀ y, y.index < x.index →
        RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination (ctx.surplus c m) y) ∧
      required = ctx.depositRequired? m x := by
  obtain ⟨inputs, hcand, hagree, hb⟩ := exists_balanceInMode_of_balanceCall_eq_fails hfee h
  rw [balanceInMode_eq_closedPoolDeposit_iff hagree, hcand] at hb
  obtain ⟨hv3, _, hmax, hv0, hfail, hbefore, hreq⟩ := hb
  exact ⟨hv3, hmax, hv0, hfail, hbefore, hreq⟩

end Candidate

end InputSelection
