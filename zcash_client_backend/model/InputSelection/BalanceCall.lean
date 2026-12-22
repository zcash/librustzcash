import InputSelection.ModeFeeBalance

/-!
# The errors that end a search, and a call of the balance function

This module defines the errors with which the wallet ends a search (`SearchError`), the errors of
`balanceInMode` that end a search (`ModeError.searchError?`), and the result of a call of the
balance function with these errors apart (`BalanceCall`, `Candidate.balanceCall`).

The wallet ends a search when the fee rule returns an error (`ModeError.feeUnavailable`), when the
sum of the input totals exceeds `MAX_MONEY` (`ModeError.inputTotalOutOfRange`), and when an input
total of the candidate exceeds `MAX_MONEY`, so that the inputs of the balance function cannot be
formed (`Candidate.inputs?` returns `none`). Every other error of `balanceInMode` is a failed test,
and the wallet goes on. The last two errors are impossible when the sum of the input totals is at
most `MAX_MONEY`.

The module holds these theorems:

* the value of a call for each value of the evaluation (`Candidate.balanceCall_of_evaluate_eq_none`
  and the lemmas after it), and the evaluation for each value of a call
  (`Candidate.balanceCall_eq_ok_iff`, `Candidate.balanceCall_eq_fails_iff`,
  `Candidate.balanceCall_eq_ends_iff`);
* the conditions of each error that ends a search, in terms of the candidate
  (`Candidate.balanceCall_eq_ends_poolTotalOutOfRange_iff`,
  `Candidate.balanceCall_eq_ends_feeUnavailable_iff`,
  `Candidate.balanceCall_eq_ends_inputTotalOutOfRange_iff`): a call ends the search exactly when an
  input total exceeds `MAX_MONEY`, or rule V3 holds and the mode fee or the sum of the input totals
  exceeds `MAX_MONEY` (`Candidate.balanceCall_ends_iff`, `Candidate.balanceCall_ne_ends`); when
  the sum of the input totals is at most `MAX_MONEY`, only the error of the fee rule ends the
  search (`Candidate.eq_feeUnavailable_of_balanceCall_eq_ends`);
* a call returns a balance exactly when the candidate is admissible
  (`Candidate.balanceCall_isOk_iff`); a failed test means that the candidate is not admissible
  (`Candidate.not_admissible_of_balanceCall_eq_fails`); and the facts of the failed test
  `.changeBelowThreshold s` (`Candidate.balanceCall_eq_fails_changeBelowThreshold`).
-/

namespace InputSelection

/-! ## The errors that end a search -/

/-- An error with which the wallet ends a search. The model holds no payload of an error of the fee
rule. -/
inductive SearchError where
  /-- The fee rule returned an error: the checked mode fee is absent. -/
  | feeUnavailable
  /-- The sum of the input totals of the candidate exceeds `MAX_MONEY`. -/
  | inputTotalOutOfRange
  /-- An input total of the candidate exceeds `MAX_MONEY`, so the inputs of `balanceInMode` cannot
  be formed. -/
  | poolTotalOutOfRange
  deriving DecidableEq, Repr

/-- The error that ends a search for an error of `balanceInMode`. The argument `err` is the error.
The result is `some .feeUnavailable` for `.feeUnavailable`, `some .inputTotalOutOfRange` for
`.inputTotalOutOfRange`, and `none` for each of the other four errors: those errors are failed
tests, and the wallet goes on. -/
def ModeError.searchError? : ModeError → Option SearchError
  | .feeUnavailable => some .feeUnavailable
  | .inputTotalOutOfRange => some .inputTotalOutOfRange
  | _ => none

/-- `err.searchError?` is `some .feeUnavailable` exactly when `err` is `.feeUnavailable`. -/
theorem ModeError.searchError?_eq_some_feeUnavailable_iff (err : ModeError) :
    err.searchError? = some .feeUnavailable ↔ err = .feeUnavailable := by
  cases err <;> simp only [searchError?, reduceCtorEq, Option.some.injEq]

/-- `err.searchError?` is `some .inputTotalOutOfRange` exactly when `err` is
`.inputTotalOutOfRange`. -/
theorem ModeError.searchError?_eq_some_inputTotalOutOfRange_iff (err : ModeError) :
    err.searchError? = some .inputTotalOutOfRange ↔ err = .inputTotalOutOfRange := by
  cases err <;> simp only [searchError?, reduceCtorEq, Option.some.injEq]

/-- `err.searchError?` is never `some .poolTotalOutOfRange`. -/
theorem ModeError.searchError?_ne_poolTotalOutOfRange (err : ModeError) :
    err.searchError? ≠ some .poolTotalOutOfRange := by
  cases err <;> simp only [searchError?, ne_eq, reduceCtorEq, Option.some.injEq,
    not_false_eq_true]

/-- Two errors of `balanceInMode` that end a search with the same error are equal. -/
theorem ModeError.eq_of_searchError?_eq_some {err err' : ModeError} {e : SearchError}
    (h : err.searchError? = some e) (h' : err'.searchError? = some e) : err = err' := by
  cases e with
  | feeUnavailable =>
    rw [(searchError?_eq_some_feeUnavailable_iff err).mp h,
      (searchError?_eq_some_feeUnavailable_iff err').mp h']
  | inputTotalOutOfRange =>
    rw [(searchError?_eq_some_inputTotalOutOfRange_iff err).mp h,
      (searchError?_eq_some_inputTotalOutOfRange_iff err').mp h']
  | poolTotalOutOfRange => exact absurd h (searchError?_ne_poolTotalOutOfRange err)

/-! ## A call of the balance function -/

/-- The result of a call of the balance function, with the errors that end a search apart. -/
inductive BalanceCall where
  /-- The balance function returned the balance `balance`. -/
  | ok (balance : TransactionBalance)
  /-- The balance function returned the error `err`, and `err` is a failed test: the wallet goes
  on. -/
  | fails (err : ModeError)
  /-- The call ends the search with the error `err`. -/
  | ends (err : SearchError)
  deriving DecidableEq, Repr

/-- The result `r` is a failed test. The argument `r` is the result of a call. The result is `true`
for `.fails err`, and `false` for `.ok balance` and `.ends err`. -/
def BalanceCall.isFails : BalanceCall → Bool
  | .fails _ => true
  | _ => false

/-- `r.isFails` is `true` exactly when `r` is `.fails err` for some error `err`. -/
theorem BalanceCall.isFails_eq_true_iff (r : BalanceCall) :
    r.isFails = true ↔ ∃ err, r = .fails err := by
  cases r with
  | ok b => exact ⟨fun h => (nomatch h), fun ⟨_, h⟩ => (nomatch h)⟩
  | fails err => exact ⟨fun _ => ⟨err, rfl⟩, fun _ => rfl⟩
  | ends e => exact ⟨fun h => (nomatch h), fun ⟨_, h⟩ => (nomatch h)⟩

namespace Candidate

/-- A call of the balance function for a candidate. The argument `c` is the candidate, `lctx` is
the layout context, `rule` is the fee rule, `ctx` is the context of the rules, and `m` is the change
mode. The result is a value of `BalanceCall`, from the evaluation `c.evaluate lctx rule ctx m`:

* `.ends .poolTotalOutOfRange` when the evaluation is `none`: an input total of `c` exceeds
  `MAX_MONEY`;
* `.ok b` when the evaluation is `some (.ok b)`;
* `.ends e` when the evaluation is `some (.error err)` and `err.searchError?` is `some e`;
* `.fails err` when the evaluation is `some (.error err)` and `err.searchError?` is `none`. -/
def balanceCall (c : Candidate) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) : BalanceCall :=
  match c.evaluate lctx rule ctx m with
  | none => .ends .poolTotalOutOfRange
  | some (.ok b) => .ok b
  | some (.error err) =>
    match err.searchError? with
    | some e => .ends e
    | none => .fails err

variable {c : Candidate} {lctx : LayoutContext} {rule : FeeRule} {ctx : RuleContext}
  {m : ChangeMode}

/-- A call for an evaluation `none` ends the search with `.poolTotalOutOfRange`. -/
theorem balanceCall_of_evaluate_eq_none (h : c.evaluate lctx rule ctx m = none) :
    c.balanceCall lctx rule ctx m = .ends .poolTotalOutOfRange := by
  unfold balanceCall
  rw [h]

/-- A call for an evaluation `some (.ok b)` returns `.ok b`. -/
theorem balanceCall_of_evaluate_eq_ok {b : TransactionBalance}
    (h : c.evaluate lctx rule ctx m = some (.ok b)) : c.balanceCall lctx rule ctx m = .ok b := by
  unfold balanceCall
  rw [h]

/-- A call for an evaluation `some (.error err)` with `err.searchError? = some e` ends the search
with `e`. -/
theorem balanceCall_of_searchError?_eq_some {err : ModeError} {e : SearchError}
    (h : c.evaluate lctx rule ctx m = some (.error err)) (hs : err.searchError? = some e) :
    c.balanceCall lctx rule ctx m = .ends e := by
  unfold balanceCall
  rw [h]
  dsimp only
  rw [hs]

/-- A call for an evaluation `some (.error err)` with `err.searchError? = none` returns the failed
test `.fails err`. -/
theorem balanceCall_of_searchError?_eq_none {err : ModeError}
    (h : c.evaluate lctx rule ctx m = some (.error err)) (hs : err.searchError? = none) :
    c.balanceCall lctx rule ctx m = .fails err := by
  unfold balanceCall
  rw [h]
  dsimp only
  rw [hs]

/-- A call returns `.ok b` exactly when the evaluation is `some (.ok b)`. -/
theorem balanceCall_eq_ok_iff (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (b : TransactionBalance) :
    c.balanceCall lctx rule ctx m = .ok b ↔ c.evaluate lctx rule ctx m = some (.ok b) := by
  constructor
  · intro h
    cases hev : c.evaluate lctx rule ctx m with
    | none =>
      rw [balanceCall_of_evaluate_eq_none hev] at h
      nomatch h
    | some r =>
      cases r with
      | ok b' =>
        rw [balanceCall_of_evaluate_eq_ok hev, BalanceCall.ok.injEq] at h
        rw [h]
      | error err =>
        cases hs : err.searchError? with
        | none =>
          rw [balanceCall_of_searchError?_eq_none hev hs] at h
          nomatch h
        | some e =>
          rw [balanceCall_of_searchError?_eq_some hev hs] at h
          nomatch h
  · exact balanceCall_of_evaluate_eq_ok

/-- A call returns `.fails err` exactly when the evaluation is `some (.error err)` and
`err.searchError?` is `none`. -/
theorem balanceCall_eq_fails_iff (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (err : ModeError) :
    c.balanceCall lctx rule ctx m = .fails err ↔
      (c.evaluate lctx rule ctx m = some (.error err) ∧ err.searchError? = none) := by
  constructor
  · intro h
    cases hev : c.evaluate lctx rule ctx m with
    | none =>
      rw [balanceCall_of_evaluate_eq_none hev] at h
      nomatch h
    | some r =>
      cases r with
      | ok b' =>
        rw [balanceCall_of_evaluate_eq_ok hev] at h
        nomatch h
      | error err' =>
        cases hs : err'.searchError? with
        | none =>
          rw [balanceCall_of_searchError?_eq_none hev hs, BalanceCall.fails.injEq] at h
          rw [← h]
          exact ⟨rfl, hs⟩
        | some e =>
          rw [balanceCall_of_searchError?_eq_some hev hs] at h
          nomatch h
  · intro ⟨hev, hs⟩
    exact balanceCall_of_searchError?_eq_none hev hs

/-- A call returns `.ends e` exactly when the evaluation is `none` and `e` is
`.poolTotalOutOfRange`, or the evaluation is `some (.error err)` with
`err.searchError? = some e`. -/
theorem balanceCall_eq_ends_iff (c : Candidate) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) (e : SearchError) :
    c.balanceCall lctx rule ctx m = .ends e ↔
      ((c.evaluate lctx rule ctx m = none ∧ e = .poolTotalOutOfRange) ∨
        ∃ err, c.evaluate lctx rule ctx m = some (.error err) ∧ err.searchError? = some e) := by
  constructor
  · intro h
    cases hev : c.evaluate lctx rule ctx m with
    | none =>
      rw [balanceCall_of_evaluate_eq_none hev, BalanceCall.ends.injEq] at h
      exact Or.inl ⟨rfl, h.symm⟩
    | some r =>
      cases r with
      | ok b' =>
        rw [balanceCall_of_evaluate_eq_ok hev] at h
        nomatch h
      | error err =>
        cases hs : err.searchError? with
        | none =>
          rw [balanceCall_of_searchError?_eq_none hev hs] at h
          nomatch h
        | some e' =>
          rw [balanceCall_of_searchError?_eq_some hev hs, BalanceCall.ends.injEq] at h
          rw [← h]
          exact Or.inr ⟨err, rfl, hs⟩
  · intro h
    cases h with
    | inl hl =>
      obtain ⟨hev, he⟩ := hl
      rw [he]
      exact balanceCall_of_evaluate_eq_none hev
    | inr hr =>
      obtain ⟨err, hev, hs⟩ := hr
      exact balanceCall_of_searchError?_eq_some hev hs

/-! ### Each error that ends a search, in terms of the candidate -/

/-- A call ends the search with `.poolTotalOutOfRange` exactly when some input total of `c` exceeds
`MAX_MONEY`. -/
theorem balanceCall_eq_ends_poolTotalOutOfRange_iff (c : Candidate) (lctx : LayoutContext)
    (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    c.balanceCall lctx rule ctx m = .ends .poolTotalOutOfRange ↔
      ∃ x, MAX_MONEY < c.totals x := by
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
      ((∀ x, c.totals x ≤ MAX_MONEY) ∧ RuleV3 ctx c m ∧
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
      ((∀ x, c.totals x ≤ MAX_MONEY) ∧ RuleV3 ctx c m ∧
        lctx.modeFeeUnder rule ctx m c.counts ≤ MAX_MONEY ∧ MAX_MONEY < sumPools c.totals) := by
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
      ((∃ x, MAX_MONEY < c.totals x) ∨
        (RuleV3 ctx c m ∧ (MAX_MONEY < lctx.modeFeeUnder rule ctx m c.counts ∨
          MAX_MONEY < sumPools c.totals))) := by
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
    by_cases hle : ∀ x, c.totals x ≤ MAX_MONEY
    · cases h with
      | inl hx =>
        obtain ⟨x, hx⟩ := hx
        have := hle x
        omega
      | inr hr =>
        obtain ⟨hv3, hgt⟩ := hr
        by_cases hfee : MAX_MONEY < lctx.modeFeeUnder rule ctx m c.counts
        · exact ⟨_, (balanceCall_eq_ends_feeUnavailable_iff ..).mpr ⟨hle, hv3, hfee⟩⟩
        · have hsum : MAX_MONEY < sumPools c.totals := by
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
theorem balanceCall_ne_ends (e : SearchError) (hsum : sumPools c.totals ≤ MAX_MONEY)
    (hfee : lctx.modeFeeUnder rule ctx m c.counts ≤ MAX_MONEY) :
    c.balanceCall lctx rule ctx m ≠ .ends e := by
  intro h
  rcases (balanceCall_ends_iff ..).mp ⟨e, h⟩ with hx | ⟨_, hgt⟩
  · obtain ⟨x, hx⟩ := hx
    have := le_maxMoney_of_sumPools_le hsum x
    omega
  · omega

/-- Only the error of the fee rule. If the sum of the input totals of `c` is at most `MAX_MONEY`,
and a call ends the search with `e`, then `e` is `.feeUnavailable`, and the mode fee under `rule`
exceeds `MAX_MONEY`. -/
theorem eq_feeUnavailable_of_balanceCall_eq_ends {e : SearchError}
    (hsum : sumPools c.totals ≤ MAX_MONEY) (h : c.balanceCall lctx rule ctx m = .ends e) :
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
    have hle := le_maxMoney_of_sumPools_le hsum x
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
    obtain ⟨inputs, hin⟩ := exists_inputs?_eq_some_of_le (le_maxMoney_of_sumPools_le hadm.inRange)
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

/-- Let `ctx` have the mode fee under `rule`. If a call returns `.fails (.changeBelowThreshold s)`,
then rule V3 holds, the sum of the input totals is at most `MAX_MONEY`, rules V0 and V2 hold, rule
V1 does not admit the surplus of `c` in `m`, and the value of `s` is that surplus. -/
theorem balanceCall_eq_fails_changeBelowThreshold {s : Zatoshis}
    (hfee : ctx.HasModeFee lctx rule)
    (h : c.balanceCall lctx rule ctx m = .fails (.changeBelowThreshold s)) :
    RuleV3 ctx c m ∧ sumPools c.totals ≤ MAX_MONEY ∧ RuleV0 ctx c m ∧ ctx.RuleV2Holds c m ∧
      ¬ m.RuleV1Admits ctx.settings.dustPolicy (ctx.surplus c m) ∧ s.val = ctx.surplus c m := by
  obtain ⟨hev, _⟩ := (balanceCall_eq_fails_iff ..).mp h
  obtain ⟨inputs, hin, hb⟩ := (evaluate_eq_some_iff ..).mp hev
  have hcand := toCandidate_of_inputs?_eq_some hin
  rw [balanceInModeUnder_eq, balanceInMode_eq_changeBelowThreshold_iff
    (ctx.feeAgrees_of_hasModeFee hfee m inputs.counts), hcand] at hb
  obtain ⟨hv3, _, hmax, hv0, hv2, hv1, hs⟩ := hb
  exact ⟨hv3, hmax, hv0, hv2, hv1, hs⟩

end Candidate

end InputSelection
