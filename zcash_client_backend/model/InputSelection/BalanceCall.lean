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

The module holds the value of a call for each value of the evaluation
(`Candidate.balanceCall_of_evaluate_eq_none` and the lemmas after it), and the evaluation for each
value of a call (`Candidate.balanceCall_eq_ok_iff`, `Candidate.balanceCall_eq_fails_iff`,
`Candidate.balanceCall_eq_ends_iff`). The facts of a call in terms of the candidate are in the
module `BalanceCallFacts`.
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

end Candidate

end InputSelection
