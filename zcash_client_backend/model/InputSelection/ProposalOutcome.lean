import InputSelection.BalanceCall
import InputSelection.Proposal

/-!
# The outcome of a function that looks for a proposal

This module defines the outcome of a function that looks for a proposal, for any type of reasons for
which there is none (`ProposalOutcome`): a proposal, a failure with its reason or with no reason, or
an error that ends the function. The function for a request with its report has the reasons
`FailureReason` (`RequestOutcome` of the module `FailureReport`). Equality of outcomes is decidable,
and `decide` can evaluate it.

The module also defines the outcome with a function applied to its proposal
(`ProposalOutcome.mapResult`), and the same for the value of a function for a request, which can be
an error of the request (`ProposalOutcome.mapResultOk`). It holds the condition for each value after
the function: only a proposal changes (`ProposalOutcome.mapResultOk_eq_error_iff`,
`ProposalOutcome.mapResultOk_eq_result_iff`, `ProposalOutcome.mapResultOk_eq_failure_iff`,
`ProposalOutcome.mapResultOk_eq_searchError_iff`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The outcome of a function that looks for a proposal. The argument `Reason` is the type of the
reasons for which there is no proposal. -/
inductive ProposalOutcome (Reason : Type) where
  /-- A result: the proposal `proposal`. -/
  | result (proposal : Proposal)
  /-- There is no proposal, for the reason `reason`, or without a reported reason when `reason` is
  `none`. -/
  | failure (reason : Option Reason)
  /-- The error `err` ends the function. -/
  | error (err : SearchError)

/-- Equality of outcomes is decidable when equality of reasons is. Two results are equal exactly
when their proposals are equal; two failures exactly when their reasons are equal; two errors
exactly when their errors are equal. For the proposals, the instance is that of `Proposal`, and
`decide` can evaluate it. -/
instance {Reason : Type} [DecidableEq Reason] : DecidableEq (ProposalOutcome Reason)
  | .result P, .result P' => decidable_of_iff (P = P') (by rw [ProposalOutcome.result.injEq])
  | .failure r, .failure r' => decidable_of_iff (r = r') (by rw [ProposalOutcome.failure.injEq])
  | .error e, .error e' => decidable_of_iff (e = e') (by rw [ProposalOutcome.error.injEq])
  | .result _, .failure _ => isFalse fun h => nomatch h
  | .result _, .error _ => isFalse fun h => nomatch h
  | .failure _, .result _ => isFalse fun h => nomatch h
  | .failure _, .error _ => isFalse fun h => nomatch h
  | .error _, .result _ => isFalse fun h => nomatch h
  | .error _, .failure _ => isFalse fun h => nomatch h

namespace ProposalOutcome

/-! ## The outcome with a function applied to its proposal -/

/-- The outcome with a function applied to its proposal. The argument `f` is the function, and the
last argument is the outcome. For a result with the proposal `P`, the value is the result with
`f P`. A failure and an error stay the same. -/
def mapResult {Reason : Type} (f : Proposal → Proposal) :
    ProposalOutcome Reason → ProposalOutcome Reason
  | .result P => .result (f P)
  | .failure reason => .failure reason
  | .error err => .error err

/-- The value of a function for a request, with a function applied to its proposal. The argument `f`
is the function on proposals, and `value` is the value of the function for a request: an error of
the request, of any type `E`, or an outcome. An error of the request stays the same, and an outcome
has the function applied to its proposal (`ProposalOutcome.mapResult`). -/
def mapResultOk {E Reason : Type} (f : Proposal → Proposal)
    (value : Except E (ProposalOutcome Reason)) : Except E (ProposalOutcome Reason) :=
  value.map (mapResult f)

variable {E Reason : Type} {f : Proposal → Proposal} {value : Except E (ProposalOutcome Reason)}

/-- The value after the function is the error `err` of the request exactly when the value is. -/
theorem mapResultOk_eq_error_iff (err : E) :
    mapResultOk f value = .error err ↔ value = .error err := by
  cases value with
  | error _ => exact Iff.rfl
  | ok _ => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

/-- The value after the function is the result with `P` exactly when the value is a result with some
proposal `R`, and `f R` is `P`. -/
theorem mapResultOk_eq_result_iff (P : Proposal) :
    mapResultOk f value = .ok (.result P) ↔ ∃ R, value = .ok (.result R) ∧ f R = P := by
  cases value with
  | error _ => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  | ok outcome =>
    cases outcome with
    | result R =>
      constructor
      · exact fun h => ⟨R, rfl, ProposalOutcome.result.inj (Except.ok.inj h)⟩
      · intro ⟨R', h, hP⟩
        rw [← hP, ← ProposalOutcome.result.inj (Except.ok.inj h)]
        rfl
    | failure _ => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
    | error _ => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩

/-- The value after the function is the failure with `reason` exactly when the value is. -/
theorem mapResultOk_eq_failure_iff (reason : Option Reason) :
    mapResultOk f value = .ok (.failure reason) ↔ value = .ok (.failure reason) := by
  cases value with
  | error _ => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | ok outcome =>
    cases outcome with
    | result _ => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
    | failure _ => exact Iff.rfl
    | error _ => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

/-- The value after the function is the error `err` that ends the function exactly when the value
is. -/
theorem mapResultOk_eq_searchError_iff (err : SearchError) :
    mapResultOk f value = .ok (.error err) ↔ value = .ok (.error err) := by
  cases value with
  | error _ => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | ok outcome =>
    cases outcome with
    | result _ => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
    | failure _ => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
    | error _ => exact Iff.rfl

end ProposalOutcome

end InputSelection
