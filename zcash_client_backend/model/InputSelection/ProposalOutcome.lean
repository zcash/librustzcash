import InputSelection.BalanceCall
import InputSelection.Proposal

/-!
# The outcome of a function that looks for a proposal

This module defines the outcome of a function that looks for a proposal, for any type of reasons for
which there is none (`ProposalOutcome`): a proposal, a failure with its reason or with no reason, or
an error that ends the function. The function for a request with its report has the reasons
`FailureReason` (`RequestOutcome` of the module `FailureReport`). Equality of outcomes is decidable,
and `decide` can evaluate it.

No definition of this module names a particular value pool.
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

end InputSelection
