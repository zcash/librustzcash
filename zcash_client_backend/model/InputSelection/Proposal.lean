import InputSelection.Attempts
import InputSelection.Balance

/-!
# Proposals

This module defines a proposal (`Proposal`): an attempt, the notes of a candidate in each value
pool, a change mode and a balance. The result of the function for a request with its report is a
proposal (`ProposalOutcome.result` of the module `ProposalOutcome`), and so is a proposal with
further notes (module `FurtherInputs`) and the finished proposal of the proposal of a request
(module `RequestProposal`). The candidate of a proposal is that of its notes and of the transparent
outputs that every candidate of its attempt spends (`Proposal.candidate`). Two proposals are equal
exactly when their four fields are equal, and `decide` can evaluate the equality.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- A proposal: the attempt, the notes of the candidate in each value pool, the change mode, and
the balance that the call of the balance function returns for the candidate in the change mode. -/
structure Proposal where
  /-- The attempt of the proposal. -/
  attempt : Attempt
  /-- The notes of the candidate in each value pool. -/
  notes : Pool → List Note
  /-- The change mode. -/
  changeMode : ChangeMode
  /-- The balance. -/
  balance : TransactionBalance

/-- The candidate of a proposal. The argument `P` is the proposal. The result is the candidate of
the notes of `P` and the transparent outputs that every candidate of the attempt of `P` spends:
`Candidate.ofNotes P.notes P.attempt.outputs`. -/
def Proposal.candidate (P : Proposal) : Candidate :=
  Candidate.ofNotes P.notes P.attempt.outputs

/-- Equality of proposals is decidable. Two proposals are equal exactly when they have the same
attempt, the same notes in each value pool, the same change mode and the same balance. The instance
is the conjunction of the four equalities, so `decide` can evaluate it. -/
instance : DecidableEq Proposal := fun P P' =>
  decidable_of_iff
    (P.attempt = P'.attempt ∧ P.notes = P'.notes ∧ P.changeMode = P'.changeMode ∧
      P.balance = P'.balance) (by
    cases P
    cases P'
    rw [Proposal.mk.injEq])

end InputSelection
