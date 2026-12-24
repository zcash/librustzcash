import InputSelection.Balance

/-!
# The record of a candidate that fails rule V1

This module defines the record that the wallet keeps of a candidate that passes the limit test in a
change mode and fails the balance test there with `ModeError.changeBelowThreshold`
(`SurplusRecord`), and the record of a failed balance test (`SurplusRecord.ofError?`). The wallet
sets the record in the evaluation of a candidate (module `Evaluation`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The record of a candidate that fails rule V1. The structure holds the candidate, the change mode
in which the candidate passes the limit test and fails the balance test with
`ModeError.changeBelowThreshold`, and the surplus that the error carries: the surplus of the
candidate in that change mode. -/
structure SurplusRecord where
  /-- The candidate. -/
  candidate : Candidate
  /-- The change mode in which the candidate fails rule V1. -/
  changeMode : ChangeMode
  /-- The surplus of the candidate in `changeMode`. -/
  surplus : Zatoshis

/-- The record of a failed balance test. The argument `c` is the candidate, `m` is the change mode,
and `err` is the error of the balance function. The result is the record of `c`, `m` and `s` for
the error `.changeBelowThreshold s`, and `none` for every other error. -/
def SurplusRecord.ofError? (c : Candidate) (m : ChangeMode) : ModeError → Option SurplusRecord
  | .changeBelowThreshold s => some { candidate := c, changeMode := m, surplus := s }
  | _ => none

/-- `SurplusRecord.ofError? c m err` is `some d` exactly when `err` is `.changeBelowThreshold s` and
`d` is the record of `c`, `m` and `s`. -/
theorem SurplusRecord.ofError?_eq_some_iff (c : Candidate) (m : ChangeMode) (err : ModeError)
    (d : SurplusRecord) :
    SurplusRecord.ofError? c m err = some d ↔
      ∃ s, err = .changeBelowThreshold s ∧
        d = { candidate := c, changeMode := m, surplus := s } := by
  cases err with
  | changeBelowThreshold s =>
    constructor
    · intro h
      exact ⟨s, rfl, (Option.some.inj h).symm⟩
    · intro ⟨s', hs, hd⟩
      rw [ModeError.changeBelowThreshold.inj hs, hd]
      rfl
  | changeModeNotPermitted => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  | feeUnavailable => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  | inputTotalOutOfRange => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  | valueTooLow r => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  | closedPoolDeposit x r => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩

end InputSelection
