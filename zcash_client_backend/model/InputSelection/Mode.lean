import InputSelection.ChangeOutputs
import InputSelection.Records

/-!
# Change modes

This module defines change modes (`ChangeMode`), with the change destination
(`ChangeMode.destination`) and two predicates: a split change mode (`ChangeMode.IsSplit`) and a
change mode with one shielded change output (`ChangeMode.IsOneShieldedOutput`). The change mode
without a split is `ChangeMode.withoutSplit`. The sizes of the transparent change outputs of a
change mode are `ChangeMode.transparentOutputSizes`. The kind of the record that the wallet sets for
a change mode is `ChangeMode.recordKind` (kinds: module `Records`). Rule V1 for a change mode is in
the module `ModeRuleV1`.
-/

namespace InputSelection

/-- A change mode: where the change of a transaction goes, and in how many change
outputs. In this model, every change mode has shielded change outputs in one value
pool. -/
inductive ChangeMode where
  /-- Shielded change: the change outputs `outputs` in the value pool `pool`. -/
  | shielded (pool : Pool) (outputs : ChangeOutputs)
  deriving DecidableEq, Repr

namespace ChangeMode

/-- The change destination of a change mode. The argument `m` is the change mode. For the
change outputs `outputs` in the value pool `x`, the result is
`some (outputs.toShieldedChange x)`. -/
def destination (m : ChangeMode) : ChangeDestination :=
  match m with
  | shielded x outputs => some (outputs.toShieldedChange x)

/-- The change destination of the change outputs `outputs` in the value pool `x` is
`some (outputs.toShieldedChange x)`. -/
@[simp]
theorem destination_shielded (x : Pool) (outputs : ChangeOutputs) :
    (shielded x outputs).destination = some (outputs.toShieldedChange x) :=
  rfl

/-- The change of the change mode `shielded x outputs` goes to the value pool `x`. -/
theorem changePool_destination_shielded (x : Pool) (outputs : ChangeOutputs) :
    changePool (shielded x outputs).destination = some x :=
  rfl

/-- A split change mode: a change mode with two or more change outputs. The argument `m` is the
change mode. For the change outputs `outputs` in a value pool, the proposition is
`outputs ≠ .one`. -/
def IsSplit (m : ChangeMode) : Prop :=
  match m with
  | shielded _ outputs => outputs ≠ .one

/-- `IsSplit` is decidable. The instance is defined by cases on the change mode, so
`decide` can evaluate it. -/
instance instDecidableIsSplit : (m : ChangeMode) → Decidable m.IsSplit
  | shielded _ outputs => inferInstanceAs (Decidable (outputs ≠ .one))

/-- A change mode with one shielded change output. The argument `m` is the change mode. For the
change outputs `outputs` in a value pool, the proposition is `outputs = .one`. -/
def IsOneShieldedOutput (m : ChangeMode) : Prop :=
  match m with
  | shielded _ outputs => outputs = .one

/-- `IsOneShieldedOutput` is decidable. The instance is defined by cases on the change mode, so
`decide` can evaluate it. -/
instance instDecidableIsOneShieldedOutput : (m : ChangeMode) → Decidable m.IsOneShieldedOutput
  | shielded _ outputs => inferInstanceAs (Decidable (outputs = .one))

/-- A change mode with one shielded change output is `shielded x .one` for some value pool `x`. -/
theorem IsOneShieldedOutput.exists_eq {m : ChangeMode} (h : m.IsOneShieldedOutput) :
    ∃ x, m = shielded x .one := by
  cases m with
  | shielded x outputs =>
    have ho : outputs = .one := h
    exact ⟨x, by rw [ho]⟩

/-- A split is `shielded x (.split s)` for some value pool `x` and some `s`. -/
theorem IsSplit.exists_eq {m : ChangeMode} (h : m.IsSplit) : ∃ x s, m = shielded x (.split s) := by
  cases m with
  | shielded x outputs =>
    cases outputs with
    | one => exact absurd rfl h
    | split s => exact ⟨x, s, rfl⟩

/-- The change mode without a split. The argument `m` is the change mode. For change outputs in the
value pool `x`, the result is one change output in `x`. -/
def withoutSplit (m : ChangeMode) : ChangeMode :=
  match m with
  | shielded x _ => shielded x .one

/-- A change mode that is not a split is its own `withoutSplit`: if `¬ m.IsSplit`, then
`m.withoutSplit = m`. -/
theorem withoutSplit_eq_self {m : ChangeMode} (h : ¬ m.IsSplit) : m.withoutSplit = m := by
  cases m with
  | shielded x outputs =>
    have ho : outputs = .one := Decidable.of_not_not h
    rw [ho]
    rfl

/-- `m.withoutSplit` is not a split. -/
theorem not_isSplit_withoutSplit (m : ChangeMode) : ¬ m.withoutSplit.IsSplit :=
  match m with
  | shielded _ _ => fun h => h rfl

/-- The change of `m.withoutSplit` goes to the value pool of the change of `m`. -/
theorem changePool_withoutSplit (m : ChangeMode) :
    changePool m.withoutSplit.destination = changePool m.destination :=
  match m with
  | shielded _ _ => rfl

/-- In each value pool, a transaction with the change mode `m.withoutSplit` has at most the outputs
of a transaction with the change mode `m`, for the payouts `po`. -/
theorem outputCountIn_withoutSplit_le (m : ChangeMode) (po : Payouts) (x : Pool) :
    po.outputCountIn m.withoutSplit.destination x ≤ po.outputCountIn m.destination x := by
  cases m with
  | shielded y outputs =>
    refine ChangeOutputs.outputCountIn_toShieldedChange_le po ?_ y x
    rw [ChangeOutputs.count_one]
    exact ChangeOutputs.count_pos outputs

/-- The serialized sizes in bytes of the transparent change outputs of a change mode. The argument
`m` is the change mode. Shielded change has no transparent output, so the result is the empty list.
-/
def transparentOutputSizes (m : ChangeMode) : List Nat :=
  match m with
  | shielded _ _ => []

/-- `m.withoutSplit` has the transparent change outputs of `m`. -/
theorem transparentOutputSizes_withoutSplit (m : ChangeMode) :
    m.withoutSplit.transparentOutputSizes = m.transparentOutputSizes :=
  match m with
  | shielded _ _ => rfl

/-- The kind of the record that the wallet sets for a change mode in which the change of a candidate
would be dust. The argument `m` is the change mode. Shielded change has a change output, so the
result is `RecordKind.withChange`. -/
def recordKind (m : ChangeMode) : RecordKind :=
  match m with
  | shielded _ _ => .withChange

/-- Every change mode has the kind `RecordKind.withChange`. -/
theorem recordKind_eq (m : ChangeMode) : m.recordKind = .withChange :=
  match m with
  | shielded _ _ => rfl

end ChangeMode

end InputSelection
