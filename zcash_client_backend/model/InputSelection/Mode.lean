import InputSelection.ChangeOutputs
import InputSelection.Records
import InputSelection.TransparentChange

/-!
# Change modes

This module defines change modes (`ChangeMode`): shielded change, transparent change, and a change
mode without a change output. It defines the change destination (`ChangeMode.destination`), the
number of change outputs (`ChangeMode.outputCount`) and three predicates: a change mode with a
change output (`ChangeMode.HasChangeOutput`), a split change mode (`ChangeMode.IsSplit`) and a
change mode with one shielded change output (`ChangeMode.IsOneShieldedOutput`). The change mode
without a split is `ChangeMode.withoutSplit`, and the split of a change mode is `ChangeMode.split?`.
A change mode without a change output holds its successor (`Successor`, `ChangeMode.successor?`), a
change mode with one change output (`Successor.toMode`, with the theorems after it). The sizes of
the transparent change outputs of a change mode are `ChangeMode.transparentOutputSizes`. The kind of
the record that the wallet sets for a change mode is `ChangeMode.recordKind` (kinds: module
`Records`). Rule V1 for a change mode is in the module `ModeRuleV1`.
-/

namespace InputSelection

/-- The successor of a change mode without a change output: a change mode with one change output.
The change goes to one shielded change output, or to one transparent change output. -/
inductive Successor where
  /-- One shielded change output in the value pool `pool`. -/
  | shielded (pool : Pool)
  /-- The one transparent change output `output`. -/
  | transparent (output : TransparentChange)
  deriving DecidableEq, Repr

/-- A change mode: where the change of a transaction goes, and in how many change outputs. The
change goes to shielded change outputs in one value pool, or to one transparent change output, or
the transaction has no change output. Two change modes without a change output and with different
successors are different change modes. -/
inductive ChangeMode where
  /-- Shielded change: the change outputs `outputs` in the value pool `pool`. -/
  | shielded (pool : Pool) (outputs : ChangeOutputs)
  /-- Transparent change: the one transparent change output `output`. -/
  | transparent (output : TransparentChange)
  /-- No change output. The value `successor?` is the successor: the change mode with one change
  output directly after this one in the list of the change strategy without splits, and `none` when
  this change mode is the last of that list. -/
  | noChangeOutput (successor? : Option Successor)
  deriving DecidableEq, Repr

namespace ChangeMode

/-- The change destination of a change mode. The argument `m` is the change mode. For the change
outputs `outputs` in the value pool `x`, the result is `some (outputs.toShieldedChange x)`. For
transparent change and for a change mode without a change output, the result is `none`. -/
def destination (m : ChangeMode) : ChangeDestination :=
  match m with
  | shielded x outputs => some (outputs.toShieldedChange x)
  | transparent _ => none
  | noChangeOutput _ => none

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

/-- The number of change outputs of a change mode, shielded or transparent. The argument `m` is the
change mode. The result is `outputs.count` for the shielded change outputs `outputs`, 1 for
transparent change, and 0 for a change mode without a change output. -/
def outputCount (m : ChangeMode) : Nat :=
  match m with
  | shielded _ outputs => outputs.count
  | transparent _ => 1
  | noChangeOutput _ => 0

/-- A change mode with a change output, shielded or transparent. The argument `m` is the change
mode. The proposition is true for shielded change and for transparent change, and false for a change
mode without a change output. -/
def HasChangeOutput (m : ChangeMode) : Prop :=
  match m with
  | shielded _ _ => True
  | transparent _ => True
  | noChangeOutput _ => False

/-- `HasChangeOutput` is decidable. The instance is defined by cases on the change mode, so `decide`
can evaluate it. -/
instance instDecidableHasChangeOutput : (m : ChangeMode) → Decidable m.HasChangeOutput
  | shielded _ _ => instDecidableTrue
  | transparent _ => instDecidableTrue
  | noChangeOutput _ => instDecidableFalse

/-- A split change mode: a change mode with two or more change outputs. The argument `m` is the
change mode. For the change outputs `outputs` in a value pool, the proposition is `outputs ≠ .one`.
Transparent change is not a split, and neither is a change mode without a change output. -/
def IsSplit (m : ChangeMode) : Prop :=
  match m with
  | shielded _ outputs => outputs ≠ .one
  | transparent _ => False
  | noChangeOutput _ => False

/-- `IsSplit` is decidable. The instance is defined by cases on the change mode, so
`decide` can evaluate it. -/
instance instDecidableIsSplit : (m : ChangeMode) → Decidable m.IsSplit
  | shielded _ outputs => inferInstanceAs (Decidable (outputs ≠ .one))
  | transparent _ => instDecidableFalse
  | noChangeOutput _ => instDecidableFalse

/-- A change mode with one shielded change output. The argument `m` is the change mode. For the
change outputs `outputs` in a value pool, the proposition is `outputs = .one`. The proposition is
false for transparent change and for a change mode without a change output. -/
def IsOneShieldedOutput (m : ChangeMode) : Prop :=
  match m with
  | shielded _ outputs => outputs = .one
  | transparent _ => False
  | noChangeOutput _ => False

/-- `IsOneShieldedOutput` is decidable. The instance is defined by cases on the change mode, so
`decide` can evaluate it. -/
instance instDecidableIsOneShieldedOutput : (m : ChangeMode) → Decidable m.IsOneShieldedOutput
  | shielded _ outputs => inferInstanceAs (Decidable (outputs = .one))
  | transparent _ => instDecidableFalse
  | noChangeOutput _ => instDecidableFalse

/-- A change mode with one shielded change output is `shielded x .one` for some value pool `x`. -/
theorem IsOneShieldedOutput.exists_eq {m : ChangeMode} (h : m.IsOneShieldedOutput) :
    ∃ x, m = shielded x .one := by
  cases m with
  | shielded x outputs =>
    have ho : outputs = .one := h
    exact ⟨x, by rw [ho]⟩
  | transparent _ => exact h.elim
  | noChangeOutput _ => exact h.elim

/-- A split is `shielded x (.split s)` for some value pool `x` and some `s`. -/
theorem IsSplit.exists_eq {m : ChangeMode} (h : m.IsSplit) : ∃ x s, m = shielded x (.split s) := by
  cases m with
  | shielded x outputs =>
    cases outputs with
    | one => exact absurd rfl h
    | split s => exact ⟨x, s, rfl⟩
  | transparent _ => exact h.elim
  | noChangeOutput _ => exact h.elim

/-- The split of a change mode. The argument `m` is the change mode. For the change outputs
`.split s` in a value pool, the result is `some s`. For every other change mode, it is `none`. -/
def split? (m : ChangeMode) : Option Split :=
  match m with
  | shielded _ .one => none
  | shielded _ (.split s) => some s
  | transparent _ => none
  | noChangeOutput _ => none

/-- `m.split?` is `some s` exactly when `m` is the split `s` in some value pool. -/
theorem split?_eq_some_iff (m : ChangeMode) (s : Split) :
    m.split? = some s ↔ ∃ x, m = shielded x (.split s) := by
  constructor
  · intro h
    cases m with
    | shielded x outputs =>
      cases outputs with
      | one => nomatch h
      | split s' => exact ⟨x, by rw [Option.some.inj h]⟩
    | transparent _ => nomatch h
    | noChangeOutput _ => nomatch h
  · intro ⟨_, h⟩
    rw [h]
    rfl

/-- The change mode without a split. The argument `m` is the change mode. For change outputs in the
value pool `x`, the result is one change output in `x`. For transparent change and for a change mode
without a change output, the result is `m`: a change mode without a change output keeps its
successor. -/
def withoutSplit (m : ChangeMode) : ChangeMode :=
  match m with
  | shielded x _ => shielded x .one
  | transparent o => transparent o
  | noChangeOutput successor? => noChangeOutput successor?

/-- A change mode that is not a split is its own `withoutSplit`: if `¬ m.IsSplit`, then
`m.withoutSplit = m`. -/
theorem withoutSplit_eq_self {m : ChangeMode} (h : ¬ m.IsSplit) : m.withoutSplit = m := by
  cases m with
  | shielded x outputs =>
    have ho : outputs = .one := Decidable.of_not_not h
    rw [ho]
    rfl
  | transparent _ => rfl
  | noChangeOutput _ => rfl

/-- `m.withoutSplit` is not a split. -/
theorem not_isSplit_withoutSplit (m : ChangeMode) : ¬ m.withoutSplit.IsSplit :=
  match m with
  | shielded _ _ => fun h => h rfl
  | transparent _ => id
  | noChangeOutput _ => id

/-- The change of `m.withoutSplit` goes to the value pool of the change of `m`. -/
theorem changePool_withoutSplit (m : ChangeMode) :
    changePool m.withoutSplit.destination = changePool m.destination :=
  match m with
  | shielded _ _ => rfl
  | transparent _ => rfl
  | noChangeOutput _ => rfl

/-- In each value pool, a transaction with the change mode `m.withoutSplit` has at most the outputs
of a transaction with the change mode `m`, for the payouts `po`. -/
theorem outputCountIn_withoutSplit_le (m : ChangeMode) (po : Payouts) (x : Pool) :
    po.outputCountIn m.withoutSplit.destination x ≤ po.outputCountIn m.destination x := by
  cases m with
  | shielded y outputs =>
    refine ChangeOutputs.outputCountIn_toShieldedChange_le po ?_ y x
    rw [ChangeOutputs.count_one]
    exact ChangeOutputs.count_pos outputs
  | transparent _ => exact Nat.le_refl _
  | noChangeOutput _ => exact Nat.le_refl _

/-- The successor of a change mode without a change output: a change mode with one change output,
whose mode fee and dust cutoff the wallet uses in rule V1 (`SurplusToFee`). The argument `m` is the
change mode. For `noChangeOutput successor?`, the result is `successor?`. Shielded change and
transparent change have a change output, so the result is `none` for them. -/
def successor? (m : ChangeMode) : Option Successor :=
  match m with
  | shielded _ _ => none
  | transparent _ => none
  | noChangeOutput successor? => successor?

/-- The serialized sizes in bytes of the transparent change outputs of a change mode. The argument
`m` is the change mode. Shielded change and a change mode without a change output have no
transparent change output, so the result is the empty list for them. For transparent change, the
list has the size of the change output. -/
def transparentOutputSizes (m : ChangeMode) : List Nat :=
  match m with
  | shielded _ _ => []
  | transparent o => [o.size]
  | noChangeOutput _ => []

/-- The two forms of the sizes of the transparent change outputs. Either `m.transparentOutputSizes`
is empty, or `m` is the change mode with a transparent change output `o`, and
`m.transparentOutputSizes = [o.size]`. -/
theorem transparentOutputSizes_cases (m : ChangeMode) :
    m.transparentOutputSizes = [] ∨
      ∃ o, m = .transparent o ∧ m.transparentOutputSizes = [o.size] :=
  match m with
  | shielded _ _ => Or.inl rfl
  | transparent o => Or.inr ⟨o, rfl, rfl⟩
  | noChangeOutput _ => Or.inl rfl

/-- `m.withoutSplit` has the transparent change outputs of `m`. -/
theorem transparentOutputSizes_withoutSplit (m : ChangeMode) :
    m.withoutSplit.transparentOutputSizes = m.transparentOutputSizes :=
  match m with
  | shielded _ _ => rfl
  | transparent _ => rfl
  | noChangeOutput _ => rfl

/-- The kind of the record that the wallet sets for a change mode in which a candidate fails rule
V1. The argument `m` is the change mode. The result is `RecordKind.withChange` for shielded change
and for transparent change, and `RecordKind.withoutChange` for a change mode without a change
output. -/
def recordKind (m : ChangeMode) : RecordKind :=
  match m with
  | shielded _ _ => .withChange
  | transparent _ => .withChange
  | noChangeOutput _ => .withoutChange

/-- A change mode has the kind `RecordKind.withoutChange` exactly when it has no change output. -/
theorem recordKind_eq_withoutChange_iff (m : ChangeMode) :
    m.recordKind = .withoutChange ↔ ¬ m.HasChangeOutput :=
  match m with
  | shielded _ _ => ⟨fun h => (nomatch h), fun h => absurd trivial h⟩
  | transparent _ => ⟨fun h => (nomatch h), fun h => absurd trivial h⟩
  | noChangeOutput _ => ⟨fun _ => id, fun _ => rfl⟩

/-- A change mode without a change output is `noChangeOutput successor?` for some `successor?`. -/
theorem exists_eq_of_not_hasChangeOutput {m : ChangeMode} (h : ¬ m.HasChangeOutput) :
    ∃ successor?, m = noChangeOutput successor? :=
  match m, h with
  | shielded _ _, h => absurd trivial h
  | transparent _, h => absurd trivial h
  | noChangeOutput successor?, _ => ⟨successor?, rfl⟩

/-- A change mode with a successor has no change output. -/
theorem not_hasChangeOutput_of_successor? {m : ChangeMode} {s : Successor}
    (h : m.successor? = some s) : ¬ m.HasChangeOutput :=
  match m, h with
  | noChangeOutput _, _ => id

end ChangeMode

/-- The change mode of a successor. The argument `s` is the successor. The result has the one change
output of `s`: one shielded change output in its value pool, or its transparent change output. -/
def Successor.toMode (s : Successor) : ChangeMode :=
  match s with
  | shielded x => .shielded x .one
  | transparent o => .transparent o

/-- The change mode of a successor is not a split: `¬ s.toMode.IsSplit` holds for every successor
`s`. -/
theorem Successor.not_isSplit_toMode (s : Successor) : ¬ s.toMode.IsSplit :=
  match s with
  | shielded _ => fun h => h rfl
  | transparent _ => id

/-- The change mode of a successor has a change output: `s.toMode.HasChangeOutput` holds for every
successor `s`. -/
theorem Successor.hasChangeOutput_toMode (s : Successor) : s.toMode.HasChangeOutput :=
  match s with
  | shielded _ => trivial
  | transparent _ => trivial

/-- The change of the change mode of the successor `s` goes to the value pool `x` exactly when `s`
is one shielded change output in `x`: `changePool s.toMode.destination = some x` holds exactly when
`s = .shielded x`. -/
theorem Successor.changePool_destination_toMode_iff (s : Successor) (x : Pool) :
    changePool s.toMode.destination = some x ↔ s = .shielded x :=
  match s with
  | shielded _ => ⟨fun h => congrArg shielded (Option.some.inj h),
      fun h => congrArg some (shielded.inj h)⟩
  | transparent _ => ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

/-- The change mode of the successor `s` is the change mode with the transparent change output `o`
exactly when `s` is that output: `s.toMode = .transparent o` holds exactly when
`s = .transparent o`. -/
theorem Successor.toMode_eq_transparent_iff (s : Successor) (o : TransparentChange) :
    s.toMode = .transparent o ↔ s = .transparent o :=
  match s with
  | shielded _ => ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | transparent _ => ⟨fun h => congrArg transparent (ChangeMode.transparent.inj h),
      fun h => congrArg ChangeMode.transparent (transparent.inj h)⟩

end InputSelection
