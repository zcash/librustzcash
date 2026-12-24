import InputSelection.ChangeOutputs

/-!
# Change modes

This module defines change targets (`ChangeTarget`) and change modes (`ChangeMode`), with the change
target (`ChangeMode.target`), the change destination (`ChangeMode.destination`) and two predicates:
a split change mode (`ChangeMode.IsSplit`) and a change mode with one shielded change output
(`ChangeMode.IsOneShieldedOutput`). The change mode without a split is `ChangeMode.withoutSplit`.
Rule V1 for a change mode is in the module `ModeRuleV1`.
-/

namespace InputSelection

/-- The change target of a change mode: the kind of change, and for shielded change the
value pool of the change outputs. The wallet compares change targets under rule V3.

A change target is not a change destination (`ChangeDestination`). Rule V2 uses the change
destination, which describes only the shielded change outputs. Transparent change and no
change output have the same change destination `none`. The change target is the value
that the wallet compares under rule V3, so these two kinds of change can have different
change targets. In this model every change target is shielded change in one value
pool. -/
inductive ChangeTarget where
  /-- Shielded change outputs in the value pool `pool`. -/
  | shielded (pool : Pool)
  deriving DecidableEq, Repr

/-- The value pool of the shielded change of a change target. The argument `target` is
the change target. For shielded change in the value pool `x`, the result is `some x`. -/
def ChangeTarget.pool? (target : ChangeTarget) : Option Pool :=
  match target with
  | shielded x => some x

/-- A change mode: where the change of a transaction goes, and in how many change
outputs. In this model, every change mode has shielded change outputs in one value
pool. -/
inductive ChangeMode where
  /-- Shielded change: the change outputs `outputs` in the value pool `pool`. -/
  | shielded (pool : Pool) (outputs : ChangeOutputs)
  deriving DecidableEq, Repr

namespace ChangeMode

/-- The change target of a change mode. The argument `m` is the change mode. For the
change outputs `outputs` in the value pool `x`, the result is `ChangeTarget.shielded x`.
The number of change outputs and their least values are not part of the change
target. -/
def target (m : ChangeMode) : ChangeTarget :=
  match m with
  | shielded x _ => .shielded x

/-- The change destination of a change mode. The argument `m` is the change mode. For the
change outputs `outputs` in the value pool `x`, the result is
`some (outputs.toShieldedChange x)`. -/
def destination (m : ChangeMode) : ChangeDestination :=
  match m with
  | shielded x outputs => some (outputs.toShieldedChange x)

/-- The change target of the change outputs `outputs` in the value pool `x` is
`ChangeTarget.shielded x`. -/
@[simp]
theorem target_shielded (x : Pool) (outputs : ChangeOutputs) :
    (shielded x outputs).target = .shielded x :=
  rfl

/-- The change destination of the change outputs `outputs` in the value pool `x` is
`some (outputs.toShieldedChange x)`. -/
@[simp]
theorem destination_shielded (x : Pool) (outputs : ChangeOutputs) :
    (shielded x outputs).destination = some (outputs.toShieldedChange x) :=
  rfl

/-- The value pool of the change of a change mode is the value pool of its change target:
`changePool m.destination = m.target.pool?`. -/
theorem changePool_destination (m : ChangeMode) : changePool m.destination = m.target.pool? :=
  match m with
  | shielded _ _ => rfl

/-- Two change modes with the same change target have their change in the same value
pool. -/
theorem changePool_destination_eq_of_target_eq {m m' : ChangeMode}
    (h : m'.target = m.target) : changePool m'.destination = changePool m.destination := by
  rw [changePool_destination, changePool_destination, h]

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

/-- `m.withoutSplit` has the change target of `m`. -/
theorem target_withoutSplit (m : ChangeMode) : m.withoutSplit.target = m.target :=
  match m with
  | shielded _ _ => rfl

/-- Two change modes with the same change target that are not splits are equal: if
`m'.target = m.target`, `¬ m.IsSplit` and `¬ m'.IsSplit`, then `m' = m`. -/
theorem eq_of_target_eq_of_not_isSplit {m m' : ChangeMode} (htarget : m'.target = m.target)
    (hm : ¬ m.IsSplit) (hm' : ¬ m'.IsSplit) : m' = m := by
  cases m with
  | shielded x outputs =>
    cases m' with
    | shielded y outputs' =>
      have hxy : y = x := ChangeTarget.shielded.inj htarget
      have ho : outputs = .one := Decidable.of_not_not hm
      have ho' : outputs' = .one := Decidable.of_not_not hm'
      rw [hxy, ho, ho']

end ChangeMode

end InputSelection
