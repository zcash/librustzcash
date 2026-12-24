import InputSelection.RuleV1
import InputSelection.TransparentChange

/-!
# Rule V1 for a transparent change output

This module defines what the wallet does with the surplus of a transaction whose change goes to one
transparent change output. Write `T` for the policy dust threshold of the change output
(`DustOutputPolicy.transparentDustThreshold`), `D` for its relay dust threshold
(`relayDustThreshold`) and `r` for the surplus.

| Dust action | Admits | Value of the change output | Fee that the transaction pays |
|---|---|---|---|
| `reject` | `max D T ≤ r` | `r` | `fee` |
| `allowDustChange` | `D ≤ r` | `r` | `fee` |
| `addDustToFee` | `max D T ≤ r` | `r` | `fee` |

The greater of `D` and `T` is the dust cutoff of the change output
(`DustOutputPolicy.transparentDustCutoff`). The least surplus that the wallet admits is the change
threshold (`transparentChangeThreshold`). It is at least `D`
(`relayDustThreshold_le_transparentChangeThreshold`), and `D` is positive. So the change output is
never worth 0 and never less than `D`, and the transaction never pays more than `fee`.

The thresholds are natural numbers. A change threshold can exceed `MAX_MONEY`: no surplus of a
candidate within the range of amounts then reaches it.
-/

namespace InputSelection

/-- The dust cutoff of a transparent change output: the greater of its relay dust threshold and its
policy dust threshold. The argument `policy` is the dust output policy, and `o` is the change
output. The wallet does not create a change output that would hold less, unless the dust action is
`allowDustChange`. -/
def DustOutputPolicy.transparentDustCutoff (policy : DustOutputPolicy) (o : TransparentChange) :
    Nat :=
  max (relayDustThreshold o.size) (policy.transparentDustThreshold o.inputClass)

/-- The change threshold of a transparent change output: the least surplus that the wallet admits.
The argument `policy` is the dust output policy, and `o` is the change output. The result is the
relay dust threshold of `o` under `allowDustChange`, and the dust cutoff of `o` under `reject` and
`addDustToFee`. -/
def transparentChangeThreshold (policy : DustOutputPolicy) (o : TransparentChange) : Nat :=
  match policy.action with
  | .reject => policy.transparentDustCutoff o
  | .allowDustChange => relayDustThreshold o.size
  | .addDustToFee => policy.transparentDustCutoff o

/-- The change threshold of a transparent change output is at least its relay dust threshold, under
every dust action. -/
theorem relayDustThreshold_le_transparentChangeThreshold (policy : DustOutputPolicy)
    (o : TransparentChange) :
    relayDustThreshold o.size ≤ transparentChangeThreshold policy o := by
  unfold transparentChangeThreshold DustOutputPolicy.transparentDustCutoff
  cases policy.action with
  | reject => exact Nat.le_max_left _ _
  | allowDustChange => exact Nat.le_refl _
  | addDustToFee => exact Nat.le_max_left _ _

/-- Rule V1 for a transparent change output. The argument `policy` is the dust output policy, `o` is
the change output, `fee` is the fee under the fee rule for the layout, and `surplus` is the surplus.
When the surplus is at least the change threshold of `o`, the change output is worth the whole
surplus, and the transaction pays `fee`. Otherwise the result is `none`: the wallet does not admit
the surplus. -/
def transparentRuleV1 (policy : DustOutputPolicy) (o : TransparentChange) (fee surplus : Nat) :
    Option RuleV1Result :=
  if transparentChangeThreshold policy o ≤ surplus then
    some { changeValues := [surplus], feePaid := fee }
  else
    none

/-- Rule V1 for a transparent change output returns `res` exactly when the surplus is at least the
change threshold and `res` has the one change value `surplus` and the fee `fee`. So the transaction
pays exactly `fee`. -/
theorem transparentRuleV1_eq_some_iff (policy : DustOutputPolicy) (o : TransparentChange)
    (fee surplus : Nat) (res : RuleV1Result) :
    transparentRuleV1 policy o fee surplus = some res ↔
      (transparentChangeThreshold policy o ≤ surplus ∧
        res = { changeValues := [surplus], feePaid := fee }) := by
  unfold transparentRuleV1
  by_cases h : transparentChangeThreshold policy o ≤ surplus
  · rw [ite_eq_left h, Option.some.injEq]
    exact ⟨fun heq => ⟨h, heq.symm⟩, fun ⟨_, heq⟩ => heq.symm⟩
  · rw [ite_eq_right h]
    exact ⟨fun hn => (nomatch hn), fun ⟨hle, _⟩ => absurd hle h⟩

/-- A result of rule V1 for a transparent change output has the one change value `surplus` and the
fee `fee`. -/
theorem eq_of_transparentRuleV1_eq_some {policy : DustOutputPolicy} {o : TransparentChange}
    {fee surplus : Nat} {res : RuleV1Result}
    (h : transparentRuleV1 policy o fee surplus = some res) :
    res = { changeValues := [surplus], feePaid := fee } :=
  ((transparentRuleV1_eq_some_iff ..).mp h).2

/-- Rule V1 for a transparent change output returns a result exactly when the surplus is at least
the change threshold. -/
theorem transparentRuleV1_isSome_iff (policy : DustOutputPolicy) (o : TransparentChange)
    (fee surplus : Nat) :
    (transparentRuleV1 policy o fee surplus).isSome ↔
      transparentChangeThreshold policy o ≤ surplus := by
  rw [Option.isSome_iff_exists]
  exact ⟨fun ⟨res, h⟩ => ((transparentRuleV1_eq_some_iff ..).mp h).1,
    fun h => ⟨_, (transparentRuleV1_eq_some_iff ..).mpr ⟨h, rfl⟩⟩⟩

end InputSelection
