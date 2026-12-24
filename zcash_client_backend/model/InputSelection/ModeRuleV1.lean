import InputSelection.Mode
import InputSelection.ChangeThreshold

/-!
# Rule V1 and the change threshold of a change mode

This module defines rule V1 for a change mode (`ChangeMode.RuleV1Admits`, `ChangeMode.applyRuleV1`)
and the change threshold of a change mode (`ChangeMode.changeThreshold`), also as an amount of type
`Zatoshis` (`ChangeMode.changeThreshold?`), and the condition that a surplus is at least the change
threshold (`ChangeMode.MeetsThreshold`). That condition implies rule V1
(`ChangeMode.MeetsThreshold.ruleV1Admits`), and holds for every greater surplus
(`ChangeMode.MeetsThreshold.mono`).

The module also holds the sums, the ranges and the number of the values of a result of rule V1, the
conditions under which the fee of a result exceeds the fee argument
(`ChangeMode.applyRuleV1_fee_lt_feePaid_iff`, `ChangeMode.applyRuleV1_feePaid_sub_fee_le`), and the
fee of such a result (`ChangeMode.applyRuleV1_feePaid_eq_of_fee_lt`).
-/

namespace InputSelection

namespace ChangeMode

/-- Rule V1 for a change mode. The argument `policy` is the dust output policy, `m` is
the change mode, and `surplus` is the surplus. For the change outputs `outputs` in a value
pool, the proposition is `RuleV1Admits policy outputs surplus`. -/
def RuleV1Admits (policy : DustOutputPolicy) (m : ChangeMode) (surplus : Nat) : Prop :=
  match m with
  | shielded _ outputs => InputSelection.RuleV1Admits policy outputs surplus

/-- Rule V1 for a change mode is decidable. The instance is defined by cases on the change
mode, so `decide` can evaluate it. -/
instance instDecidableRuleV1Admits :
    (policy : DustOutputPolicy) → (m : ChangeMode) → (surplus : Nat) →
      Decidable (RuleV1Admits policy m surplus)
  | policy, shielded _ outputs, surplus =>
    InputSelection.instDecidableRuleV1Admits policy outputs surplus

/-- The result of rule V1 for a change mode. The argument `settings` is the settings of
rule V1, `m` is the change mode, `fee` is the fee under the fee rule, and `surplus` is the
surplus. For the change outputs `outputs` in a value pool, the result is
`ruleV1 settings outputs fee surplus`. -/
def applyRuleV1 (settings : ChangeSettings) (m : ChangeMode) (fee surplus : Nat) :
    Option RuleV1Result :=
  match m with
  | shielded _ outputs => ruleV1 settings outputs fee surplus

/-- `m.applyRuleV1 settings fee surplus` returns a result exactly when
`m.RuleV1Admits settings.dustPolicy surplus` holds. -/
theorem applyRuleV1_isSome_iff (settings : ChangeSettings) (m : ChangeMode)
    (fee surplus : Nat) :
    (m.applyRuleV1 settings fee surplus).isSome ↔ m.RuleV1Admits settings.dustPolicy surplus :=
  match m with
  | shielded _ outputs => ruleV1_isSome_iff settings outputs fee surplus

/-- The values of a result of `m.applyRuleV1 settings fee surplus` plus the fee that the
transaction pays equal `fee + surplus`. -/
theorem applyRuleV1_sum_add_feePaid {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    res.changeValues.sum + res.feePaid = fee + surplus := by
  cases m with
  | shielded _ outputs => exact ruleV1_sum_add_feePaid hres

/-- The values of a result of `m.applyRuleV1 settings fee surplus` sum to at most
`surplus`. -/
theorem applyRuleV1_sum_changeValues_le {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    res.changeValues.sum ≤ surplus := by
  cases m with
  | shielded _ outputs => exact ruleV1_sum_changeValues_le hres

/-- A result of `m.applyRuleV1 settings fee surplus` has one value for each shielded change
output of `m`: the number of its values is `changeCount m.destination`. -/
theorem applyRuleV1_length_changeValues {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    res.changeValues.length = changeCount m.destination := by
  cases m with
  | shielded x outputs => exact ruleV1_length_changeValues_eq_outputCount hres x

/-- Range lemma for the fee that the transaction pays. If `fee + surplus ≤ MAX_MONEY`, then
the fee that a result of `m.applyRuleV1 settings fee surplus` holds is at most
`MAX_MONEY`. -/
theorem applyRuleV1_feePaid_le_maxMoney {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result} (hmax : fee + surplus ≤ MAX_MONEY)
    (hres : m.applyRuleV1 settings fee surplus = some res) : res.feePaid ≤ MAX_MONEY := by
  cases m with
  | shielded _ outputs => exact ruleV1_feePaid_le_maxMoney hmax hres

/-- Range lemma for the values of the change outputs. If `fee + surplus ≤ MAX_MONEY`, then
each value of a result of `m.applyRuleV1 settings fee surplus` is at most `MAX_MONEY`. -/
theorem applyRuleV1_le_maxMoney_of_mem_changeValues {settings : ChangeSettings}
    {m : ChangeMode} {fee surplus : Nat} {res : RuleV1Result}
    (hmax : fee + surplus ≤ MAX_MONEY)
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    ∀ v ∈ res.changeValues, v ≤ MAX_MONEY := by
  cases m with
  | shielded _ outputs => exact ruleV1_le_maxMoney_of_mem_changeValues hmax hres

/-- The transaction pays more than `fee` exactly when `m` has one change output, the dust action
is `addDustToFee`, `0 < surplus`, `surplus < settings.dustPolicy.dustThreshold` and
`surplus ≤ settings.maxSurplusToFee`, for a result of `m.applyRuleV1 settings fee surplus`. -/
theorem applyRuleV1_fee_lt_feePaid_iff {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    fee < res.feePaid ↔
      (m.IsOneShieldedOutput ∧ settings.dustPolicy.action = .addDustToFee ∧ 0 < surplus ∧
        surplus < settings.dustPolicy.dustThreshold ∧ surplus ≤ settings.maxSurplusToFee) := by
  cases m with
  | shielded _ outputs => exact ruleV1_fee_lt_feePaid_iff hres

/-- When the transaction pays more than `fee`, it pays `fee + surplus`, for a result of
`m.applyRuleV1 settings fee surplus`: the change output is worth 0. -/
theorem applyRuleV1_feePaid_eq_of_fee_lt {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) (hlt : fee < res.feePaid) :
    res.feePaid = fee + surplus := by
  cases m with
  | shielded _ outputs =>
    rcases ruleV1_cases hres with ⟨_, hr⟩ | ⟨_, _, _, _, hr⟩ | ⟨_, _, _, hr⟩
    · subst hr
      exact absurd hlt (Nat.lt_irrefl fee)
    · subst hr
      rfl
    · subst hr
      exact absurd hlt (Nat.lt_irrefl fee)

/-- The excess of the fee that a result of `m.applyRuleV1 settings fee surplus` holds over `fee` is
at most `settings.maxSurplusToFee`. -/
theorem applyRuleV1_feePaid_sub_fee_le {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    res.feePaid - fee ≤ settings.maxSurplusToFee := by
  cases m with
  | shielded _ outputs => exact ruleV1_feePaid_sub_fee_le hres

/-- The change threshold of a change mode. The argument `policy` is the dust output policy,
and `m` is the change mode. For the change outputs `outputs` in a value pool, the result
is `changeThreshold policy outputs`. -/
def changeThreshold (policy : DustOutputPolicy) (m : ChangeMode) : Nat :=
  match m with
  | shielded _ outputs => InputSelection.changeThreshold policy outputs

/-- The change threshold of a change mode as an amount of type `Zatoshis`. The argument
`policy` is the dust output policy, and `m` is the change mode. The result is
`Zatoshis.ofNat? (m.changeThreshold policy)`. The value `none` means that the change
threshold exceeds `MAX_MONEY`, so the change threshold has no value of type
`Zatoshis`. -/
def changeThreshold? (policy : DustOutputPolicy) (m : ChangeMode) : Option Zatoshis :=
  Zatoshis.ofNat? (m.changeThreshold policy)

/-- A surplus is at least the change threshold of a change mode. The argument `policy` is the dust
output policy, `m` is the change mode, and `surplus` is the surplus. The proposition is
`m.changeThreshold policy ≤ surplus`. -/
def MeetsThreshold (policy : DustOutputPolicy) (m : ChangeMode) (surplus : Nat) : Prop :=
  m.changeThreshold policy ≤ surplus

/-- `MeetsThreshold` is decidable. -/
instance (policy : DustOutputPolicy) (m : ChangeMode) (surplus : Nat) :
    Decidable (m.MeetsThreshold policy surplus) :=
  inferInstanceAs (Decidable (m.changeThreshold policy ≤ surplus))

/-- A greater surplus is also at least the change threshold: if `m.MeetsThreshold policy surplus`
and `surplus ≤ surplus'`, then `m.MeetsThreshold policy surplus'`. -/
theorem MeetsThreshold.mono {policy : DustOutputPolicy} {m : ChangeMode} {surplus surplus' : Nat}
    (h : m.MeetsThreshold policy surplus) (hle : surplus ≤ surplus') :
    m.MeetsThreshold policy surplus' :=
  Nat.le_trans h hle

/-- Rule V1 holds for a change mode exactly when the surplus is at least the change
threshold, or the surplus is 0 and the change mode has one change output. -/
theorem ruleV1Admits_iff_changeThreshold (policy : DustOutputPolicy) (m : ChangeMode)
    (surplus : Nat) :
    m.RuleV1Admits policy surplus ↔
      (m.MeetsThreshold policy surplus ∨ (surplus = 0 ∧ m.IsOneShieldedOutput)) :=
  match m with
  | shielded _ outputs => InputSelection.ruleV1Admits_iff_changeThreshold policy outputs surplus

/-- Rule V1 holds for every surplus that is at least the change threshold. -/
theorem MeetsThreshold.ruleV1Admits {policy : DustOutputPolicy} {m : ChangeMode} {surplus : Nat}
    (h : m.MeetsThreshold policy surplus) : m.RuleV1Admits policy surplus :=
  (ruleV1Admits_iff_changeThreshold policy m surplus).mpr (Or.inl h)

/-- One change output under a dust action other than `reject` has the change threshold
0. -/
theorem changeThreshold_one_of_ne_reject {policy : DustOutputPolicy}
    (haction : policy.action ≠ .reject) (x : Pool) :
    (shielded x .one).changeThreshold policy = 0 := by
  cases ha : policy.action with
  | reject => exact absurd ha haction
  | allowDustChange =>
    simp only [ChangeMode.changeThreshold, InputSelection.changeThreshold, ha]
  | addDustToFee =>
    simp only [ChangeMode.changeThreshold, InputSelection.changeThreshold, ha]

/-- One change output under `reject` has the policy dust threshold as its change
threshold. -/
theorem changeThreshold_one_of_reject {policy : DustOutputPolicy}
    (haction : policy.action = .reject) (x : Pool) :
    (shielded x .one).changeThreshold policy = policy.dustThreshold := by
  simp only [ChangeMode.changeThreshold, InputSelection.changeThreshold, haction]

end ChangeMode

end InputSelection
