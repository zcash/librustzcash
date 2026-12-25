import InputSelection.RuleV1

/-!
# The least surplus that one shielded change output has whole

Under rule V1, one shielded change output need not have the whole surplus. Under the dust action
`addDustToFee`, the wallet adds to the fee a surplus that is less than the policy dust threshold and
at most the cap `maxSurplusToFee`. Under `reject`, the wallet refuses a positive surplus that is
less than the policy dust threshold. This module defines the least surplus from which the change
output has the whole surplus and the transaction pays exactly the fee
(`ChangeSettings.wholeSurplusThreshold`), and holds the theorem that a positive surplus has this
property exactly when it is at least that number (`ruleV1_one_eq_whole_iff`).
-/

namespace InputSelection

/-- The least surplus from which one shielded change output has the whole surplus. The argument
`settings` is the settings of rule V1. The result is the policy dust threshold under `reject`, 0
under `allowDustChange`, and under `addDustToFee` the lesser of the policy dust threshold and
`settings.maxSurplusToFee + 1`. -/
def ChangeSettings.wholeSurplusThreshold (settings : ChangeSettings) : Nat :=
  match settings.dustPolicy.action with
  | .reject => settings.dustPolicy.dustThreshold
  | .allowDustChange => 0
  | .addDustToFee => min settings.dustPolicy.dustThreshold (settings.maxSurplusToFee + 1)

/-- Under rule V1 with a positive surplus, one shielded change output has the whole surplus and the
transaction pays exactly the fee `fee`, exactly when the surplus is at least
`settings.wholeSurplusThreshold`. -/
theorem ruleV1_one_eq_whole_iff {settings : ChangeSettings} {surplus : Nat} (hpos : 0 < surplus)
    (fee : Nat) :
    ruleV1 settings .one fee surplus = some { changeValues := [surplus], feePaid := fee } ↔
      settings.wholeSurplusThreshold ≤ surplus := by
  unfold ChangeSettings.wholeSurplusThreshold
  cases haction : settings.dustPolicy.action with
  | reject =>
    dsimp only
    constructor
    · intro h
      have hsome := (ruleV1_one_reject_isSome_iff haction fee surplus).mp (by rw [h]; rfl)
      omega
    · exact fun h => ruleV1_one_reject haction fee (Or.inr h)
  | allowDustChange =>
    exact ⟨fun _ => Nat.zero_le _, fun _ => ruleV1_one_allowDustChange haction fee surplus⟩
  | addDustToFee =>
    dsimp only
    constructor
    · intro h
      apply Nat.le_of_not_lt
      intro hlt
      rw [ruleV1_one_addDustToFee_of_lt_of_le haction fee ⟨by omega, by omega⟩] at h
      have hzero : [0] = [surplus] := congrArg RuleV1Result.changeValues (Option.some.inj h)
      have : 0 = surplus := List.head_eq_of_cons_eq hzero
      omega
    · exact fun h => ruleV1_one_addDustToFee_of_le_or_lt haction fee (by omega)

end InputSelection
