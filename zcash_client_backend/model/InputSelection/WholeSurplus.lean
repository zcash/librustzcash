import InputSelection.RuleV1

/-!
# The cutoff for a positive surplus that one shielded change output has whole

Under rule V1, one shielded change output need not have the whole surplus. Under the dust action
`addDustToFee`, let a positive surplus be less than the policy dust threshold and at most the cap
`maxSurplusToFee`. The wallet adds it to the fee with a change memo, and refuses it without one.
Under `reject`, the wallet refuses a positive surplus that is less than the policy dust threshold.
This module defines a cutoff for positive surpluses (`ChangeSettings.wholeSurplusThreshold`): for a
positive surplus, the change output has the whole surplus and the transaction pays exactly the fee
exactly when the surplus is at least the cutoff (`ruleV1_one_eq_whole_iff`), with and without a
change memo. The cutoff can be 0 and says nothing of the surplus 0. The least surplus that the
wallet admits without a change memo is the greater of 1 and the cutoff
(`ruleV1Admits_iff_of_not_hasMemo`).
-/

namespace InputSelection

/-- The cutoff for positive surpluses from which one shielded change output has the whole surplus.
The argument `settings` is the settings of rule V1. The result is the policy dust threshold under
`reject`, 0 under `allowDustChange`, and under `addDustToFee` the lesser of the policy dust
threshold and `settings.maxSurplusToFee + 1`. -/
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
    rw [ruleV1_one_reject haction fee hpos, Option.ite_none_right_eq_some]
    exact ⟨fun h => h.1, fun h => ⟨h, rfl⟩⟩
  | allowDustChange =>
    exact ⟨fun _ => Nat.zero_le _, fun _ => ruleV1_one_allowDustChange haction fee hpos⟩
  | addDustToFee =>
    dsimp only
    constructor
    · intro h
      apply Nat.le_of_not_lt
      intro hlt
      rw [ruleV1_one_addDustToFee_of_lt_of_le haction fee hpos ⟨by omega, by omega⟩,
        Option.ite_none_right_eq_some] at h
      have hzero : [0] = [surplus] := congrArg RuleV1Result.changeValues (Option.some.inj h.2)
      have : 0 = surplus := List.head_eq_of_cons_eq hzero
      omega
    · exact fun h => ruleV1_one_addDustToFee_of_le_or_lt haction fee hpos (by omega)

end InputSelection
