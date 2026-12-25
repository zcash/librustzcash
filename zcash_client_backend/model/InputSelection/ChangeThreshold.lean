import InputSelection.RuleV1Facts
import InputSelection.WholeSurplus

/-!
# The change threshold and the condition for listing a change mode

This module defines the change threshold of a change mode with shielded change outputs
(`changeThreshold`, `changeThreshold?`). The change threshold of a transparent change output is in
the module `TransparentRuleV1`. The wallet admits every surplus of at least the change threshold
under rule V1. Below the change threshold, the wallet admits only the surplus 0, and only for one
shielded change output with a change memo. Without a change memo, the change threshold is the least
surplus that the wallet admits (`ruleV1Admits_iff_of_not_hasMemo`).

The module also defines the condition under which the change strategy of the wallet
lists a change mode (`ChangeOutputs.Listable`). The change strategy of the wallet is its
implementation of `ChangeStrategy` of the crate `zcash_client_backend`. The change
strategy of the wallet lists a change mode when the change strategy includes the change
mode among the change modes that the wallet may use for a transaction.
-/

namespace InputSelection

/-! ## The change threshold -/

/-- The change threshold of shielded change outputs. The wallet admits every surplus of at least the
change threshold. Below the change threshold, the wallet admits only the surplus 0, and only for one
change output with a change memo.

The argument `settings` is the settings of rule V1, and `outputs` is the change outputs of the
change mode. The result is:

* one change output with a change memo: `settings.dustPolicy.dustThreshold` under `reject`, and 0
  under `allowDustChange` and under `addDustToFee`;
* one change output without a change memo: the greater of 1 and `settings.wholeSurplusThreshold`,
  the least positive surplus that the change output has whole;
* a split `s`: `s.leastValues.sum`. -/
def changeThreshold (settings : ChangeSettings) (outputs : ChangeOutputs) : Nat :=
  match outputs with
  | .one =>
    if settings.hasMemo = true then
      match settings.dustPolicy.action with
      | .reject => settings.dustPolicy.dustThreshold
      | .allowDustChange => 0
      | .addDustToFee => 0
    else max 1 settings.wholeSurplusThreshold
  | .split s => s.leastValues.sum

/-- The change threshold of one change output without a change memo is the greater of 1 and
`settings.wholeSurplusThreshold`. -/
theorem changeThreshold_one_of_not_hasMemo {settings : ChangeSettings}
    (hmemo : settings.hasMemo = false) :
    changeThreshold settings .one = max 1 settings.wholeSurplusThreshold :=
  ite_eq_right (Bool.eq_false_iff.mp hmemo)

/-- The change threshold of one change output under `allowDustChange`. If the value `surplus` is
positive or the caller gave a change memo (`settings.AllowsChangeValue surplus`), then the change
threshold of one change output for the settings with the dust action `allowDustChange` is at most
`surplus`. -/
theorem changeThreshold_allowDustChange_le {settings : ChangeSettings} {surplus : Nat}
    (h : settings.AllowsChangeValue surplus) :
    changeThreshold (settings.withDustAction .allowDustChange) .one ≤ surplus := by
  unfold changeThreshold ChangeSettings.wholeSurplusThreshold ChangeSettings.withDustAction
  dsimp only
  split
  · exact Nat.zero_le _
  next hmemo => exact Nat.max_le.mpr ⟨h.resolve_right hmemo, Nat.zero_le _⟩

/-- The condition of rule V1 holds exactly when the surplus is at least the change threshold, or the
surplus is 0, the change mode has one change output, and the caller gave a change memo. -/
theorem ruleV1Admits_iff_changeThreshold (settings : ChangeSettings)
    (outputs : ChangeOutputs) (surplus : Nat) :
    RuleV1Admits settings outputs surplus ↔
      (changeThreshold settings outputs ≤ surplus ∨
        (surplus = 0 ∧ outputs = .one ∧ settings.hasMemo = true)) := by
  cases outputs with
  | one =>
    unfold RuleV1Admits changeThreshold ChangeSettings.AllowsChangeValue
      ChangeSettings.wholeSurplusThreshold
    dsimp only
    cases settings.hasMemo with
    | true =>
      simp only [or_true, true_or, true_and, and_true, ↓reduceIte]
      cases settings.dustPolicy.action <;> simp only [Nat.zero_le, true_or] <;> omega
    | false =>
      simp only [Bool.false_eq_true, or_false, false_or, and_false, ↓reduceIte]
      cases settings.dustPolicy.action <;> simp only [and_true] <;> omega
  | split s =>
    have hne : ¬ (ChangeOutputs.split s = .one) := fun h => ChangeOutputs.noConfusion h
    simp only [RuleV1Admits, changeThreshold, hne, and_false, false_and, or_false]

/-- Without a change memo, the condition of rule V1 holds exactly when the surplus is at least the
change threshold. So the change threshold is the least surplus that the wallet admits. -/
theorem ruleV1Admits_iff_of_not_hasMemo {settings : ChangeSettings}
    (hmemo : settings.hasMemo = false) (outputs : ChangeOutputs) (surplus : Nat) :
    RuleV1Admits settings outputs surplus ↔ changeThreshold settings outputs ≤ surplus :=
  (ruleV1Admits_iff_changeThreshold ..).trans
    (or_iff_left fun h => Bool.eq_false_iff.mp hmemo h.2.2)

/-- The result of rule V1 for one change output without a change memo. Rule V1 returns `res` exactly
when the surplus is at least the change threshold, and `res` has the whole surplus as its change
value and the fee `fee`. -/
theorem ruleV1_one_eq_some_iff_of_not_hasMemo {settings : ChangeSettings}
    (hmemo : settings.hasMemo = false) (fee surplus : Nat) (res : RuleV1Result) :
    ruleV1 settings .one fee surplus = some res ↔ changeThreshold settings .one ≤ surplus ∧
      res = { changeValues := [surplus], feePaid := fee } := by
  rw [← ruleV1Admits_iff_of_not_hasMemo hmemo, ← ruleV1_isSome_iff settings .one fee surplus]
  have hwhole : ∀ res', ruleV1 settings .one fee surplus = some res' →
      res' = { changeValues := [surplus], feePaid := fee } := fun res' h => by
    rcases ruleV1_cases h with ⟨_, hres⟩ | ⟨_, hhas, _⟩ | ⟨_, hsplit, _⟩
    · exact hres
    · exact absurd hhas (Bool.eq_false_iff.mp hmemo)
    · nomatch hsplit
  refine ⟨fun h => ⟨h ▸ rfl, hwhole res h⟩, fun ⟨h, hres⟩ => ?_⟩
  obtain ⟨res', h'⟩ := Option.isSome_iff_exists.mp h
  rw [hres, ← hwhole res' h', h']

/-- Below the change threshold, the wallet admits only the surplus 0, and only for one change output
with a change memo. If `surplus < changeThreshold settings outputs`, then rule V1 returns a result
exactly when `surplus = 0`, `outputs = .one` and the caller gave a change memo. -/
theorem ruleV1_isSome_iff_of_lt_changeThreshold {settings : ChangeSettings}
    {outputs : ChangeOutputs} {surplus : Nat} (fee : Nat)
    (hlt : surplus < changeThreshold settings outputs) :
    (ruleV1 settings outputs fee surplus).isSome ↔
      (surplus = 0 ∧ outputs = .one ∧ settings.hasMemo = true) := by
  rw [ruleV1_isSome_iff, ruleV1Admits_iff_changeThreshold]
  exact or_iff_right (Nat.not_le_of_lt hlt)

/-- The change threshold as an amount of type `Zatoshis`. The argument `settings` is the
settings of rule V1, and `outputs` is the change outputs of the change mode. The result is
`Zatoshis.ofNat? (changeThreshold settings outputs)`. The value `none` means that the
change threshold exceeds `MAX_MONEY`, so the change threshold has no value of type
`Zatoshis`. -/
def changeThreshold? (settings : ChangeSettings) (outputs : ChangeOutputs) :
    Option Zatoshis :=
  Zatoshis.ofNat? (changeThreshold settings outputs)

/-- `changeThreshold? settings outputs` returns the amount `z` exactly when the value of
`z` is `changeThreshold settings outputs`. -/
theorem changeThreshold?_eq_some_iff {settings : ChangeSettings} {outputs : ChangeOutputs}
    {z : Zatoshis} :
    changeThreshold? settings outputs = some z ↔ z.val = changeThreshold settings outputs :=
  Zatoshis.ofNat?_eq_some_iff

/-- `changeThreshold? settings outputs` returns `none` exactly when
`MAX_MONEY < changeThreshold settings outputs`. -/
theorem changeThreshold?_eq_none_iff (settings : ChangeSettings) (outputs : ChangeOutputs) :
    changeThreshold? settings outputs = none ↔ MAX_MONEY < changeThreshold settings outputs :=
  Zatoshis.ofNat?_eq_none_iff _

/-- If `settings.dustPolicy.dustThreshold ≤ MAX_MONEY`, then the change threshold of one change
output has a value of type `Zatoshis`. -/
theorem changeThreshold?_one_isSome {settings : ChangeSettings}
    (hT : settings.dustPolicy.dustThreshold ≤ MAX_MONEY) :
    (changeThreshold? settings .one).isSome := by
  rw [changeThreshold?, Zatoshis.ofNat?_isSome_iff]
  have hone : 1 ≤ MAX_MONEY := by decide
  unfold changeThreshold ChangeSettings.wholeSurplusThreshold
  dsimp only
  split <;> cases settings.dustPolicy.action <;> dsimp only <;> omega

/-- If the change threshold has no value of type `Zatoshis`, then every surplus of at
most `MAX_MONEY` is less than the change threshold. -/
theorem lt_changeThreshold_of_changeThreshold?_eq_none {settings : ChangeSettings}
    {outputs : ChangeOutputs} {surplus : Nat}
    (hnone : changeThreshold? settings outputs = none) (hmax : surplus ≤ MAX_MONEY) :
    surplus < changeThreshold settings outputs := by
  have h := (changeThreshold?_eq_none_iff settings outputs).mp hnone
  omega

/-- Let the sum of the input totals `sumClasses t` be at most `MAX_MONEY`, and let the
balance equation `sumClasses t = po.total + fee + surplus` hold. If the change threshold
has no value of type `Zatoshis`, then `surplus < changeThreshold settings outputs`. -/
theorem lt_changeThreshold_of_changeThreshold?_eq_none_of_balance
    {settings : ChangeSettings} {outputs : ChangeOutputs} {po : Payouts} {t : InputTotals}
    {fee surplus : Nat}
    (hnone : changeThreshold? settings outputs = none) (hmax : sumClasses t ≤ MAX_MONEY)
    (hbalance : sumClasses t = po.total + fee + surplus) :
    surplus < changeThreshold settings outputs :=
  lt_changeThreshold_of_changeThreshold?_eq_none hnone
    (Payouts.surplus_le_maxMoney hmax hbalance)

/-- Let the change threshold have no value of type `Zatoshis`. If the policy dust
threshold and the surplus are at most `MAX_MONEY`, then rule V1 returns `none`. -/
theorem ruleV1_eq_none_of_changeThreshold?_eq_none {settings : ChangeSettings}
    {outputs : ChangeOutputs} {surplus : Nat} (fee : Nat)
    (hnone : changeThreshold? settings outputs = none)
    (hT : settings.dustPolicy.dustThreshold ≤ MAX_MONEY) (hmax : surplus ≤ MAX_MONEY) :
    ruleV1 settings outputs fee surplus = none := by
  have hlt := lt_changeThreshold_of_changeThreshold?_eq_none hnone hmax
  have hnotOne : outputs ≠ .one := by
    intro hone
    rw [hone] at hnone
    have hsome := changeThreshold?_one_isSome hT
    rw [hnone] at hsome
    exact absurd hsome (by decide)
  have hnot : ¬ (ruleV1 settings outputs fee surplus).isSome := by
    rw [ruleV1_isSome_iff_of_lt_changeThreshold fee hlt]
    exact fun h => hnotOne h.2.1
  exact Option.not_isSome_iff_eq_none.mp hnot

/-! ## The condition for listing a change mode -/

/-- The condition under which the change strategy of the wallet can list a change mode.
The change strategy of the wallet is its implementation of `ChangeStrategy` of the crate
`zcash_client_backend`. The change strategy of the wallet lists a change mode when the
change strategy includes the change mode among the change modes that the wallet may use
for a transaction.

The argument `policy` is the dust output policy, and `outputs` is the change outputs of
the change mode. The condition is:

* one change output: no condition;
* a split `s`: the dust action is `allowDustChange`, or each least value of `s` is at
  least `policy.dustThreshold`.

The change strategy of the wallet lists a change mode only if the condition holds. The
wallet does not test the condition when it applies rule V1. -/
def ChangeOutputs.Listable (policy : DustOutputPolicy) (outputs : ChangeOutputs) : Prop :=
  match outputs with
  | .one => True
  | .split s =>
    policy.action = .allowDustChange ∨ ∀ m ∈ s.leastValues, policy.dustThreshold ≤ m

/-- The condition for listing a change mode is decidable. The instance is defined by
cases on the change outputs, so `decide` can evaluate it. -/
instance ChangeOutputs.instDecidableListable (policy : DustOutputPolicy) :
    (outputs : ChangeOutputs) → Decidable (ChangeOutputs.Listable policy outputs)
  | .one => instDecidableTrue
  | .split s =>
    inferInstanceAs (Decidable
      (policy.action = .allowDustChange ∨ ∀ m ∈ s.leastValues, policy.dustThreshold ≤ m))

/-- Let the condition for listing the split `s` hold (`ChangeOutputs.Listable`), and let
the dust action not be `allowDustChange`. Then each value of a result of rule V1 for the
split is at least the policy dust threshold. -/
theorem ruleV1_dustThreshold_le_of_listable {settings : ChangeSettings} {s : Split}
    {fee surplus : Nat} {res : RuleV1Result}
    (hlist : ChangeOutputs.Listable settings.dustPolicy (.split s))
    (haction : settings.dustPolicy.action ≠ .allowDustChange)
    (hres : ruleV1 settings (.split s) fee surplus = some res) :
    ∀ v ∈ res.changeValues, settings.dustPolicy.dustThreshold ≤ v := by
  have hpointwise := ruleV1_split_pointwiseLe hres
  cases hlist with
  | inl hallow => exact absurd hallow haction
  | inr hleast => exact hpointwise.le_of_mem hleast

end InputSelection
