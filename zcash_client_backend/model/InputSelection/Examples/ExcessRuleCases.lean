import InputSelection.ExcessRule
import InputSelection.Examples.SettingsFixtures

/-!
# Examples for the change mode for an excess

What the wallet does with an excess under each dust action, at the boundaries of the policy dust
threshold and of the cap `maxSurplusToFee`, with and without a value pool of the change; the same
with a threshold of 0, with a cap of 0 and with a threshold above the cap; an excess of 6,000; and
the theorems on a result and on rule V1, instantiated. The root module `InputSelection` and the
model modules import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.ExcessRuleCases

open InputSelection
open InputSelection.Examples.SettingsFixtures (settingsWith)

/-- The change mode without a change output whose successor is one change output in Ironwood, with
`added` added to the fee. -/
def noOutput (added : Nat) : ExcessUse :=
  { mode := .noChangeOutput (some (.shielded .ironwood)), changeValues := [], addedToFee := added }

/-- One change output of `value` in Ironwood, with nothing added to the fee. -/
def oneOutput (value : Nat) : ExcessUse :=
  { mode := .shielded .ironwood .one, changeValues := [value], addedToFee := 0 }

/-- What the wallet does with the excesses `excesses`, for the settings `settings` and change in
Ironwood. -/
def uses (settings : ChangeSettings) (excesses : List Nat) : List (Option ExcessUse) :=
  excesses.map (excessUse? settings (some .ironwood))

/-! ## The rows of the table -/

/-- Under `reject` with the threshold 5,000: no change output for the excess 0, no result from 1 to
4,999, and a change output from 5,000. The cap 20,000 has no effect. -/
example :
    uses (settingsWith .reject 5_000 20_000) [0, 1, 4_999, 5_000, 5_001] =
      [some (noOutput 0), none, none, some (oneOutput 5_000), some (oneOutput 5_001)] := by
  decide

/-- Under `allowDustChange`: a change output for every positive excess. -/
example :
    uses (settingsWith .allowDustChange 5_000 20_000) [0, 1, 4_999, 5_000] =
      [some (noOutput 0), some (oneOutput 1), some (oneOutput 4_999), some (oneOutput 5_000)] := by
  decide

/-- Under `addDustToFee` with the threshold 5,000 and the cap 20,000: the wallet adds an excess from
1 to 4,999 to the fee, and creates a change output from 5,000. -/
example :
    uses (settingsWith .addDustToFee 5_000 20_000) [0, 1, 4_999, 5_000, 20_001] =
      [some (noOutput 0), some (noOutput 1), some (noOutput 4_999), some (oneOutput 5_000),
        some (oneOutput 20_001)] := by
  decide

/-- An excess of 6,000 under `addDustToFee` with the threshold 5,000 and the cap 20,000: a change
output of 6,000. The excess is at most the cap, and the wallet does not add it to the fee. -/
example :
    excessUse? (settingsWith .addDustToFee 5_000 20_000) (some .ironwood) 6_000 =
      some (oneOutput 6_000) := by
  decide

/-- With the threshold 5,000 above the cap 300, under `addDustToFee`: the wallet adds an excess of
at most 300 to the fee. From 301 it creates a change output, also one worth less than the
threshold. -/
example :
    uses (settingsWith .addDustToFee 5_000 300) [300, 301, 4_999] =
      [some (noOutput 300), some (oneOutput 301), some (oneOutput 4_999)] := by
  decide

/-- With the cap 0, the wallet adds no positive excess to the fee. Under `addDustToFee` it creates a
change output of 1. -/
example :
    uses (settingsWith .addDustToFee 5_000 0) [0, 1] = [some (noOutput 0), some (oneOutput 1)] := by
  decide

/-- With the threshold 0, the wallet creates a change output for every positive excess, under each
dust action. For the excess 0 it creates none. -/
example (action : DustAction) :
    uses (settingsWith action 0 20_000) [0, 1] = [some (noOutput 0), some (oneOutput 1)] := by
  cases action <;> decide

/-- Without a value pool of the change, the wallet refuses every positive excess under each dust
action, by `excessUse?_none_of_pos`. The excess 0 has the change mode without a change output and
without a successor. -/
example (settings : ChangeSettings) (e : Nat) (hpos : 0 < e) :
    excessUse? settings none e = none ∧
      excessUse? settings none 0 =
        some { mode := .noChangeOutput none, changeValues := [], addedToFee := 0 } :=
  ⟨excessUse?_none_of_pos settings hpos, excessUse?_zero settings none⟩

/-- Every positive excess of less than the threshold has no result under `reject`, by
`excessUse?_reject`, and a change output under `allowDustChange`, by `excessUse?_allowDustChange`.
-/
example (threshold cap e : Nat) (hpos : 0 < e) (hlt : e < threshold) :
    excessUse? (settingsWith .reject threshold cap) (some .ironwood) e = none ∧
      excessUse? (settingsWith .allowDustChange threshold cap) (some .ironwood) e =
        some (oneOutput e) :=
  ⟨(excessUse?_reject rfl .ironwood hpos).trans (ite_eq_right (Nat.not_le_of_lt hlt)),
    excessUse?_allowDustChange rfl .ironwood hpos⟩

/-- The refusals, by `excessUse?_eq_none_iff`: with a value pool of the change, the wallet refuses
an excess exactly when the dust action is `reject` and the excess is positive and less than the
threshold. -/
example (action : DustAction) (threshold cap e : Nat) :
    excessUse? (settingsWith action threshold cap) (some .ironwood) e = none ↔
      action = .reject ∧ 0 < e ∧ e < threshold :=
  excessUse?_eq_none_iff.trans
    ⟨fun ⟨hpos, h⟩ => h.elim (fun h => nomatch h) fun h => ⟨h.1, hpos, h.2⟩,
      fun ⟨haction, hpos, hlt⟩ => ⟨hpos, Or.inr ⟨haction, hlt⟩⟩⟩

/-! ## The facts of a result -/

/-- The change memo has no effect on the result, by `excessUse?_congr`. -/
example (settings : ChangeSettings) (change? : Option Pool) (e : Nat) :
    excessUse? (settings.withMemo true) change? e = excessUse? settings change? e :=
  excessUse?_congr rfl rfl rfl change? e

/-- For every result: the change values and the amount added to the fee sum to the excess, every
change value is the excess and is positive, and the amount added to the fee is at most the cap. -/
example (settings : ChangeSettings) (change? : Option Pool) (e : Nat) (u : ExcessUse)
    (h : excessUse? settings change? e = some u) :
    u.changeValues.sum + u.addedToFee = e ∧ (∀ v ∈ u.changeValues, v = e ∧ 0 < v) ∧
      u.addedToFee ≤ settings.maxSurplusToFee ∧ u.mode ∈ excessModes change? :=
  ⟨ExcessUse.sum_changeValues_add_addedToFee h, ExcessUse.eq_and_pos_of_mem_changeValues h,
    (ExcessUse.addedToFee_cases h).2, ExcessUse.mode_mem h⟩

/-! ## Rule V1 -/

/-- Rule V1 and the table for an excess of 4,999 under `addDustToFee`, with the fee 1,000. When the
change output of the successor would hold the excess, rule V1 without a change output has the result
of the table, and rule V1 of the change output has none. Without an auxiliary fee, rule V1 has no
result in either change mode, and the table has one. -/
example :
    let settings := settingsWith .addDustToFee 5_000 20_000
    let fee : Zatoshis := ⟨1_000, by decide⟩
    let rule := fun aux? => (excessModes (some .ironwood)).map fun m =>
      m.applyRuleV1 settings aux? 1_000 4_999
    rule (some fee) = [some { changeValues := [], feePaid := 5_999 }, none] ∧
      rule none = [none, none] ∧
      excessUse? settings (some .ironwood) 4_999 = some (noOutput 4_999) := by
  decide

/-- An excess that the wallet adds to the fee has no result of rule V1 without an auxiliary fee, in
any listed change mode, by `applyRuleV1_none_eq_some_iff_excessUse?`. -/
example (settings : ChangeSettings) (hmemo : settings.hasMemo = false) (change? : Option Pool)
    (e : Nat) (u : ExcessUse) (h : excessUse? settings change? e = some u) (hpos : 0 < u.addedToFee)
    (m : ChangeMode) (hm : m ∈ excessModes change?) (fee : Nat) :
    m.applyRuleV1 settings none fee e = none := by
  refine Option.eq_none_iff_forall_ne_some.mpr fun res hres => ?_
  obtain ⟨u', hu', _, hzero, _⟩ :=
    (applyRuleV1_none_eq_some_iff_excessUse? hmemo hm fee res).mp hres
  cases h.symm.trans hu'
  exact Nat.ne_of_gt hpos hzero

/-- When rule V1 has a result with the change output, it has none without one, by
`eq_of_applyRuleV1_eq_some`. The conditions are that the caller gave no change memo, and that both
calls have the fee `fee` as the fee argument and as the auxiliary fee. -/
example (settings : ChangeSettings) (hmemo : settings.hasMemo = false) (e : Nat) (fee : Zatoshis)
    (res : RuleV1Result) (h : (ChangeMode.shielded .ironwood .one).applyRuleV1 settings (some fee)
      fee.val e = some res) :
    (ChangeMode.noChangeOutput (some (.shielded .ironwood))).applyRuleV1 settings (some fee) fee.val
      e = none := by
  refine Option.eq_none_iff_forall_ne_some.mpr fun res' hres' => ?_
  have hmem := fun m => (mem_excessModes_iff (change? := some .ironwood) (m := m)).mpr
  nomatch (eq_of_applyRuleV1_eq_some hmemo (hmem _ (Or.inr ⟨_, rfl, rfl⟩)) (hmem _ (Or.inl rfl)) rfl
    h hres').1

/-- For an auxiliary fee above the fee, rule V1 has the result of the table in the change mode of
the table, by `applyRuleV1_of_excessUse?_eq_some`. With nothing added to the fee, that holds without
an auxiliary fee too. -/
example (settings : ChangeSettings) (hmemo : settings.hasMemo = false) (change? : Option Pool)
    (e : Nat) (u : ExcessUse) (h : excessUse? settings change? e = some u) (fee : Nat)
    (aux : Zatoshis) (hlt : fee < aux.val) :
    u.mode.applyRuleV1 settings (some aux) fee e =
        some { changeValues := u.changeValues, feePaid := fee + u.addedToFee } ∧
      (u.addedToFee = 0 → u.mode.applyRuleV1 settings none fee e =
        some { changeValues := u.changeValues, feePaid := fee }) := by
  refine ⟨applyRuleV1_of_excessUse?_eq_some hmemo h fun _ => ⟨aux, rfl, Nat.le_of_lt hlt⟩,
    fun hzero => ?_⟩
  have hresult := applyRuleV1_of_excessUse?_eq_some hmemo h (aux? := none) (fee := fee)
    fun hpos => absurd hzero (Nat.ne_of_gt hpos)
  rw [hzero] at hresult
  exact hresult

end InputSelection.Examples.ExcessRuleCases
