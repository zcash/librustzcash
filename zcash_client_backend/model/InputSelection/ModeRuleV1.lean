import InputSelection.Mode
import InputSelection.ChangeThreshold
import InputSelection.NoChangeRuleV1

/-!
# Rule V1 and the change threshold of a change mode

This module defines rule V1 for a change mode (`ChangeMode.RuleV1Admits`, `ChangeMode.applyRuleV1`)
and the change threshold of a change mode (`ChangeMode.changeThreshold`), also as an amount of type
`Zatoshis` (`ChangeMode.changeThreshold?`), and the condition that a surplus is at least the change
threshold (`ChangeMode.MeetsThreshold`). That condition implies rule V1
(`ChangeMode.MeetsThreshold.ruleV1Admits`), and holds for every greater surplus
(`ChangeMode.MeetsThreshold.mono`).

The module also holds the sums, the ranges and the number of the values of a result of rule V1. No
change value is 0 unless the caller gave a change memo (`ChangeMode.applyRuleV1_allowsChangeValue`).
The module also holds the conditions under which the fee of a result exceeds the fee argument
(`ChangeMode.applyRuleV1_fee_lt_feePaid_iff`, `ChangeMode.applyRuleV1_feePaid_sub_fee_le`), and the
fee of such a result (`ChangeMode.applyRuleV1_feePaid_eq_of_fee_lt`). For transparent change, the
wallet admits no surplus below the relay dust threshold and never the surplus 0, and the transaction
pays exactly the fee argument (`ChangeMode.relayDustThreshold_le_of_ruleV1Admits`,
`ChangeMode.not_ruleV1Admits_transparent_zero`, `ChangeMode.applyRuleV1_transparent`).
-/

namespace InputSelection

namespace ChangeMode

/-- Rule V1 for a change mode. The argument `settings` is the settings of rule V1, `m` is the change
mode, `aux?` is the auxiliary fee (`RuleContext.auxiliaryFee?`), `fee` is the fee under the fee
rule, and `surplus` is the surplus. For the change outputs `outputs` in a value pool, the
proposition is `RuleV1Admits settings outputs surplus`. For the transparent change output
`o`, it is `transparentChangeThreshold settings.dustPolicy o ≤ surplus`. Neither depends on `aux?`
or `fee`. For `noChangeOutput successor?`, the proposition is that the surplus is 0, or that the
wallet adds it to the fee: `SurplusToFee settings successor? aux? fee surplus`. -/
def RuleV1Admits (settings : ChangeSettings) (m : ChangeMode) (aux? : Option Zatoshis)
    (fee surplus : Nat) : Prop :=
  match m with
  | shielded _ outputs => InputSelection.RuleV1Admits settings outputs surplus
  | transparent o => transparentChangeThreshold settings.dustPolicy o ≤ surplus
  | noChangeOutput successor? =>
    surplus = 0 ∨ SurplusToFee settings successor? aux? fee surplus

/-- Rule V1 for a change mode is decidable. The instance is defined by cases on the change
mode, so `decide` can evaluate it. -/
instance instDecidableRuleV1Admits :
    (settings : ChangeSettings) → (m : ChangeMode) → (aux? : Option Zatoshis) →
      (fee surplus : Nat) → Decidable (RuleV1Admits settings m aux? fee surplus)
  | settings, shielded _ outputs, _, _, surplus =>
    InputSelection.instDecidableRuleV1Admits settings outputs surplus
  | settings, transparent o, _, _, surplus =>
    inferInstanceAs (Decidable (transparentChangeThreshold settings.dustPolicy o ≤ surplus))
  | settings, noChangeOutput successor?, aux?, fee, surplus =>
    inferInstanceAs
      (Decidable (surplus = 0 ∨ SurplusToFee settings successor? aux? fee surplus))

/-- The result of rule V1 for a change mode. The argument `settings` is the settings of rule V1, `m`
is the change mode, `aux?` is the auxiliary fee (`RuleContext.auxiliaryFee?`), `fee` is the fee
under the fee rule, and `surplus` is the surplus. For the change outputs `outputs` in a value pool,
the result is `ruleV1 settings outputs fee surplus`. For the transparent change output `o`, it is
`transparentRuleV1 settings.dustPolicy o fee surplus`. Neither depends on `aux?`. For
`noChangeOutput successor?`, the result is `noChangeRuleV1 settings successor? aux? fee surplus`. -/
def applyRuleV1 (settings : ChangeSettings) (m : ChangeMode) (aux? : Option Zatoshis)
    (fee surplus : Nat) : Option RuleV1Result :=
  match m with
  | shielded _ outputs => ruleV1 settings outputs fee surplus
  | transparent o => transparentRuleV1 settings.dustPolicy o fee surplus
  | noChangeOutput successor? => noChangeRuleV1 settings successor? aux? fee surplus

/-- `m.applyRuleV1 settings aux? fee surplus` returns a result exactly when
`m.RuleV1Admits settings aux? fee surplus` holds. -/
theorem applyRuleV1_isSome_iff (settings : ChangeSettings) (m : ChangeMode)
    (aux? : Option Zatoshis) (fee surplus : Nat) :
    (m.applyRuleV1 settings aux? fee surplus).isSome ↔ m.RuleV1Admits settings aux? fee surplus :=
  match m with
  | shielded _ outputs => ruleV1_isSome_iff settings outputs fee surplus
  | transparent o => transparentRuleV1_isSome_iff settings.dustPolicy o fee surplus
  | noChangeOutput successor? =>
    noChangeRuleV1_isSome_iff settings successor? aux? fee surplus

/-- The values of a result of `m.applyRuleV1 settings aux? fee surplus` plus the fee that the
transaction pays equal `fee + surplus`. -/
theorem applyRuleV1_sum_add_feePaid {settings : ChangeSettings} {m : ChangeMode}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) :
    res.changeValues.sum + res.feePaid = fee + surplus := by
  cases m with
  | shielded _ outputs => exact ruleV1_sum_add_feePaid hres
  | transparent o =>
    rw [eq_of_transparentRuleV1_eq_some hres, List.sum_singleton, Nat.add_comm]
  | noChangeOutput _ =>
    rw [eq_of_noChangeRuleV1_eq_some hres, List.sum_nil, Nat.zero_add]

/-- The values of a result of `m.applyRuleV1 settings aux? fee surplus` sum to at most
`surplus`. -/
theorem applyRuleV1_sum_changeValues_le {settings : ChangeSettings} {m : ChangeMode}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) :
    res.changeValues.sum ≤ surplus := by
  cases m with
  | shielded _ outputs => exact ruleV1_sum_changeValues_le hres
  | transparent o =>
    rw [eq_of_transparentRuleV1_eq_some hres, List.sum_singleton]
    exact Nat.le_refl _
  | noChangeOutput _ =>
    rw [eq_of_noChangeRuleV1_eq_some hres, List.sum_nil]
    exact Nat.zero_le _

/-- A result of `m.applyRuleV1 settings aux? fee surplus` has one value for each change output of
`m`: the number of its values is `m.outputCount`. -/
theorem applyRuleV1_length_changeValues {settings : ChangeSettings} {m : ChangeMode}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) :
    res.changeValues.length = m.outputCount := by
  cases m with
  | shielded x outputs => exact ruleV1_length_changeValues hres
  | transparent o =>
    rw [eq_of_transparentRuleV1_eq_some hres]
    rfl
  | noChangeOutput _ =>
    rw [eq_of_noChangeRuleV1_eq_some hres]
    rfl

/-- Range lemma for the fee that the transaction pays. If `fee + surplus ≤ MAX_MONEY`, then
the fee that a result of `m.applyRuleV1 settings aux? fee surplus` holds is at most
`MAX_MONEY`. -/
theorem applyRuleV1_feePaid_le_maxMoney {settings : ChangeSettings} {m : ChangeMode}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hmax : fee + surplus ≤ MAX_MONEY)
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) : res.feePaid ≤ MAX_MONEY := by
  cases m with
  | shielded _ outputs => exact ruleV1_feePaid_le_maxMoney hmax hres
  | transparent o =>
    rw [eq_of_transparentRuleV1_eq_some hres]
    exact Nat.le_trans (Nat.le_add_right _ _) hmax
  | noChangeOutput _ =>
    rw [eq_of_noChangeRuleV1_eq_some hres]
    exact hmax

/-- Range lemma for the values of the change outputs. If `fee + surplus ≤ MAX_MONEY`, then
each value of a result of `m.applyRuleV1 settings aux? fee surplus` is at most `MAX_MONEY`. -/
theorem applyRuleV1_le_maxMoney_of_mem_changeValues {settings : ChangeSettings}
    {m : ChangeMode} {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hmax : fee + surplus ≤ MAX_MONEY)
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) :
    ∀ v ∈ res.changeValues, v ≤ MAX_MONEY := by
  cases m with
  | shielded _ outputs => exact ruleV1_le_maxMoney_of_mem_changeValues hmax hres
  | transparent o =>
    intro v hv
    rw [eq_of_transparentRuleV1_eq_some hres] at hv
    rw [List.mem_singleton.mp hv]
    exact Nat.le_trans (Nat.le_add_left _ _) hmax
  | noChangeOutput _ =>
    rw [eq_of_noChangeRuleV1_eq_some hres]
    exact fun _ hv => absurd hv List.not_mem_nil

/-- Every change output of a result of `m.applyRuleV1 settings aux? fee surplus` is worth more than
0, or the caller gave a change memo: `settings.AllowsChangeValue v` holds for each change value `v`
of the result. -/
theorem applyRuleV1_allowsChangeValue {settings : ChangeSettings} {m : ChangeMode}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) :
    ∀ v ∈ res.changeValues, settings.AllowsChangeValue v := by
  cases m with
  | shielded _ outputs => exact ruleV1_allowsChangeValue hres
  | transparent o =>
    obtain ⟨hle, hr⟩ := (transparentRuleV1_eq_some_iff ..).mp hres
    intro v hv
    rw [hr] at hv
    rw [List.mem_singleton.mp hv]
    exact Or.inl (Nat.lt_of_lt_of_le (relayDustThreshold_pos o.size)
      (Nat.le_trans (relayDustThreshold_le_transparentChangeThreshold _ o) hle))
  | noChangeOutput _ =>
    rw [eq_of_noChangeRuleV1_eq_some hres]
    exact fun _ hv => absurd hv List.not_mem_nil

/-- The transaction pays more than `fee` exactly in one of two cases, for a result of
`m.applyRuleV1 settings aux? fee surplus`. In the first, `m` has one shielded change output, the
caller gave a change memo, the dust action is `addDustToFee`, `0 < surplus`,
`surplus < settings.dustPolicy.dustThreshold` and `surplus ≤ settings.maxSurplusToFee`. In the
second, `m` has no change output and `0 < surplus`. -/
theorem applyRuleV1_fee_lt_feePaid_iff {settings : ChangeSettings} {m : ChangeMode}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) :
    fee < res.feePaid ↔
      ((m.IsOneShieldedOutput ∧ settings.hasMemo = true ∧
          settings.dustPolicy.action = .addDustToFee ∧ 0 < surplus ∧
          surplus < settings.dustPolicy.dustThreshold ∧ surplus ≤ settings.maxSurplusToFee) ∨
        (¬ m.HasChangeOutput ∧ 0 < surplus)) := by
  cases m with
  | shielded _ outputs =>
    exact (ruleV1_fee_lt_feePaid_iff hres).trans
      ⟨Or.inl, fun h => h.elim id fun ⟨hnot, _⟩ => absurd trivial hnot⟩
  | transparent o =>
    rw [eq_of_transparentRuleV1_eq_some hres]
    exact ⟨fun hlt => absurd hlt (Nat.lt_irrefl _),
      fun h => h.elim (fun hone => hone.1.elim) fun ⟨hnot, _⟩ => absurd trivial hnot⟩
  | noChangeOutput _ =>
    rw [eq_of_noChangeRuleV1_eq_some hres]
    exact ⟨fun hlt => Or.inr ⟨id, Nat.pos_of_lt_add_right hlt⟩,
      fun h => h.elim (fun hone => hone.1.elim) fun ⟨_, hpos⟩ => Nat.lt_add_of_pos_right hpos⟩

/-- When the transaction pays more than `fee`, it pays `fee + surplus`, for a result of
`m.applyRuleV1 settings aux? fee surplus`: the whole surplus goes to the fee. -/
theorem applyRuleV1_feePaid_eq_of_fee_lt {settings : ChangeSettings} {m : ChangeMode}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) (hlt : fee < res.feePaid) :
    res.feePaid = fee + surplus := by
  cases m with
  | shielded _ outputs =>
    rcases ruleV1_cases hres with ⟨_, hr⟩ | ⟨_, _, _, _, _, _, hr⟩ | ⟨_, _, _, hr⟩
    · subst hr
      exact absurd hlt (Nat.lt_irrefl fee)
    · subst hr
      rfl
    · subst hr
      exact absurd hlt (Nat.lt_irrefl fee)
  | transparent o =>
    rw [eq_of_transparentRuleV1_eq_some hres] at hlt
    exact absurd hlt (Nat.lt_irrefl _)
  | noChangeOutput _ => rw [eq_of_noChangeRuleV1_eq_some hres]

/-- The excess of the fee that a result of `m.applyRuleV1 settings aux? fee surplus` holds over
`fee` is at most `settings.maxSurplusToFee`. -/
theorem applyRuleV1_feePaid_sub_fee_le {settings : ChangeSettings} {m : ChangeMode}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings aux? fee surplus = some res) :
    res.feePaid - fee ≤ settings.maxSurplusToFee := by
  cases m with
  | shielded _ outputs => exact ruleV1_feePaid_sub_fee_le hres
  | transparent o =>
    rw [eq_of_transparentRuleV1_eq_some hres, Nat.sub_self]
    exact Nat.zero_le _
  | noChangeOutput _ =>
    obtain ⟨hadm, hr⟩ := (noChangeRuleV1_eq_some_iff ..).mp hres
    rw [hr, Nat.add_sub_cancel_left]
    rcases hadm with hzero | hfee
    · rw [hzero]
      exact Nat.zero_le _
    · obtain ⟨_, _, _, _, _, hle, _⟩ := (surplusToFee_iff ..).mp hfee
      exact hle

/-- The change threshold of a change mode. The argument `settings` is the settings of rule V1, and
`m` is the change mode. For the change outputs `outputs` in a value pool, the result is
`some (changeThreshold settings outputs)`. For the transparent change output `o`, it is
`some (transparentChangeThreshold settings.dustPolicy o)`. For a change mode without a change
output, the result is `none`: such a change mode has no change threshold. A change threshold is a
natural number, and can exceed `MAX_MONEY`. -/
def changeThreshold (settings : ChangeSettings) (m : ChangeMode) : Option Nat :=
  match m with
  | shielded _ outputs => some (InputSelection.changeThreshold settings outputs)
  | transparent o => some (transparentChangeThreshold settings.dustPolicy o)
  | noChangeOutput _ => none

/-- The change threshold of a change mode as an amount of type `Zatoshis`. The argument `settings`
is the settings of rule V1, and `m` is the change mode. The value `none` means that `m` has no
change threshold, or that its change threshold exceeds `MAX_MONEY`, so it has no value of type
`Zatoshis`. -/
def changeThreshold? (settings : ChangeSettings) (m : ChangeMode) : Option Zatoshis :=
  (m.changeThreshold settings).bind Zatoshis.ofNat?

/-- `m.changeThreshold? settings` is `some z` exactly when the change threshold of `m` is the value
of `z`. -/
theorem changeThreshold?_eq_some_iff {settings : ChangeSettings} {m : ChangeMode} {z : Zatoshis} :
    m.changeThreshold? settings = some z ↔ m.changeThreshold settings = some z.val := by
  unfold changeThreshold?
  rw [Option.bind_eq_some_iff]
  constructor
  · intro ⟨threshold, h, hz⟩
    rw [h, Zatoshis.val_of_ofNat?_eq_some hz]
  · intro h
    exact ⟨z.val, h, Zatoshis.ofNat?_eq_some_iff.mpr rfl⟩

/-- A surplus is at least the change threshold of a change mode. The argument `settings` is the
settings of rule V1, `m` is the change mode, and `surplus` is the surplus. The proposition is that
`m` has a change threshold, and that this change threshold is at most `surplus`. The proposition is
false for every surplus when `m` has no change threshold. -/
def MeetsThreshold (settings : ChangeSettings) (m : ChangeMode) (surplus : Nat) : Prop :=
  match m.changeThreshold settings with
  | some threshold => threshold ≤ surplus
  | none => False

/-- `MeetsThreshold` is decidable. -/
instance instDecidableMeetsThreshold (settings : ChangeSettings) (m : ChangeMode) (surplus : Nat) :
    Decidable (m.MeetsThreshold settings surplus) := by
  unfold MeetsThreshold
  cases m.changeThreshold settings with
  | some threshold => exact inferInstanceAs (Decidable (threshold ≤ surplus))
  | none => exact instDecidableFalse

/-- A surplus is at least the change threshold exactly when some change threshold of `m` is at most
the surplus. -/
theorem meetsThreshold_iff (settings : ChangeSettings) (m : ChangeMode) (surplus : Nat) :
    m.MeetsThreshold settings surplus ↔
      ∃ threshold, m.changeThreshold settings = some threshold ∧ threshold ≤ surplus := by
  unfold MeetsThreshold
  cases m.changeThreshold settings with
  | some threshold =>
    exact ⟨fun h => ⟨threshold, rfl, h⟩, fun ⟨_, h, hle⟩ => by
      rw [Option.some.inj h]
      exact hle⟩
  | none => exact ⟨False.elim, fun ⟨_, h, _⟩ => nomatch h⟩

/-- A greater surplus is also at least the change threshold: if `m.MeetsThreshold settings surplus`
and `surplus ≤ surplus'`, then `m.MeetsThreshold settings surplus'`. -/
theorem MeetsThreshold.mono {settings : ChangeSettings} {m : ChangeMode} {surplus surplus' : Nat}
    (h : m.MeetsThreshold settings surplus) (hle : surplus ≤ surplus') :
    m.MeetsThreshold settings surplus' := by
  obtain ⟨threshold, hthreshold, hs⟩ := (meetsThreshold_iff ..).mp h
  exact (meetsThreshold_iff ..).mpr ⟨threshold, hthreshold, Nat.le_trans hs hle⟩

/-- Rule V1 holds for a change mode with a change output exactly when the surplus is at least the
change threshold, or the surplus is 0, the change mode has one shielded change output, and the
caller gave a change memo. -/
theorem ruleV1Admits_iff_changeThreshold {m : ChangeMode} (hchange : m.HasChangeOutput)
    (settings : ChangeSettings) (aux? : Option Zatoshis) (fee surplus : Nat) :
    m.RuleV1Admits settings aux? fee surplus ↔
      (m.MeetsThreshold settings surplus ∨
        (surplus = 0 ∧ m.IsOneShieldedOutput ∧ settings.hasMemo = true)) :=
  match m, hchange with
  | shielded _ outputs, _ =>
    InputSelection.ruleV1Admits_iff_changeThreshold settings outputs surplus
  | transparent _, _ => ⟨Or.inl, fun h => h.elim id fun ⟨_, hone, _⟩ => hone.elim⟩

/-- A change mode with a surplus that is at least its change threshold has a change output. -/
theorem MeetsThreshold.hasChangeOutput {settings : ChangeSettings} {m : ChangeMode} {surplus : Nat}
    (h : m.MeetsThreshold settings surplus) : m.HasChangeOutput :=
  match m, h with
  | shielded _ _, _ => trivial
  | transparent _, _ => trivial

/-- Rule V1 holds for every surplus that is at least the change threshold, for every auxiliary fee
and every fee. -/
theorem MeetsThreshold.ruleV1Admits {settings : ChangeSettings} {m : ChangeMode} {surplus : Nat}
    (h : m.MeetsThreshold settings surplus) (aux? : Option Zatoshis) (fee : Nat) :
    m.RuleV1Admits settings aux? fee surplus :=
  (ruleV1Admits_iff_changeThreshold h.hasChangeOutput settings aux? fee surplus).mpr (Or.inl h)

/-- One shielded change output with a change memo, under a dust action other than `reject`, has the
change threshold 0. -/
theorem changeThreshold_one_of_ne_reject {settings : ChangeSettings}
    (hmemo : settings.hasMemo = true) (haction : settings.dustPolicy.action ≠ .reject) (x : Pool) :
    (shielded x .one).changeThreshold settings = some 0 := by
  cases ha : settings.dustPolicy.action with
  | reject => exact absurd ha haction
  | allowDustChange =>
    simp only [ChangeMode.changeThreshold, InputSelection.changeThreshold, ha, hmemo, ↓reduceIte]
  | addDustToFee =>
    simp only [ChangeMode.changeThreshold, InputSelection.changeThreshold, ha, hmemo, ↓reduceIte]

/-- One shielded change output with a change memo, under `reject`, has the policy dust threshold as
its change threshold. -/
theorem changeThreshold_one_of_reject {settings : ChangeSettings}
    (hmemo : settings.hasMemo = true) (haction : settings.dustPolicy.action = .reject) (x : Pool) :
    (shielded x .one).changeThreshold settings = some settings.dustPolicy.dustThreshold := by
  simp only [ChangeMode.changeThreshold, InputSelection.changeThreshold, haction, hmemo, ↓reduceIte]

/-- One shielded change output without a change memo has the greater of 1 and
`settings.wholeSurplusThreshold` as its change threshold. -/
theorem changeThreshold_one_of_not_hasMemo {settings : ChangeSettings}
    (hmemo : settings.hasMemo = false) (x : Pool) :
    (shielded x .one).changeThreshold settings = some (max 1 settings.wholeSurplusThreshold) :=
  congrArg some (InputSelection.changeThreshold_one_of_not_hasMemo hmemo)

/-- Rule V1 of transparent change admits no surplus below the relay dust threshold of the change
output, under every dust action. -/
theorem relayDustThreshold_le_of_ruleV1Admits {settings : ChangeSettings} {o : TransparentChange}
    {aux? : Option Zatoshis} {fee surplus : Nat}
    (h : (transparent o).RuleV1Admits settings aux? fee surplus) :
    relayDustThreshold o.size ≤ surplus :=
  Nat.le_trans (relayDustThreshold_le_transparentChangeThreshold settings.dustPolicy o) h

/-- Rule V1 of transparent change never admits the surplus 0. -/
theorem not_ruleV1Admits_transparent_zero (settings : ChangeSettings) (o : TransparentChange)
    (aux? : Option Zatoshis) (fee : Nat) :
    ¬ (transparent o).RuleV1Admits settings aux? fee 0 := fun h =>
  absurd (relayDustThreshold_le_of_ruleV1Admits h)
    (Nat.not_le_of_lt (relayDustThreshold_pos o.size))

/-- A result of rule V1 for transparent change has one change value, the whole surplus, which is at
least the relay dust threshold of the change output. The transaction pays exactly the fee
argument. -/
theorem applyRuleV1_transparent {settings : ChangeSettings} {o : TransparentChange}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (hres : (transparent o).applyRuleV1 settings aux? fee surplus = some res) :
    res = { changeValues := [surplus], feePaid := fee } ∧ relayDustThreshold o.size ≤ surplus := by
  obtain ⟨hle, hr⟩ := (transparentRuleV1_eq_some_iff ..).mp hres
  exact ⟨hr, Nat.le_trans (relayDustThreshold_le_transparentChangeThreshold _ o) hle⟩

end ChangeMode

/-- Rule V1 of the change mode of a successor holds for every surplus that is at least its dust
cutoff, under every dust action, for every auxiliary fee and every fee, when the surplus is positive
or the caller gave a change memo. -/
theorem Successor.ruleV1Admits_of_dustCutoff_le {settings : ChangeSettings} {s : Successor}
    {surplus : Nat} (h : settings.dustPolicy.dustCutoff s ≤ surplus)
    (hvalue : settings.AllowsChangeValue surplus) (aux? : Option Zatoshis) (fee : Nat) :
    s.toMode.RuleV1Admits settings aux? fee surplus := by
  cases s with
  | shielded x =>
    refine ⟨hvalue, ?_⟩
    cases settings.dustPolicy.action with
    | reject => exact Or.inr h
    | allowDustChange => trivial
    | addDustToFee => exact Or.inr (Or.inl h)
  | transparent o =>
    refine Nat.le_trans ?_ h
    unfold transparentChangeThreshold
    cases settings.dustPolicy.action with
    | reject => exact Nat.le_refl _
    | allowDustChange => exact Nat.le_max_left _ _
    | addDustToFee => exact Nat.le_refl _

end InputSelection
