import InputSelection.RuleV1
import InputSelection.RuleV2

/-!
# Properties of every result of rule V1

This module holds the facts about a result of rule V1 (`ruleV1`) for every number of change outputs:

* the number of the change values (`ruleV1_length_changeValues`), their sum plus the fee that the
  transaction pays (`ruleV1_sum_add_feePaid`), and the bound on their sum
  (`ruleV1_sum_changeValues_le`);
* the fee that the transaction pays is at least the fee argument (`ruleV1_fee_le_feePaid`), equal to
  it under every dust action other than `addDustToFee` (`ruleV1_feePaid_eq_of_ne_addDustToFee`), and
  above it exactly under the conditions of `ruleV1_fee_lt_feePaid_iff`; the excess has a bound
  (`ruleV1_feePaid_sub_fee_le`, `ruleV1_feePaid_sub_fee_lt_of_fee_lt`);
* rule V2 for the change values (`ruleV1_preserves_ruleV2`);
* the range lemmas `ruleV1_feePaid_le_maxMoney` and `ruleV1_le_maxMoney_of_mem_changeValues`.
-/

namespace InputSelection

/-! ## Properties of every result -/

/-- The number of values of a result of rule V1 is `outputs.count`, the number of change
outputs. -/
theorem ruleV1_length_changeValues {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    res.changeValues.length = outputs.count := by
  rcases ruleV1_cases hres with ⟨hout, hr⟩ | ⟨hout, _, _, _, hr⟩ | ⟨s, hout, _, hr⟩
  · rw [hout, hr]
    rfl
  · rw [hout, hr]
    rfl
  · rw [hout, hr, ChangeOutputs.count_split, SplitDivision.length_divide]

/-- The values of a result of rule V1 plus the fee that the transaction pays equal
`fee + surplus`. -/
theorem ruleV1_sum_add_feePaid {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    res.changeValues.sum + res.feePaid = fee + surplus := by
  rcases ruleV1_cases hres with ⟨_, hr⟩ | ⟨_, _, _, _, hr⟩ | ⟨s, hout, _, _⟩
  · rw [hr]
    show [surplus].sum + fee = fee + surplus
    rw [List.sum_cons, List.sum_nil]
    omega
  · rw [hr]
    show [0].sum + (fee + surplus) = fee + surplus
    rw [List.sum_cons, List.sum_nil]
    omega
  · rw [hout] at hres
    have hsum := ruleV1_split_sum_changeValues hres
    have hfee := ruleV1_split_feePaid hres
    omega

/-- The values of a result of rule V1 sum to at most the surplus. -/
theorem ruleV1_sum_changeValues_le {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    res.changeValues.sum ≤ surplus := by
  rcases ruleV1_cases hres with ⟨_, hr⟩ | ⟨_, _, _, _, hr⟩ | ⟨s, hout, _, _⟩
  · rw [hr]
    show [surplus].sum ≤ surplus
    rw [List.sum_cons, List.sum_nil]
    omega
  · rw [hr]
    show [0].sum ≤ surplus
    rw [List.sum_cons, List.sum_nil]
    omega
  · rw [hout] at hres
    have hsum := ruleV1_split_sum_changeValues hres
    omega

/-- The transaction pays at least `fee`. -/
theorem ruleV1_fee_le_feePaid {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) : fee ≤ res.feePaid := by
  have hbal := ruleV1_sum_add_feePaid hres
  have hle := ruleV1_sum_changeValues_le hres
  omega

/-! ## The fee that the transaction pays -/

/-- Under `reject` and under `allowDustChange`, the transaction pays `fee`. -/
theorem ruleV1_feePaid_eq_of_ne_addDustToFee {settings : ChangeSettings}
    {outputs : ChangeOutputs} {fee surplus : Nat} {res : RuleV1Result}
    (haction : settings.dustPolicy.action ≠ .addDustToFee)
    (hres : ruleV1 settings outputs fee surplus = some res) :
    res.feePaid = fee := by
  rcases ruleV1_cases hres with ⟨_, hr⟩ | ⟨_, hadd, _⟩ | ⟨_, _, _, hr⟩
  · rw [hr]
  · exact absurd hadd haction
  · rw [hr]

/-- The transaction pays more than `fee` exactly when the change mode has one change
output, the dust action is `addDustToFee`, `0 < surplus`,
`surplus < settings.dustPolicy.dustThreshold` and `surplus ≤ settings.maxSurplusToFee`. -/
theorem ruleV1_fee_lt_feePaid_iff {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    fee < res.feePaid ↔
      (outputs = .one ∧ settings.dustPolicy.action = .addDustToFee ∧ 0 < surplus ∧
        surplus < settings.dustPolicy.dustThreshold ∧
        surplus ≤ settings.maxSurplusToFee) := by
  rcases ruleV1_cases hres with
    ⟨hout, hr⟩ | ⟨hout, hadd, hlt, hle, hr⟩ | ⟨s, hout, _, hr⟩
  · subst hr
    constructor
    · intro hfee
      exact absurd hfee (Nat.lt_irrefl fee)
    · intro ⟨_, hadd, hpos, hlt, hle⟩
      have hres' := ruleV1_one_addDustToFee_of_lt_of_le hadd fee ⟨hlt, hle⟩
      rw [hout, hres'] at hres
      cases hres
      omega
  · subst hr
    show fee < fee + surplus ↔ _
    constructor
    · intro hfee
      exact ⟨hout, hadd, by omega, hlt, hle⟩
    · intro ⟨_, _, hpos, _, _⟩
      omega
  · subst hr
    constructor
    · intro hfee
      exact absurd hfee (Nat.lt_irrefl fee)
    · intro ⟨hone, _⟩
      rw [hout] at hone
      cases hone

/-- The excess of the fee that the transaction pays over `fee` is at most
`settings.maxSurplusToFee`. -/
theorem ruleV1_feePaid_sub_fee_le {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    res.feePaid - fee ≤ settings.maxSurplusToFee := by
  by_cases hlt : fee < res.feePaid
  · have ⟨_, _, _, _, hle⟩ := (ruleV1_fee_lt_feePaid_iff hres).mp hlt
    have hbal := ruleV1_sum_add_feePaid hres
    omega
  · omega

/-- If the transaction pays more than `fee`, then the excess of the fee that the
transaction pays over `fee` is less than `settings.dustPolicy.dustThreshold`. -/
theorem ruleV1_feePaid_sub_fee_lt_of_fee_lt {settings : ChangeSettings}
    {outputs : ChangeOutputs} {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) (hlt : fee < res.feePaid) :
    res.feePaid - fee < settings.dustPolicy.dustThreshold := by
  have ⟨_, _, _, hltT, _⟩ := (ruleV1_fee_lt_feePaid_iff hres).mp hlt
  have hbal := ruleV1_sum_add_feePaid hres
  omega

/-! ## Rule V2 for the values of the change outputs -/

/-- The number of values of a result of rule V1 is the number of shielded change outputs
of `outputs.toShieldedChange x`, for every value pool `x`. -/
theorem ruleV1_length_changeValues_eq_outputCount {settings : ChangeSettings}
    {outputs : ChangeOutputs} {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) (x : Pool) :
    res.changeValues.length = (outputs.toShieldedChange x).outputCount := by
  rw [ChangeOutputs.toShieldedChange_outputCount]
  exact ruleV1_length_changeValues hres

/-- Let rule V2 hold for the surplus `surplus`, with the change outputs `outputs` in the
value pool `x`. If rule V1 gives a result for `surplus`, then rule V2 holds when the
change outputs together are worth the sum of the values of the result. -/
theorem ruleV1_preserves_ruleV2 {closures : PoolClosures} {n : SpendCounts}
    {t : InputTotals} {po : Payouts} {x : Pool} {settings : ChangeSettings}
    {outputs : ChangeOutputs} {fee surplus : Nat} {res : RuleV1Result}
    (hv2 : RuleV2 closures n t po (some (outputs.toShieldedChange x)) surplus)
    (hres : ruleV1 settings outputs fee surplus = some res) :
    RuleV2 closures n t po (some (outputs.toShieldedChange x)) res.changeValues.sum :=
  ruleV2_of_change_le hv2 (ruleV1_sum_changeValues_le hres)

/-! ## Range lemmas -/

/-- Range lemma for the fee that the transaction pays. If `fee + surplus ≤ MAX_MONEY`,
then the fee that the transaction pays is at most `MAX_MONEY`. -/
theorem ruleV1_feePaid_le_maxMoney {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result} (hmax : fee + surplus ≤ MAX_MONEY)
    (hres : ruleV1 settings outputs fee surplus = some res) :
    res.feePaid ≤ MAX_MONEY := by
  have hbal := ruleV1_sum_add_feePaid hres
  omega

/-- Range lemma for the values of the change outputs. If `fee + surplus ≤ MAX_MONEY`,
then each value of the result is at most `MAX_MONEY`. -/
theorem ruleV1_le_maxMoney_of_mem_changeValues {settings : ChangeSettings}
    {outputs : ChangeOutputs} {fee surplus : Nat} {res : RuleV1Result}
    (hmax : fee + surplus ≤ MAX_MONEY)
    (hres : ruleV1 settings outputs fee surplus = some res) :
    ∀ v ∈ res.changeValues, v ≤ MAX_MONEY := by
  intro v hv
  have hle := ListNat.le_sum_of_mem hv
  have hsum := ruleV1_sum_changeValues_le hres
  omega

end InputSelection
