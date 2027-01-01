import InputSelection.RuleV1
import InputSelection.RuleV2

/-!
# Properties of the results of rule V1

This module holds the facts about a result of rule V1 (`ruleV1`) for a split, and for every number
of shielded change outputs. For a split, the wallet admits a surplus of at least the sum of the
least values (`ruleV1_split_isSome_iff`, `ruleV1_split_of_le`). The change values are the least
values with the rest of the surplus divided among them (`ruleV1_split_changeValues`), so each is at
least its least value (`ruleV1_split_pointwiseLe`). They sum to the surplus
(`ruleV1_split_sum_changeValues`), and the transaction pays the fee argument
(`ruleV1_split_feePaid`). For every number of change outputs, the facts are:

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

open ListNat (PointwiseLe)

/-! ## A split -/

/-- A split `s`. The wallet admits the surplus exactly when
`s.leastValues.sum ≤ surplus`. -/
theorem ruleV1_split_isSome_iff (settings : ChangeSettings) (s : Split) (fee surplus : Nat) :
    (ruleV1 settings (.split s) fee surplus).isSome ↔ s.leastValues.sum ≤ surplus := by
  rw [ruleV1_isSome_iff]
  rfl

/-- A split `s`, with `s.leastValues.sum ≤ surplus`. The values of the change outputs are
`settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)`, and the
transaction pays `fee`. -/
theorem ruleV1_split_of_le (settings : ChangeSettings) {s : Split} (fee : Nat)
    {surplus : Nat} (hle : s.leastValues.sum ≤ surplus) :
    ruleV1 settings (.split s) fee surplus =
      some
        { changeValues :=
            settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)
          feePaid := fee } :=
  (ruleV1_split_eq ..).trans (ite_eq_left hle)

/-- A split `s`. A result of rule V1 has `s.leastValues.sum ≤ surplus`, and the values
`settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)`. -/
theorem ruleV1_split_changeValues {settings : ChangeSettings} {s : Split} {fee surplus : Nat}
    {res : RuleV1Result} (hres : ruleV1 settings (.split s) fee surplus = some res) :
    s.leastValues.sum ≤ surplus ∧
      res.changeValues =
        settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum) := by
  rcases ruleV1_cases hres with ⟨hout, _⟩ | ⟨hout, _⟩ | ⟨s', hout, hle, hr⟩
  · nomatch hout
  · nomatch hout
  · rw [ChangeOutputs.split.inj hout, hr]
    exact ⟨hle, rfl⟩

/-- A split `s`. Each value of a result of rule V1 is at least the least value at the
same position: `PointwiseLe s.leastValues res.changeValues` holds. -/
theorem ruleV1_split_pointwiseLe {settings : ChangeSettings} {s : Split}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings (.split s) fee surplus = some res) :
    PointwiseLe s.leastValues res.changeValues := by
  by_cases hle : s.leastValues.sum ≤ surplus
  · rw [ruleV1_split_of_le settings fee hle] at hres
    cases hres
    exact settings.splitDivision.pointwiseLe_divide _ _
  · exact absurd (ruleV1_split_changeValues hres).1 hle

/-- A split `s`. The values of a result of rule V1 sum to the surplus. -/
theorem ruleV1_split_sum_changeValues {settings : ChangeSettings} {s : Split}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings (.split s) fee surplus = some res) :
    res.changeValues.sum = surplus := by
  by_cases hle : s.leastValues.sum ≤ surplus
  · rw [ruleV1_split_of_le settings fee hle] at hres
    cases hres
    have hsum :=
      settings.splitDivision.sum_divide s.leastValues_ne_nil (surplus - s.leastValues.sum)
    show (settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)).sum =
      surplus
    omega
  · exact absurd (ruleV1_split_changeValues hres).1 hle

/-- A split `s`. The transaction pays `fee`. -/
theorem ruleV1_split_feePaid {settings : ChangeSettings} {s : Split}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings (.split s) fee surplus = some res) :
    res.feePaid = fee := by
  by_cases hle : s.leastValues.sum ≤ surplus
  · rw [ruleV1_split_of_le settings fee hle] at hres
    cases hres
    rfl
  · exact absurd (ruleV1_split_changeValues hres).1 hle

/-! ## Properties of every result -/

/-- The number of values of a result of rule V1 is `outputs.count`, the number of change
outputs. -/
theorem ruleV1_length_changeValues {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    res.changeValues.length = outputs.count := by
  rcases ruleV1_cases hres with ⟨hout, hr⟩ | ⟨hout, _, _, _, _, _, hr⟩ | ⟨s, hout, _, hr⟩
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
  rcases ruleV1_cases hres with ⟨_, hr⟩ | ⟨_, _, _, _, _, _, hr⟩ | ⟨s, hout, _, _⟩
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
  rcases ruleV1_cases hres with ⟨_, hr⟩ | ⟨_, _, _, _, _, _, hr⟩ | ⟨s, hout, _, _⟩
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
  rcases ruleV1_cases hres with ⟨_, hr⟩ | ⟨_, _, hadd, _⟩ | ⟨_, _, _, hr⟩
  · rw [hr]
  · exact absurd hadd haction
  · rw [hr]

/-- The transaction pays more than `fee` exactly when the change mode has one shielded change
output, the caller gave a change memo, the dust action is `addDustToFee`, `0 < surplus`,
`surplus < settings.dustPolicy.dustThreshold` and `surplus ≤ settings.maxSurplusToFee`. -/
theorem ruleV1_fee_lt_feePaid_iff {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    fee < res.feePaid ↔
      (outputs = .one ∧ settings.hasMemo = true ∧
        settings.dustPolicy.action = .addDustToFee ∧ 0 < surplus ∧
        surplus < settings.dustPolicy.dustThreshold ∧ surplus ≤ settings.maxSurplusToFee) := by
  rcases ruleV1_cases hres with
    ⟨hout, hr⟩ | ⟨hout, hmemo, hadd, hpos, hlt, hle, hr⟩ | ⟨s, hout, _, hr⟩
  · subst hr
    constructor
    · intro hfee
      exact absurd hfee (Nat.lt_irrefl fee)
    · intro ⟨_, hmemo, hadd, hpos, hlt, hle⟩
      have hres' := ruleV1_one_addDustToFee_of_lt_of_le hadd fee hpos ⟨hlt, hle⟩
      rw [hout, hres', ite_eq_left hmemo] at hres
      cases hres
      omega
  · subst hr
    show fee < fee + surplus ↔ _
    constructor
    · intro hfee
      exact ⟨hout, hmemo, hadd, hpos, hlt, hle⟩
    · intro _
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
  · have ⟨_, _, _, _, _, hle⟩ := (ruleV1_fee_lt_feePaid_iff hres).mp hlt
    have hbal := ruleV1_sum_add_feePaid hres
    omega
  · omega

/-- If the transaction pays more than `fee`, then the excess of the fee that the
transaction pays over `fee` is less than `settings.dustPolicy.dustThreshold`. -/
theorem ruleV1_feePaid_sub_fee_lt_of_fee_lt {settings : ChangeSettings}
    {outputs : ChangeOutputs} {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) (hlt : fee < res.feePaid) :
    res.feePaid - fee < settings.dustPolicy.dustThreshold := by
  have ⟨_, _, _, _, hltT, _⟩ := (ruleV1_fee_lt_feePaid_iff hres).mp hlt
  have hbal := ruleV1_sum_add_feePaid hres
  omega

/-! ## Rule V2 for the values of the change outputs -/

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
