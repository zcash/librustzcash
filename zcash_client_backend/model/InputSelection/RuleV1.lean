import InputSelection.ChangeOutputs
import InputSelection.RuleV2

/-!
# Rule V1

Rule V1 is the rule by which the wallet decides what to do with the surplus of a
transaction whose change goes to shielded change outputs. For a surplus that the wallet
admits, the result of rule V1 is the value of each change output and the fee that the
transaction pays.

The settings of rule V1 (`ChangeSettings`) are these:

* the dust output policy: the dust action and the policy dust threshold
  `dustPolicy.dustThreshold`. The policy dust threshold is a setting of the wallet, and
  it can be zero;
* the cap `maxSurplusToFee`. The wallet adds a surplus to the fee only if the surplus is
  at most `maxSurplusToFee`. The surplus that the wallet adds to the fee is also less
  than the policy dust threshold. The wallet sets `maxSurplusToFee` to ten times the
  least ZIP 317 fee of any transaction at the target height;
* the way in which the wallet divides an amount among the outputs of a split
  (`splitDivision`).

The settings with another dust action are `ChangeSettings.withDustAction`.

The fee `fee` is the fee under the fee rule of the wallet for the layout of the
transaction, before the wallet adds any part of the surplus to the fee. The surplus
`surplus` is the sum of the input totals, minus the sum of the payouts and the ZIP 233
amount, minus `fee`. Rule V1 applies to every surplus that is at least zero, so the
model represents the surplus as a natural number.

For one change output, rule V1 is this table. Write `T` for the policy dust threshold,
`K` for `maxSurplusToFee` and `r` for the surplus.

| Dust action | Admits | Value of the change output | Fee that the transaction pays |
|---|---|---|---|
| `reject` | `r = 0`, or `T ≤ r` | `r` | `fee` |
| `allowDustChange` | every `r` | `r` | `fee` |
| `addDustToFee`, when `T ≤ r` or `K < r` | every such `r` | `r` | `fee` |
| `addDustToFee`, when `r < T` and `r ≤ K` | every such `r` | 0 | `fee + r` |

For a split, the wallet admits a surplus that is at least the sum of the least values.
Each output receives its least value. The wallet divides the rest of the surplus among
the outputs in equal parts, or adds all of the rest to the first output
(`SplitDivision`). The transaction pays `fee`.

## Natural numbers and amounts

`ruleV1` is a function over natural numbers. The fee that the transaction pays
and the values of the change outputs can exceed `MAX_MONEY` when `fee + surplus` exceeds
`MAX_MONEY`. A caller that stores these values as amounts of type `Zatoshis` must check
the range. The range lemmas `ruleV1_feePaid_le_maxMoney` and
`ruleV1_le_maxMoney_of_mem_changeValues` of this module state that each of these values
is at most `MAX_MONEY` when `fee + surplus` is at most `MAX_MONEY`. The lemma
`Payouts.fee_add_surplus_le_maxMoney` states that bound under the balance equation.
-/

namespace InputSelection

open ListNat (PointwiseLe)

/-! ## The settings of rule V1 -/

/-- What the wallet does with a surplus that is positive and less than the policy dust
threshold, when the change mode has one shielded change output. The result for a split
does not depend on the dust action. The constructors are the three actions of `DustAction` of
the crate `zcash_client_backend`. -/
inductive DustAction where
  /-- For one shielded change output, the wallet does not admit such a surplus. -/
  | reject
  /-- For one shielded change output, the wallet creates a change output worth the
  surplus. -/
  | allowDustChange
  /-- For one shielded change output, the wallet adds the surplus to the fee if the
  surplus is at most `maxSurplusToFee`. Otherwise the wallet creates a change output
  worth the surplus. -/
  | addDustToFee
  deriving DecidableEq, Repr

/-- The dust output policy of the wallet: a dust action and a policy dust threshold. The
structure corresponds to `DustOutputPolicy` of the crate `zcash_client_backend`. Its
field `dustThreshold` is the threshold that the wallet uses, also where the wallet
supplies a default threshold. -/
structure DustOutputPolicy where
  /-- The dust action. -/
  action : DustAction
  /-- The policy dust threshold in zatoshis. The threshold can be zero. -/
  dustThreshold : Nat
  deriving DecidableEq, Repr

/-- The settings of the wallet for rule V1. -/
structure ChangeSettings where
  /-- The dust output policy. -/
  dustPolicy : DustOutputPolicy
  /-- The cap in zatoshis on a surplus that the wallet adds to the fee. The wallet adds a
  surplus to the fee only if the surplus is at most this cap. -/
  maxSurplusToFee : Nat
  /-- The way in which the wallet divides an amount among the outputs of a split. -/
  splitDivision : SplitDivision
  deriving DecidableEq, Repr

/-- The settings with another dust action. The argument `settings` is the settings of rule V1, and
`action` is the dust action. The result has the dust action `action`, and every other value of
`settings`. -/
def ChangeSettings.withDustAction (settings : ChangeSettings) (action : DustAction) :
    ChangeSettings :=
  { settings with dustPolicy := { settings.dustPolicy with action := action } }

/-! ## Rule V1 -/

/-- The result of rule V1 for an admitted surplus: the values of the change outputs and
the fee that the transaction pays. -/
structure RuleV1Result where
  /-- The value in zatoshis of each change output, in the order of the outputs. -/
  changeValues : List Nat
  /-- The fee in zatoshis that the transaction pays. -/
  feePaid : Nat
  deriving DecidableEq, Repr

/-- Rule V1: what the wallet does with the surplus of a transaction.

The argument `settings` is the settings of the wallet for rule V1, and `outputs` is the
change outputs of the change mode. The argument `fee` is the fee under the fee rule for
the layout, before the wallet adds any part of the surplus to the fee. The argument
`surplus` is the surplus. Write `T` for `settings.dustPolicy.dustThreshold` and `K` for
`settings.maxSurplusToFee`.

The result is `none` when the wallet does not admit the surplus. Otherwise the result is
the values of the change outputs and the fee that the transaction pays:

* one change output under `reject`: `[surplus]` and `fee` if `surplus = 0` or
  `T ≤ surplus`, and `none` otherwise;
* one change output under `allowDustChange`: `[surplus]` and `fee`;
* one change output under `addDustToFee`: `[surplus]` and `fee` if `T ≤ surplus` or
  `K < surplus`, and `[0]` and `fee + surplus` otherwise;
* a split `s`: the values
  `settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)` and `fee`
  if `s.leastValues.sum ≤ surplus`, and `none` otherwise. -/
def ruleV1 (settings : ChangeSettings) (outputs : ChangeOutputs) (fee surplus : Nat) :
    Option RuleV1Result :=
  match outputs with
  | .one =>
    match settings.dustPolicy.action with
    | .reject =>
      if surplus = 0 ∨ settings.dustPolicy.dustThreshold ≤ surplus then
        some { changeValues := [surplus], feePaid := fee }
      else
        none
    | .allowDustChange => some { changeValues := [surplus], feePaid := fee }
    | .addDustToFee =>
      if settings.dustPolicy.dustThreshold ≤ surplus ∨ settings.maxSurplusToFee < surplus
      then
        some { changeValues := [surplus], feePaid := fee }
      else
        some { changeValues := [0], feePaid := fee + surplus }
  | .split s =>
    if s.leastValues.sum ≤ surplus then
      some
        { changeValues :=
            settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)
          feePaid := fee }
    else
      none

/-- The condition under which the wallet admits a surplus under rule V1. The argument
`policy` is the dust output policy, `outputs` is the change outputs of the change mode,
and `surplus` is the surplus. The condition is:

* one change output under `reject`: `surplus = 0` or `policy.dustThreshold ≤ surplus`;
* one change output under `allowDustChange` or `addDustToFee`: no condition;
* a split `s`: `s.leastValues.sum ≤ surplus`. -/
def RuleV1Admits (policy : DustOutputPolicy) (outputs : ChangeOutputs) (surplus : Nat) :
    Prop :=
  match outputs with
  | .one =>
    match policy.action with
    | .reject => surplus = 0 ∨ policy.dustThreshold ≤ surplus
    | .allowDustChange => True
    | .addDustToFee => True
  | .split s => s.leastValues.sum ≤ surplus

/-- The condition of rule V1 is decidable. The instance is defined by cases on the change
outputs and on the dust action, so `decide` can evaluate it. -/
instance instDecidableRuleV1Admits :
    (policy : DustOutputPolicy) → (outputs : ChangeOutputs) → (surplus : Nat) →
      Decidable (RuleV1Admits policy outputs surplus)
  | { action := .reject, dustThreshold := T }, .one, surplus =>
    inferInstanceAs (Decidable (surplus = 0 ∨ T ≤ surplus))
  | { action := .allowDustChange, dustThreshold := _ }, .one, _ => instDecidableTrue
  | { action := .addDustToFee, dustThreshold := _ }, .one, _ => instDecidableTrue
  | _, .split s, surplus => inferInstanceAs (Decidable (s.leastValues.sum ≤ surplus))

/-- Rule V1 returns a result exactly when the wallet admits the surplus:
`(ruleV1 settings outputs fee surplus).isSome` holds exactly when
`RuleV1Admits settings.dustPolicy outputs surplus` holds. -/
theorem ruleV1_isSome_iff (settings : ChangeSettings) (outputs : ChangeOutputs)
    (fee surplus : Nat) :
    (ruleV1 settings outputs fee surplus).isSome ↔
      RuleV1Admits settings.dustPolicy outputs surplus := by
  cases outputs with
  | one =>
    cases haction : settings.dustPolicy.action with
    | reject =>
      by_cases hadmits : surplus = 0 ∨ settings.dustPolicy.dustThreshold ≤ surplus
      · simp only [ruleV1, RuleV1Admits, haction, hadmits, ↓reduceIte]
        exact ⟨fun _ => trivial, fun _ => rfl⟩
      · simp only [ruleV1, RuleV1Admits, haction, hadmits, ↓reduceIte]
        exact ⟨fun hsome => absurd hsome (by decide), fun hfalse => hfalse.elim⟩
    | allowDustChange =>
      simp only [ruleV1, RuleV1Admits, haction]
      exact ⟨fun _ => trivial, fun _ => rfl⟩
    | addDustToFee =>
      by_cases hrow :
          settings.dustPolicy.dustThreshold ≤ surplus ∨ settings.maxSurplusToFee < surplus
      · simp only [ruleV1, RuleV1Admits, haction, hrow, ↓reduceIte]
        exact ⟨fun _ => trivial, fun _ => rfl⟩
      · simp only [ruleV1, RuleV1Admits, haction, hrow, ↓reduceIte]
        exact ⟨fun _ => trivial, fun _ => rfl⟩
  | split s =>
    by_cases hle : s.leastValues.sum ≤ surplus
    · simp only [ruleV1, RuleV1Admits, hle, ↓reduceIte]
      exact ⟨fun _ => trivial, fun _ => rfl⟩
    · simp only [ruleV1, RuleV1Admits, hle, ↓reduceIte]
      exact ⟨fun hsome => absurd hsome (by decide), fun hfalse => hfalse.elim⟩

/-- Every result of rule V1 has one of three forms:

* one change output worth the surplus, and the fee `fee`;
* under `addDustToFee` with `surplus < settings.dustPolicy.dustThreshold` and
  `surplus ≤ settings.maxSurplusToFee`: one change output worth 0, and the fee
  `fee + surplus`;
* a split `s` with `s.leastValues.sum ≤ surplus`: the values
  `settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)`, and the
  fee `fee`. -/
theorem ruleV1_cases {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    (outputs = .one ∧ res = { changeValues := [surplus], feePaid := fee }) ∨
    (outputs = .one ∧ settings.dustPolicy.action = .addDustToFee ∧
      surplus < settings.dustPolicy.dustThreshold ∧ surplus ≤ settings.maxSurplusToFee ∧
      res = { changeValues := [0], feePaid := fee + surplus }) ∨
    (∃ s, outputs = .split s ∧ s.leastValues.sum ≤ surplus ∧
      res =
        { changeValues :=
            settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)
          feePaid := fee }) := by
  cases outputs with
  | one =>
    cases haction : settings.dustPolicy.action with
    | reject =>
      by_cases hadmits : surplus = 0 ∨ settings.dustPolicy.dustThreshold ≤ surplus
      · simp only [ruleV1, haction, hadmits, ↓reduceIte] at hres
        cases hres
        exact Or.inl ⟨rfl, rfl⟩
      · simp only [ruleV1, haction, hadmits, ↓reduceIte] at hres
        cases hres
    | allowDustChange =>
      simp only [ruleV1, haction] at hres
      cases hres
      exact Or.inl ⟨rfl, rfl⟩
    | addDustToFee =>
      by_cases hrow :
          settings.dustPolicy.dustThreshold ≤ surplus ∨ settings.maxSurplusToFee < surplus
      · simp only [ruleV1, haction, hrow, ↓reduceIte] at hres
        cases hres
        exact Or.inl ⟨rfl, rfl⟩
      · simp only [ruleV1, haction, hrow, ↓reduceIte] at hres
        cases hres
        exact Or.inr (Or.inl ⟨rfl, rfl, by omega, by omega, rfl⟩)
  | split s =>
    by_cases hle : s.leastValues.sum ≤ surplus
    · simp only [ruleV1, hle, ↓reduceIte] at hres
      cases hres
      exact Or.inr (Or.inr ⟨s, rfl, hle, rfl⟩)
    · simp only [ruleV1, hle, ↓reduceIte] at hres
      cases hres

/-! ## One change output -/

/-- One change output under `reject`. The wallet admits the surplus exactly when
`surplus = 0` or `settings.dustPolicy.dustThreshold ≤ surplus`. -/
theorem ruleV1_one_reject_isSome_iff {settings : ChangeSettings}
    (haction : settings.dustPolicy.action = .reject) (fee surplus : Nat) :
    (ruleV1 settings .one fee surplus).isSome ↔
      (surplus = 0 ∨ settings.dustPolicy.dustThreshold ≤ surplus) := by
  rw [ruleV1_isSome_iff]
  simp only [RuleV1Admits, haction]

/-- One change output under `reject`. If `surplus = 0` or
`settings.dustPolicy.dustThreshold ≤ surplus`, then the change output is worth the
surplus and the transaction pays `fee`. -/
theorem ruleV1_one_reject {settings : ChangeSettings} {surplus : Nat}
    (haction : settings.dustPolicy.action = .reject) (fee : Nat)
    (hadmits : surplus = 0 ∨ settings.dustPolicy.dustThreshold ≤ surplus) :
    ruleV1 settings .one fee surplus = some { changeValues := [surplus], feePaid := fee } := by
  simp only [ruleV1, haction, hadmits, ↓reduceIte]

/-- One change output under `allowDustChange`. The wallet admits every surplus. The change
output is worth the surplus, and the transaction pays `fee`. -/
theorem ruleV1_one_allowDustChange {settings : ChangeSettings}
    (haction : settings.dustPolicy.action = .allowDustChange) (fee surplus : Nat) :
    ruleV1 settings .one fee surplus = some { changeValues := [surplus], feePaid := fee } := by
  simp only [ruleV1, haction]

/-- One change output under `addDustToFee`, when
`settings.dustPolicy.dustThreshold ≤ surplus` or `settings.maxSurplusToFee < surplus`.
The wallet admits the surplus. The change output is worth the surplus, and the
transaction pays `fee`. -/
theorem ruleV1_one_addDustToFee_of_le_or_lt {settings : ChangeSettings} {surplus : Nat}
    (haction : settings.dustPolicy.action = .addDustToFee) (fee : Nat)
    (hrow : settings.dustPolicy.dustThreshold ≤ surplus ∨
      settings.maxSurplusToFee < surplus) :
    ruleV1 settings .one fee surplus = some { changeValues := [surplus], feePaid := fee } := by
  simp only [ruleV1, haction, hrow, ↓reduceIte]

/-- One change output under `addDustToFee`, when
`surplus < settings.dustPolicy.dustThreshold` and `surplus ≤ settings.maxSurplusToFee`.
The wallet admits the surplus. The change output is worth 0, and the transaction pays
`fee + surplus`. -/
theorem ruleV1_one_addDustToFee_of_lt_of_le {settings : ChangeSettings} {surplus : Nat}
    (haction : settings.dustPolicy.action = .addDustToFee) (fee : Nat)
    (hrow : surplus < settings.dustPolicy.dustThreshold ∧
      surplus ≤ settings.maxSurplusToFee) :
    ruleV1 settings .one fee surplus =
      some { changeValues := [0], feePaid := fee + surplus } := by
  have hnot : ¬ (settings.dustPolicy.dustThreshold ≤ surplus ∨
      settings.maxSurplusToFee < surplus) := by
    omega
  simp only [ruleV1, haction, hnot, ↓reduceIte]

/-- The conditions of the two rows for `addDustToFee` cover every surplus exactly once.
For every policy dust threshold, cap and surplus, exactly one of the two conditions
holds: `settings.dustPolicy.dustThreshold ≤ surplus ∨ settings.maxSurplusToFee < surplus`
holds exactly when
`surplus < settings.dustPolicy.dustThreshold ∧ surplus ≤ settings.maxSurplusToFee` does
not hold. -/
theorem ruleV1_addDustToFee_conditions_complementary (settings : ChangeSettings)
    (surplus : Nat) :
    (settings.dustPolicy.dustThreshold ≤ surplus ∨ settings.maxSurplusToFee < surplus) ↔
      ¬ (surplus < settings.dustPolicy.dustThreshold ∧
        surplus ≤ settings.maxSurplusToFee) := by
  omega

/-- One change output under `addDustToFee`. The wallet admits every surplus. -/
theorem ruleV1_one_addDustToFee_isSome {settings : ChangeSettings}
    (haction : settings.dustPolicy.action = .addDustToFee) (fee surplus : Nat) :
    (ruleV1 settings .one fee surplus).isSome := by
  rw [ruleV1_isSome_iff]
  simp only [RuleV1Admits, haction]

/-- One change output, under every dust action. If `surplus = 0` or
`settings.dustPolicy.dustThreshold ≤ surplus`, then the change output is worth the
surplus and the transaction pays `fee`. The result depends on the dust action only for a
surplus that is positive and less than `settings.dustPolicy.dustThreshold`. -/
theorem ruleV1_one_of_eq_zero_or_le {settings : ChangeSettings} {surplus : Nat}
    (fee : Nat) (hr : surplus = 0 ∨ settings.dustPolicy.dustThreshold ≤ surplus) :
    ruleV1 settings .one fee surplus = some { changeValues := [surplus], feePaid := fee } := by
  cases haction : settings.dustPolicy.action with
  | reject => exact ruleV1_one_reject haction fee hr
  | allowDustChange => exact ruleV1_one_allowDustChange haction fee surplus
  | addDustToFee =>
    by_cases hT : settings.dustPolicy.dustThreshold ≤ surplus
    · exact ruleV1_one_addDustToFee_of_le_or_lt haction fee (Or.inl hT)
    · have h0 : surplus = 0 := by omega
      have hres := ruleV1_one_addDustToFee_of_lt_of_le (surplus := surplus) haction fee
        ⟨by omega, by omega⟩
      rw [hres, h0, Nat.add_zero]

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
          feePaid := fee } := by
  simp only [ruleV1, hle, ↓reduceIte]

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
  · simp only [ruleV1, hle, ↓reduceIte] at hres
    cases hres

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
  · simp only [ruleV1, hle, ↓reduceIte] at hres
    cases hres

/-- A split `s`. The transaction pays `fee`. -/
theorem ruleV1_split_feePaid {settings : ChangeSettings} {s : Split}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings (.split s) fee surplus = some res) :
    res.feePaid = fee := by
  by_cases hle : s.leastValues.sum ≤ surplus
  · rw [ruleV1_split_of_le settings fee hle] at hres
    cases hres
    rfl
  · simp only [ruleV1, hle, ↓reduceIte] at hres
    cases hres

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
