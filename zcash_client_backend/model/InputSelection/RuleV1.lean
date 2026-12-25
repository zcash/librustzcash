import InputSelection.ChangeOutputs
import InputSelection.InputClass
import InputSelection.Payouts

/-!
# Rule V1

Rule V1 is the rule by which the wallet decides what to do with the surplus of a transaction. This
module defines rule V1 for shielded change outputs. Rule V1 for a transparent change output is in
the module `TransparentRuleV1`, and rule V1 without a change output is in the module
`NoChangeRuleV1`. For a surplus that the wallet admits, the result of rule V1 is the value of each
change output and the fee that the transaction pays.

The settings of rule V1 (`ChangeSettings`) are these:

* the dust output policy: the dust action and the policy dust thresholds: `dustPolicy.dustThreshold`
  for a shielded change output, and `dustPolicy.transparentDustThreshold` for a transparent change
  output. The policy dust thresholds are settings of the wallet, and can be zero;
* the cap `maxSurplusToFee`. The wallet adds a surplus to the fee only if the surplus is at most
  `maxSurplusToFee`. With one shielded change output, the surplus that the wallet adds to the fee is
  also less than the policy dust threshold. The wallet sets `maxSurplusToFee` to ten times the least
  ZIP 317 fee of any transaction at the target height;
* the way in which the wallet divides an amount among the outputs of a split
  (`splitDivision`);
* whether the caller gave a change memo (`hasMemo`). The list of change modes of a change strategy
  depends on this value (`ChangeStrategy.modes`), and rule V1 does not.

The settings with another dust action are `ChangeSettings.withDustAction`, and the settings with or
without a change memo are `ChangeSettings.withMemo`.

The fee `fee` is the fee under the fee rule of the wallet for the layout of the
transaction, before the wallet adds any part of the surplus to the fee. The surplus
`surplus` is the sum of the input totals, minus the sum of the payouts and the ZIP 233
amount, minus `fee`. Rule V1 applies to every surplus that is at least zero, so the
model represents the surplus as a natural number.

For one shielded change output, rule V1 is this table. Write `T` for the policy dust threshold, `K`
for `maxSurplusToFee` and `r` for the surplus.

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
`ruleV1_le_maxMoney_of_mem_changeValues` of the module `RuleV1Facts` state that each of these
values is at most `MAX_MONEY` when `fee + surplus` is at most `MAX_MONEY`. The lemma
`Payouts.fee_add_surplus_le_maxMoney` states that bound under the balance equation.
-/

namespace InputSelection

open ListNat (PointwiseLe)

/-! ## The settings of rule V1 -/

/-- What the wallet does with a surplus that is positive and less than the policy dust threshold,
when the change mode has one shielded change output. The result for a split does not depend on the
dust action. For a transparent change output, `reject` and `addDustToFee` have the same result, and
`allowDustChange` has a change threshold that is no greater (`transparentChangeThreshold`). Without
a change output, the wallet admits a positive surplus only under `addDustToFee` (`SurplusToFee`).
The constructors are the three actions of `DustAction` of the crate `zcash_client_backend`. -/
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

/-- The dust output policy of the wallet: a dust action, the policy dust threshold of a shielded
change output, and that of a transparent change output for each input class of an input that spends
the output. The structure corresponds to `DustOutputPolicy` of the crate `zcash_client_backend`. The
thresholds are those that the wallet uses, also where the wallet supplies a default threshold
(`DustOutputPolicy.withDefaults`). -/
structure DustOutputPolicy where
  /-- The dust action. -/
  action : DustAction
  /-- The policy dust threshold in zatoshis of a shielded change output. The threshold can be zero.
  -/
  dustThreshold : Nat
  /-- For each transparent input class, the policy dust threshold in zatoshis of a transparent
  change output, when an input that spends the output is in the class. The threshold can be zero.
  With one threshold of the caller for every change output, it is `dustThreshold`, the default value
  of this field. -/
  transparentDustThreshold : TransparentClass → Nat := fun _ => dustThreshold

/-- The settings of the wallet for rule V1, and whether the caller gave a change memo. -/
structure ChangeSettings where
  /-- The dust output policy. -/
  dustPolicy : DustOutputPolicy
  /-- The cap in zatoshis on a surplus that the wallet adds to the fee. The wallet adds a
  surplus to the fee only if the surplus is at most this cap. -/
  maxSurplusToFee : Nat
  /-- The way in which the wallet divides an amount among the outputs of a split. -/
  splitDivision : SplitDivision
  /-- `true` when the caller gave a change memo, and `false` otherwise. Only a shielded change
  output can carry a change memo. -/
  hasMemo : Bool

/-- The settings with another dust action. The argument `settings` is the settings of rule V1, and
`action` is the dust action. The result has the dust action `action`, and every other value of
`settings`. -/
def ChangeSettings.withDustAction (settings : ChangeSettings) (action : DustAction) :
    ChangeSettings :=
  { settings with dustPolicy := { settings.dustPolicy with action := action } }

/-- The settings with or without a change memo. The argument `settings` is the settings of rule V1,
and `hasMemo` is `true` when the caller gave a change memo. The result has the value `hasMemo`, and
every other value of `settings`. -/
def ChangeSettings.withMemo (settings : ChangeSettings) (hasMemo : Bool) : ChangeSettings :=
  { settings with hasMemo := hasMemo }

/-! ## Rule V1 -/

/-- The result of rule V1 for an admitted surplus: the values of the change outputs and
the fee that the transaction pays. -/
structure RuleV1Result where
  /-- The value in zatoshis of each change output, in the order of the outputs. -/
  changeValues : List Nat
  /-- The fee in zatoshis that the transaction pays. -/
  feePaid : Nat
  deriving DecidableEq, Repr

/-- Rule V1 for shielded change outputs: what the wallet does with the surplus of a transaction.

The argument `settings` is the settings of the wallet for rule V1, and `outputs` is the shielded
change outputs of the change mode. The argument `fee` is the fee under the fee rule for the layout,
before the wallet adds any part of the surplus to the fee. The argument `surplus` is the surplus.
Write `T` for `settings.dustPolicy.dustThreshold` and `K` for `settings.maxSurplusToFee`.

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

/-- The condition under which the wallet admits a surplus under rule V1 for shielded change outputs.
The argument `settings` is the settings of rule V1, `outputs` is the change outputs of the change
mode, and `surplus` is the surplus. The condition is:

* one change output under `reject`: `surplus = 0` or `settings.dustPolicy.dustThreshold ≤ surplus`;
* one change output under `allowDustChange` or `addDustToFee`: no condition;
* a split `s`: `s.leastValues.sum ≤ surplus`. -/
def RuleV1Admits (settings : ChangeSettings) (outputs : ChangeOutputs) (surplus : Nat) :
    Prop :=
  match outputs with
  | .one =>
    match settings.dustPolicy.action with
    | .reject => surplus = 0 ∨ settings.dustPolicy.dustThreshold ≤ surplus
    | .allowDustChange => True
    | .addDustToFee => True
  | .split s => s.leastValues.sum ≤ surplus

/-- The condition of rule V1 is decidable. The instance is defined by cases on the change
outputs and on the dust action, so `decide` can evaluate it. -/
instance instDecidableRuleV1Admits :
    (settings : ChangeSettings) → (outputs : ChangeOutputs) → (surplus : Nat) →
      Decidable (RuleV1Admits settings outputs surplus)
  | ⟨⟨.reject, T, _⟩, _, _, _⟩, .one, surplus =>
    inferInstanceAs (Decidable (surplus = 0 ∨ T ≤ surplus))
  | ⟨⟨.allowDustChange, _, _⟩, _, _, _⟩, .one, _ => instDecidableTrue
  | ⟨⟨.addDustToFee, _, _⟩, _, _, _⟩, .one, _ => instDecidableTrue
  | _, .split s, surplus => inferInstanceAs (Decidable (s.leastValues.sum ≤ surplus))

/-- Rule V1 returns a result exactly when the wallet admits the surplus:
`(ruleV1 settings outputs fee surplus).isSome` holds exactly when
`RuleV1Admits settings outputs surplus` holds. -/
theorem ruleV1_isSome_iff (settings : ChangeSettings) (outputs : ChangeOutputs)
    (fee surplus : Nat) :
    (ruleV1 settings outputs fee surplus).isSome ↔
      RuleV1Admits settings outputs surplus := by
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

end InputSelection
