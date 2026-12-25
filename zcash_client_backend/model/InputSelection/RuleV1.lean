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
* whether the caller gave a change memo (`hasMemo`). Without a change memo, no change output is
  worth 0 (`ChangeSettings.AllowsChangeValue`). The list of change modes of a change strategy also
  depends on this value (`ChangeStrategy.modes`).

The settings with another dust action are `ChangeSettings.withDustAction`, and the settings with or
without a change memo are `ChangeSettings.withMemo`.

The fee `fee` is the fee under the fee rule of the wallet for the layout of the
transaction, before the wallet adds any part of the surplus to the fee. The surplus
`surplus` is the sum of the input totals, minus the sum of the payouts and the ZIP 233
amount, minus `fee`. Rule V1 applies to every surplus that is at least zero, so the
model represents the surplus as a natural number.

For one shielded change output with a change memo, rule V1 is this table (`ruleV1WithMemo`). Write
`T` for the policy dust threshold, `K` for `maxSurplusToFee` and `r` for the surplus.

| Dust action | Admits | Value of the change output | Fee that the transaction pays |
|---|---|---|---|
| `reject` | `r = 0`, or `T ≤ r` | `r` | `fee` |
| `allowDustChange` | every `r` | `r` | `fee` |
| `addDustToFee`, when `T ≤ r` or `K < r` | every such `r` | `r` | `fee` |
| `addDustToFee`, when `r < T` and `r ≤ K` | every such `r` | 0 | `fee + r` |

Without a change memo, the wallet refuses each surplus for which the change output would be worth 0:
the surplus 0 under every dust action, and every surplus of the last row. For every other surplus,
the table stays the same. The theorem `ruleV1_one_eq` has all the rows, with and without a change
memo.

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

/-! ## The settings of rule V1 -/

/-- What the wallet does with a surplus that is positive and less than the policy dust threshold,
when the change mode has one shielded change output. The result for a split does not depend on the
dust action. For a transparent change output, `reject` and `addDustToFee` have the same result, and
`allowDustChange` has a change threshold that is no greater (`transparentChangeThreshold`). Without
a change output, the wallet admits a positive surplus of at most `maxSurplusToFee` when the change
output of the successor would hold exactly 0, and under `addDustToFee` also when it would hold less
than its dust cutoff (`SurplusToFee`). The constructors are the three actions of `DustAction` of the
crate `zcash_client_backend`. -/
inductive DustAction where
  /-- For one shielded change output, the wallet does not admit such a surplus. -/
  | reject
  /-- For one shielded change output, the wallet creates a change output worth the
  surplus. -/
  | allowDustChange
  /-- For one shielded change output, let the surplus be at most `maxSurplusToFee`. With a change
  memo, the wallet adds the surplus to the fee and creates a change output worth 0. Without one, the
  wallet does not admit the surplus. When the surplus is greater than `maxSurplusToFee`, the wallet
  creates a change output worth the surplus. -/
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

/-- The condition on the value of a change output: the value is positive, or the caller gave a
change memo. A change output worth 0 has no use other than to carry a change memo. The argument
`settings` is the settings of rule V1, and `value` is the value in zatoshis. -/
def ChangeSettings.AllowsChangeValue (settings : ChangeSettings) (value : Nat) : Prop :=
  0 < value ∨ settings.hasMemo = true

/-- `ChangeSettings.AllowsChangeValue` is decidable. -/
instance (settings : ChangeSettings) (value : Nat) : Decidable (settings.AllowsChangeValue value) :=
  inferInstanceAs (Decidable (0 < value ∨ settings.hasMemo = true))

/-! ## Rule V1 -/

/-- The result of rule V1 for an admitted surplus: the values of the change outputs and
the fee that the transaction pays. -/
structure RuleV1Result where
  /-- The value in zatoshis of each change output, in the order of the outputs. -/
  changeValues : List Nat
  /-- The fee in zatoshis that the transaction pays. -/
  feePaid : Nat
  deriving DecidableEq, Repr

/-- Rule V1 for shielded change outputs of a request with a change memo: what the wallet does with
the surplus of a transaction. The result does not depend on `settings.hasMemo`.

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
def ruleV1WithMemo (settings : ChangeSettings) (outputs : ChangeOutputs) (fee surplus : Nat) :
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

/-- Rule V1 for shielded change outputs: what the wallet does with the surplus of a transaction. The
arguments are those of `ruleV1WithMemo`. The result is that of `ruleV1WithMemo`, unless it has a
change output worth 0 and the caller gave no change memo. In that case the result is `none`: the
wallet does not admit the surplus. -/
def ruleV1 (settings : ChangeSettings) (outputs : ChangeOutputs) (fee surplus : Nat) :
    Option RuleV1Result :=
  (ruleV1WithMemo settings outputs fee surplus).filter fun res =>
    decide (∀ v ∈ res.changeValues, settings.AllowsChangeValue v)

/-- If `settings.AllowsChangeValue v` holds for each change value `v` of the result of
`ruleV1WithMemo`, then rule V1 has the same result. -/
theorem ruleV1_eq_ruleV1WithMemo {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} (h : ∀ res, ruleV1WithMemo settings outputs fee surplus = some res →
      ∀ v ∈ res.changeValues, settings.AllowsChangeValue v) :
    ruleV1 settings outputs fee surplus = ruleV1WithMemo settings outputs fee surplus := by
  unfold ruleV1
  cases hres : ruleV1WithMemo settings outputs fee surplus with
  | none => rfl
  | some res => exact ite_eq_left (decide_eq_true (h res hres))

/-- With a change memo, rule V1 is `ruleV1WithMemo`. -/
theorem ruleV1_of_hasMemo {settings : ChangeSettings} (hmemo : settings.hasMemo = true)
    (outputs : ChangeOutputs) (fee surplus : Nat) :
    ruleV1 settings outputs fee surplus = ruleV1WithMemo settings outputs fee surplus :=
  ruleV1_eq_ruleV1WithMemo fun _ _ _ _ => Or.inr hmemo

/-- Every change output of a result of rule V1 is worth more than 0, or the caller gave a change
memo: `settings.AllowsChangeValue v` holds for each change value `v` of the result. -/
theorem ruleV1_allowsChangeValue {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    ∀ v ∈ res.changeValues, settings.AllowsChangeValue v :=
  of_decide_eq_true (Option.filter_eq_some_iff.mp hres).2

/-- The table of rule V1 for one change output, with and without a change memo. For the surplus 0,
the change output is worth 0 with a change memo, and the wallet does not admit the surplus without
one. For a positive surplus, write `T` for `settings.dustPolicy.dustThreshold` and `K` for
`settings.maxSurplusToFee`:

* under `reject`, the change output is worth the surplus if `T ≤ surplus`, and the wallet does not
  admit the surplus otherwise;
* under `allowDustChange`, the change output is worth the surplus;
* under `addDustToFee`, the change output is worth the surplus if `T ≤ surplus` or `K < surplus`.
  Otherwise the change output is worth 0 and the transaction pays `fee + surplus` with a change
  memo, and the wallet does not admit the surplus without one. -/
theorem ruleV1_one_eq (settings : ChangeSettings) (fee surplus : Nat) :
    ruleV1 settings .one fee surplus =
      if surplus = 0 then
        if settings.hasMemo = true then some { changeValues := [0], feePaid := fee } else none
      else
        match settings.dustPolicy.action with
        | .reject =>
          if settings.dustPolicy.dustThreshold ≤ surplus then
            some { changeValues := [surplus], feePaid := fee }
          else
            none
        | .allowDustChange => some { changeValues := [surplus], feePaid := fee }
        | .addDustToFee =>
          if settings.dustPolicy.dustThreshold ≤ surplus ∨ settings.maxSurplusToFee < surplus then
            some { changeValues := [surplus], feePaid := fee }
          else if settings.hasMemo = true then
            some { changeValues := [0], feePaid := fee + surplus }
          else
            none := by
  unfold ruleV1 ruleV1WithMemo ChangeSettings.AllowsChangeValue
  dsimp only
  by_cases hm : settings.hasMemo = true <;> cases settings.dustPolicy.action <;>
    by_cases hz : surplus = 0 <;>
    by_cases hT : settings.dustPolicy.dustThreshold ≤ surplus <;>
    by_cases hK : settings.maxSurplusToFee < surplus <;>
    simp [Option.filter, hm, hz, hT, hK, Nat.pos_iff_ne_zero]

/-- Rule V1 for a split does not depend on the change memo: for the split `s`, the result is that of
`ruleV1WithMemo`. No output of a split is worth 0. -/
theorem ruleV1_split_eq (settings : ChangeSettings) (s : Split) (fee surplus : Nat) :
    ruleV1 settings (.split s) fee surplus = ruleV1WithMemo settings (.split s) fee surplus := by
  refine ruleV1_eq_ruleV1WithMemo fun res hres => ?_
  rw [← Option.some.inj (Option.ite_none_right_eq_some.mp hres).2]
  exact fun v hv => Or.inl (settings.splitDivision.pos_of_mem_divide s _ v hv)

/-- The condition under which the wallet admits a surplus under rule V1 for shielded change outputs.
The argument `settings` is the settings of rule V1, `outputs` is the change outputs of the change
mode, and `surplus` is the surplus. For one change output, the condition has two parts. The first is
`settings.AllowsChangeValue surplus`: the surplus is positive, or the caller gave a change memo. The
second depends on the dust action:

* under `reject`: `surplus = 0` or `settings.dustPolicy.dustThreshold ≤ surplus`;
* under `allowDustChange`: no condition;
* under `addDustToFee`: the caller gave a change memo,
  `settings.dustPolicy.dustThreshold ≤ surplus`, or `settings.maxSurplusToFee < surplus`.

For a split `s`, the condition is `s.leastValues.sum ≤ surplus`. -/
def RuleV1Admits (settings : ChangeSettings) (outputs : ChangeOutputs) (surplus : Nat) :
    Prop :=
  match outputs with
  | .one =>
    settings.AllowsChangeValue surplus ∧
      match settings.dustPolicy.action with
      | .reject => surplus = 0 ∨ settings.dustPolicy.dustThreshold ≤ surplus
      | .allowDustChange => True
      | .addDustToFee => settings.hasMemo = true ∨
          settings.dustPolicy.dustThreshold ≤ surplus ∨ settings.maxSurplusToFee < surplus
  | .split s => s.leastValues.sum ≤ surplus

/-- The condition of rule V1 is decidable. The instance is defined by cases on the change
outputs and on the dust action, so `decide` can evaluate it. -/
instance instDecidableRuleV1Admits :
    (settings : ChangeSettings) → (outputs : ChangeOutputs) → (surplus : Nat) →
      Decidable (RuleV1Admits settings outputs surplus)
  | ⟨⟨.reject, T, _⟩, _, _, hasMemo⟩, .one, surplus =>
    inferInstanceAs (Decidable ((0 < surplus ∨ hasMemo = true) ∧ (surplus = 0 ∨ T ≤ surplus)))
  | ⟨⟨.allowDustChange, _, _⟩, _, _, hasMemo⟩, .one, surplus =>
    inferInstanceAs (Decidable ((0 < surplus ∨ hasMemo = true) ∧ True))
  | ⟨⟨.addDustToFee, T, _⟩, K, _, hasMemo⟩, .one, surplus =>
    inferInstanceAs (Decidable ((0 < surplus ∨ hasMemo = true) ∧
      (hasMemo = true ∨ T ≤ surplus ∨ K < surplus)))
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
    rw [ruleV1_one_eq]
    unfold RuleV1Admits ChangeSettings.AllowsChangeValue
    dsimp only
    cases settings.hasMemo <;> cases settings.dustPolicy.action <;>
      by_cases hz : surplus = 0 <;>
      by_cases hT : settings.dustPolicy.dustThreshold ≤ surplus <;>
      by_cases hK : settings.maxSurplusToFee < surplus <;>
      simp [hz, hT, hK, Nat.pos_iff_ne_zero]
  | split s =>
    rw [ruleV1_split_eq]
    exact Option.isSome_ite

/-- Every result of rule V1 has one of three forms:

* one change output worth the surplus, and the fee `fee`;
* under `addDustToFee` with a change memo, `0 < surplus`,
  `surplus < settings.dustPolicy.dustThreshold` and `surplus ≤ settings.maxSurplusToFee`: one change
  output worth 0, and the fee `fee + surplus`;
* a split `s` with `s.leastValues.sum ≤ surplus`: the values
  `settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)`, and the
  fee `fee`. -/
theorem ruleV1_cases {settings : ChangeSettings} {outputs : ChangeOutputs}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : ruleV1 settings outputs fee surplus = some res) :
    (outputs = .one ∧ res = { changeValues := [surplus], feePaid := fee }) ∨
    (outputs = .one ∧ settings.hasMemo = true ∧ settings.dustPolicy.action = .addDustToFee ∧
      0 < surplus ∧ surplus < settings.dustPolicy.dustThreshold ∧
      surplus ≤ settings.maxSurplusToFee ∧
      res = { changeValues := [0], feePaid := fee + surplus }) ∨
    (∃ s, outputs = .split s ∧ s.leastValues.sum ≤ surplus ∧
      res =
        { changeValues :=
            settings.splitDivision.divide s.leastValues (surplus - s.leastValues.sum)
          feePaid := fee }) := by
  cases outputs with
  | one =>
    rw [ruleV1_one_eq] at hres
    by_cases hzero : surplus = 0
    · rw [ite_eq_left hzero, Option.ite_none_right_eq_some] at hres
      rw [hzero]
      exact Or.inl ⟨rfl, (Option.some.inj hres.2).symm⟩
    · rw [ite_eq_right hzero] at hres
      cases haction : settings.dustPolicy.action with
      | reject =>
        rw [haction] at hres
        exact Or.inl ⟨rfl, (Option.some.inj (Option.ite_none_right_eq_some.mp hres).2).symm⟩
      | allowDustChange =>
        rw [haction] at hres
        exact Or.inl ⟨rfl, (Option.some.inj hres).symm⟩
      | addDustToFee =>
        rw [haction] at hres
        dsimp only at hres
        by_cases hrow :
            settings.dustPolicy.dustThreshold ≤ surplus ∨ settings.maxSurplusToFee < surplus
        · rw [ite_eq_left hrow] at hres
          exact Or.inl ⟨rfl, (Option.some.inj hres).symm⟩
        · rw [ite_eq_right hrow, Option.ite_none_right_eq_some] at hres
          exact Or.inr (Or.inl ⟨rfl, hres.1, rfl, by omega, by omega, by omega,
            (Option.some.inj hres.2).symm⟩)
  | split s =>
    rw [ruleV1_split_eq] at hres
    have h := Option.ite_none_right_eq_some.mp hres
    exact Or.inr (Or.inr ⟨s, rfl, h.1, (Option.some.inj h.2).symm⟩)

/-! ## One change output with a positive surplus -/

/-- One change output under `reject`, for a positive surplus. If
`settings.dustPolicy.dustThreshold ≤ surplus`, then the change output is worth the surplus and the
transaction pays `fee`. Otherwise the wallet does not admit the surplus. -/
theorem ruleV1_one_reject {settings : ChangeSettings} {surplus : Nat}
    (haction : settings.dustPolicy.action = .reject) (fee : Nat) (hpos : 0 < surplus) :
    ruleV1 settings .one fee surplus =
      if settings.dustPolicy.dustThreshold ≤ surplus then
        some { changeValues := [surplus], feePaid := fee }
      else
        none := by
  simp only [ruleV1_one_eq, haction, Nat.ne_of_gt hpos, ↓reduceIte]

/-- One change output under `allowDustChange`, for a positive surplus. The wallet admits every such
surplus. The change output is worth the surplus, and the transaction pays `fee`. -/
theorem ruleV1_one_allowDustChange {settings : ChangeSettings} {surplus : Nat}
    (haction : settings.dustPolicy.action = .allowDustChange) (fee : Nat) (hpos : 0 < surplus) :
    ruleV1 settings .one fee surplus = some { changeValues := [surplus], feePaid := fee } := by
  simp only [ruleV1_one_eq, haction, Nat.ne_of_gt hpos, ↓reduceIte]

/-- One change output under `addDustToFee`, for a positive surplus with
`settings.dustPolicy.dustThreshold ≤ surplus` or `settings.maxSurplusToFee < surplus`.
The wallet admits the surplus. The change output is worth the surplus, and the
transaction pays `fee`. -/
theorem ruleV1_one_addDustToFee_of_le_or_lt {settings : ChangeSettings} {surplus : Nat}
    (haction : settings.dustPolicy.action = .addDustToFee) (fee : Nat) (hpos : 0 < surplus)
    (hrow : settings.dustPolicy.dustThreshold ≤ surplus ∨
      settings.maxSurplusToFee < surplus) :
    ruleV1 settings .one fee surplus = some { changeValues := [surplus], feePaid := fee } := by
  simp only [ruleV1_one_eq, haction, hrow, Nat.ne_of_gt hpos, ↓reduceIte]

/-- One change output under `addDustToFee`, for a positive surplus with
`surplus < settings.dustPolicy.dustThreshold` and `surplus ≤ settings.maxSurplusToFee`.
With a change memo, the change output is worth 0, and the transaction pays `fee + surplus`. Without
one, the wallet does not admit the surplus. -/
theorem ruleV1_one_addDustToFee_of_lt_of_le {settings : ChangeSettings} {surplus : Nat}
    (haction : settings.dustPolicy.action = .addDustToFee) (fee : Nat) (hpos : 0 < surplus)
    (hrow : surplus < settings.dustPolicy.dustThreshold ∧
      surplus ≤ settings.maxSurplusToFee) :
    ruleV1 settings .one fee surplus =
      if settings.hasMemo = true then some { changeValues := [0], feePaid := fee + surplus }
      else none := by
  have hnot : ¬ (settings.dustPolicy.dustThreshold ≤ surplus ∨
      settings.maxSurplusToFee < surplus) := by
    omega
  simp only [ruleV1_one_eq, haction, hnot, Nat.ne_of_gt hpos, ↓reduceIte]

end InputSelection
