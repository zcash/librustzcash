import InputSelection.ChangeThreshold
import InputSelection.Examples.Fixtures

/-!
# Examples for rule V1

Results of rule V1 for one change output with a change memo under each dust action, at the
boundaries of the policy dust threshold and of the cap `maxSurplusToFee`. Results of rule V1 for
splits into two and three change outputs under both ways of division. Examples of the condition of
rule V1, of the change threshold, of the checked construction of a split, and of the condition for
listing a change mode. One example applies rule V1 after rule V2 under the closure states from
NU6.3. The root module `InputSelection` and the model modules import no example module. `lake build`
checks every example module.

In every example, the fee under the fee rule is `fee = 10_000`, and the cap
`maxSurplusToFee` is 100,000.
-/

namespace InputSelection.Examples.RuleV1Cases

open InputSelection
open InputSelection.Examples.Fixtures (fromNU6_3 ironwoodPayment countsOf)

/-- The dust output policy with the dust action `action` and the policy dust threshold
`threshold`. -/
def policy (action : DustAction) (threshold : Nat) : DustOutputPolicy :=
  { action := action, dustThreshold := threshold }

/-- The settings with the dust action `action`, the policy dust threshold `threshold`,
the cap `maxSurplusToFee` 100,000 and the way of division `division`, without a change memo. -/
def settingsWith (action : DustAction) (threshold : Nat) (division : SplitDivision) :
    ChangeSettings :=
  { dustPolicy := policy action threshold
    maxSurplusToFee := 100_000
    splitDivision := division
    hasMemo := false }

/-- The settings `settingsWith` with the dust action `action`, the policy dust threshold `threshold`
and the division in equal parts, with a change memo. -/
def memoSettings (action : DustAction) (threshold : Nat) : ChangeSettings :=
  (settingsWith action threshold .equalParts).withMemo true

/-- The result with one change output worth `value`, and the fee paid `feePaid`. -/
def oneOutput (value feePaid : Nat) : Option RuleV1Result :=
  some { changeValues := [value], feePaid := feePaid }

/-- Rule V1 for one change output, with the fee 10,000 and the cap `maxSurplusToFee`
100,000. The argument `hasMemo` is `true` when the caller gave a change memo, `action` is the dust
action, `threshold` is the policy dust threshold, and `surplus` is the surplus. -/
def oneOutputResult (hasMemo : Bool) (action : DustAction) (threshold surplus : Nat) :
    Option RuleV1Result :=
  ruleV1 ((settingsWith action threshold .equalParts).withMemo hasMemo) .one 10_000 surplus

/-! ## One change output with a change memo, policy dust threshold 5,000, below 100,000 -/

/-- Under `reject` with the policy dust threshold 5,000 and a change memo: the wallet admits 0,
5,000, 100,000 and 100,001, and does not admit 4,999. -/
example :
    oneOutputResult true .reject 5_000 0 = oneOutput 0 10_000 ∧
    oneOutputResult true .reject 5_000 5_000 = oneOutput 5_000 10_000 ∧
    oneOutputResult true .reject 5_000 4_999 = none ∧
    oneOutputResult true .reject 5_000 100_000 = oneOutput 100_000 10_000 ∧
    oneOutputResult true .reject 5_000 100_001 = oneOutput 100_001 10_000 := by
  decide

/-- Under `allowDustChange` with the policy dust threshold 5,000 and a change memo: the wallet
admits every surplus, and the change output is worth the surplus. -/
example :
    oneOutputResult true .allowDustChange 5_000 0 = oneOutput 0 10_000 ∧
    oneOutputResult true .allowDustChange 5_000 1 = oneOutput 1 10_000 ∧
    oneOutputResult true .allowDustChange 5_000 5_000 = oneOutput 5_000 10_000 ∧
    oneOutputResult true .allowDustChange 5_000 4_999 = oneOutput 4_999 10_000 ∧
    oneOutputResult true .allowDustChange 5_000 100_000 = oneOutput 100_000 10_000 ∧
    oneOutputResult true .allowDustChange 5_000 100_001 = oneOutput 100_001 10_000 := by
  decide

/-- Under `addDustToFee` with the policy dust threshold 5,000 and a change memo: the wallet adds
4,999 to the fee. For 0, 5,000, 100,000 and 100,001 the change output is worth the surplus. -/
example :
    oneOutputResult true .addDustToFee 5_000 0 = oneOutput 0 10_000 ∧
    oneOutputResult true .addDustToFee 5_000 5_000 = oneOutput 5_000 10_000 ∧
    oneOutputResult true .addDustToFee 5_000 4_999 = oneOutput 0 14_999 ∧
    oneOutputResult true .addDustToFee 5_000 100_000 = oneOutput 100_000 10_000 ∧
    oneOutputResult true .addDustToFee 5_000 100_001 = oneOutput 100_001 10_000 := by
  decide

/-! ## One change output with a change memo, policy dust threshold 150,000, above 100,000 -/

/-- Under `reject` with the policy dust threshold 150,000 and a change memo: the wallet admits 0 and
150,000, and does not admit 149,999, 100,000 or 100,001. -/
example :
    oneOutputResult true .reject 150_000 0 = oneOutput 0 10_000 ∧
    oneOutputResult true .reject 150_000 150_000 = oneOutput 150_000 10_000 ∧
    oneOutputResult true .reject 150_000 149_999 = none ∧
    oneOutputResult true .reject 150_000 100_000 = none ∧
    oneOutputResult true .reject 150_000 100_001 = none := by
  decide

/-- Under `allowDustChange` with the policy dust threshold 150,000 and a change memo: the change
output is worth the surplus. -/
example :
    oneOutputResult true .allowDustChange 150_000 0 = oneOutput 0 10_000 ∧
    oneOutputResult true .allowDustChange 150_000 150_000 = oneOutput 150_000 10_000 ∧
    oneOutputResult true .allowDustChange 150_000 149_999 = oneOutput 149_999 10_000 ∧
    oneOutputResult true .allowDustChange 150_000 100_000 = oneOutput 100_000 10_000 ∧
    oneOutputResult true .allowDustChange 150_000 100_001 = oneOutput 100_001 10_000 := by
  decide

/-- Under `addDustToFee` with the policy dust threshold 150,000 and a change memo: the wallet adds
100,000 to the fee. The wallet creates a change output worth 100,001, and a change output worth
149,999, although both values are less than the policy dust threshold. -/
example :
    oneOutputResult true .addDustToFee 150_000 0 = oneOutput 0 10_000 ∧
    oneOutputResult true .addDustToFee 150_000 150_000 = oneOutput 150_000 10_000 ∧
    oneOutputResult true .addDustToFee 150_000 149_999 = oneOutput 149_999 10_000 ∧
    oneOutputResult true .addDustToFee 150_000 100_000 = oneOutput 0 110_000 ∧
    oneOutputResult true .addDustToFee 150_000 100_001 = oneOutput 100_001 10_000 := by
  decide

/-! ## One change output with a change memo, policy dust threshold 0 -/

/-- With the policy dust threshold 0 and a change memo, under every dust action, the result is one
change output worth the surplus and the fee 10,000. The transaction never pays more than the fee
under the fee rule. -/
example :
    oneOutputResult true .reject 0 0 = oneOutput 0 10_000 ∧
    oneOutputResult true .reject 0 1 = oneOutput 1 10_000 ∧
    oneOutputResult true .allowDustChange 0 1 = oneOutput 1 10_000 ∧
    oneOutputResult true .addDustToFee 0 0 = oneOutput 0 10_000 ∧
    oneOutputResult true .addDustToFee 0 1 = oneOutput 1 10_000 := by
  decide

/-- A positive excess of the fee paid over the fee under the fee rule is always less than
the policy dust threshold. The claim that every excess is less than the policy dust
threshold fails for the policy dust threshold 0. Under `addDustToFee` with the policy
dust threshold 0, a change memo and the surplus 0, the excess is 0, and 0 is not less than 0. -/
example :
    (oneOutputResult true .addDustToFee 0 0).map (fun res => res.feePaid - 10_000) = some 0 ∧
      ¬ (0 < 0) := by
  decide

/-! ## The condition of rule V1 -/

/-- `RuleV1Admits` for one change output, on both sides of each row of the table, with the policy
dust threshold 5,000 and a change memo. Under `reject` the condition holds for 0 and 5,000, and does
not hold for 4,999. Under `allowDustChange` and `addDustToFee` the condition holds for every
surplus, here 4,999 and 5,000. -/
example :
    RuleV1Admits (memoSettings .reject 5_000) .one 0 ∧
    RuleV1Admits (memoSettings .reject 5_000) .one 5_000 ∧
    ¬ RuleV1Admits (memoSettings .reject 5_000) .one 4_999 ∧
    RuleV1Admits (memoSettings .allowDustChange 5_000) .one 4_999 ∧
    RuleV1Admits (memoSettings .allowDustChange 5_000) .one 5_000 ∧
    RuleV1Admits (memoSettings .addDustToFee 5_000) .one 4_999 ∧
    RuleV1Admits (memoSettings .addDustToFee 5_000) .one 5_000 := by
  decide

/-- The condition of rule V1 agrees with the result of `ruleV1` for one change output under `reject`
with the policy dust threshold 200 and a change memo, for every surplus from 0 to 299. -/
example :
    ∀ surplus < 300,
      decide (RuleV1Admits (memoSettings .reject 200) .one surplus) =
        (oneOutputResult true .reject 200 surplus).isSome := by
  decide +kernel

/-! ## The change threshold -/

/-- The change thresholds of one change output with the policy dust threshold 5,000 and a change
memo: 5,000 under `reject`, and 0 under `allowDustChange` and under `addDustToFee`. -/
example :
    changeThreshold (memoSettings .reject 5_000) .one = 5_000 ∧
    changeThreshold (memoSettings .allowDustChange 5_000) .one = 0 ∧
    changeThreshold (memoSettings .addDustToFee 5_000) .one = 0 := by
  decide

/-- The change threshold of one change output under `reject` with the policy dust
threshold 5,000 and a change memo has the value 5,000 of type `Zatoshis`. -/
example :
    (changeThreshold? (memoSettings .reject 5_000) .one).map Zatoshis.val =
      some 5_000 := by
  decide

/-! ## Checked construction of a split -/

/-- `Split.ofList?` returns `none` for a list with one element and for a list that is
not in order, largest first. `Split.ofList?` returns a split for a list in that order,
also with equal elements. -/
example :
    Split.ofList? [30_000] = none ∧
    Split.ofList? [10_000, 30_000] = none ∧
    (Split.ofList? [30_000, 20_000]).map Split.leastValues = some [30_000, 20_000] ∧
    (Split.ofList? [20_000, 20_000]).map Split.leastValues = some [20_000, 20_000] := by
  decide

/-! ## Splits -/

/-- A split into two outputs with the least values 30,000 and 20,000. -/
def twoOutputs : ChangeOutputs :=
  .split { leastValues := [30_000, 20_000], two_le_length := by decide
           largestFirst := by decide }

/-- A split into three outputs with the least values 30,000, 20,000 and 10,000. -/
def threeOutputs : ChangeOutputs :=
  .split { leastValues := [30_000, 20_000, 10_000], two_le_length := by decide
           largestFirst := by decide }

/-- A split into two outputs, each with the least value 0. -/
def twoZeroOutputs : ChangeOutputs :=
  .split { leastValues := [0, 0], two_le_length := by decide, largestFirst := by decide }

/-- A split into two outputs with the least values 15,000 and 15,000. -/
def twoOutputsAtThreshold : ChangeOutputs :=
  .split { leastValues := [15_000, 15_000], two_le_length := by decide
           largestFirst := by decide }

/-- Rule V1 for a split under `reject` with the policy dust threshold 5,000, the fee
10,000 and the cap `maxSurplusToFee` 100,000. The argument `outputs` is the split,
`division` is the way of division, and `surplus` is the surplus. -/
def splitResult (outputs : ChangeOutputs) (division : SplitDivision) (surplus : Nat) :
    Option RuleV1Result :=
  ruleV1 (settingsWith .reject 5_000 division) outputs 10_000 surplus

/-- The change threshold of the split into two outputs is 50,000, and the change
threshold of the split into three outputs is 60,000. -/
example :
    changeThreshold (settingsWith .reject 5_000 .equalParts) twoOutputs = 50_000 ∧
    changeThreshold (settingsWith .reject 5_000 .equalParts) threeOutputs = 60_000 := by
  decide

/-- `RuleV1Admits` for the split into two outputs: the condition holds for 50,000 and
does not hold for 49,999. -/
example :
    RuleV1Admits (settingsWith .reject 5_000 .equalParts) twoOutputs 50_000 ∧
    ¬ RuleV1Admits (settingsWith .reject 5_000 .equalParts) twoOutputs 49_999 := by
  decide

/-- Two outputs, with the surplus 50,007. Under `equalParts` each output receives 3 of
the 7 beyond the least values, and the first output also receives the remainder 1. Under
`allToFirst` the first output receives all 7. -/
example :
    splitResult twoOutputs .equalParts 50_007 =
      some { changeValues := [30_004, 20_003], feePaid := 10_000 } ∧
    splitResult twoOutputs .allToFirst 50_007 =
      some { changeValues := [30_007, 20_000], feePaid := 10_000 } := by
  decide

/-- Two outputs, with the surplus 50,000: each output is worth its least value under both
ways of division. -/
example :
    splitResult twoOutputs .equalParts 50_000 =
      some { changeValues := [30_000, 20_000], feePaid := 10_000 } ∧
    splitResult twoOutputs .allToFirst 50_000 =
      some { changeValues := [30_000, 20_000], feePaid := 10_000 } := by
  decide

/-- Two outputs, with the surplus 49,999, one less than the sum of the least values: the
wallet does not admit the surplus under either way of division. -/
example :
    splitResult twoOutputs .equalParts 49_999 = none ∧
    splitResult twoOutputs .allToFirst 49_999 = none := by
  decide

/-- Three outputs, with the surplus 60,010. Under `equalParts` each output receives 3 of
the 10 beyond the least values, and the first output also receives the remainder 1.
Under `allToFirst` the first output receives all 10. -/
example :
    splitResult threeOutputs .equalParts 60_010 =
      some { changeValues := [30_004, 20_003, 10_003], feePaid := 10_000 } ∧
    splitResult threeOutputs .allToFirst 60_010 =
      some { changeValues := [30_010, 20_000, 10_000], feePaid := 10_000 } := by
  decide

/-- Three outputs, with the surplus 60,009: under `equalParts` the amount 9 beyond the
least values leaves no remainder. -/
example :
    splitResult threeOutputs .equalParts 60_009 =
      some { changeValues := [30_003, 20_003, 10_003], feePaid := 10_000 } := by
  decide

/-- Three outputs, with the surplus 59,999, one less than the sum of the least values:
the wallet does not admit the surplus. -/
example :
    splitResult threeOutputs .equalParts 59_999 = none ∧
    splitResult threeOutputs .allToFirst 59_999 = none := by
  decide

/-- Two outputs with the least values 0 and 0, with the surplus 1. Under `equalParts` the
first output receives the remainder 1. The wallet also admits the surplus 0. -/
example :
    splitResult twoZeroOutputs .equalParts 1 =
      some { changeValues := [1, 0], feePaid := 10_000 } ∧
    splitResult twoZeroOutputs .equalParts 0 =
      some { changeValues := [0, 0], feePaid := 10_000 } := by
  decide

/-- For a split, the result does not depend on the dust action: for two outputs with the
surplus 50,007 under `allToFirst`, the result is the same under all three dust
actions. -/
example :
    ruleV1 (settingsWith .allowDustChange 5_000 .allToFirst) twoOutputs 10_000 50_007 =
      some { changeValues := [30_007, 20_000], feePaid := 10_000 } ∧
    ruleV1 (settingsWith .addDustToFee 5_000 .allToFirst) twoOutputs 10_000 50_007 =
      some { changeValues := [30_007, 20_000], feePaid := 10_000 } ∧
    ruleV1 (settingsWith .reject 5_000 .allToFirst) twoOutputs 10_000 50_007 =
      some { changeValues := [30_007, 20_000], feePaid := 10_000 } := by
  decide

/-- A split whose least values sum to more than `MAX_MONEY`: the change threshold has no
value of type `Zatoshis`, and rule V1 returns `none` for the surplus `MAX_MONEY`. -/
example :
    let bigSplit : ChangeOutputs :=
      .split { leastValues := [MAX_MONEY, 1], two_le_length := by decide
               largestFirst := by decide }
    changeThreshold? (settingsWith .reject 5_000 .equalParts) bigSplit = none ∧
      ruleV1 (settingsWith .reject 5_000 .equalParts) bigSplit 10_000 MAX_MONEY = none := by
  decide

/-- The hypothesis that the policy dust threshold is at most `MAX_MONEY` is necessary for
`ruleV1_eq_none_of_changeThreshold?_eq_none`. With the policy dust threshold
`MAX_MONEY + 1` under `reject` and a change memo, one change output has no change threshold of type
`Zatoshis`, but the wallet admits the surplus 0. -/
example :
    changeThreshold? (memoSettings .reject (MAX_MONEY + 1)) .one = none ∧
      oneOutputResult true .reject (MAX_MONEY + 1) 0 = oneOutput 0 10_000 := by
  decide

/-! ## The condition for listing a change mode -/

/-- The condition for listing a split. With the policy dust threshold 15,000:

* under `reject`, the split into two outputs and the split with least values equal to
  15,000 meet the condition, and the split into three outputs, with the least value
  10,000, does not;
* under `addDustToFee`, the same holds;
* under `allowDustChange`, every split meets the condition. -/
example :
    ChangeOutputs.Listable (policy .reject 15_000) twoOutputs ∧
    ChangeOutputs.Listable (policy .reject 15_000) twoOutputsAtThreshold ∧
    ¬ ChangeOutputs.Listable (policy .reject 15_000) threeOutputs ∧
    ChangeOutputs.Listable (policy .addDustToFee 15_000) twoOutputsAtThreshold ∧
    ¬ ChangeOutputs.Listable (policy .addDustToFee 15_000) threeOutputs ∧
    ChangeOutputs.Listable (policy .allowDustChange 15_000) threeOutputs := by
  decide

/-! ## Rule V1 after rule V2 -/

/-- Input totals: 60,000 in Orchard. -/
def orchardTotals : InputTotals := InputClass.ofPools (fun
  | .orchard => 60_000
  | _ => 0) 0

/-- A transaction under the closure states from NU6.3 spends one note of 60,000 from Orchard, which
is in the first stage of closure. The transaction pays 40,000 in Ironwood with the fee 10,000, so
the surplus is 10,000. The change goes to one output in Orchard. Rule V2 holds for the surplus
10,000. Under `addDustToFee` with the policy dust threshold 15,000 and a change memo, the wallet
adds the surplus to the fee. The change output is worth 0, and rule V2 holds for the change 0. -/
example :
    sumClasses orchardTotals = ironwoodPayment.total + 10_000 + 10_000 ∧
      RuleV2 fromNU6_3 (countsOf 0 1 0) orchardTotals ironwoodPayment
        (some (ChangeOutputs.one.toShieldedChange .orchard)) 10_000 ∧
      ruleV1 (memoSettings .addDustToFee 15_000) .one 10_000 10_000 =
        some { changeValues := [0], feePaid := 20_000 } ∧
      RuleV2 fromNU6_3 (countsOf 0 1 0) orchardTotals ironwoodPayment
        (some (ChangeOutputs.one.toShieldedChange .orchard)) 0 := by
  decide

/-- The same transaction. Rule V2 for the change 0 follows by `ruleV1_preserves_ruleV2`
from rule V2 for the surplus 10,000 and from the result of rule V1. -/
example :
    RuleV2 fromNU6_3 (countsOf 0 1 0) orchardTotals ironwoodPayment
      (some (ChangeOutputs.one.toShieldedChange .orchard)) 0 := by
  have hv2 : RuleV2 fromNU6_3 (countsOf 0 1 0) orchardTotals ironwoodPayment
      (some (ChangeOutputs.one.toShieldedChange .orchard)) 10_000 := by
    decide
  have hres : ruleV1 (memoSettings .addDustToFee 15_000) .one 10_000 10_000 =
      some { changeValues := [0], feePaid := 20_000 } := by
    decide
  exact ruleV1_preserves_ruleV2 hv2 hres

end InputSelection.Examples.RuleV1Cases
