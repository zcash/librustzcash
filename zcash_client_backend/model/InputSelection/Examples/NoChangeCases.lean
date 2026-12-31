import InputSelection.LowerBoundFacts
import InputSelection.NoChangeFacts
import InputSelection.FailureReport
import InputSelection.ChangeChoice
import InputSelection.Examples.RequestFixtures
import InputSelection.Examples.SplitFixtures
import InputSelection.Examples.NoChangeFixtures

/-!
# Examples for a candidate without a change output

The candidates of this module have one P2PKH input of 151 bytes and two transparent payments of
25,000. The transaction has two logical actions without a change output and three with a P2PKH
change output of 34 bytes, so the mode fees are 2,000 and 3,000. The evaluation of a candidate and
the choice of the change mode are functions of any candidate and any list of change modes. The
attempt of every evaluation is `generalIronwood`, although the candidate has no note.

The lists of change modes of this module are for tests of the general functions. A change strategy
of the wallet lists no shielded change mode together with a transparent one. Without a change memo,
every list of a change strategy of the wallet starts with a change mode without a change output. The
function `reportOf` gives the report function the records of one evaluation. No search over the
attempts of a request sets them.

The examples are:

* the evaluation for each dust action, for inputs that pay exactly, for small surpluses, for a value
  that the change output could hold, and for a surplus above the cap;
* the report with the records of such an evaluation;
* a shielded successor and a policy dust threshold above the cap;
* a later change mode with a lower mode fee than the successor;
* a list with a split between a change mode without a change output and its successor;
* a change mode without a change output as the only change mode of a list;
* an auxiliary fee that is not available, and an absent mode fee;
* the successors of a list, rule V3 for another successor, and a candidate that is admissible and
  not sufficient;
* the theorems of the module `NoChangeFacts` and `ListWithSplits.successor_mem`, instantiated, and
  the mode fee without a change output and with the successor.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.NoChangeCases

open InputSelection
open InputSelection.Examples.Fixtures (zat ironwoodOne saplingOne)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhMode p2pkhChange p2shChange oneInput)
open InputSelection.Examples.RequestFixtures (generalIronwood oneIronwood)
open InputSelection.Examples.SplitFixtures (splitOf splitOutputs)
open InputSelection.Examples.NoChangeFixtures

/-! ## The evaluation -/

/-- The evaluation of the candidate with one P2PKH input of `value`, which starts without a record:
the outcome, the change mode and the surplus of the record of a change mode with a change output,
and the surplus of the record of a change mode without one. -/
def evaluationOf (sc : SearchContext) (value : Nat) :
    EvaluationOutcome × Option (ChangeMode × Zatoshis) × Option Zatoshis :=
  let e := sc.evaluate generalIronwood (oneInput p2pkh value) .empty
  (e.outcome, e.records.withChange.map fun d => (d.changeMode, d.surplus),
    e.records.withoutChange.map SurplusRecord.surplus)

/-- The outcome that the candidate passes without a change output and pays `fee`. -/
def paysWithoutChange (fee : Zatoshis) : EvaluationOutcome :=
  .passes noChangeThenP2pkh { changeValues := [], feePaid := fee }

/-- The outcome that the candidate passes with a P2PKH change output of `change` and pays 3,000. -/
def paysWithChange (change : Zatoshis) : EvaluationOutcome :=
  .passes p2pkhMode { changeValues := [change], feePaid := zat 3_000 }

/-- An input of 52,000 pays the payments and the fee 2,000 exactly. Under every dust action, the
candidate passes without a change output. -/
example (action : DustAction) :
    evaluationOf (noChangeSearch action 1_000) 52_000 =
      (paysWithoutChange (zat 2_000), none, none) := by
  cases action <;> decide

/-- An input of 52,100 leaves the surplus 100 without a change output, and cannot pay the fee 3,000
with one. Under `reject` and under `allowDustChange`, no change mode passes, and the wallet sets the
record of the change mode without a change output. Under `addDustToFee`, the transaction pays
2,100. -/
example :
    evaluationOf (noChangeSearch .reject 1_000) 52_100 = (.noChangeMode, none, some (zat 100)) ∧
      evaluationOf (noChangeSearch .allowDustChange 1_000) 52_100 =
        (.noChangeMode, none, some (zat 100)) ∧
      evaluationOf (noChangeSearch .addDustToFee 1_000) 52_100 =
        (paysWithoutChange (zat 2_100), none, none) := by
  decide

/-- An input of 53,000 leaves the surplus 1,000 without a change output, and a P2PKH change output
would hold exactly 0. Under every dust action, the transaction has no change output and pays 3,000,
the fee of a transaction with the change output. With the cap 999, the surplus 1,000 is above the
cap, and the wallet admits it in neither change mode. -/
example (action : DustAction) :
    let sc := noChangeSearch action 1_000
    evaluationOf sc 53_000 = (paysWithoutChange (zat 3_000), none, none) ∧
      evaluationOf { sc with settings := { sc.settings with maxSurplusToFee := 999 } } 53_000 =
        (.noChangeMode, some (p2pkhMode, zat 0), some (zat 1_000)) := by
  cases action <;> decide

/-- An input of 53,200 with the policy dust threshold 500. A change output would hold 200. Under
`reject`, the wallet admits the surplus in neither change mode. Under `allowDustChange`, the
candidate passes with the change output of 200, above the relay dust threshold 54. Under
`addDustToFee`, the transaction has no change output and pays 3,200. -/
example :
    evaluationOf (noChangeSearch .reject 500) 53_200 =
        (.noChangeMode, some (p2pkhMode, zat 200), some (zat 1_200)) ∧
      evaluationOf (noChangeSearch .allowDustChange 500) 53_200 =
        (paysWithChange (zat 200), none, some (zat 1_200)) ∧
      evaluationOf (noChangeSearch .addDustToFee 500) 53_200 =
        (paysWithoutChange (zat 3_200), none, none) := by
  decide

/-- An input of 53,600 with the policy dust threshold 500. Under every dust action, the wallet sets
the record of the change mode without a change output, with the surplus 1,600, and the candidate
then passes with the change output of 600. -/
example (action : DustAction) :
    evaluationOf (noChangeSearch action 500) 53_600 =
      (paysWithChange (zat 600), none, some (zat 1_600)) := by
  cases action <;> decide

/-- A surplus above the cap 20,000 under `addDustToFee`, with the policy dust threshold 50,000. An
input of 72,001 leaves the surplus 20,001 without a change output and 19,001 with one. The wallet
admits the surplus in neither change mode. With 72,000, the transaction pays 22,000 without a change
output. -/
example :
    evaluationOf (noChangeSearch .addDustToFee 50_000) 72_001 =
        (.noChangeMode, some (p2pkhMode, zat 19_001), some (zat 20_001)) ∧
      evaluationOf (noChangeSearch .addDustToFee 50_000) 72_000 =
        (paysWithoutChange (zat 22_000), none, none) := by
  decide

/-! ## The report with the records of an evaluation -/

/-- The report of a search without a result whose records are those of the evaluation of the
candidate with one P2PKH input of `value`, with the attempt `generalIronwood`. The wallet reads the
note lists only for a report without a record. -/
def reportOf (sc : SearchContext) (value : Nat) : Except SearchError (Option FailureReason) :=
  sc.failureReport (oneIronwood 0)
    ((sc.evaluate generalIronwood (oneInput p2pkh value) .empty).records.map fun d =>
      { attempt := generalIronwood, record := d })

/-- The reports under `reject`. With 52,100, the wallet has only the record of the change mode
without a change output, and reports that the surplus 100 has no destination, for a list with a
change output (`true`). With 53,200, and with 53,000 for the cap 999, the wallet also has the record
of the P2PKH change output, and reports "change would be dust" with the surplus of that record: 200
and 0. The proof is `decide +kernel`, because plain `decide` reaches the maximum recursion depth. -/
example :
    let sc := noChangeSearch .reject 1_000
    reportOf sc 52_100 =
        .ok (some (.surplusHasNoDestination (zat 100) true)) ∧
      reportOf { sc with settings := { sc.settings with maxSurplusToFee := 999 } } 53_000 =
        .ok (some (.changeWouldBeDust (zat 0) (some (zat 1_000)))) ∧
      reportOf (noChangeSearch .reject 500) 53_200 =
        .ok (some (.changeWouldBeDust (zat 200) (some (zat 500)))) := by
  decide +kernel

/-! ## Other lists of change modes -/

/-- A shielded successor and a policy dust threshold above the cap, without a change memo. The mode
fee is 2,000 without a change output and 4,000 with one in Ironwood. An input of 73,000 leaves the
surplus 21,000 without a change output, above the cap 20,000, and 19,000 with one. Under
`addDustToFee` with the policy dust threshold 50,000, the wallet admits neither. With one change
output in Ironwood, 19,000 is less than the policy dust threshold and at most the cap, and the
wallet adds no surplus to the fee in this change mode without a change memo. An input of 74,001
leaves the surplus 20,001 with one change output, above the cap, and the change output has it. -/
example :
    let sc := noChangeSearchWith [noChangeThenIronwood, ironwoodOne] .addDustToFee 50_000
    evaluationOf sc 73_000 =
        (.noChangeMode, some (ironwoodOne, zat 19_000), some (zat 21_000)) ∧
      evaluationOf sc 74_001 =
        (.passes ironwoodOne { changeValues := [zat 20_001], feePaid := zat 4_000 }, none,
          some (zat 22_001)) := by
  decide

/-- Only the successor counts in rule V1 without a change output. After the change mode without a
change output, the list has one change output in Ironwood with the mode fee 4,000, and one P2PKH
change output with the mode fee 3,000. With an input of 54,500, the change output in Ironwood would
hold 500, below the policy dust threshold 1,000. So the candidate passes without a change output,
and the transaction pays 4,500. The balance function returns a P2PKH change output of 1,500 for the
same candidate. -/
example :
    let sc := noChangeSearchWith [noChangeThenIronwood, ironwoodOne, p2pkhMode] .addDustToFee 1_000
    evaluationOf sc 54_500 =
        (.passes noChangeThenIronwood { changeValues := [], feePaid := zat 4_500 }, none, none) ∧
      sc.balanceCall generalIronwood (oneInput p2pkh 54_500) p2pkhMode =
        .ok { changeValues := [zat 1_500], feePaid := zat 3_000 } := by
  decide

/-- Three change outputs in Ironwood with the least value 1,000 each. -/
def ironwoodThree : ChangeMode := splitOf .ironwood [1_000, 1_000, 1_000]

/-- A split between a change mode without a change output and its successor. The second list has a
split of three before the one change output in Ironwood, and is a list with splits for the first.
The least values are at least the policy dust threshold 1,000, so the split satisfies the condition
for listing a split (`ChangeOutputs.Listable`). The successor stays the one change output in
Ironwood, with the mode fee 4,000. With an input of 55,500, that change output would hold 1,500, at
least the policy dust threshold 1,000, so the wallet does not admit the surplus 3,500 without a
change output. The split has the mode fee 5,000 and the surplus 500, below its least values. The
evaluation and the choice over the list with the split return the same change output of 1,500. With
the mode fee 5,000 of the split as the auxiliary fee, the wallet would admit the surplus 3,500
without a change output. -/
example :
    let sc := noChangeSearchWith [noChangeThenIronwood, ironwoodOne] .addDustToFee 1_000
    let passes : EvaluationOutcome :=
      .passes ironwoodOne { changeValues := [zat 1_500], feePaid := zat 4_000 }
    ListWithSplits [noChangeThenIronwood, ironwoodOne]
        [noChangeThenIronwood, ironwoodThree, ironwoodOne] ∧
      ChangeOutputs.Listable sc.settings.dustPolicy (splitOutputs [1_000, 1_000, 1_000]) ∧
      evaluationOf sc 55_500 = (passes, none, some (zat 3_500)) ∧
      sc.chooseChangeMode generalIronwood (oneInput p2pkh 55_500)
        [noChangeThenIronwood, ironwoodThree, ironwoodOne] = passes ∧
      ¬ noChangeThenIronwood.RuleV1Admits sc.settings (some (zat 4_000)) 2_000 3_500 ∧
      noChangeThenIronwood.RuleV1Admits sc.settings (some (zat 5_000)) 2_000 3_500 := by
  decide

/-- A change mode without a change output as the only change mode. An input of 52,000 pays exactly,
and the candidate passes under every dust action. With one zatoshi more, the candidate fails under
every dust action, also under `addDustToFee`. -/
example (action : DustAction) :
    let sc := noChangeSearchWith [noChangeLast] action 1_000
    evaluationOf sc 52_000 =
        (.passes noChangeLast { changeValues := [], feePaid := zat 2_000 }, none, none) ∧
      evaluationOf sc 52_001 = (.noChangeMode, none, some (zat 1)) := by
  cases action <;> decide

/-! ## An auxiliary fee that is not available -/

/-- The fixed context with the marginal fee 600,000,000,000,000 and the limit 1 on the Sapling
bundle. The list has a change mode without a change output, its successor with one change output in
Sapling, and one P2PKH change output. The mode fee is 1,200,000,000,000,000 without a change output,
1,800,000,000,000,000 with the P2PKH change output, and 2,400,000,000,000,000 with change in
Sapling, above `MAX_MONEY`. -/
def unavailableSearch : SearchContext :=
  { noChangeSearchWith [.noChangeOutput (some (.shielded .sapling)), saplingOne, p2pkhMode]
      .addDustToFee 1_000 with
    feeRule := .standard 600_000_000_000_000 .standardFromNU8
    limits := saplingLimitOne }

/-- An auxiliary fee that is not available gives no error. The call for change in Sapling would end
the search with the error of the fee rule, but that change mode breaks the limit, and the wallet
makes no such call. Without a change output, the auxiliary fee is absent, so the wallet does not
admit the surplus 100: the call returns a failed test. The wallet goes on to the P2PKH change
output, for which the input is too low, and the evaluation ends without an error. It also ends
without a record of the surplus 100, because change in Sapling breaks the limit. -/
example :
    let c := oneInput p2pkh 1_200_000_000_050_100
    unavailableSearch.balanceCall generalIronwood c saplingOne = .ends .feeUnavailable ∧
      unavailableSearch.balanceCall generalIronwood c
          (.noChangeOutput (some (.shielded .sapling))) =
        .fails (.changeBelowThreshold (zat 100)) ∧
      evaluationOf unavailableSearch 1_200_000_000_050_100 =
        (.noChangeMode, none, none) := by
  decide

/-- An absent mode fee of the change mode without a change output ends the choice of the change mode
with an error, as it does for every change mode that is not a split. With the marginal fee
1,100,000,000,000,000, the mode fee without a change output exceeds `MAX_MONEY`. The choice over the
list ends with the error of the fee rule, before the wallet tests another change mode. -/
example :
    let sc := { noChangeSearch .addDustToFee 1_000 with
      feeRule := .standard 1_100_000_000_000_000 .standardFromNU8 }
    sc.chooseChangeMode generalIronwood (oneInput p2pkh 52_000) [noChangeThenP2pkh, p2pkhMode] =
      .error .feeUnavailable := by
  decide

/-! ## The successors of a list -/

/-- The successors of a list without splits. The successor of a change mode without a change output
is the change mode directly after it, and there is none at the end of the list. `BaseList` does not
hold for a list in which the successor is missing, is another change mode, or is present at the end
of the list. -/
example :
    BaseList [noChangeThenP2pkh, p2pkhMode] ∧
      BaseList [ironwoodOne, noChangeLast] ∧
      ¬ BaseList [noChangeLast, p2pkhMode] ∧
      ¬ BaseList [noChangeThenIronwood, p2pkhMode] ∧
      ¬ BaseList [ironwoodOne, noChangeThenP2pkh] := by
  decide

/-- Rule V3 for a change mode without a change output is membership of the change mode with its
successor. With the list of `noChangeSearch`, rule V3 holds with the P2PKH change output as the
successor, and fails with a P2SH change output as the successor and without a successor. -/
example :
    let ctx := (noChangeSearch .reject 1_000).attemptContext generalIronwood
    RuleV3 ctx (oneInput p2pkh 52_000) noChangeThenP2pkh ∧
      ¬ RuleV3 ctx (oneInput p2pkh 52_000) (.noChangeOutput (some (.transparent p2shChange))) ∧
      ¬ RuleV3 ctx (oneInput p2pkh 52_000) noChangeLast := by
  decide

/-- An exact payment is admissible without a change output, and not sufficient. -/
example :
    let ctx := (noChangeSearch .reject 1_000).attemptContext generalIronwood
    Admissible ctx (oneInput p2pkh 52_000) noChangeThenP2pkh ∧
      ¬ Sufficient ctx (oneInput p2pkh 52_000) noChangeThenP2pkh := by
  decide

/-! ## The theorems applied to examples -/

/-- The rule context of the attempt `generalIronwood` in the fixed context `noChangeSearch`, with
the dust action `action` and the policy dust threshold `threshold`. -/
def contextOf (action : DustAction) (threshold : Nat) : RuleContext :=
  (noChangeSearch action threshold).attemptContext generalIronwood

/-- The auxiliary fee under every dust action. For the surplus 20,001, above the cap 20,000, the
wallet admits the surplus with the auxiliary fee 3,000 exactly when it admits the surplus without an
auxiliary fee, by `ChangeMode.ruleV1Admits_iff_of_auxiliaryFee`. For the surplus 1,000 under
`reject`, the auxiliary fee matters: the wallet admits the surplus with the auxiliary fee 3,000, and
not without one. -/
example (action : DustAction) :
    let settings := (contextOf action 1_000).settings
    (noChangeThenP2pkh.RuleV1Admits settings (some (zat 3_000)) 2_000 20_001 ↔
        noChangeThenP2pkh.RuleV1Admits settings none 2_000 20_001) ∧
      noChangeThenP2pkh.RuleV1Admits (contextOf .reject 1_000).settings (some (zat 3_000)) 2_000
        1_000 ∧
      ¬ noChangeThenP2pkh.RuleV1Admits (contextOf .reject 1_000).settings none 2_000 1_000 :=
  ⟨ChangeMode.ruleV1Admits_iff_of_auxiliaryFee (Or.inr (by cases action <;> decide)) _ _ _ _,
    by decide⟩

/-- Without a successor, there is no auxiliary fee, and rule V1 holds exactly at the surplus 0, by
`ruleV1Holds_noChangeOutput_iff_of_auxiliaryFee?_eq_none`. -/
example (action : DustAction) (c : Candidate) :
    (contextOf action 1_000).RuleV1Holds c noChangeLast ↔
      (contextOf action 1_000).surplus c noChangeLast = 0 :=
  ruleV1Holds_noChangeOutput_iff_of_auxiliaryFee?_eq_none rfl

/-- No candidate is sufficient without a change output, by `not_sufficient_of_not_hasChangeOutput`.
-/
example (action : DustAction) (c : Candidate) :
    ¬ Sufficient (contextOf action 1_000) c noChangeThenP2pkh :=
  not_sufficient_of_not_hasChangeOutput id _ _

/-- The hypothesis `m.HasChangeOutput` of `admissible_of_totals_le` is needed. Without a change
output, one P2PKH input of 52,000 has the surplus 0 and is admissible, and one of 72,001 has the
surplus 20,001, above the cap 20,000, and is not admissible. Every other hypothesis of the theorem
holds. -/
example :
    ¬ ∀ (ctx : RuleContext) (c c' : Candidate) (m : ChangeMode),
      c.CountsAgree → c.TotalsLe c' → c'.CountsAgree → sumClasses c'.totals ≤ MAX_MONEY →
      (m.changeThreshold ctx.settings = some 0 ∨ ¬ m.IsOneShieldedOutput ∨
        ctx.settings.hasMemo = false) →
      Admissible ctx c m → Admissible ctx c' m := by
  intro h
  have hadm := h (contextOf .reject 1_000) (oneInput p2pkh 52_000) (oneInput p2pkh 72_001)
    noChangeThenP2pkh (by decide) ⟨rfl, by decide⟩ (by decide) (by decide)
    (Or.inr (Or.inl (by decide))) (by decide)
  exact absurd hadm (by decide)

/-- The input of 53,600 under `addDustToFee` with the policy dust threshold 500. The wallet does not
admit the surplus 1,600 without a change output, so with the P2PKH change output, rules V0 and V1
hold, and the surplus 600 is positive and at least the dust cutoff 500, by
`ruleV1Holds_successor_of_not_ruleV1Holds`. -/
example :
    RuleV0 (contextOf .addDustToFee 500) (oneInput p2pkh 53_600) p2pkhMode ∧
      0 < (contextOf .addDustToFee 500).surplus (oneInput p2pkh 53_600) p2pkhMode ∧
      (contextOf .addDustToFee 500).settings.dustPolicy.dustCutoff (.transparent p2pkhChange) ≤
        (contextOf .addDustToFee 500).surplus (oneInput p2pkh 53_600) p2pkhMode ∧
      (contextOf .addDustToFee 500).RuleV1Holds (oneInput p2pkh 53_600) p2pkhMode :=
  ruleV1Holds_successor_of_not_ruleV1Holds (s := .transparent p2pkhChange) rfl (by decide)
    (by decide) (by decide) (by decide)

/-- The input of 72,001 under `addDustToFee` with the policy dust threshold 50,000, by
`not_ruleV1Holds_noChangeOutput_and_successor_iff`. The surplus 20,001 without a change output is
above the cap, and the P2PKH change output would hold 19,001, less than its change threshold 50,000.
So the wallet admits the surplus in neither change mode. -/
example :
    ¬ (contextOf .addDustToFee 50_000).RuleV1Holds (oneInput p2pkh 72_001) noChangeThenP2pkh ∧
      ¬ (RuleV0 (contextOf .addDustToFee 50_000) (oneInput p2pkh 72_001) p2pkhMode ∧
        (contextOf .addDustToFee 50_000).RuleV1Holds (oneInput p2pkh 72_001) p2pkhMode) :=
  (not_ruleV1Holds_noChangeOutput_and_successor_iff (s := .transparent p2pkhChange)
    (threshold := 50_000) (fun h => h.elim) (by decide) (by decide) (by decide)
    (by decide)).mpr ⟨by decide, Or.inl (by decide)⟩

/-- When the wallet admits the surplus in the change mode of the successor, by
`ruleV0_and_ruleV1Holds_toMode_iff`. The payouts are 50,000, the mode fee with the P2PKH change
output is 3,000, and its change threshold under `reject` is 1,000. So the wallet admits the surplus
of an input of 54,000, and not that of an input of 53,999. -/
example :
    (RuleV0 (contextOf .reject 1_000) (oneInput p2pkh 54_000) p2pkhMode ∧
        (contextOf .reject 1_000).RuleV1Holds (oneInput p2pkh 54_000) p2pkhMode) ∧
      ¬ (RuleV0 (contextOf .reject 1_000) (oneInput p2pkh 53_999) p2pkhMode ∧
        (contextOf .reject 1_000).RuleV1Holds (oneInput p2pkh 53_999) p2pkhMode) :=
  have h := fun c => ruleV0_and_ruleV1Holds_toMode_iff (ctx := contextOf .reject 1_000) (c := c)
    (s := .transparent p2pkhChange) (threshold := 1_000) (fun h => h.elim) (by decide)
  ⟨(h _).mpr (by decide), fun hc => absurd ((h _).mp hc) (by decide)⟩

/-- The successor in a list with a split. In the list with the split `ironwoodThree`, the successor
of the first change mode is the change output in Ironwood of the list without splits, by
`ListWithSplits.successor_mem`. -/
example :
    ironwoodOne ∈ [noChangeThenIronwood, ironwoodThree, ironwoodOne] := by
  have h : ListWithSplits [noChangeThenIronwood, ironwoodOne]
      [noChangeThenIronwood, ironwoodThree, ironwoodOne] := by decide
  obtain ⟨_, _, _, hmem⟩ := h.successor_mem (by decide) List.mem_cons_self rfl
  exact hmem

/-- The mode fee without a change output is 2,000, and the mode fee with the successor is 3,000 for
the P2PKH change output and 4,000 for one change output in Ironwood. By
`LayoutContext.modeFeeUnder_le_of_not_hasChangeOutput`, the first is at most the mode fee of every
successor, for all spend counts. -/
example (counts : SpendCounts) (s : Successor) :
    let sc := noChangeSearch .reject 1_000
    let fee := sc.layout.modeFeeUnder sc.feeRule (contextOf .reject 1_000)
    fee noChangeThenP2pkh (oneInput p2pkh 0).counts = 2_000 ∧
      fee p2pkhMode (oneInput p2pkh 0).counts = 3_000 ∧
      fee ironwoodOne (oneInput p2pkh 0).counts = 4_000 ∧
      fee (.noChangeOutput (some s)) counts ≤ fee s.toMode counts :=
  ⟨by decide, by decide, by decide,
    LayoutContext.modeFeeUnder_le_of_not_hasChangeOutput id _ _ _ _ _⟩

end InputSelection.Examples.NoChangeCases
