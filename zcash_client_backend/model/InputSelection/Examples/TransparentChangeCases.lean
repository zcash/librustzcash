import InputSelection.BalanceErrors
import InputSelection.LowerBound
import InputSelection.Examples.Fixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for transparent change

Rule V1 for one P2PKH change output, with the relay dust threshold 54: the surplus 0, surpluses
below and at that threshold, between it and the policy dust threshold, and at the policy dust
threshold, for each dust action; a policy dust threshold below the relay dust threshold; a surplus
above the cap `maxSurplusToFee`; and a change threshold above `MAX_MONEY`. The layout and the mode
fee with the change output counted, rule V3 for another change output, and calls of `balanceInMode`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.TransparentChangeCases

open InputSelection
open InputSelection.Examples.Fixtures
  (nu8Context allPools zat oneNoteInputs rejectSettings ironwoodOne)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhChange p2shChange pqChange p2pkhMode v7Layout fromNU8Rule countsAt
    twoTransparentPayments)

/-! ## Rule V1 -/

/-- The settings with the dust action `action`, the policy dust threshold `threshold` for every
change output, and the cap 20,000, without a change memo. -/
def settings (action : DustAction) (threshold : Nat) : ChangeSettings :=
  { dustPolicy := { action := action, dustThreshold := threshold }
    maxSurplusToFee := 20_000
    splitDivision := .equalParts
    hasMemo := false }

/-- The result for one P2PKH change output with the fee argument 3,000: the values of the change
outputs and the fee that the transaction pays, for the settings `s` and the surplus `surplus`. -/
def resultAt (s : ChangeSettings) (surplus : Nat) : Option (List Nat × Nat) :=
  (p2pkhMode.applyRuleV1 s none 3_000 surplus).map fun res => (res.changeValues, res.feePaid)

/-- Under `reject` with the policy dust threshold 1,000: the wallet admits none of 0, 53, 54 and
999, and admits 1,000. The transaction pays the fee argument. -/
example :
    [0, 53, 54, 999, 1_000].map (resultAt (settings .reject 1_000)) =
      [none, none, none, none, some ([1_000], 3_000)] := by
  decide

/-- Under `allowDustChange` with the policy dust threshold 1,000: the wallet admits neither 0 nor
53, and admits every surplus from the relay dust threshold 54. -/
example :
    [0, 53, 54, 999, 1_000].map (resultAt (settings .allowDustChange 1_000)) =
      [none, none, some ([54], 3_000), some ([999], 3_000), some ([1_000], 3_000)] := by
  decide

/-- Under `addDustToFee` with the policy dust threshold 1,000: the results are those under `reject`.
The wallet adds no surplus to the fee. -/
example :
    [0, 53, 54, 999, 1_000].map (resultAt (settings .addDustToFee 1_000)) =
      [none, none, none, none, some ([1_000], 3_000)] := by
  decide

/-- With the policy dust threshold 0, the change threshold is the relay dust threshold 54 under
every dust action. The wallet does not admit the surplus 0. -/
example (action : DustAction) :
    p2pkhMode.changeThreshold (settings action 0) = some 54 ∧
      resultAt (settings action 0) 0 = none ∧
      resultAt (settings action 0) 54 = some ([54], 3_000) := by
  cases action <;> decide

/-- Under `addDustToFee` with the policy dust threshold 50,000, the wallet admits neither 20,000,
the cap `maxSurplusToFee`, nor 20,001. For one shielded change output, the wallet creates a change
output of 20,001, with and without a change memo. It adds 20,000 to the fee with a change memo, and
does not admit 20,000 without one. -/
example :
    resultAt (settings .addDustToFee 50_000) 20_000 = none ∧
      resultAt (settings .addDustToFee 50_000) 20_001 = none ∧
      ironwoodOne.applyRuleV1 ((settings .addDustToFee 50_000).withMemo true) none 3_000 20_000 =
        some { changeValues := [0], feePaid := 23_000 } ∧
      ironwoodOne.applyRuleV1 ((settings .addDustToFee 50_000).withMemo true) none 3_000 20_001 =
        some { changeValues := [20_001], feePaid := 3_000 } ∧
      ironwoodOne.applyRuleV1 (settings .addDustToFee 50_000) none 3_000 20_000 = none ∧
      ironwoodOne.applyRuleV1 (settings .addDustToFee 50_000) none 3_000 20_001 =
        some { changeValues := [20_001], feePaid := 3_000 } := by
  decide

/-- A change threshold above `MAX_MONEY`. With the policy dust threshold `MAX_MONEY + 1`, the change
threshold is not an amount under `reject`, and the wallet does not admit the surplus `MAX_MONEY`.
Under `allowDustChange` the change threshold is the relay dust threshold 54. -/
example :
    p2pkhMode.changeThreshold? (settings .reject (MAX_MONEY + 1)) = none ∧
      resultAt (settings .reject (MAX_MONEY + 1)) MAX_MONEY = none ∧
      (p2pkhMode.changeThreshold? (settings .allowDustChange (MAX_MONEY + 1))).map
        Zatoshis.val = some 54 := by
  decide

/-- For every transparent change output and every setting, the wallet admits no surplus below the
relay dust threshold and never the surplus 0, by `ChangeMode.relayDustThreshold_le_of_ruleV1Admits`
and `ChangeMode.not_ruleV1Admits_transparent_zero`. -/
example (s : ChangeSettings) (o : TransparentChange) (aux? : Option Zatoshis) (fee surplus : Nat)
    (h : (ChangeMode.transparent o).RuleV1Admits s aux? fee surplus) :
    relayDustThreshold o.size ≤ surplus ∧
      ¬ (ChangeMode.transparent o).RuleV1Admits s aux? fee 0 :=
  ⟨ChangeMode.relayDustThreshold_le_of_ruleV1Admits h,
    ChangeMode.not_ruleV1Admits_transparent_zero s o aux? fee⟩

/-- For every transparent change output and every setting, a result of rule V1 has the whole surplus
as its one change value, and the transaction pays the fee argument, by
`ChangeMode.applyRuleV1_transparent`. -/
example (s : ChangeSettings) (o : TransparentChange) (aux? : Option Zatoshis) (fee surplus : Nat)
    (res : RuleV1Result)
    (h : (ChangeMode.transparent o).applyRuleV1 s aux? fee surplus = some res) :
    res = { changeValues := [surplus], feePaid := fee } :=
  (ChangeMode.applyRuleV1_transparent h).1

/-! ## The layout and the mode fee -/

/-- The context `nu8Context` with two transparent payments of 25,000 with outputs of 34 bytes, no
payment in a value pool, and a change strategy that lists one P2PKH change output. -/
def twoPaymentsContext : RuleContext :=
  { nu8Context with
    payouts := twoTransparentPayments
    changeModes := fun _ => [p2pkhMode] }

/-- The layout and the mode fee count the change output. The sizes are those of transaction version
7, with the rates from NU8. With one P2PKH input of 151 bytes, the transaction has one input action.
The two payments and the change output have 34 bytes each, so the transaction has three output
actions. The transparent part has the greater of the two numbers as its logical actions. The
transaction has no shielded bundle, so the mode fee is 3,000. With a post-quantum change output of
42 bytes in the place of the P2PKH one, the transaction has `ceilDiv 110 34 = 4` output actions and
the mode fee 4,000. -/
example :
    let L := v7Layout.layout twoPaymentsContext p2pkhMode (countsAt p2pkh 1)
    L.transparent.outputSizes = [34, 34, 34] ∧ L.logicalActions = 0 ∧
      TransparentRates.standardFromNU8.actions L.transparent = 3 ∧
      v7Layout.modeFeeUnder fromNU8Rule twoPaymentsContext p2pkhMode (countsAt p2pkh 1) = 3_000 ∧
      v7Layout.modeFeeUnder fromNU8Rule twoPaymentsContext (.transparent pqChange)
        (countsAt p2pkh 1) = 4_000 := by
  decide

/-! ## Rule V3, lower-bound modes and the balance function -/

/-- Rule V3 for transparent change is membership of the change mode in the list, with the size of
the change output and the input class: with `twoPaymentsContext`, rule V3 holds for the listed P2PKH
change output, and fails for a P2SH change output and for one shielded change output. -/
example (c : Candidate) :
    RuleV3 twoPaymentsContext c p2pkhMode ∧
      ¬ RuleV3 twoPaymentsContext c (.transparent p2shChange) ∧
      ¬ RuleV3 twoPaymentsContext c ironwoodOne :=
  ⟨(by decide : p2pkhMode.withoutSplit ∈ [p2pkhMode]),
    (by decide : (ChangeMode.transparent p2shChange).withoutSplit ∉ [p2pkhMode]),
    (by decide : ironwoodOne.withoutSplit ∉ [p2pkhMode])⟩

/-- Transparent change is a lower-bound mode, whatever the closure states and the source value
pools. -/
example (closures : PoolClosures) (sources : PoolSet) :
    LowerBoundModeOn closures sources p2pkhMode :=
  ⟨trivial, fun _ h => (nomatch h)⟩

/-- The balance function with transparent change. One Ironwood note pays the payouts of 50,000 and
the fee 3,000 with the policy dust threshold 5,000 under `reject`. With 58,000 the change output is
worth 5,000. With 53,000 the surplus is 0, and with 57,999 it is 4,999: the wallet admits neither.
-/
example :
    let ctx := { twoPaymentsContext with modeFee := fun _ _ => 3_000 }
    balanceInMode ctx p2pkhMode (oneNoteInputs .ironwood (zat 58_000)) (some (zat 3_000)) none =
        .ok { changeValues := [zat 5_000], feePaid := zat 3_000 } ∧
      balanceInMode ctx p2pkhMode (oneNoteInputs .ironwood (zat 53_000)) (some (zat 3_000)) none =
        .error (.changeBelowThreshold (zat 0)) ∧
      balanceInMode ctx p2pkhMode (oneNoteInputs .ironwood (zat 57_999)) (some (zat 3_000)) none =
        .error (.changeBelowThreshold (zat 4_999)) := by
  decide

end InputSelection.Examples.TransparentChangeCases
