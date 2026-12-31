import InputSelection.ModeFeeBalance
import InputSelection.Examples.Fixtures

/-!
# Examples for the fee rules and the mode fee

The fees of the ZIP 317 rule and of a fixed rule for a few numbers of logical actions; the minimum
fee with the cap `maxSurplusToFee`, and the cap of a fixed rule against the cap of the standard
rule; the mode fee of a context with the closure states from NU8 for Ironwood spends with one and
with two change outputs; the first spend of an empty bundle next to one more spend in a source value
pool; a rule with more grace actions than the padding of a bundle, with and without transparent
outputs; a mode fee that falls with a first spend; the checked mode fee at the boundary of the
range, with `balanceInModeUnder`; and one more note in a source value pool. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module. -/

namespace InputSelection.Examples.FeeCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU6_3 ironwoodOne ironwoodSplit countsOf ironwoodCounts ironwoodCandidate nu8Context
    stylesFromNU6_3 partialContext nu8Layout fee5000Context zat oneNoteInputs)

/-! ## The fee of a rule -/

/-- The numbers of logical actions in the examples of the fee of a rule. -/
def actionCounts : List Nat := [0, 1, 2, 3, 10]

/-- The standard ZIP 317 rule with the marginal fee 5,000, before the fee reduction of
ZIP 2009. Up to the 2 grace actions, the fee is 10,000. Each further logical action adds
5,000, which is the floor. -/
example :
    actionCounts.map (FeeRule.standard 5_000 .standardBeforeNU8).fee = [10_000, 10_000, 10_000,
        15_000, 50_000] ∧
      (FeeRule.standard 5_000 .standardBeforeNU8).floor = 5_000 := by
  decide

/-- The standard ZIP 317 rule with the marginal fee 1,000, from the fee reduction of
ZIP 2009. -/
example :
    actionCounts.map (FeeRule.standard 1_000 .standardFromNU8).fee = [2_000, 2_000, 2_000, 3_000,
        10_000] ∧
      (FeeRule.standard 1_000 .standardFromNU8).floor = 1_000 := by
  decide

/-- A fixed rule with the fee 7,000: the fee is the same for every number of logical
actions, and the floor is 0. -/
example :
    actionCounts.map (FeeRule.fixed 7_000).fee = [7_000, 7_000, 7_000, 7_000, 7_000] ∧
      (FeeRule.fixed 7_000).floor = 0 := by
  decide

/-- A ZIP 317 rule with the marginal fee 0: the fee is 0 for every number of logical
actions, and the floor is 0. -/
example : actionCounts.map (FeeRule.zip317 0 2 .standardFromNU8).fee = [0, 0, 0, 0, 0] ∧
    (FeeRule.zip317 0 2 .standardFromNU8).floor = 0 := by
  decide

/-! ## The minimum fee and the cap `maxSurplusToFee` -/

/-- With the marginal fee 5,000, the minimum fee of the standard rule is 10,000, and the
cap on a surplus that the wallet adds to the fee is 100,000. With the marginal fee 1,000,
the two values are 2,000 and 20,000. -/
example :
    (FeeRule.standard 5_000 .standardBeforeNU8).minimumFee = 10_000 ∧
      (FeeRule.standard 5_000 .standardBeforeNU8).maxSurplusToFee = 100_000 ∧
      (FeeRule.standard 1_000 .standardFromNU8).minimumFee = 2_000 ∧
      (FeeRule.standard 1_000 .standardFromNU8).maxSurplusToFee = 20_000 := by
  decide

/-! ## A context with the closure states from NU8 -/

/-- The context `nu8Context` with three transparent payments of the value 0, each with an output
of 34 bytes (`p2pkhOutputSize`). -/
def threeOutputContext : RuleContext :=
  { nu8Context with
    payouts := { nu8Context.payouts with
      transparentPayments :=
        [⟨0, p2pkhOutputSize⟩, ⟨0, p2pkhOutputSize⟩, ⟨0, p2pkhOutputSize⟩] } }

/-- The mode fees under the fee rule `rule` in the change mode `m`, for one, two and three
Ironwood spends. The context of the rules is `nu8Context`: the closure states from NU8 and
one payment of 40,000 in Ironwood. -/
def ironwoodModeFees (rule : FeeRule) (m : ChangeMode) : List Nat :=
  [1, 2, 3].map fun n => nu8Layout.modeFeeUnder rule nu8Context m (ironwoodCounts n)

/-- One change output in Ironwood, with the marginal fee 5,000. The Ironwood bundle holds
the payment and the change output, so it has at least 2 actions. With one or two spends,
the logical actions are 2; with three spends, they are 3. -/
example :
    ironwoodModeFees (.standard 5_000 .standardBeforeNU8) ironwoodOne = [10_000, 10_000, 15_000] :=
        by
  decide

/-- Two change outputs in Ironwood, with the marginal fee 5,000. The Ironwood bundle has 3
real outputs, so with one, two or three spends, the logical actions are 3. -/
example :
    ironwoodModeFees (.standard 5_000 .standardBeforeNU8) ironwoodSplit = [15_000, 15_000,
        15_000] := by
  decide

/-- The mode fee does not depend on the ZIP 233 amount. A context with the ZIP 233 amount
1,000,000 has the same mode fee as `nu8Context`. -/
example :
    nu8Layout.modeFeeUnder (.standard 5_000 .standardBeforeNU8)
        { nu8Context with payouts := { nu8Context.payouts with zip233Amount := 1_000_000 } }
        ironwoodOne (ironwoodCounts 3) =
      nu8Layout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
          (ironwoodCounts 3) := by
  decide

/-! ## One more spend -/

/-- The first spend of an empty bundle next to one more spend in a source value pool, with the
marginal fee 5,000. With Sapling open, from three Ironwood spends, a first Sapling spend adds 2
logical actions, because the builder pads the Sapling outputs to 2: the mode fee is 10,000 more,
twice the floor. In the first stage of closure, the Ironwood spends are inputs from outside Sapling,
the Sapling bundle has no output, and a first Sapling spend adds 1 logical action: the mode fee is
5,000 more, the floor. A fourth Ironwood spend adds 1 logical action too. -/
example :
    nu8Layout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
        (ironwoodCounts 3) =
        15_000 ∧
      nu8Layout.modeFeeUnder (.standard 5_000 .standardBeforeNU8)
        { nu8Context with closures := fromNU6_3 } ironwoodOne
        ((ironwoodCounts 3).addOne (.notes .sapling)) = 25_000 ∧
      nu8Layout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
        ((ironwoodCounts 3).addOne (.notes .sapling)) = 20_000 ∧
      nu8Layout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
        ((ironwoodCounts 3).addOne (.notes .ironwood)) = 20_000 := by
  decide

/-- The first spend of a value pool whose bundle is not empty costs at most the floor. With one
Sapling spend and no Ironwood spend, the Ironwood bundle holds the payment and the change output. A
first Ironwood spend and an output share an action. The spend is also the first input from outside
Sapling, which is in the first stage of closure, so a builder adds no dummy output to the Sapling
bundle, and the bundle has one logical action in place of two. The mode fee falls by 5,000. -/
example :
    nu8Layout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne (countsOf 1 0
        0) =
        20_000 ∧
      nu8Layout.modeFeeUnder (.standard 5_000 .standardBeforeNU8) nu8Context ironwoodOne
        ((countsOf 1 0 0).addOne (.notes .ironwood)) = 15_000 := by
  decide

/-- A ZIP 317 rule with the marginal fee 1,000 and 5 grace actions. With one, two, three
and four Ironwood spends, the logical actions are 2, 2, 3 and 4. Each transaction is below
the grace actions, so one more spend does not change the mode fee of 5,000. -/
example :
    ([1, 2, 3, 4].map fun n =>
        (nu8Layout.layout nu8Context ironwoodOne (ironwoodCounts n)).totalLogicalActions
          (.zip317 1_000 5 .standardFromNU8)) =
        [2, 2, 3, 4] ∧
      ([1, 2, 3, 4].map fun n =>
        nu8Layout.modeFeeUnder (.zip317 1_000 5 .standardFromNU8) nu8Context ironwoodOne
            (ironwoodCounts n)) =
        [5_000, 5_000, 5_000, 5_000] := by
  decide

/-- Logical actions of the transparent part, with the rule of the marginal fee 1,000, 5 grace
actions and the standard rates from NU8. Without transparent outputs, a transaction with one
Ironwood spend has 2 logical actions, below the grace actions, and a first Sapling spend leaves the
mode fee at 5,000. With three transparent outputs of 34 bytes (`threeOutputContext`), the
transparent part has 3 output actions, and the same transaction has 5 logical actions. A first
Sapling spend then adds 1 logical action, and the mode fee is 1,000 more, the floor. -/
example :
    nu8Layout.modeFeeUnder (.zip317 1_000 5 .standardFromNU8) nu8Context ironwoodOne (ironwoodCounts
        1) =
        5_000 ∧
      nu8Layout.modeFeeUnder (.zip317 1_000 5 .standardFromNU8) nu8Context ironwoodOne
        ((ironwoodCounts 1).addOne (.notes .sapling)) = 5_000 ∧
      nu8Layout.modeFeeUnder (.zip317 1_000 5 .standardFromNU8) threeOutputContext ironwoodOne
        (ironwoodCounts 1) = 5_000 ∧
      nu8Layout.modeFeeUnder (.zip317 1_000 5 .standardFromNU8) threeOutputContext ironwoodOne
        ((ironwoodCounts 1).addOne (.notes .sapling)) = 6_000 := by
  decide

/-- The context `nu8Context` with a transparent payment of 20,000 with an output of 34 bytes, and
the ephemeral output of a ZIP 320 payment, worth 10,000. -/
def zip320Context : RuleContext :=
  { nu8Context with
    payouts := { nu8Context.payouts with
      transparentPayments := [⟨20_000, p2pkhOutputSize⟩], ephemeralOutput := some 10_000 } }

/-- The transparent outputs that the request fixes (`Payouts.transparentOutputs`): the output of the
transparent payment, and then the ephemeral output with the size of a P2PKH output. -/
example :
    zip320Context.payouts.transparentOutputs =
        [⟨20_000, p2pkhOutputSize⟩, ⟨10_000, Payouts.ephemeralOutputSize⟩] ∧
      zip320Context.payouts.transparentOutputSizes = [34, 34] := by
  decide

/-- From the payouts to the fee. In `zip320Context`, the layout with one Ironwood note has the
transparent outputs of the payment and of the ephemeral output, 34 bytes each
(`LayoutContext.layout_transparent_outputSizes`). Under the standard rule from NU8 with the marginal
fee 1,000, the transparent part has no input action and `ceilDiv 68 34 = 2` output actions
(`FeeRule.transparentActions_zip317`). The Ironwood bundle has 2 logical actions, so the transaction
has 4, and the mode fee is 4,000. -/
example :
    (nu8Layout.layout zip320Context ironwoodOne (ironwoodCounts 1)).transparent.outputSizes =
        [p2pkhOutputSize, Payouts.ephemeralOutputSize] ∧
      (FeeRule.standard 1_000 .standardFromNU8).transparentActions
          (nu8Layout.layout zip320Context ironwoodOne (ironwoodCounts 1)).transparent = 2 ∧
      nu8Layout.modeFeeUnder (.standard 1_000 .standardFromNU8) zip320Context ironwoodOne
          (ironwoodCounts 1) = 4_000 := by
  refine ⟨(LayoutContext.layout_transparent_outputSizes nu8Layout zip320Context ironwoodOne
    (ironwoodCounts 1)).trans (by decide), ?_, by decide⟩
  rw [FeeRule.standard, FeeRule.transparentActions_zip317]
  decide

/-- With the standard 2 grace actions, a transaction with shielded change in a bundle in the form
`BundleForm.padded`, as every Ironwood bundle has it, is never below the grace actions. Its mode fee
is the marginal fee times its total logical actions. -/
example (counts : SpendCounts) :
    nu8Layout.modeFeeUnder (.standard 1_000 .standardFromNU8) nu8Context ironwoodOne counts =
      1_000 * (nu8Layout.layout nu8Context ironwoodOne counts).totalLogicalActions
        (.standard 1_000 .standardFromNU8) :=
  LayoutContext.modeFeeUnder_zip317_of_graceActions_le .standardFromNU8 (lctx := nu8Layout)
    (y := .ironwood) (counts := counts) (fun _ => Nat.le_refl _) (fun _ => Nat.le_refl _) rfl .one

/-- A fixed rule with the fee 7,000: one more spend never changes the mode fee, also the
first Sapling spend. -/
example :
    ([ironwoodCounts 1, ironwoodCounts 3, (ironwoodCounts 3).addOne (.notes .sapling)].map fun
        counts =>
        nu8Layout.modeFeeUnder (.fixed 7_000) nu8Context ironwoodOne counts) =
      [7_000, 7_000, 7_000] := by
  decide

/-! ## The checked mode fee and `balanceInModeUnder` -/

/-- The standard rule with the marginal fee 1,050,000,000,000,000, half of `MAX_MONEY`. -/
def halfMaxRule : FeeRule := .standard 1_050_000_000_000_000 .standardFromNU8

/-- The inputs of a candidate with `n` Ironwood notes worth 100,000 in all. -/
def ironwoodInputs (n : Nat) : BalanceInputs :=
  { counts := ironwoodCounts n
    totals := fun k => if k = (.notes .ironwood) then zat 100_000 else zat 0 }

/-- At the boundary of the range. With one or two Ironwood spends, the mode fee is 2
logical actions times half of `MAX_MONEY`, which is `MAX_MONEY`, and the checked mode fee
holds it. With three Ironwood spends, the mode fee exceeds `MAX_MONEY`, and the checked
mode fee is `none`. A checked mode fee exists for the smaller spend counts and not for the
larger ones. Rule V0 fails for the candidate with two notes, so
`modeFeeUnder?_isSome_of_addInput` does not apply, although the sum of the input totals of
the larger candidate is within the range. -/
example :
    nu8Layout.modeFeeUnder? halfMaxRule nu8Context ironwoodOne (ironwoodCounts 2) =
        some ⟨MAX_MONEY, Nat.le_refl _⟩ ∧
      ¬ RuleV0 (nu8Context.withModeFee nu8Layout halfMaxRule) (ironwoodInputs 2).toCandidate
        ironwoodOne ∧
      nu8Layout.modeFeeUnder? halfMaxRule nu8Context ironwoodOne (ironwoodCounts 3) = none := by
  decide

/-- With three Ironwood spends and the rule `halfMaxRule`, `balanceInModeUnder` returns the
error for an unavailable fee. -/
example :
    balanceInModeUnder nu8Layout halfMaxRule (nu8Context.withModeFee nu8Layout halfMaxRule)
        ironwoodOne (ironwoodInputs 3) =
      .error .feeUnavailable := by
  decide

/-- An admissible candidate, with the marginal fee 1,000. One Ironwood note of 60,000 pays
the payment of 40,000 and the mode fee of 2,000. The change output is worth 18,000. -/
example :
    balanceInModeUnder nu8Layout (.standard 1_000 .standardFromNU8)
        (nu8Context.withModeFee nu8Layout (.standard 1_000 .standardFromNU8)) ironwoodOne
        (oneNoteInputs .ironwood (zat 60_000)) =
      .ok { changeValues := [zat 18_000], feePaid := zat 2_000 } ∧
      Admissible (nu8Context.withModeFee nu8Layout (.standard 1_000 .standardFromNU8))
        (oneNoteInputs .ironwood (zat 60_000)).toCandidate ironwoodOne := by
  decide

/-! ## The cap of rule V1 for a fixed fee -/

/-- The context `nu8Context` with the dust action `addDustToFee`, the policy dust threshold
30,000, the cap `cap`, a change memo, and the mode fee under the fixed rule with the fee 7,000. -/
def fixedFeeMemoContext (cap : Nat) : RuleContext :=
  ({ nu8Context with
      settings :=
        { dustPolicy := { action := .addDustToFee, dustThreshold := 30_000 }
          maxSurplusToFee := cap
          splitDivision := .equalParts
          hasMemo := true } }).withModeFee nu8Layout (.fixed 7_000)

/-- The cap of rule V1 comes from the standard rule, also for a fixed fee. One Ironwood note of
72,000 pays the payment of 40,000 and the fixed fee of 7,000, with the surplus 25,000. With the cap
of the standard rule at the marginal fee 1,000 (20,000), the surplus exceeds the cap, and the change
output is worth 25,000. With the cap of the fixed rule (70,000) and a change memo, the wallet
would add the surplus to the fee, and the transaction would pay 32,000. Only the first context has
the cap of the standard rule. -/
example :
    (fixedFeeMemoContext (FeeRule.standard 1_000
        .standardFromNU8).maxSurplusToFee).MaxSurplusToFeeStandard 1_000 ∧
      balanceInModeUnder nu8Layout (.fixed 7_000)
          (fixedFeeMemoContext (FeeRule.standard 1_000 .standardFromNU8).maxSurplusToFee)
          ironwoodOne (oneNoteInputs .ironwood (zat 72_000)) =
        .ok { changeValues := [zat 25_000], feePaid := zat 7_000 } ∧
      ¬ (fixedFeeMemoContext (FeeRule.fixed 7_000).maxSurplusToFee).MaxSurplusToFeeStandard
          1_000 ∧
      balanceInModeUnder nu8Layout (.fixed 7_000)
          (fixedFeeMemoContext (FeeRule.fixed 7_000).maxSurplusToFee) ironwoodOne
          (oneNoteInputs .ironwood (zat 72_000)) =
        .ok { changeValues := [zat 0], feePaid := zat 32_000 } := by
  decide

/-! ## One more note in a source value pool -/

/-- The surplus grows. Two Ironwood notes worth 50,000 pay the payment of 40,000 and the
mode fee of 10,000, with the surplus 0. With a third note worth 6,000, more than the floor
of 5,000, the mode fee is 15,000 and the surplus is 1,000. With a third note worth 5,000,
exactly the floor, the surplus stays 0. -/
example :
    RuleV0 fee5000Context (ironwoodCandidate 2 50_000) ironwoodOne ∧
      fee5000Context.surplus (ironwoodCandidate 2 50_000) ironwoodOne = 0 ∧
      RuleV0 fee5000Context (ironwoodCandidate 3 56_000) ironwoodOne ∧
      fee5000Context.surplus (ironwoodCandidate 3 56_000) ironwoodOne = 1_000 ∧
      RuleV0 fee5000Context (ironwoodCandidate 3 55_000) ironwoodOne ∧
      fee5000Context.surplus (ironwoodCandidate 3 55_000) ironwoodOne = 0 := by
  decide

/-- The candidate with three Ironwood notes worth 56,000 is the candidate with two Ironwood
notes worth 50,000 and one more note worth 6,000. So `surplus_lt_of_addInput` applies. -/
example :
    fee5000Context.surplus (ironwoodCandidate 2 50_000) ironwoodOne <
      fee5000Context.surplus (ironwoodCandidate 3 56_000) ironwoodOne := by
  have hcounts : (ironwoodCandidate 3 56_000).counts =
      (ironwoodCandidate 2 50_000).counts.addOne (.notes .ironwood) := by
    decide
  have hother : ∀ k, k ≠ .notes .ironwood →
      (ironwoodCandidate 3 56_000).totals k = (ironwoodCandidate 2 50_000).totals k := by
    decide
  obtain ⟨_, hlt⟩ := surplus_lt_of_addInput (v := 6_000)
    (nu8Context.withModeFee_hasModeFee nu8Layout (.standard 5_000 .standardBeforeNU8)) ⟨hcounts,
        rfl, hother⟩
    (by decide) (by decide)
    (by decide : RuleV0 fee5000Context (ironwoodCandidate 2 50_000) ironwoodOne)
  exact hlt

end InputSelection.Examples.FeeCases
