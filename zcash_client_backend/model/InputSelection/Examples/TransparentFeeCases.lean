import InputSelection.ModeFeeContext
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for the transparent part of the layout and the floor of an input class

The logical actions of the transparent part under the standard rules from NU8 and before NU8; the
output actions as the greater number; the fee of one, two and three P2PKH inputs, with the grace
actions hiding a rise; the projection of the layout onto the transparent input classes; the first
input of a transparent input class; one more input of an input class for the notes of a value pool
and for a transparent input class; the surplus after the first input of a transparent input class;
the floors of the classes; a bound of the floor from a bound of the mode fee; and the attainment of
the floor, at a count that is a multiple of the divisor of the input actions and at a count that is
not. The root module `InputSelection` and the model modules import no example module. `lake build`
checks every example module.
-/

namespace InputSelection.Examples.TransparentFeeCases

open InputSelection
open InputSelection.Examples.Fixtures (nu8Context ironwoodOne ironwoodCounts ironwoodCandidate)
open InputSelection.Examples.TransparentFixtures

/-! ## The input actions -/

/-- The input actions of six transparent parts, from NU8 (`D = 160`, `w = 5`) and before NU8
(`D = 150`, `w = 1`), with no output: 16 legacy inputs of 150 bytes have 15 and 16 input actions;
16 legacy inputs of 151 bytes have 16 and 17; 18 legacy inputs of 151 bytes have 17 and 19; one
post-quantum input of 7,903 bytes has 10 and 53; one legacy input of 179 bytes with a post-quantum
input of 1,505 bytes has 3 and 12; and with a post-quantum input of 1,506 bytes, 4 and 12. The
numbers before NU8 for the parts with a post-quantum input are arithmetic of the rule: the examples
do not say that such a transaction can exist before NU8. -/
example :
    [legacyAndPq 16 150 0 0 [], legacyAndPq 16 151 0 0 [], legacyAndPq 18 151 0 0 [],
        legacyAndPq 0 0 1 7_903 [], legacyAndPq 1 179 1 1_505 [], legacyAndPq 1 179 1 1_506 []].map
        (fun tl => (TransparentRates.standardFromNU8.actions tl,
          TransparentRates.standardBeforeNU8.actions tl)) =
      [(15, 16), (16, 17), (17, 19), (10, 53), (3, 12), (4, 12)] := by
  decide

/-- The output actions as the greater number. Under `outputRule17`, with 17 output bytes for one
logical action, a transparent part with one legacy input of 151 bytes and two outputs of 34 bytes
has 1 input action and 4 output actions. With no shielded bundle the transaction has 4 logical
actions, and the fee is 4,000. -/
example :
    let tl := legacyAndPq 1 151 0 0 [p2pkhOutputSize, p2pkhOutputSize]
    ceilDiv (tl.weightedInputBytes 5) (5 * 160) = 1 ∧ outputRule17.transparentActions tl = 4 ∧
      (transparentOnly tl).totalLogicalActions outputRule17 = 4 ∧
      outputRule17.fee ((transparentOnly tl).totalLogicalActions outputRule17) = 4_000 := by
  decide

/-! ## The fee of P2PKH inputs -/

/-- One, two and three P2PKH inputs of version 7 (151 bytes) with one output of 34 bytes and no
shielded bundle, under the standard rule from NU8 with the marginal fee 1,000: the logical actions
are 1, 2 and 3, and the fee is 2,000, 2,000 and 3,000. The grace actions hide the rise from one to
two inputs: the second input costs nothing. The third input changes the input bytes from 1,510 to
2,265 weighted bytes, and the fee with it is 1,000 more, the floor of the class: the bound of one
more input is attained at the count 2, which is not a multiple of the divisor 800. -/
example :
    ([1, 2, 3].map fun n =>
        let tl := legacyAndPq n 151 0 0 [p2pkhOutputSize]
        (tl.weightedInputBytes 5, (transparentOnly tl).totalLogicalActions fromNU8Rule,
          fromNU8Rule.fee ((transparentOnly tl).totalLogicalActions fromNU8Rule))) =
      [(755, 1, 2_000), (1_510, 2, 2_000), (2_265, 3, 3_000)] ∧
      v7Layout.classFloor fromNU8Rule (.transparent p2pkh) = 1_000 := by
  decide

/-! ## The layout holds the transparent inputs -/

/-- The projection of the layout onto the transparent input classes: with three inputs of `p2pkh`
and one of `pqSingle`, the transparent part of the layout has those inputs and no input in any
other class, the input sizes of `v7Layout`, and no transparent output for the payouts of
`nu8Context`. -/
example :
    let counts := transparentCounts fun t => if t = p2pkh then 3 else if t = pqSingle then 1 else 0
    (v7Layout.layout nu8Context ironwoodOne counts).transparent.inputs p2pkh = 3 ∧
      (v7Layout.layout nu8Context ironwoodOne counts).transparent.inputs pqSingle = 1 ∧
      (v7Layout.layout nu8Context ironwoodOne counts).transparent.inputs p2pkhCoinbase = 0 ∧
      (v7Layout.layout nu8Context ironwoodOne counts).transparent.inputSize pqSingle = 7_903 ∧
      (v7Layout.layout nu8Context ironwoodOne counts).transparent.outputSizes = [] := by
  decide

/-- The projection theorem `LayoutContext.layout_transparent_inputs`: for all spend counts, the
transparent part of the layout has the spend count of each transparent input class. -/
example (counts : SpendCounts) (t : TransparentClass) :
    (v7Layout.layout nu8Context ironwoodOne counts).transparent.inputs t =
      counts (.transparent t) :=
  LayoutContext.layout_transparent_inputs v7Layout nu8Context ironwoodOne counts t

/-! ## The first input of a transparent input class -/

/-- The first input of a transparent input class. In `nu8Context` with one Ironwood note, the
Ironwood bundle has 2 logical actions, and the mode fee under the standard rule from NU8 is 2,000.
A first post-quantum input of 7,903 bytes adds 10 input actions, and the mode fee is 12,000, more by
the floor of the class, 10,000. With a second such input the mode fee is 10,000 more again. -/
example :
    v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne (ironwoodCounts 1) = 2_000 ∧
      v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne
        ((ironwoodCounts 1).addOne (.transparent pqSingle)) = 12_000 ∧
      v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne
        (((ironwoodCounts 1).addOne (.transparent pqSingle)).addOne (.transparent pqSingle)) =
        22_000 ∧
      v7Layout.classFloor fromNU8Rule (.transparent pqSingle) = 10_000 := by
  decide

/-- The grace actions hide a rise at the level of the mode fee. With 5 grace actions, the
transaction with one Ironwood note and one P2PKH input has 3 logical actions, and with two P2PKH
inputs 4: the mode fee is 5,000 for both. -/
example :
    v7Layout.modeFeeUnder (.zip317 1_000 5 .standardFromNU8) nu8Context ironwoodOne
        ((ironwoodCounts 1).addOne (.transparent p2pkh)) = 5_000 ∧
      v7Layout.modeFeeUnder (.zip317 1_000 5 .standardFromNU8) nu8Context ironwoodOne
        (((ironwoodCounts 1).addOne (.transparent p2pkh)).addOne (.transparent p2pkh)) =
        5_000 := by
  decide

/-! ## One more input costs at most the floor of its class -/

/-- One more input of an input class costs at most the floor of the class, by
`LayoutContext.modeFeeUnder_addOne_le_classFloor`: for the notes of Ironwood, a source value pool
of the spend counts, and for the transparent input class `pqSingle`. -/
example :
    v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne
        ((ironwoodCounts 1).addOne (.notes .ironwood)) ≤
      v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne (ironwoodCounts 1) +
        v7Layout.classFloor fromNU8Rule (.notes .ironwood) ∧
    v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne
        ((ironwoodCounts 1).addOne (.transparent pqSingle)) ≤
      v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne (ironwoodCounts 1) +
        v7Layout.classFloor fromNU8Rule (.transparent pqSingle) :=
  ⟨LayoutContext.modeFeeUnder_addOne_le_classFloor (fun _ => by decide) v7Layout fromNU8Rule
      nu8Context ironwoodOne,
    LayoutContext.modeFeeUnder_addOne_le_classFloor (fun h => absurd h (by decide)) v7Layout
      fromNU8Rule nu8Context ironwoodOne⟩

/-- The surplus after the first input of a transparent input class, by `surplus_lt_of_addInput`. A
candidate with one Ironwood note of 50,000 has no transparent input. With one P2PKH input worth
5,000, which is more than the floor 1,000 of its class, the surplus in `ironwoodOne` is greater. -/
example (c' : Candidate)
    (hadd : (ironwoodCandidate 1 50_000).AddsInput c' (.transparent p2pkh) 5_000) :
    (nu8Context.withModeFee v7Layout fromNU8Rule).surplus (ironwoodCandidate 1 50_000) ironwoodOne <
      (nu8Context.withModeFee v7Layout fromNU8Rule).surplus c' ironwoodOne :=
  (surplus_lt_of_addInput (RuleContext.withModeFee_hasModeFee nu8Context v7Layout fromNU8Rule) hadd
    (fun h => absurd h (by decide)) (by decide) (by decide)).2

/-! ## The floors of the classes -/

/-- The floors of the classes under the standard rules with the marginal fee 1,000: the notes of a
value pool have the floor 1,000; a P2PKH input of 151 bytes has the floor 1,000 from NU8 and 2,000
before NU8; a post-quantum input of 7,903 bytes has the floor 10,000 from NU8 and 53,000 before;
under a fixed rule every class has the floor 0. The floor 53,000 is arithmetic of the rule before
NU8: the example does not say that a transaction before NU8 can have a post-quantum input. -/
example :
    v7Layout.classFloor fromNU8Rule (.notes .sapling) = 1_000 ∧
      v7Layout.classFloor beforeNU8Rule (.transparent p2pkh) = 2_000 ∧
      v7Layout.classFloor beforeNU8Rule (.transparent pqSingle) = 53_000 ∧
      v7Layout.classFloor (.fixed 10_000) (.transparent pqSingle) = 0 := by
  decide

/-- The floor of a legacy class, from NU8 and before NU8. For a legacy class `t` and a positive
weight, the floor of `t` for an input of `s` bytes is the marginal fee times `ceilDiv s D`, the
same for every weight. -/
theorem legacy_transparentInputFloor {t : TransparentClass} (ht : t.kind = .legacy)
    {rates : TransparentRates} (hw : 0 < rates.legacyByteWeight)
    (marginalFee graceActions s : Nat) :
    (FeeRule.zip317 marginalFee graceActions rates).transparentInputFloor t s =
      marginalFee * ceilDiv s rates.inputBytesPerAction := by
  show marginalFee * ceilDiv (t.byteWeight rates.legacyByteWeight * s)
      (rates.legacyByteWeight * rates.inputBytesPerAction) = _
  have hb : t.byteWeight rates.legacyByteWeight = rates.legacyByteWeight := by
    unfold TransparentClass.byteWeight
    rw [ht]
  rw [hb, ceilDiv_mul_mul hw]

/-- A bound of the floor from a bound of the mode fee, by `LayoutContext.classFloor_le_of_forall`:
under a fixed rule, one more input of any transparent input class leaves the mode fee the same, so
the floor of `p2pkh` is at most 0. -/
example : v7Layout.classFloor (.fixed 10_000) (.transparent p2pkh) ≤ 0 :=
  LayoutContext.classFloor_le_of_forall (m := ironwoodOne) (ctx := nu8Context)
    fun _ _ => Nat.le_refl _

/-! ## The attainment of the floor -/

/-- The witness of `LayoutContext.exists_modeFeeUnder_addOne_eq_classFloor` for `p2pkh` under the
standard rule from NU8: the divisor of the input actions is 800 and the weighted size of an input
is 755, and with no transparent output and 2 grace actions the witness has `3 * 800` inputs of
`p2pkh`. With one more input, the mode fee is more by exactly the floor 1,000. -/
example :
    TransparentRates.standardFromNU8.inputDivisor = 800 ∧
      v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne
          ((countsAt p2pkh (3 * 800)).addOne (.transparent p2pkh)) =
        v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne (countsAt p2pkh (3 * 800)) +
          v7Layout.classFloor fromNU8Rule (.transparent p2pkh) := by
  decide

/-- The floor of every transparent input class is attained for some spend counts, by
`LayoutContext.exists_modeFeeUnder_addOne_eq_classFloor`. -/
example (t : TransparentClass) :
    ∃ counts : SpendCounts, 0 < counts (.transparent t) ∧
      v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne (counts.addOne (.transparent t)) =
        v7Layout.modeFeeUnder fromNU8Rule nu8Context ironwoodOne counts +
          v7Layout.classFloor fromNU8Rule (.transparent t) :=
  LayoutContext.exists_modeFeeUnder_addOne_eq_classFloor v7Layout fromNU8Rule nu8Context
    ironwoodOne t

end InputSelection.Examples.TransparentFeeCases
