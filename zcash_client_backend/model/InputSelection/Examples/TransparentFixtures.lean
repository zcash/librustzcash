import InputSelection.ClassFloor
import InputSelection.SpendableOutput
import InputSelection.TransparentChange
import InputSelection.Examples.Fixtures

/-!
# Values for the examples of the transparent part

Transparent input classes, transparent change outputs, the input sizes of transaction versions 6 and
7, layout contexts with these sizes, transparent parts written out, the standard ZIP 317 rules with
the marginal fee 1,000 before NU8 and from NU8, a ZIP 317 rule with 17 output bytes for one logical
action, spend counts with transparent inputs, a candidate with one transparent input, a spendable
transparent output, payouts with two transparent payments, and transparent sources. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.TransparentFixtures

open InputSelection
open InputSelection.Examples.Fixtures (nu8Layout)

/-! ## Transparent input classes -/

/-- The size slot 0. -/
def slot0 : SizeSlot := ⟨0, by decide⟩

/-- The size slot 1. -/
def slot1 : SizeSlot := ⟨1, by decide⟩

/-- The legacy class of the size slot 0 whose outputs are not coinbase outputs: the P2PKH outputs
in the size functions of this module. The examples of several modules use it. -/
def p2pkh : TransparentClass := { kind := .legacy, slot := slot0, coinbase := false }

/-- The legacy class of the size slot 0 whose outputs are coinbase outputs. -/
def p2pkhCoinbase : TransparentClass := { kind := .legacy, slot := slot0, coinbase := true }

/-- The legacy class of the size slot 1 whose outputs are not coinbase outputs. The layout context
of an example gives the size of its inputs. -/
def otherLegacy : TransparentClass := { kind := .legacy, slot := slot1, coinbase := false }

/-- The legacy class of the size slot 1 whose outputs are coinbase outputs. -/
def otherCoinbase : TransparentClass := { otherLegacy with coinbase := true }

/-- The post-quantum class of the size slot 0 whose outputs are not coinbase outputs. -/
def pqSingle : TransparentClass := { kind := .postQuantum, slot := slot0, coinbase := false }

/-! ## Transparent change outputs -/

/-- A P2PKH change output: 34 bytes, spent by an input of the legacy size slot 0. -/
def p2pkhChange : TransparentChange := { size := p2pkhOutputSize, kind := .legacy, slot := slot0 }

/-- A P2SH change output: 32 bytes, spent by an input of the legacy size slot 1. -/
def p2shChange : TransparentChange := { size := 32, kind := .legacy, slot := slot1 }

/-- A post-quantum change output: 42 bytes, spent by an input of the post-quantum size slot 0. -/
def pqChange : TransparentChange := { size := 42, kind := .postQuantum, slot := slot0 }

/-- One P2PKH change output. -/
def p2pkhMode : ChangeMode := .transparent p2pkhChange

/-! ## Input sizes and layout contexts -/

/-- Input sizes of transaction version 7: 151 bytes for the legacy size slot 0 (a P2PKH input,
`V7_P2PKH_STANDARD_INPUT_SIZE`) and 179 bytes for the legacy size slot 1; 7,903 bytes for the
post-quantum size slot 0 (an input with one key) and 15,763 bytes for the post-quantum size slot
1. -/
def v7InputSize : TransparentKind → SizeSlot → Nat
  | .legacy, s => if s = slot0 then 151 else 179
  | .postQuantum, s => if s = slot0 then 7_903 else 15_763

/-- Input sizes of transaction version 6: 150 bytes for the legacy size slot 0 (a P2PKH input,
`P2PKH_STANDARD_INPUT_SIZE`), and the sizes of `v7InputSize` otherwise. The post-quantum sizes are
inputs of the fee rule alone: the examples with them compute the rule, and do not say that a
transaction of version 6 can have a post-quantum input. -/
def v6InputSize : TransparentKind → SizeSlot → Nat
  | .legacy, s => if s = slot0 then 150 else 179
  | k, s => v7InputSize k s

/-- The layout context `nu8Layout` with the input sizes of version 7. -/
def v7Layout : LayoutContext := { nu8Layout with inputSize := v7InputSize }

/-- The size estimate of `v7Layout` has the properties of `LayoutContext.ValidEstimate`: it is that
of `nu8Layout`, and the properties do not depend on the input sizes. -/
theorem v7Layout_validEstimate : v7Layout.ValidEstimate where
  monotone := (Fixtures.partialContext_validEstimate Fixtures.stylesFromNU6_3).monotone
  coversSpends := (Fixtures.partialContext_validEstimate Fixtures.stylesFromNU6_3).coversSpends
  spendSize_pos := (Fixtures.partialContext_validEstimate Fixtures.stylesFromNU6_3).spendSize_pos

/-- The layout context `nu8Layout` with the input sizes of version 6. -/
def v6Layout : LayoutContext := { nu8Layout with inputSize := v6InputSize }

/-! ## Transparent parts and rules -/

/-- A transparent part with `n` inputs of `p2pkh` of `s` bytes each, `q` inputs of `pqSingle` of
`r` bytes each, and the outputs of the sizes `outs`. The part is an input of the fee rule alone:
its sizes are not the sizes of a layout context by kind and size slot, and the examples with it
compute the rule for these sizes. -/
def legacyAndPq (n s q r : Nat) (outs : List Nat) : TransparentLayout :=
  { inputs := fun t => if t = p2pkh then n else if t = pqSingle then q else 0
    inputSize := fun t => if t = p2pkh then s else if t = pqSingle then r else 0
    outputSizes := outs }

/-- The layout of a transaction with no shielded bundle and the transparent part `tl`: every
bundle has no spend and no real output, with the default padding. -/
def transparentOnly (tl : TransparentLayout) : TransactionLayout :=
  TransactionLayout.ofCounts nu8Layout.style (fun _ => .notClosed) nu8Layout.padding (fun _ => 0)
    (fun _ => 0) tl

/-- The standard ZIP 317 rule with the marginal fee 1,000 and the rates from NU8. -/
def fromNU8Rule : FeeRule := .standard 1_000 .standardFromNU8

/-- The standard ZIP 317 rule with the marginal fee 1,000 and the rates before NU8. -/
def beforeNU8Rule : FeeRule := .standard 1_000 .standardBeforeNU8

/-- A ZIP 317 rule with the marginal fee 1,000, 2 grace actions, 160 legacy input bytes and 17
output bytes for one logical action, and the weight 5. -/
def outputRule17 : FeeRule :=
  .zip317 1_000 2 { inputBytesPerAction := 160, outputBytesPerAction := 17, legacyByteWeight := 5 }

/-- The spend counts with `n t` inputs in each transparent input class `t` and no note. -/
def transparentCounts (n : TransparentClass → Nat) : SpendCounts
  | .notes _ => 0
  | .transparent t => n t

/-- The spend counts with `j` inputs of the transparent input class `t` and no other input
(`SpendCounts.single`). -/
def countsAt (t : TransparentClass) (j : Nat) : SpendCounts :=
  .single (.transparent t) j

/-- The candidate with one input of the transparent input class `t`, worth `value`, and no other
input. -/
def oneInput (t : TransparentClass) (value : Nat) : Candidate :=
  { counts := countsAt t 1, totals := countsAt t value }

/-- The spendable transparent output in the transparent input class `t`, worth `value`, with the
place `outpoint` in the order of the outpoints. Its address has the kind and the size slot of `t`
and the number `number`, by default 0. So all outputs of one kind and one size slot are at one
address, for both coinbase statuses, unless an example gives another number. The default number is a
device of the examples: for two receivers of one kind and one size slot, a wallet has two numbers.
The argument `h` is a proof that `value` is positive, which `decide` supplies for a literal `value`.
-/
def output (t : TransparentClass) (value outpoint : Nat) (h : 0 < value := by decide)
    (number : Nat := 0) : SpendableOutput :=
  { address := { kind := t.kind, slot := t.slot, number := number }, coinbase := t.coinbase
    value := value, outpoint := outpoint, value_pos := h }

/-! ## Payouts -/

/-- The payouts with two transparent payments of 25,000 with outputs of 34 bytes, and no payment in
a value pool. -/
def twoTransparentPayments : Payouts :=
  { payments := fun _ => []
    transparentPayments := [⟨25_000, p2pkhOutputSize⟩, ⟨25_000, p2pkhOutputSize⟩]
    ephemeralOutput := none
    zip233Amount := 0 }

/-! ## Transparent sources -/

/-- The classes of P2PKH outputs in the size functions of this module, for both coinbase statuses:
the classes whose input size the wallet knows without an output. -/
def p2pkhSizeKnown (t : TransparentClass) : Bool := decide (t = p2pkh ∨ t = p2pkhCoinbase)

/-- The transparent sources with the permitted transparent input classes `classes` and one
transparent receiver, which is not ephemeral. The input size of the P2PKH classes is known. -/
def classSources (classes : List TransparentClass) : TransparentSources :=
  { permitted := fun t => decide (t ∈ classes), ephemeralReceivers := 0, otherReceivers := 1
    sizeKnown := p2pkhSizeKnown }

end InputSelection.Examples.TransparentFixtures
