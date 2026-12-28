import InputSelection.FreeOutputs
import InputSelection.Examples.FreeOutputFixtures
import InputSelection.Examples.OutputSetFixtures

/-!
# Examples of the transparent outputs among which the wallet looks for free inputs

For payments with the ZIP 317 rule with the marginal fee 1,000: when the transaction has a
transparent input or a transparent output; the classes among whose outputs the wallet looks for free
inputs, in their order; and the free outputs of a class.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeOutputCases

open InputSelection
open InputSelection.Examples.Fixtures (ironwoodOne payIronwood)
open InputSelection.Examples.TransparentFixtures
  (slot0 p2pkh p2pkhCoinbase otherLegacy pqSingle p2pkhMode output)
open InputSelection.Examples.OutputPaymentFixtures
  (outputPayment ironwoodPayoutOf transparentPayoutOf)
open InputSelection.Examples.OutputSetFixtures (outputLists)
open InputSelection.Examples.FreeOutputFixtures

/-- The fixed context of a payment of 20,000 in Ironwood with five transparent classes as sources:
three legacy classes and two post-quantum classes, and 14 grace actions. -/
def manyClasses : SearchContext :=
  gracePayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase, otherLegacy, pqSingle, pqCoinbase]
    14

/-- The attempt `payIronwood` whose candidates spend one P2PKH output of 30,000. The wallet makes no
such attempt in a search: an attempt of the kind `paymentPool` spends no transparent output. The
attempt is an argument of the functions here. -/
def withInput : Attempt := { payIronwood with outputs := [output p2pkh 30_000 0] }

/-! ## The classes -/

/-- The transaction of a payment in Ironwood with Ironwood change and no transparent input has no
transparent input and no transparent output, so the wallet looks for free inputs in no class. It has
one with a transparent input, with P2PKH change, and with a transparent payment. -/
example :
    manyClasses.hasTransparentPart payIronwood ironwoodOne = false ∧
      manyClasses.freeOutputClasses payIronwood ironwoodOne = [] ∧
      manyClasses.hasTransparentPart withInput ironwoodOne = true ∧
      manyClasses.hasTransparentPart payIronwood p2pkhMode = true ∧
      (gracePayment (transparentPayoutOf 20_000) [p2pkh] 14).hasTransparentPart payIronwood
        ironwoodOne = true := by
  decide

/-- The layout of the unswept proposal of `withInput` with Ironwood change has an input in some
transparent input class or a transparent output, for all notes, by
`SearchContext.hasTransparentPart_iff`. -/
example (notes : Pool → List Note) :
    let L := manyClasses.layout.layout (manyClasses.attemptContext withInput) ironwoodOne
      (Candidate.ofNotes notes withInput.outputs).counts
    (∃ t, 0 < L.transparent.inputs t) ∨ L.transparent.outputSizes ≠ [] :=
  (manyClasses.hasTransparentPart_iff withInput notes ironwoodOne).mp rfl

/-- The order of the classes. The legacy classes come first, although the post-quantum classes hold
the outputs with the greater floor. Of the legacy classes, those with inputs of 151 bytes come
before the one with inputs of 179 bytes, and of two classes with one size the one without coinbase
outputs comes first. When the inputs of the size slot 1 are the smaller ones, its class comes first.
For a request with a transparent payment, no class with coinbase outputs is in the list. -/
example :
    let smallSlot1 : SearchContext :=
      { manyClasses with
        layout :=
          { manyClasses.layout with inputSize := fun _ s => if s = slot0 then 200 else 100 } }
    let toTransparent :=
      gracePayment (transparentPayoutOf 20_000) [p2pkh, p2pkhCoinbase, pqSingle] 14
    manyClasses.freeOutputClasses withInput ironwoodOne =
        [p2pkh, p2pkhCoinbase, otherLegacy, pqSingle, pqCoinbase] ∧
      smallSlot1.freeOutputClasses withInput ironwoodOne =
        [otherLegacy, p2pkh, p2pkhCoinbase, pqSingle, pqCoinbase] ∧
      toTransparent.freeOutputClasses withInput ironwoodOne = [p2pkh, pqSingle] := by
  decide

/-- Two pairs of classes, for every fixed context, attempt and change mode. The post-quantum class
`pqSingle` does not come before the legacy class `p2pkh`, and `p2pkhCoinbase` does not come before
`p2pkh`, which has the same size slot and no coinbase outputs, by
`SearchContext.freeOutputClasses_pairwise`. -/
example (sc : SearchContext) (a : Attempt) (m : ChangeMode) :
    ¬ [pqSingle, p2pkh].Sublist (sc.freeOutputClasses a m) ∧
      ¬ [p2pkhCoinbase, p2pkh].Sublist (sc.freeOutputClasses a m) := by
  have h := sc.freeOutputClasses_pairwise a m
  refine ⟨fun hs => ?_, fun hs => ?_⟩
  · exact absurd ((List.pairwise_pair.mp (h.sublist hs)).1 rfl) (by decide)
  · have hle := of_decide_eq_true ((List.pairwise_pair.mp (h.sublist hs)).2 rfl)
    rcases hle with hlt | ⟨_, himp⟩
    · exact Nat.lt_irrefl _ hlt
    · exact absurd (himp rfl) (by decide)

/-! ## The free outputs of a class -/

/-- The free outputs of a class. The lists and the attempts are arguments of the function, written
by hand, and the example does not say that a search makes these attempts from these lists. Every
candidate of the first attempt spends a P2PKH output of 30,000. The outputs of 1,000 and 500 are
worth at most the floor 1,000 of the class and are at the address of that output, and they keep the
order of the list. The output of 1,001 is worth more, and the output of 600 is at another address.
The coinbase output of 400 is at the same address, so it is a free output of its own class. The
attempt has no output at the address of the output of 300 in the other legacy class, or at that of
the post-quantum output of 10,000. The second attempt also has a post-quantum output of 20,000,
which is not in the lists, at the address of the output of 10,000. The output of 10,000 is then a
free output. An attempt whose candidates spend no transparent output has no free output of a class.
With the fixed fee the floor is 0, and there is none either. -/
example :
    let lists := outputLists [output p2pkh 30_000 0, output p2pkh 1_001 1, output p2pkh 1_000 2,
      output p2pkh 600 3 (number := 1), output p2pkh 500 4, output p2pkhCoinbase 400 5,
      output otherLegacy 300 6, output pqSingle 10_000 7]
    let withPostQuantum : Attempt := { withInput with
      outputs := [output p2pkh 30_000 0, output pqSingle 20_000 8] }
    let fixedFee := outputPayment (ironwoodPayoutOf 20_000) [p2pkh]
    manyClasses.freeOutputsIn lists withInput p2pkh = [output p2pkh 1_000 2, output p2pkh 500 4] ∧
      manyClasses.freeOutputsIn lists withInput p2pkhCoinbase = [output p2pkhCoinbase 400 5] ∧
      manyClasses.freeOutputsIn lists withInput otherLegacy = [] ∧
      manyClasses.freeOutputsIn lists withInput pqSingle = [] ∧
      manyClasses.freeOutputsIn lists withPostQuantum pqSingle = [output pqSingle 10_000 7] ∧
      manyClasses.freeOutputsIn lists payIronwood p2pkh = [] ∧
      fixedFee.freeOutputsIn lists withInput p2pkh = [] := by
  decide

/-- For lists that agree with a view, the outputs of an attempt of the search and all free outputs
of the classes have distinct outpoints, by `SearchContext.outpoints_nodup_append_freeOutputs`. -/
example {lists : SearchLists} {v : WalletView} {a : Attempt}
    (hagree : lists.AgreesWith v manyClasses.params) (ha : a ∈ manyClasses.attempts lists) :
    ((a.outputs ++ (manyClasses.freeOutputClasses a ironwoodOne).flatMap fun t =>
      (manyClasses.freeOutputsIn lists a t).take
        (manyClasses.freeOutputsIn lists a t).length).map SpendableOutput.outpoint).Nodup :=
  SearchContext.outpoints_nodup_append_freeOutputs hagree ha ironwoodOne _

end InputSelection.Examples.FreeOutputCases
