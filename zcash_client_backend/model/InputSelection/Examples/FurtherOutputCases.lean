import InputSelection.FurtherSound
import InputSelection.Examples.OutputPaymentFixtures

/-!
# Examples of a candidate with a further transparent output

The attempt in the value pool of the payments has an Ironwood note of 30,000 and spends no
transparent output. The candidate has a further P2PKH output of 500. The examples have the kind of
the attempt of the proposal, the list of change modes for that kind, the balance of the candidate,
and the further inputs of the proposal with their total value.

The further inputs are arguments of the helper functions here, and no example has the choice of
these inputs by the wallet. In the context `outputPaymentSearch` the fee is fixed, so the floor of
every input class is 0, and the further inputs of these examples are no free inputs of a request.
The result has no transparent input, so no transparent output can be a free input for this result.
The lists of change modes of `kindSearch` are written by hand: they differ between the two kinds of
attempt for one source summary, to test the kind alone.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FurtherOutputCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne payIronwood)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhMode output)
open InputSelection.Examples.OutputPaymentFixtures (outputPaymentSearch ironwoodThirty)

/-- The fixed context `outputPaymentSearch` with one Ironwood change output for the kind
`paymentPool` and one P2PKH change output for the kind `general`, for every source summary. The
lists are written by hand. -/
def kindSearch : SearchContext :=
  { outputPaymentSearch with
    listedModes := fun
      | .paymentPool, _ => [ironwoodOne]
      | .general, _ => [p2pkhMode] }

/-- A further P2PKH output of 500. -/
def further : List SpendableOutput := [output p2pkh 500 1]

/-! ## The kind of the attempt -/

/-- A further transparent output gives the attempt of the proposal the kind `general`, although the
source value pools are those of the result, by `Attempt.kind_withSources_of_outputs_ne`. The source
summary is that of the result, but with a transparent source class: a P2PKH output that is no
coinbase output is in no class with coinbase outputs or with post-quantum outputs. Without a further
output, the attempt is that of the result, of the kind `paymentPool`. -/
example :
    (payIronwood.withSources payIronwood.sources further).kind = .general ∧
      (payIronwood.withSources payIronwood.sources further).sourceSummary =
        { payIronwood.sourceSummary with transparent := true } ∧
      payIronwood.withSources payIronwood.sources = payIronwood ∧
      payIronwood.kind = .paymentPool :=
  ⟨Attempt.kind_withSources_of_outputs_ne (List.cons_ne_nil _ _) _, rfl,
    payIronwood.withSources_self, rfl⟩

/-- The kind alone decides whether the change strategy lists the change mode. With `kindSearch`, the
list for the kind `paymentPool` has the Ironwood change output, and the list for the kind `general`
does not. The candidate with the further output has no balance in this change mode, and the
candidate without it has one. -/
example :
    kindSearch.ListsForSources none payIronwood payIronwood.sources ironwoodOne ∧
      ¬ kindSearch.ListsForSources none payIronwood payIronwood.sources ironwoodOne further ∧
      kindSearch.furtherBalance? none payIronwood ironwoodOne ironwoodThirty =
        some { changeValues := [zat 9_000], feePaid := zat 1_000 } ∧
      kindSearch.furtherBalance? none payIronwood ironwoodOne ironwoodThirty further = none := by
  decide

/-! ## The balance and the further inputs -/

/-- With one list for both kinds, the candidate with the further output passes the tests, by
`SearchContext.furtherBalance?_eq_some_iff`. The value of the output goes to the change: 9,500 in
place of 9,000. -/
example :
    outputPaymentSearch.PassesFurtherTests none payIronwood ironwoodOne ironwoodThirty
      { changeValues := [zat 9_500], feePaid := zat 1_000 } further :=
  (SearchContext.furtherBalance?_eq_some_iff ..).mp (by decide)

/-- The proposal of a candidate with a further note of 300 and the further output of 500. -/
def furtherProposal : Proposal :=
  Proposal.withNotes payIronwood (Note.appendIn ironwoodThirty .ironwood [note 300 1]) ironwoodOne
    { changeValues := [zat 9_800], feePaid := zat 1_000 } further

/-- The further inputs of the proposal are worth 800: the note of 300 and the output of 500. The
proposal does not spend the inputs of the result alone. Its candidate is worth 30,800. -/
example :
    furtherProposal.furtherOutputs payIronwood = further ∧
      furtherProposal.freeValue payIronwood ironwoodThirty = 800 ∧
      ¬ furtherProposal.SameInputs payIronwood ironwoodThirty ∧
      sumClasses furtherProposal.candidate.totals = 30_800 := by
  decide

end InputSelection.Examples.FurtherOutputCases
