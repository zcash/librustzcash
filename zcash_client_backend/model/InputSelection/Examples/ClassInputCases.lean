import InputSelection.FreeInputStep
import InputSelection.Examples.OutputPaymentFixtures

/-!
# Examples of inputs of one input class

Two P2PKH outputs (`twoOutputs`) and two Ironwood notes (`twoNotes`) as inputs of one input class:
their number, their input class, the first of them, and the spend counts of a candidate after the
wallet adds them. In the step of one input class for the two P2PKH outputs, on the proposal with one
Ironwood note of 30,000, the wallet adds both outputs, and the attempt of the proposal gets the kind
`general`.

The inputs are arguments of the helper functions here, and no example has the choice of these inputs
by the wallet. In the context `outputPaymentSearch` the fee is fixed, so the floor of every input
class is 0, and the inputs of these examples are no free inputs of a request. The transaction of the
result has no transparent input and no transparent output, so for this result the wallet looks for
no free input among transparent outputs.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ClassInputCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne notesOf payIronwood)
open InputSelection.Examples.TransparentFixtures (p2pkh pqSingle output)
open InputSelection.Examples.OutputPaymentFixtures (outputPaymentSearch ironwoodThirty)

/-- Two P2PKH outputs of 500 and 400. -/
def twoOutputs : ClassInputs := .outputs p2pkh [output p2pkh 500 1, output p2pkh 400 2]

/-- Two Ironwood notes of 300 and 200. -/
def twoNotes : ClassInputs := .notes .ironwood [note 300 1, note 200 2]

/-! ## The inputs -/

/-- The number and the input class of the inputs, and the first of them. The wallet adds outputs
after the transparent outputs of a candidate, and leaves its notes as they are. It adds notes after
the notes of their value pool, and leaves the transparent outputs as they are. -/
example :
    twoOutputs.length = 2 ∧ twoOutputs.cls = .transparent p2pkh ∧ twoNotes.cls = .notes .ironwood ∧
      (twoOutputs.take 1).addOutputs [output p2pkh 9_000 0] =
        [output p2pkh 9_000 0, output p2pkh 500 1] ∧
      twoOutputs.addNotes ironwoodThirty = ironwoodThirty ∧
      twoNotes.addNotes ironwoodThirty = notesOf [] [] [note 30_000 0, note 300 1, note 200 2] ∧
      twoNotes.addOutputs [output p2pkh 9_000 0] = [output p2pkh 9_000 0] := by
  decide

/-- The spend counts after the wallet adds the two outputs, by `ClassInputs.counts_add`: the class
of P2PKH outputs has two more spends, and every other input class has the spends that it had. The
outputs of the inputs have their class. -/
example :
    twoOutputs.OfClass ∧
      (Candidate.ofNotes (twoOutputs.addNotes ironwoodThirty)
          (twoOutputs.addOutputs [output p2pkh 9_000 0])).counts =
        (Candidate.ofNotes ironwoodThirty [output p2pkh 9_000 0]).counts.addMany
          (.transparent p2pkh) 2 :=
  have h : twoOutputs.OfClass := by
    intro o ho
    rcases List.mem_cons.mp ho with rfl | ho
    · rfl
    · rw [List.mem_singleton.mp ho]
      rfl
  ⟨h, ClassInputs.counts_add h ironwoodThirty _⟩

/-- The hypothesis of `ClassInputs.counts_add` on the class is needed. For a post-quantum output
among inputs of the class of P2PKH outputs, the candidate has one spend in the post-quantum class,
and not in the class of P2PKH outputs. -/
example :
    let s := ClassInputs.outputs p2pkh [output pqSingle 500 1]
    let c := Candidate.ofNotes (s.addNotes ironwoodThirty) (s.addOutputs [])
    c.counts (.transparent p2pkh) = 0 ∧
      (Candidate.ofNotes ironwoodThirty []).counts.addMany s.cls s.length
        (.transparent p2pkh) = 1 := by
  decide

/-! ## The step -/

/-- The step for the two outputs, for a payment of 20,000 in Ironwood with the fixed fee 1,000. The
unswept proposal spends the note of 30,000 and has the change 9,000. The fixed fee does not rise, so
the greatest number of further spends is 2, and the wallet adds both outputs. The change is 9,900.
The attempt of the proposal has the source value pools of the result and the kind `general`. -/
example :
    let sc := outputPaymentSearch
    let P : Proposal :=
      { attempt := payIronwood, notes := ironwoodThirty, changeMode := ironwoodOne
        balance := { changeValues := [zat 9_000], feePaid := zat 1_000 } }
    sc.freeCount payIronwood ironwoodOne 1_000 P.candidate.counts twoOutputs.cls
        twoOutputs.length = 2 ∧
      sc.freeInputStep (sc.freeInputBalance? none payIronwood ironwoodOne (zat 1_000)) payIronwood
          ironwoodOne 1_000 P twoOutputs =
        { attempt :=
            { payIronwood with
              kind := .general, outputs := [output p2pkh 500 1, output p2pkh 400 2] }
          notes := ironwoodThirty
          changeMode := ironwoodOne
          balance := { changeValues := [zat 9_900], feePaid := zat 1_000 } } := by
  decide

end InputSelection.Examples.ClassInputCases
