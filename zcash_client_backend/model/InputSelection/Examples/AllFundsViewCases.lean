import InputSelection.AllFundsGreatest
import InputSelection.Examples.AllFundsFixtures

/-!
# Examples for the proposal of an all-funds request

The test of the range over all named input classes; the proposals of a send-max of notes, a send-max
of transparent outputs, a shielding and a coinbase shielding; requests for which the function
returns `none`; and the theorems on the proposal with the greatest residual, for a view with two
transparent outputs of which one fits the byte budget. The root module `InputSelection` and the
model modules import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.AllFundsViewCases

open InputSelection
open InputSelection.Examples.Fixtures (notesOf note zat unlockedAlone)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.AllFundsFixtures

/-- The proposal of the examples: the notes `notes`, the transparent inputs `outputs`, the change
mode `m`, the change values `change` and the fee `fee`. The value pools with a note are the source
value pools, and the policy admits no locked input. -/
def allFundsProposal (notes : Pool → List Note) (outputs : List SpendableOutput) (m : ChangeMode)
    (change : List Zatoshis) (fee : Zatoshis) : Proposal :=
  { attempt :=
      { sources := fun x => decide (notes x ≠ [])
        locks := unlockedAlone
        kind := .general
        outputs := outputs }
    notes := notes
    changeMode := m
    balance := { changeValues := change, feePaid := fee } }

/-! ## The test of the range -/

/-- The test of the range is over all eligible inputs. The outputs of `MAX_MONEY - 1`,
`MAX_MONEY - 2` and 1 fail it, although the first and the third together are worth `MAX_MONEY`. No
wallet has such outputs. An input of a class with the cap 0 counts too: with the byte budget 150,
the list of the P2PKH outputs is empty, and the total is 5,000. -/
example :
    let q := sendMaxOutputs 150
    let big := (viewOf [output p2pkh (MAX_MONEY - 1) 0, output p2pkh (MAX_MONEY - 2) 1,
      output p2pkh 1 2]).searchLists q.params
    let small := (viewOf [output p2pkh 5_000 0]).searchLists q.params
    q.passesRange big = false ∧ q.passesRange small = true ∧ q.populated small = [] ∧
      q.rangeTotal? small = some 5_000 := by
  decide

/-! ## Proposals -/

/-- A send-max of notes. The proposal has the Ironwood note alone. The payment is worth 28,000, the
residual of the candidate of the proposal, and the balance has no change value. -/
example :
    let P := allFundsProposal (notesOf [] [] [note 30_000 0]) [] (.noChangeOutput none) []
      (zat 2_000)
    sendMaxNotes.greatestProposal orchardAndIronwood = .ok (some P) ∧
      sendMaxNotes.residualOf P.candidate = 28_000 := by
  decide

/-- A send-max of transparent outputs, for two choices with the same residual. The proposal is that
of the first choice: two P2PKH outputs and one output of the other class, class after class. -/
example :
    let q := sendMaxOutputs 509
    q.greatestProposal ((viewOf [output p2pkh 5_000 0, output p2pkh 5_000 1,
        output otherLegacy 5_000 2, output otherLegacy 5_000 3]).searchLists q.params) =
      .ok (some (allFundsProposal (fun _ => [])
        [output p2pkh 5_000 0, output p2pkh 5_000 1, output otherLegacy 5_000 2]
        (.noChangeOutput none) [] (zat 1_000))) := by
  decide

/-- A shielding of one output of 2,500 with the fee 2,000. Under `allowDustChange` the change is
worth 500. Under the other two dust actions the least residual is 1,000, and there is no
proposal. -/
example :
    let proposal := fun action => (shieldP2pkh action).greatestProposal
      ((viewOf [output p2pkh 2_500 0]).searchLists (shieldP2pkh action).params)
    proposal .allowDustChange = .ok (some (allFundsProposal (fun _ => []) [output p2pkh 2_500 0]
        (.shielded .ironwood .one) [zat 500] (zat 2_000))) ∧
      proposal .reject = .ok none ∧ proposal .addDustToFee = .ok none := by
  decide

/-- A coinbase shielding of the outputs of two classes with the count 1: the proposal has one of the
two outputs. -/
example :
    (shieldCoinbase 1).greatestProposal ((viewOf [output p2pkhCoinbase 50_000 0,
        output otherCoinbase 50_000 1]).searchLists (shieldCoinbase 1).params) =
      .ok (some (allFundsProposal (fun _ => []) [output p2pkhCoinbase 50_000 0]
        (.noChangeOutput none) [] (zat 1_000))) := by
  decide

/-! ## The theorems on the proposal -/

/-- A send-max of P2PKH outputs with room for one input. -/
def oneInputRequest : AllFundsRequest := sendMaxOutputs 151

/-- A view with two P2PKH outputs of 9,000 and 6,000. -/
def twoOutputView : WalletView := viewOf [output p2pkh 6_000 0, output p2pkh 9_000 1]

/-- The assumptions of the theorems hold for the lists of the view. -/
theorem twoOutputView_assumptions :
    oneInputRequest.Assumptions (twoOutputView.searchLists oneInputRequest.params)
      twoOutputView where
  preconditions := by decide
  agrees := twoOutputView.searchLists_agreesFor _ _
  passesRange := by decide
  validEstimate := outputBytesLayout_validEstimate
  coversTransparentInputs := outputBytesLayout_coversTransparentInputs
  classSize_pos := fun t _ => by
    show 0 < v7InputSize t.kind t.slot
    unfold v7InputSize
    split <;> split <;> decide

/-- The claim for the selection of the output of 6,000 alone, by
`AllFundsRequest.greatestProposal_isGreatest`. The list of the class has the output of 9,000 alone,
because the cap is 1. The selection of the output of 6,000 is not that of a choice of counts. The
residual of the proposal is at least its residual. -/
example (P : Proposal)
    (h : oneInputRequest.greatestProposal (twoOutputView.searchLists oneInputRequest.params) =
      .ok (some P))
    (hs : oneInputRequest.EligibleSelection twoOutputView (fun _ => []) [output p2pkh 6_000 0])
    (r' : Nat)
    (hadm : oneInputRequest.AdmissibleAt
      (Candidate.ofNotes (fun _ => []) [output p2pkh 6_000 0]) r') :
    (r' : Int) ≤ oneInputRequest.residualOf P.candidate := by
  obtain ⟨r, hP⟩ := AllFundsRequest.greatestProposal_isGreatest twoOutputView_assumptions h
  rw [hP.residual]
  exact Int.ofNat_le.mpr (hP.greatest _ _ hs ⟨.transparent p2pkh, by decide⟩ r' hadm)

/-- The output of 6,000 alone is a selection of eligible inputs of the view, and its candidate is
admissible at its residual 5,000. So the hypotheses of the example before can hold. The residual of
the proposal is 8,000. -/
example :
    oneInputRequest.EligibleSelection twoOutputView (fun _ => []) [output p2pkh 6_000 0] ∧
      oneInputRequest.AdmissibleAt (Candidate.ofNotes (fun _ => []) [output p2pkh 6_000 0])
        5_000 ∧
      oneInputRequest.greatestProposal (twoOutputView.searchLists oneInputRequest.params) =
        .ok (some (allFundsProposal (fun _ => []) [output p2pkh 9_000 1] (.noChangeOutput none) []
          (zat 1_000))) := by
  refine ⟨⟨fun _ => List.nodup_nil, fun _ _ h => absurd h List.not_mem_nil, by decide,
    fun o ho => ?_⟩, ?_, by decide⟩
  · rw [List.mem_singleton.mp ho]
    decide
  · exact (AllFundsRequest.admissibleAt_iff (by decide) (by decide) (by decide) _).mpr (by decide)

/-- When the function returns `none`, no selection of one output is admissible, by
`AllFundsRequest.not_admissibleAt_of_greatestProposal_eq_none`. -/
example (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (h : q.greatestProposal lists = .ok none) (o : SpendableOutput)
    (hs : q.EligibleSelection v (fun _ => []) [o]) (r : Nat) :
    ¬ q.AdmissibleAt (Candidate.ofNotes (fun _ => []) [o]) r :=
  AllFundsRequest.not_admissibleAt_of_greatestProposal_eq_none ha h hs
    ⟨.transparent o.cls, (SpendableOutput.countIn_pos_iff [o] o.cls).mpr
      ⟨o, List.mem_singleton_self o, rfl⟩⟩ r

/-- For the lists of the view, which agree with it and pass the test of the range, a request with a
fixed fee of at most `MAX_MONEY` has no error, by
`AllFundsRequest.eq_feeUnavailable_of_greatestProposal_eq_error`. -/
example (e : SearchError) :
    oneInputRequest.greatestProposal (twoOutputView.searchLists oneInputRequest.params) ≠
      .error e := fun h => by
  obtain ⟨_, counts, _, hfee⟩ :=
    AllFundsRequest.eq_feeUnavailable_of_greatestProposal_eq_error twoOutputView_assumptions h
  exact absurd hfee (Nat.not_lt_of_le (show 1_000 ≤ MAX_MONEY by decide))

end InputSelection.Examples.AllFundsViewCases
