import InputSelection.AllFundsFreeInputs
import InputSelection.Examples.AllFundsFixtures

/-!
# Examples for the free inputs of an all-funds request

The step that adds free inputs to an unswept proposal (`AllFundsRequest.withFreeInputs`): which
value pools and which transparent input classes take part, the bound of a coinbase shielding, the
range of the input totals, and both lock classes; and the theorems, instantiated. The examples for
the functions of a whole request are in the module `AllFundsFinalCases`. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.AllFundsFreeInputCases

open InputSelection
open InputSelection.Examples.Fixtures (allPools zat note notesOf noPayouts ironwoodOne)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.OutputPaymentFixtures (transparentPayoutOf viewWith)
open InputSelection.Examples.AllFundsFixtures

/-! ## Which classes take part -/

/-- A transparent payout lets the wallet spend the first transparent input as a free input. The
unswept proposal spends an Ironwood note of 30,000 for a payment of 1,000 to a P2PKH address and the
residual output in Ironwood. The Ironwood bundle has two logical actions, and the transparent output
one, so the fee is 3,000 and the residual 26,000. The input of the uneconomic P2PKH output of 500
shares the logical action of the transparent output. So the fee stays the same, and the residual is
26,500. -/
example :
    let q := sendMaxBeside (transparentPayoutOf 1_000) allPools [p2pkh]
    let notes := notesOf [] [] [note 30_000 0]
    let U := allFundsProposal notes [] (.noChangeOutput none) [] (zat 3_000)
    let Q := allFundsProposal notes [output p2pkh 500 0] (.noChangeOutput none) [] (zat 3_000)
    q.withFreeInputs (notesAndOutputs q.params notes [output p2pkh 500 0]) U = Q ∧
      q.residualOf U.candidate = 26_000 ∧ q.residualOf Q.candidate = 26_500 := by
  decide

/-- Without the other payment, the transaction has no transparent output and no transparent input.
No transparent input class takes part, so the wallet adds no transparent input. The residual is
28,000 with two grace actions. With three grace actions, the fee is 3,000 with the output of 500 and
without it. The wallet still does not add the output, and the residual stays 27,000. No standard
rule has three grace actions. -/
example :
    let q := sendMaxBeside noPayouts allPools [p2pkh]
    let threeGrace : AllFundsRequest :=
      { q with context := { q.context with feeRule := .zip317 1_000 3 .standardFromNU8 } }
    let notes := notesOf [] [] [note 30_000 0]
    let U := fun fee => allFundsProposal notes [] (.noChangeOutput none) [] fee
    let with500 := Candidate.ofNotes notes [output p2pkh 500 0]
    (q.contextWith 0).freeOutputClasses (U (zat 2_000)).attempt q.mode = [] ∧
      q.withFreeInputs (notesAndOutputs q.params notes [output p2pkh 500 0]) (U (zat 2_000)) =
        U (zat 2_000) ∧
      q.residualOf (Candidate.ofNotes notes) = 28_000 ∧
      threeGrace.modeFee with500.counts = 3_000 ∧
      threeGrace.withFreeInputs (notesAndOutputs threeGrace.params notes [output p2pkh 500 0])
        (U (zat 3_000)) = U (zat 3_000) ∧
      threeGrace.residualOf (Candidate.ofNotes notes) = 27_000 := by
  decide

/-- A class that the request does not name. With the other payment and a spend policy that permits
no transparent output, the wallet adds no free input. -/
example :
    let q := sendMaxBeside (transparentPayoutOf 1_000) allPools []
    let notes := notesOf [] [] [note 30_000 0]
    let U := allFundsProposal notes [] (.noChangeOutput none) [] (zat 3_000)
    q.withFreeInputs (notesAndOutputs q.params notes [output p2pkh 500 0]) U = U := by
  decide

/-- The value pool of the residual output. The unswept proposal spends a P2PKH output of 20,000. The
Ironwood bundle has the residual output and no spend, and two logical actions. Ironwood is a named
value pool, so the wallet spends its dust note of 700 in the place of a dummy spend, and the
residual goes from 17,000 to 17,700. When the spend policy does not permit Ironwood notes, the
wallet does not spend the dust note. -/
example :
    let q := fun pools => sendMaxBeside noPayouts pools [p2pkh]
    let notes := notesOf [] [] [note 700 0]
    let outputs := [output p2pkh 20_000 0]
    let U := allFundsProposal (fun _ => []) outputs (.noChangeOutput none) [] (zat 3_000)
    let Q := allFundsProposal notes outputs (.noChangeOutput none) [] (zat 3_000)
    (q allPools).withFreeInputs (notesAndOutputs (q allPools).params notes outputs) U = Q ∧
      (q allPools).residualOf U.candidate = 17_000 ∧
      (q allPools).residualOf Q.candidate = 17_700 ∧
      (q fun _ => false).withFreeInputs
        (notesAndOutputs (q fun _ => false).params notes outputs) U = U := by
  decide

/-! ## The tests of a new candidate -/

/-- The bound of a coinbase shielding covers the free inputs too. An output of 50,000 has an
uneconomic coinbase output of 600 beside it, and the fee is 10,000 with one input and with two. With
the count 1 of the caller, the wallet adds no free input. With the count 2 it adds the output of
600, and the residual goes from 40,000 to 40,600. -/
example :
    let q := AllFundsRequest.coinbaseShielding (allFunds allPools [p2pkhCoinbase] graceTen)
      .ironwood 100
    let eligible := output p2pkhCoinbase 50_000 0
    let free := output p2pkhCoinbase 600 1
    let lists := fun limit => (viewOf [eligible, free]).searchLists (q limit).params
    let U := allFundsProposal (fun _ => []) [eligible] (.noChangeOutput none) [] (zat 10_000)
    let Q := allFundsProposal (fun _ => []) [eligible, free] (.noChangeOutput none) [] (zat 10_000)
    (q 1).withFreeInputs (lists 1) U = U ∧ (q 2).withFreeInputs (lists 2) U = Q ∧
      (q 2).residualOf U.candidate = 40_000 ∧ (q 2).residualOf Q.candidate = 40_600 := by
  decide

/-- The range of the input totals. Beside an output of 2,099,999,999,999,500, uneconomic outputs of
600 and 500 have no room below `MAX_MONEY` together, and the first of them has none alone. The
wallet adds no free input, and there is no error. The wallet tries first inputs of the list alone,
so it does not try the output of 500, with which the input totals would sum to exactly `MAX_MONEY`.
No wallet has such an output. -/
example :
    let q := AllFundsRequest.sendMaxToTransparent (allFunds (fun _ => false) [p2pkh] graceTen)
      p2pkhOutputSize
    let large := output p2pkh 2_099_999_999_999_500 0
    let lists := (viewOf [large, output p2pkh 600 1, output p2pkh 500 2]).searchLists q.params
    let U := allFundsProposal (fun _ => []) [large] (.noChangeOutput none) [] (zat 10_000)
    (q.contextWith 0).uneconomicOutputsIn lists U.attempt p2pkh =
        [output p2pkh 600 1, output p2pkh 500 2] ∧
      q.withFreeInputs lists U = U ∧
      (q.deliver? (Candidate.ofNotes (fun _ => []) [large, output p2pkh 500 2])).isSome = true := by
  decide

/-- Both lock classes. Beside an eligible output of 20,000, there is an unlocked output of 700, and
admitted-locked outputs of 800 and 700. With a policy that admits locked inputs, the wallet adds the
three from the one list of the class, most valuable first. Of the two outputs of 700, the one of the
preferred lock class comes first. With the policy `exclude`, it adds the unlocked output alone. -/
example :
    let q := fun policy : LockedInputPolicy =>
      let request := shieldAbove .allowDustChange graceTen 100
      { request with context := { request.context with policy := policy } }
    let eligible := output p2pkh 20_000 0
    let view := viewWith .ironwood [] [eligible, output p2pkh 700 1]
      [output p2pkh 800 2, output p2pkh 700 3]
    let spends := fun policy =>
      let U := allFundsProposal (fun _ => []) [eligible] ironwoodOne [zat 10_000] (zat 10_000)
      let unswept := { U with attempt := { U.attempt with locks := (q policy).locks } }
      ((q policy).withFreeInputs (view.searchLists (q policy).params) unswept).attempt.outputs
    spends .preferUnlocked =
        [eligible, output p2pkh 800 2, output p2pkh 700 1, output p2pkh 700 3] ∧
      spends .preferLocked =
        [eligible, output p2pkh 800 2, output p2pkh 700 3, output p2pkh 700 1] ∧
      spends .exclude = [eligible, output p2pkh 700 1] := by
  decide

/-! ## The theorems -/

/-- A new candidate of a shielding never fails by its value, also under `reject`. Let a first
candidate be admissible, and let a second candidate have the same mode fee and at least the same
input totals. Then the wallet has a balance for the second candidate when its input totals are in
the range and its spend counts are within the limits, by
`AllFundsRequest.deliver?_isSome_iff_of_modeFee_eq`. -/
example (action : DustAction) (c c' : Candidate) (r : Nat)
    (husable : ((shieldP2pkh action).rules 0).SourcesUsable c')
    (hc : (shieldP2pkh action).AdmissibleAt c r)
    (hfee : (shieldP2pkh action).modeFee c'.counts = (shieldP2pkh action).modeFee c.counts)
    (htotal : sumClasses c.totals ≤ sumClasses c'.totals)
    (hrange : sumClasses c'.totals ≤ MAX_MONEY)
    (hwithin : (shieldP2pkh action).withinLimits c'.counts = true) :
    ((shieldP2pkh action).deliver? c').isSome = true :=
  (AllFundsRequest.deliver?_isSome_iff_of_modeFee_eq (by cases action <;> decide) husable hc hfee
    htotal).mpr ⟨hrange, hwithin⟩

/-- A proposal that answers a request delivers its residual, and the wallet can add free inputs to
it without a split. The proposal with free inputs has the facts of `AllFundsRequest.IsFinal`, by
`AllFundsRequest.withFreeInputs_isFinal`. -/
example {q : AllFundsRequest} {lists : SearchLists} {v : WalletView} {P : Proposal} {r : Nat}
    (ha : q.Assumptions lists v) (hP : q.IsAnswer lists v P r) :
    q.IsFinal lists v P (q.withFreeInputs lists P) r :=
  AllFundsRequest.withFreeInputs_isFinal ha.preconditions ha.agrees hP.toProposalDelivers hP.kind_eq
    hP.locks_eq hP.sources_eq hP.selection

/-- A new candidate of the first step for the dust notes of a value pool `x`. The wallet has a
balance for the candidate with the first `j` dust notes exactly when the range and the limits permit
it, by `AllFundsRequest.deliver?_isSome_iff_of_step`. -/
example {q : AllFundsRequest} {lists : SearchLists} {v : WalletView} {P : Proposal} {r : Nat}
    (ha : q.Assumptions lists v) (hP : q.IsAnswer lists v P r) {x : Pool} {j : Nat}
    (hx : (q.contextWith 0).searchesFreeNotes P.attempt q.mode x = true) (hj1 : 1 ≤ j)
    (hjk : j ≤ (q.contextWith 0).freeCount P.attempt q.mode (q.modeFee P.candidate.counts)
      P.candidate.counts (.notes x) ((q.contextWith 0).dustIn lists P.attempt x).length) :
    let c := Candidate.ofNotes (Note.appendIn P.notes x
      (((q.contextWith 0).dustIn lists P.attempt x).take j)) P.attempt.outputs
    (q.deliver? c).isSome = true ↔
      sumClasses c.totals ≤ MAX_MONEY ∧ q.withinLimits c.counts = true :=
  have hk := (q.contextWith 0).freeInputsFold_init lists (fun _ _ => none) P.attempt P.notes q.mode
    P.balance
  AllFundsRequest.deliver?_isSome_iff_of_step ha.preconditions hP.admissible hP.kind_eq
    hP.sources_eq hP.selection hk (s := .notes x ((q.contextWith 0).dustIn lists P.attempt x))
    trivial (hk.trialsExtend_notes hx rfl) hj1 hjk

end InputSelection.Examples.AllFundsFreeInputCases
