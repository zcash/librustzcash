import InputSelection.AllFundsFinal
import InputSelection.Examples.AllFundsFailureFixtures
import InputSelection.Examples.SplitFixtures

/-!
# Examples for the final proposal of an all-funds request

The two functions for a whole request (`AllFundsRequest.maxSpendableFinal`,
`AllFundsRequest.everythingFinal`): a shielding with a split and a free input after it; a split that
the wallet does not try again after the free inputs; a send-max to a recipient of ZIP 320; a request
for everything that still spends every eligible input; a transparent payout alone, beside which the
wallet adds no transparent input; a value that uneconomic inputs would supply; an eligible input
that stays unspent beside a free input of another class; failures and errors; and the theorems,
instantiated. The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module. -/

namespace InputSelection.Examples.AllFundsFinalCases

open InputSelection
open InputSelection.Examples.Fixtures (allPools zat note notesOf ironwoodOne)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.OutputPaymentFixtures (transparentPayoutOf withSizes)
open InputSelection.Examples.AllFundsFixtures
open InputSelection.Examples.AllFundsFailureFixtures
open InputSelection.Examples.SplitFixtures (splitOf)

/-! ## The split and the free inputs of a shielding -/

/-- A split, and then a free input that changes every change output. The first proposal spends an
output of 13,002 with the fee 10,000, and has one change output of 3,002. The split into three
outputs with the least value 1,000 each has the values 1,002, 1,000 and 1,000. The uneconomic output
of 1 raises the residual to 3,003. The wallet divides the whole new residual, and each of the three
outputs is worth 1,001. The request names no value pool, so the Ironwood dust note of 700 is no free
input, although the change goes to Ironwood. -/
example :
    let q := shieldAbove .allowDustChange graceTen 100
    let three := splitOf .ironwood [1_000, 1_000, 1_000]
    let eligible := output p2pkh 13_002 0
    let lists := notesAndOutputs q.params (notesOf [] [] [note 700 0]) [eligible, output p2pkh 1 1]
    let P := allFundsProposal (fun _ => []) [eligible] ironwoodOne [zat 3_002] (zat 10_000)
    q.maxSpendable lists = .ok (.result P) ∧
      (q.unswept (some [three, ironwoodOne]) P).2 =
        allFundsProposal (fun _ => []) [eligible] three [zat 1_002, zat 1_000, zat 1_000]
          (zat 10_000) ∧
      q.maxSpendableFinal lists (some [three, ironwoodOne]) =
        .ok (.result (allFundsProposal (fun _ => []) [eligible, output p2pkh 1 1] three
          [zat 1_001, zat 1_001, zat 1_001] (zat 10_000))) := by
  decide

/-- A split that the wallet does not try again. The shielding pays 1,000 to a P2PKH address twice.
The first proposal spends an output of 16,000 with the fee 4,000, and has the residual 10,000, the
least value of the request. With the split into three outputs, the fee is 5,000 and the residual
9,000, so the wallet skips the split. The uneconomic output of 1,000 then costs no fee, because the
two transparent outputs have two logical actions too. The final proposal has one change output of
11,000. The split has a balance for the inputs of the final proposal, with the residual 10,000. The
wallet makes the choice of a split once, before the free inputs. -/
example :
    let base := shieldAbove .allowDustChange fromNU8Rule 10_000
    let payouts := { transparentPayoutOf 1_000 with
      transparentPayments := [⟨1_000, p2pkhOutputSize⟩, ⟨1_000, p2pkhOutputSize⟩] }
    let q : AllFundsRequest := { base with context := { base.context with payouts := payouts } }
    let three := splitOf .ironwood [2_000, 2_000, 2_000]
    let outputs := [output p2pkh 16_000 0, output p2pkh 1_000 1]
    let lists := (viewOf outputs).searchLists q.params
    let Q := allFundsProposal (fun _ => []) outputs ironwoodOne [zat 11_000] (zat 4_000)
    q.maxSpendable lists = .ok (.result (allFundsProposal (fun _ => []) [output p2pkh 16_000 0]
        ironwoodOne [zat 10_000] (zat 4_000))) ∧
      q.maxSpendableFinal lists (some [three, ironwoodOne]) = .ok (.result Q) ∧
      (q.splitRequest? three).map (fun u => (u.deliver? Q.candidate).isSome) = some true ∧
      (q.splitRequest? three).map (fun u => u.residualOf Q.candidate) = some 10_000 := by
  decide

/-! ## A recipient of ZIP 320 -/

/-- A send-max to a P2PKH recipient of ZIP 320. The fee 2,000 of the second transaction is a
parameter of the request, beside the fee 10,000 of the first transaction under its rule. The
residual output is the ephemeral output. The first proposal spends an output of 20,000, and the
ephemeral output is worth 10,000. With the uneconomic output of 600, it is worth 10,600. The fee of
the second transaction is a part of the least residual 2,054, which does not change. -/
example :
    let q := AllFundsRequest.sendMaxZip320 (allFunds (fun _ => false) [p2pkh] graceTen) 2_000
      p2pkhOutputSize
    let outputs := [output p2pkh 20_000 0, output p2pkh 600 1]
    let P := allFundsProposal (fun _ => []) [output p2pkh 20_000 0] (.noChangeOutput none) []
      (zat 10_000)
    let Q := allFundsProposal (fun _ => []) outputs (.noChangeOutput none) [] (zat 10_000)
    let lists := (viewOf outputs).searchLists q.params
    q.maxSpendable lists = .ok (.result P) ∧ q.maxSpendableFinal lists none = .ok (.result Q) ∧
      q.residualOf P.candidate = 10_000 ∧ q.residualOf Q.candidate = 10_600 ∧
      q.leastResidual = 2_054 := by
  decide

/-- The same with one rule for both transactions. With ten grace actions, the second transaction
costs 10,000 too, and the least residual is 10,054. The first proposal spends an output of 21,000,
and the ephemeral output is worth 11,000. With the uneconomic output of 600, it is worth 11,600. -/
example :
    let q := AllFundsRequest.sendMaxZip320 (allFunds (fun _ => false) [p2pkh] graceTen) 10_000
      p2pkhOutputSize
    let outputs := [output p2pkh 21_000 0, output p2pkh 600 1]
    let P := allFundsProposal (fun _ => []) [output p2pkh 21_000 0] (.noChangeOutput none) []
      (zat 10_000)
    let Q := allFundsProposal (fun _ => []) outputs (.noChangeOutput none) [] (zat 10_000)
    let lists := (viewOf outputs).searchLists q.params
    q.maxSpendable lists = .ok (.result P) ∧ q.maxSpendableFinal lists none = .ok (.result Q) ∧
      q.residualOf P.candidate = 11_000 ∧ q.residualOf Q.candidate = 11_600 ∧
      q.leastResidual = 10_054 := by
  decide

/-! ## A request for everything -/

/-- A send-max of everything, beside two payments of 1,000 to P2PKH addresses. The eligible inputs
are the Ironwood notes of 30,000 and 5,000 and the P2PKH output of 10,000, and the first proposal
spends them. The Ironwood bundle has two logical actions with one spend and with two, and the two
transparent outputs have two, so the fee is 4,000. The wallet adds the uneconomic P2PKH output of
500 at the address of the output of 10,000, and the residual goes from 39,000 to 39,500. A third
Ironwood spend would cost a logical action, so the dust note of 700 stays unspent. It does not count
as an input that does not qualify. -/
example :
    let payouts := { transparentPayoutOf 1_000 with
      transparentPayments := [⟨1_000, p2pkhOutputSize⟩, ⟨1_000, p2pkhOutputSize⟩] }
    let q := sendMaxBeside payouts allPools [p2pkh]
    let eligible := notesOf [] [] [note 30_000 0, note 5_000 1]
    let outputs := [output p2pkh 10_000 0, output p2pkh 500 1]
    let lists := notesAndOutputs q.params (notesOf [] [] [note 30_000 0, note 5_000 1, note 700 2])
      outputs
    let P := allFundsProposal eligible [output p2pkh 10_000 0] (.noChangeOutput none) [] (zat 4_000)
    let Q := allFundsProposal eligible outputs (.noChangeOutput none) [] (zat 4_000)
    q.everything noReports lists = .ok (.result P) ∧
      q.everythingFinal noReports lists none = .ok (.result Q) ∧
      q.residualOf P.candidate = 39_000 ∧ q.residualOf Q.candidate = 39_500 := by
  decide

/-! ## A transparent payout alone -/

/-- A send-max of an Ironwood note of 30,000, beside a payment of 1,000 to a P2PKH address. The
P2PKH output of 500 is uneconomic. The first proposal spends the note, with the fee 3,000 and the
residual 26,000. It has no transparent input, so the wallet does not add the output of 500, and the
final proposal is the first one. -/
example :
    let q := sendMaxBeside (transparentPayoutOf 1_000) allPools [p2pkh]
    let notes := notesOf [] [] [note 30_000 0]
    let lists := notesAndOutputs q.params notes [output p2pkh 500 0]
    let P := allFundsProposal notes [] (.noChangeOutput none) [] (zat 3_000)
    q.maxSpendable lists = .ok (.result P) ∧ q.maxSpendableFinal lists none = .ok (.result P) ∧
      q.residualOf P.candidate = 26_000 := by
  decide

/-! ## What the two steps do not change -/

/-- Uneconomic inputs do not rescue a request. A shielding under `reject`, with the policy dust
threshold 1,000 and the fee 10,000, has an output of 10,900 and an uneconomic output of 600. The
output of 10,900 leaves the residual 900, and 100 are missing. The two outputs together would leave
1,500 at the same fee. The wallet adds free inputs to a proposal alone, so the outcome is the
failure. -/
example :
    let q := shieldAbove .reject graceTen 1_000
    let lists := (viewOf [output p2pkh 10_900 0, output p2pkh 600 1]).searchLists q.params
    let both := Candidate.ofNotes (fun _ => []) [output p2pkh 10_900 0, output p2pkh 600 1]
    q.maxSpendableFinal lists none = .ok (.failure (some (.valueMissing 100))) ∧
      q.everythingFinal noReports lists none = .ok (.failure (some (.valueMissing 100))) ∧
      q.residualOf both = 1_500 ∧ (q.deliver? both).isSome = true := by
  decide

/-- An eligible input stays unspent beside a free input of another class. A P2PKH output of 39,000
has an input of 151 bytes, an output of 38,000 in the other legacy class has one of 179 bytes, and
the byte budget is 320. The two inputs together have 330 bytes, and the first proposal spends the
output of 39,000 alone. An uneconomic P2PKH output of 500 at its address fits beside it, with 302
bytes in all, and the residual goes from 29,000 to 29,500. The final proposal is not claimed to have
the greatest residual of any set of proposals. -/
example :
    let q := AllFundsRequest.shielding
      (withSizes (allFunds allPools [p2pkh, otherLegacy] graceTen) 320 320_000) .ironwood 100
    let lists := (viewOf [output p2pkh 39_000 0, output otherLegacy 38_000 1,
      output p2pkh 500 2]).searchLists q.params
    q.maxSpendable lists = .ok (.result (allFundsProposal (fun _ => [])
        [output p2pkh 39_000 0] ironwoodOne [zat 29_000] (zat 10_000))) ∧
      q.maxSpendableFinal lists none = .ok (.result (allFundsProposal (fun _ => [])
        [output p2pkh 39_000 0, output p2pkh 500 2] ironwoodOne [zat 29_500]
        (zat 10_000))) := by
  decide

/-- The error of the fee rule in the selection, and a failed test of the range of the request. The
functions for a whole request return them as the functions for the first proposal do. No wallet has
the two notes of the last request. -/
example :
    fourPayments.maxSpendable feeErrorLists = .ok (.error .feeUnavailable) ∧
      fourPayments.maxSpendableFinal feeErrorLists none = .ok (.error .feeUnavailable) ∧
      sendMaxNotes.maxSpendableFinal
          (notesByValue (notesOf [] [] [note MAX_MONEY 0, note MAX_MONEY 1])) none =
        .error .inputsOutOfRange := by
  decide

/-- For every request, a failure, an error of the function and an error of the request are those of
the function for the first proposal, by the theorems on `ProposalOutcome.mapResultOk`. -/
example (q : AllFundsRequest) (reports : EverythingReports) (lists : SearchLists)
    (modes? : Option (List ChangeMode)) (reason : Option AllFundsReason) (err : SearchError)
    (err' : RequestError) :
    (q.everythingFinal reports lists modes? = .ok (.failure reason) ↔
        q.everything reports lists = .ok (.failure reason)) ∧
      (q.everythingFinal reports lists modes? = .ok (.error err) ↔
        q.everything reports lists = .ok (.error err)) ∧
      (q.everythingFinal reports lists modes? = .error err' ↔
        q.everything reports lists = .error err') :=
  ⟨ProposalOutcome.mapResultOk_eq_failure_iff reason,
    ProposalOutcome.mapResultOk_eq_searchError_iff err,
    ProposalOutcome.mapResultOk_eq_error_iff err'⟩

/-! ## The theorems on the two functions -/

/-- The final proposal of a request for the inputs that one transaction can spend. Its residual plus
the mode fee is the greatest residual plus the mode fee of the first proposal, plus the value of the
free inputs. Its transaction pays exactly the mode fee, and its change values sum to the value of
the change at its residual. The statement is by `AllFundsRequest.maxSpendableFinal_isFinal` and the
fields of the facts. -/
example {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}
    {modes? : Option (List ChangeMode)} {Q : Proposal} (ha : q.Assumptions lists v)
    (h : q.maxSpendableFinal lists modes? = .ok (.result Q)) :
    ∃ P r, ∃ u : AllFundsRequest, ∃ r', q.IsGreatest lists v P r ∧
      u.AdmissibleAt Q.candidate r' ∧
      r' + u.modeFee Q.candidate.counts =
        r + q.modeFee P.candidate.counts + Q.freeValue P.attempt P.notes ∧
      (Q.balance.changeValues.map Zatoshis.val).sum = u.residualOutput.changeValue r' ∧
      Q.balance.feePaid.val = u.modeFee Q.candidate.counts := by
  obtain ⟨P, r, u, U, r', _, hP, _, hU, hQ⟩ := AllFundsRequest.maxSpendableFinal_isFinal ha h
  refine ⟨P, r, u, _, hP, hQ.admissible, ?_, hQ.toProposalDelivers.balance⟩
  have hsum := hU.residual_add
  rw [hQ.modeFee_eq, hU.candidate_eq, hU.freeValue_eq]
  omega

/-- The final proposal of a request for the inputs that one transaction can spend has transparent
inputs at the addresses of the first proposal alone, and at each of them, by
`AllFundsRequest.IsUnswept.sameAddresses`. -/
example {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}
    {modes? : Option (List ChangeMode)} {Q : Proposal} (ha : q.Assumptions lists v)
    (h : q.maxSpendableFinal lists modes? = .ok (.result Q)) :
    ∃ P, q.maxSpendable lists = .ok (.result P) ∧
      SpendableOutput.SameAddresses Q.attempt.outputs P.attempt.outputs := by
  obtain ⟨P, _, _, _, _, hP, _, _, hU, hQ⟩ := AllFundsRequest.maxSpendableFinal_isFinal ha h
  exact ⟨P, hP, hU.sameAddresses hQ⟩

/-- With a request for everything, the final proposal spends every eligible note of a named value
pool, by `AllFundsRequest.everythingFinal_isFinal`. -/
example {q : AllFundsRequest} {reports : EverythingReports} {lists : SearchLists} {v : WalletView}
    {modes? : Option (List ChangeMode)} {Q : Proposal} (ha : q.Assumptions lists v)
    (h : q.everythingFinal reports lists modes? = .ok (.result Q)) (x : Pool) (n : Note)
    (hx : q.namedPool x = true) (hn : n ∈ (v x).eligibleFor q.locks q.params.floor) :
    n ∈ Q.notes x :=
  (AllFundsRequest.everythingFinal_isFinal ha h).2.2.1 x n hx hn

end InputSelection.Examples.AllFundsFinalCases
