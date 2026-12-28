import InputSelection.ClassFinal
import InputSelection.Examples.AllFundsFailureFixtures
import InputSelection.Examples.ClassRequestFixtures

/-!
# Examples for the final proposal of a request by class

An uneconomic legacy output as a free input at the same fee, and one at another address, which is
none; dust in the value pool of the change beside a change output, which stays the same; an exact
class, which gets no free note; free inputs that the mode fee, the test of the range or a limit
refuses; a failure, which stays the same; a final proposal without an auxiliary fee, although the
first proposal has one; and the theorems on the final proposal, instantiated. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module. -/

namespace InputSelection.Examples.ClassFinalCases

open InputSelection
open InputSelection.Examples.Fixtures (notesOf note zat defaultLimits)
open InputSelection.Examples.TransparentFixtures (p2pkh fromNU8Rule output)
open InputSelection.Examples.AllFundsFixtures (allFundsProposal graceTen)
open InputSelection.Examples.AllFundsFailureFixtures (noReports)
open InputSelection.Examples.SettingsFixtures (settingsWith)
open InputSelection.Examples.ClassRequestFixtures

/-! ## Free inputs -/

/-- An uneconomic legacy output beside an eligible one. An Orchard note gives the exact amount
30,000, and the request takes all legacy outputs. The first proposal spends the note and the P2PKH
output of 20,000, and the output of the request has 46,000. When the output of 500 is at the address
of that input, the final proposal has it at the same fee of 4,000, and the output of the request has
46,500. When it is at another address, the final proposal is the first one. So it is for outputs of
500 and 400 without an eligible legacy output: the first proposal then has no transparent input. -/
example :
    let q := classRequest fromNU8Rule rejectFive .nothing (.exact 30_000) .nothing
      (.all .maxSpendable)
    let notes := notesOf [] [note 30_000 0] []
    let mode := ChangeMode.noChangeOutput (some (.shielded .ironwood))
    let proposal := fun outputs => allFundsProposal notes outputs mode [] (zat 4_000)
    let valueOf := fun outputs =>
      (q.residualContext notes mode).residualOf (Candidate.ofNotes notes outputs)
    let lists := classLists q notes notes [output p2pkh 20_000 0, output p2pkh 500 1]
    let otherAddress := classLists q notes notes
      [output p2pkh 20_000 0, output p2pkh 500 1 (number := 1)]
    let uneconomicAlone := classLists q notes notes [output p2pkh 500 0, output p2pkh 400 1]
    q.outcome noReports lists = .ok (.result (proposal [output p2pkh 20_000 0])) ∧
      q.outcomeFinal noReports lists =
        .ok (.result (proposal [output p2pkh 20_000 0, output p2pkh 500 1])) ∧
      q.outcomeFinal noReports otherAddress = .ok (.result (proposal [output p2pkh 20_000 0])) ∧
      q.outcomeFinal noReports uneconomicAlone = .ok (.result (proposal [])) ∧
      valueOf [output p2pkh 20_000 0] = 46_000 ∧
      valueOf [output p2pkh 20_000 0, output p2pkh 500 1] = 46_500 := by
  decide

/-- Dust in the value pool of the change. An Orchard note of 36,000 gives the exact amount 30,000,
and the excess 6,000 goes to a change output in Ironwood. The request takes all of Ironwood, which
has dust notes of 500, 400 and 300 alone, so the first proposal has no Ironwood note. The wallet
adds the first two notes: the change output stays 6,000, and the fee stays 6,000. A third spend
would raise the fee.

Orchard also has a dust note of 700. The class is an exact class, and the wallet does not add the
note, although Orchard is a source value pool. -/
example :
    let q := classRequest fromNU8Rule rejectFive .nothing (.exact 30_000) (.all .maxSpendable)
    let lists := classLists q (notesOf [] [note 36_000 0] [])
      (notesOf [] [note 36_000 0, note 700 1] [note 500 0, note 400 1, note 300 2])
    let proposal := fun ironwood => allFundsProposal (notesOf [] [note 36_000 0] ironwood) []
      (.shielded .ironwood .one) [zat 6_000] (zat 6_000)
    q.outcome noReports lists = .ok (.result (proposal [])) ∧
      q.outcomeFinal noReports lists = .ok (.result (proposal [note 500 0, note 400 1])) := by
  decide

/-! ## Free inputs that a test refuses -/

/-- The test of the range. An Orchard note of `MAX_MONEY - 2_400` gives the exact amount, and the
first proposal also spends a legacy output of 2,000. A legacy output of 500 at its address would
take the input totals above `MAX_MONEY`, and the wallet does not add it. It adds an output of 400.
The note is an artificial value at the boundary of the range. -/
example :
    let q := classRequest fromNU8Rule rejectFive .nothing (.exact (MAX_MONEY - 2_400)) .nothing
      (.all .maxSpendable)
    let notes := notesOf [] [note (MAX_MONEY - 2_400) 0] []
    let mode := ChangeMode.noChangeOutput (some (.shielded .ironwood))
    q.outcomeFinal noReports
          (classLists q notes notes [output p2pkh 2_000 0, output p2pkh 500 1]) =
        .ok (.result (allFundsProposal notes [output p2pkh 2_000 0] mode [] (zat 4_000))) ∧
      q.outcomeFinal noReports
          (classLists q notes notes [output p2pkh 2_000 0, output p2pkh 400 1]) =
        .ok (.result (allFundsProposal notes [output p2pkh 2_000 0, output p2pkh 400 1] mode []
          (zat 4_000))) := by
  decide

/-- The test of the limits. Under a fee rule with ten grace actions, three dust notes in Ironwood do
not raise the fee of 10,000. With the default limits, the wallet adds all three. With at most four
actions over all bundles, the two Orchard actions leave two for Ironwood, and the wallet adds two
notes. No standard rule has ten grace actions. -/
example :
    let q := fun limit => withLimits
      (classRequest graceTen rejectFive .nothing (.exact 30_000) (.all .maxSpendable))
      { defaultLimits with globalLimit := limit }
    let outcome := fun limit => (q limit).outcomeFinal noReports (classLists (q limit)
      (notesOf [] [note 36_000 0] [])
      (notesOf [] [note 36_000 0] [note 500 0, note 400 1, note 300 2]))
    let proposal := fun ironwood => allFundsProposal (notesOf [] [note 36_000 0] ironwood) []
      (.shielded .ironwood .one) [zat 6_000] (zat 10_000)
    outcome 330 = .ok (.result (proposal [note 500 0, note 400 1, note 300 2])) ∧
      outcome 4 = .ok (.result (proposal [note 500 0, note 400 1])) := by
  decide

/-- Uneconomic inputs do not rescue a failure. The exact amount 4,056 with the fee 4,000 leaves 56
to the output, and 1 is missing. The amounts balance, and there is no proposal, because the output
would receive less than its least value of 57. A legacy output of 500 would supply the missing 1,
and the failure stays the same. -/
example :
    let q := classRequest fromNU8Rule rejectFive .nothing (.exact 4_056) .nothing
      (.all .maxSpendable)
    let notes := notesOf [] [note 4_056 0] []
    q.outcomeFinal noReports (classLists q notes notes [output p2pkh 500 0]) =
      .ok (.failure (some (.allFunds (.valueMissing 1)))) := by
  decide

/-! ## The auxiliary fee of the final proposal -/

/-- A free input can leave the mode fee as it is and make the auxiliary fee unavailable. The
marginal fee is 240,000,000,000,000, with seven grace actions. An Orchard note of
1,300,000,000,000,000 is worth 1 more than the exact amount, and the excess goes to the fee. The
request takes all of Sapling, which has a note of 400,000,000,000,000 and two dust notes of 1.

The first proposal has six logical actions and the final proposal seven, so both have the mode fee
1,680,000,000,000,000, and pay 1 more. With a change output, the transaction would have eight
logical actions for the inputs of the first proposal, and nine for those of the final proposal. The
auxiliary fee is 1,920,000,000,000,000 for the first. For the second, the fee of
2,160,000,000,000,000 exceeds `MAX_MONEY`, and there is no auxiliary fee. The ordinary call of the
balance function returns the balance of the first proposal, and refuses the surplus of 1 for the
final one. No standard rule has these parameters. -/
example :
    let q := classRequest (.zip317 240_000_000_000_000 7 .standardFromNU8)
      (settingsWith .addDustToFee 5_000 20_000) (.all .maxSpendable)
      (.exact 1_299_999_999_999_999) .nothing
    let mode := ChangeMode.noChangeOutput (some (.shielded .ironwood))
    let orchard := [note 1_300_000_000_000_000 0]
    let first := notesOf [note 400_000_000_000_000 0] orchard []
    let final := notesOf [note 400_000_000_000_000 0, note 1 1, note 1 2] orchard []
    let lists := classLists q first final
    let paid := zat 1_680_000_000_000_001
    let c := fun notes => Candidate.ofNotes notes []
    let call := fun notes value =>
      (c notes).balanceCall q.context.layout q.context.feeRule (q.rules value) mode
    q.outcome noReports lists = .ok (.result (allFundsProposal first [] mode [] paid)) ∧
      q.outcomeFinal noReports lists = .ok (.result (allFundsProposal final [] mode [] paid)) ∧
      (q.rules 0).modeFee mode (c first).counts = 1_680_000_000_000_000 ∧
      (q.rules 0).modeFee mode (c final).counts = 1_680_000_000_000_000 ∧
      (q.rules 0).auxiliaryFee? mode (c first).counts = some (zat 1_920_000_000_000_000) ∧
      (q.rules 0).modeFee (.shielded .ironwood .one) (c final).counts = 2_160_000_000_000_000 ∧
      (q.rules 0).auxiliaryFee? mode (c final).counts = none ∧
      call first 19_999_999_999_999 = .ok { changeValues := [], feePaid := paid } ∧
      call final 20_000_000_000_001 = .fails (.changeBelowThreshold (zat 1)) := by
  decide

/-! ## The theorems -/

/-- For every final proposal: the first proposal is that of the selected inputs `s`, which the
stages give. It has the same balance and the same notes of the exact classes, and all its inputs,
notes and transparent outputs, come first. With the inputs of the final proposal, the output has at
least its least value. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (reports : EverythingReports) (Q : Proposal)
    (h : q.outcomeFinal reports lists = .ok (.result Q)) :
    ∃ (P : Proposal) (stage : ClassStage) (s : SelectedInputs),
      q.outcome reports lists = .ok (.result P) ∧ q.step reports lists = .selected s ∧
        q.IsAnswer lists v stage s P ∧ q.IsFinal lists v s P Q ∧ Q.balance = P.balance ∧
        (∀ x, 0 < q.exactAmount x → Q.notes x = P.notes x) ∧ (∀ x, P.notes x <+: Q.notes x) ∧
        P.attempt.outputs <+: Q.attempt.outputs ∧
        (q.leastValue : Int) ≤
          (q.residualContext s.exactNotes s.use.mode).residualOf Q.candidate := by
  obtain ⟨P, stage, s, hP, hstep, hanswer, hfinal⟩ := ClassRequest.exists_isFinal ha h
  exact ⟨P, stage, s, hP, hstep, hanswer, hfinal, hfinal.balance_eq, hfinal.exactNotes_eq,
    hfinal.extends_first.1, hfinal.extends_first.2, (hfinal.balance hanswer).1⟩

/-- The free inputs are of classes with "all", and never of an exact class. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (s : SelectedInputs)
    (P Q : Proposal) (h : q.IsFinal lists v s P Q) :
    (∀ x, ∀ n ∈ Q.furtherNotes P.notes x, .notes x ∈ q.allPart.classes) ∧
      ∀ o ∈ Q.furtherOutputs P.attempt, .transparent o.cls ∈ q.allPart.classes :=
  ⟨fun _ _ hnote => h.mem_allPart_of_mem_furtherNotes hnote,
    fun _ ho => h.mem_allPart_of_mem_furtherOutputs ho⟩

/-- The final proposal spends from the addresses of the first proposal, and each free transparent
input has the address and the class of a transparent input of the first proposal, by
`ClassRequest.IsFinal.sameAddresses` and `ClassRequest.IsFinal.exists_cls_eq_of_mem_furtherOutputs`.
-/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (reports : EverythingReports) (Q : Proposal)
    (h : q.outcomeFinal reports lists = .ok (.result Q)) :
    ∃ P, q.outcome reports lists = .ok (.result P) ∧
      SpendableOutput.SameAddresses Q.attempt.outputs P.attempt.outputs ∧
        ∀ o ∈ Q.furtherOutputs P.attempt,
          ∃ p ∈ P.attempt.outputs, o.address = p.address ∧ o.cls = p.cls := by
  obtain ⟨P, _, _, hP, _, hanswer, hfinal⟩ := ClassRequest.exists_isFinal ha h
  exact ⟨P, hP, hfinal.sameAddresses,
    fun _ ho => hfinal.exists_cls_eq_of_mem_furtherOutputs hanswer ho⟩

/-- The rules hold for the final proposal. With nothing added to the fee, the ordinary call of the
balance function returns its balance, also without an auxiliary fee. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (stage : ClassStage) (s : SelectedInputs) (P Q : Proposal) (hP : q.IsAnswer lists v stage s P)
    (h : q.IsFinal lists v s P Q) (r : Nat)
    (hr : (q.residualContext s.exactNotes s.use.mode).residualOf Q.candidate = r)
    (hzero : s.use.addedToFee = 0) :
    RuleV0 (q.rules r) Q.candidate Q.changeMode ∧ RuleV3 (q.rules r) Q.candidate Q.changeMode ∧
      Q.candidate.balanceCall q.context.layout q.context.feeRule (q.rules r) Q.changeMode =
        .ok Q.balance := by
  obtain ⟨hv0, _, _, hv3⟩ := h.rules ha hP hr
  exact ⟨hv0, hv3, h.balanceCall_eq ha hP hr fun hpos => absurd hzero (Nat.ne_of_gt hpos)⟩

/-- An error of the fee rule, and an error of the request, are errors of one of the two functions
exactly when they are errors of the other. -/
example (q : ClassRequest) (lists : SearchLists) (reports : EverythingReports)
    (err : ClassRequestError) :
    (q.outcomeFinal reports lists = .ok (.error .feeUnavailable) ↔
        q.outcome reports lists = .ok (.error .feeUnavailable)) ∧
      (q.outcomeFinal reports lists = .error err ↔ q.outcome reports lists = .error err) :=
  ⟨ClassRequest.outcomeFinal_eq_error_iff .feeUnavailable,
    ClassRequest.outcomeFinal_eq_requestError_iff err⟩

/-- The error of the fee rule in the second stage is the outcome for the whole request. -/
example :
    highMarginalFee.outcomeFinal noReports highMarginalFeeLists = .ok (.error .feeUnavailable) := by
  decide

/-- A failure of the function for the whole request is that of the function for the first
proposal. -/
example (q : ClassRequest) (lists : SearchLists) (reports : EverythingReports)
    (reason : Option ClassReason) (h : q.outcomeFinal reports lists = .ok (.failure reason)) :
    q.outcome reports lists = .ok (.failure reason) :=
  (ClassRequest.outcomeFinal_eq_failure_iff reason).mp h

end InputSelection.Examples.ClassFinalCases
