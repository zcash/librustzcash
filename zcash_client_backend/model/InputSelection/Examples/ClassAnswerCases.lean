import InputSelection.ClassAnswerFacts
import InputSelection.Examples.AllFundsFailureFixtures
import InputSelection.Examples.ClassRequestFixtures

/-!
# Examples for the first proposal of a request by class

A proposal of each stage with its selected inputs, its value and its fee; a proposal that adds the
excess to the fee, for which the ordinary call of the balance function has no auxiliary fee and
refuses the balance; and the theorems on the first proposal, instantiated, one of them for the lists
of a view. The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.ClassAnswerCases

open InputSelection
open InputSelection.Examples.Fixtures (notesOf note zat countsOf)
open InputSelection.Examples.TransparentFixtures (p2pkh fromNU8Rule output)
open InputSelection.Examples.OutputPaymentFixtures (viewWith)
open InputSelection.Examples.AllFundsFixtures (allFundsProposal)
open InputSelection.Examples.AllFundsFailureFixtures (noReports)
open InputSelection.Examples.SettingsFixtures (settingsWith)
open InputSelection.Examples.ClassRequestFixtures

/-! ## A proposal of each stage -/

/-- A proposal of the first stage. The request takes 30,000 of Orchard, everything of Sapling, and
what one transaction can spend of Ironwood and of the legacy outputs. Every input fits. The Orchard
note of 36,000 gives the excess 6,000, which goes to a change output. The four inputs are worth
63,000. The fee is 8,000, and the output has the value 49,000. -/
example :
    let q := classRequest fromNU8Rule rejectFive (.all .everything) (.exact 30_000)
      (.all .maxSpendable) (.all .maxSpendable)
    let notes := notesOf [note 9_000 0] [note 36_000 0] [note 8_000 0]
    let outputs := [output p2pkh 10_000 0]
    let lists := classLists q notes notes outputs
    let s : SelectedInputs :=
      { exactNotes := notesOf [] [note 36_000 0] []
        use := { mode := .shielded .ironwood .one, changeValues := [6_000], addedToFee := 0 }
        counts := q.allPart.eligibleCounts lists }
    q.GivenBy lists s .first ∧
      q.outcome noReports lists = .ok (.result (allFundsProposal notes outputs
        (.shielded .ironwood .one) [zat 6_000] (zat 8_000))) ∧
      q.valueOf lists s = 49_000 ∧
      (Candidate.ofNotes notes outputs).counts = q.namedPart.eligibleCounts lists := by
  decide

/-- A proposal of the second stage. The first stage has no selected inputs, because five old notes
pay too high a fee. The one younger note gives the exact amount, and the Ironwood note pays exactly
for its bundle. The fee is 30,000, and the output has the value 10,000. -/
example :
    let t := ClassTake.all .maxSpendable
    let q := worked t
    let lists := workedLists t [note 10_000 0]
    let s : SelectedInputs :=
      { exactNotes := notesOf [] [note 30_000 5] []
        use := { mode := .noChangeOutput (some (.shielded .ironwood)), changeValues := []
                 addedToFee := 0 }
        counts := countsOf 0 0 1 }
    q.GivenBy lists s .second ∧
      q.outcome noReports lists = .ok (.result (allFundsProposal
        (notesOf [] [note 30_000 5] [note 10_000 0]) []
        (.noChangeOutput (some (.shielded .ironwood))) [] (zat 30_000))) ∧
      q.valueOf lists s = 10_000 := by
  decide

/-! ## An auxiliary fee that is not available -/

/-- A proposal for which the ordinary call of the balance function refuses the balance. The marginal
fee is 360,000,000,000,000, with two grace actions. An Orchard note of 1,450,000,000,000,000 is
worth 1 more than the exact amount. Under `addDustToFee`, the excess 1 goes to the fee, and the
transaction pays 1,440,000,000,000,001. The output has the value 9,999,999,999,999.

The mode fee with a change output exceeds `MAX_MONEY`, so there is no auxiliary fee. The ordinary
call with the output at that value then refuses the surplus of 1. No standard rule has this marginal
fee. -/
example :
    let q := classRequest (.zip317 360_000_000_000_000 2 .standardFromNU8)
      (settingsWith .addDustToFee 5_000 20_000) .nothing (.exact 1_449_999_999_999_999) .nothing
    let notes := notesOf [] [note 1_450_000_000_000_000 0] []
    let mode := ChangeMode.noChangeOutput (some (.shielded .ironwood))
    q.outcome noReports (classLists q notes notes) =
        .ok (.result (allFundsProposal notes [] mode [] (zat 1_440_000_000_000_001))) ∧
      (q.residualContext notes mode).residualOf (Candidate.ofNotes notes []) = 9_999_999_999_999 ∧
      (q.rules 9_999_999_999_999).auxiliaryFee? mode (countsOf 0 1 0) = none ∧
      (Candidate.ofNotes notes []).balanceCall q.context.layout q.context.feeRule
        (q.rules 9_999_999_999_999) mode = .fails (.changeBelowThreshold (zat 1)) := by
  decide

/-! ## The theorems -/

/-- The facts of a proposal for the lists of a view with one Orchard note of 36,000. The proposal
has a change output of 6,000 and the fee 6,000. By `ClassRequest.exists_isAnswer` and
`ClassRequest.IsAnswer.balance`, some stage and some selected inputs give it. The value 24,000 of
the output follows from conservation for every such witness, and the example does not say which
stage it is. -/
example :
    let q := classRequest fromNU8Rule rejectFive .nothing (.exact 30_000) .nothing
    let v := viewWith .orchard [note 36_000 0] []
    let lists := v.searchLists q.params
    let P := allFundsProposal (notesOf [] [note 36_000 0] []) [] (.shielded .ironwood .one)
      [zat 6_000] (zat 6_000)
    q.Assumptions lists v →
      ∃ stage s, q.IsAnswer lists v stage s P ∧ q.valueOf lists s = 24_000 := by
  intro q v lists P ha
  obtain ⟨stage, s, _, h⟩ := ClassRequest.exists_isAnswer (reports := noReports) (P := P) ha
    (by decide +kernel)
  refine ⟨stage, s, h, ?_⟩
  have hbalance := h.balance.1
  rw [show sumClasses P.candidate.totals = 36_000 by decide,
    show (P.balance.changeValues.map Zatoshis.val).sum = 6_000 by decide,
    show P.balance.feePaid.val = 6_000 by decide] at hbalance
  omega

/-- Every eligible input of the view in a class with `everything` is an input of the proposal, a
note or a transparent output, whatever the stage. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (reports : EverythingReports) (P : Proposal) (h : q.outcome reports lists = .ok (.result P)) :
    (∀ x, .notes x ∈ q.everythingPart.classes →
        ∀ n ∈ (v x).eligibleFor q.locks q.params.floor, n ∈ P.notes x) ∧
      ∀ o ∈ q.locks.classes.flatMap v.outputs, .transparent o.cls ∈ q.everythingPart.classes →
        q.params.outputFloor o.cls < o.value → o ∈ P.attempt.outputs := by
  obtain ⟨_, _, _, h⟩ := ClassRequest.exists_isAnswer ha h
  exact ⟨fun x hx _ hnote =>
      h.mem_notes ha ((ClassRequest.mem_allPart_iff _).mpr (Or.inr hx)) (Or.inr hx) hnote,
    fun o hview hclass hvalue => h.mem_outputs ha
      ((ClassRequest.mem_allPart_iff _).mpr (Or.inr hclass)) (Or.inr hclass) hview hvalue⟩

/-- The notes of an exact class are the fewest first notes of the list of the stage, and are worth
at least the amount. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (stage : ClassStage)
    (s : SelectedInputs) (P : Proposal) (h : q.IsAnswer lists v stage s P) (x : Pool)
    (hx : 0 < q.exactAmount x) :
    fewestNotesWorth? (q.exactAmount x) (q.exactLists lists stage x) = some (P.notes x) ∧
      q.exactAmount x ≤ Note.valueSum (P.notes x) := by
  obtain ⟨e, _, hnotes⟩ := h.exactNotes
  obtain ⟨hfewest, hworth⟩ := hnotes x hx
  exact ⟨hfewest, hworth ▸ Nat.le_add_right _ _⟩

/-- Of the selections of eligible inputs of the classes with `maxSpendable` that, with the fixed
inputs, have at least one input and are within the limits, none leaves the output with more value
than a proposal of the second stage. The fixed inputs and the change mode are those of the proposal.
The theorem is `ClassRequest.IsAnswer.le_valueOf_of_second`. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (s : SelectedInputs) (P : Proposal) (h : q.IsAnswer lists v .second s P)
    (inputs : Pool → List Note) (outputs : List SpendableOutput)
    (hs : q.maxSpendablePart.EligibleSelection v inputs outputs) :
    let t := q.secondSelection lists s.exactNotes s.use.mode
    let c := (Candidate.ofNotes inputs outputs).add t.fixed
    (∃ k, 0 < c.counts k) → t.withinLimits c.counts = true →
      ¬ q.valueOf lists s < t.residualOf c :=
  fun hsome hwithin => Int.not_lt.mpr (h.le_valueOf_of_second ha hs hsome hwithin)

/-- With nothing added to the fee, the ordinary call of the balance function returns the balance of
the proposal, also without an auxiliary fee, by `ClassRequest.IsAnswer.balanceCall_eq`. The rules
hold, and a change output is in an open value pool. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (stage : ClassStage) (s : SelectedInputs) (P : Proposal) (h : q.IsAnswer lists v stage s P)
    (r : Nat) (hr : q.valueOf lists s = r) (hzero : s.use.addedToFee = 0) :
    P.candidate.balanceCall q.context.layout q.context.feeRule (q.rules r) P.changeMode =
        .ok P.balance ∧
      RuleV0 (q.rules r) P.candidate P.changeMode ∧ RuleV3 (q.rules r) P.candidate P.changeMode ∧
      ∀ x, changePool P.changeMode.destination = some x → q.context.closures x = .notClosed := by
  obtain ⟨hv0, _, _, hv3⟩ := h.rules ha hr
  exact ⟨h.balanceCall_eq ha hr fun hpos => absurd hzero (Nat.ne_of_gt hpos), hv0, hv3,
    fun _ hx => (h.changePool_open hx).2.1⟩

/-- The choice of a proposal of the second stage is a taken choice. Every choice that the wallet
takes before it leaves the output with less value, so of a tie the wallet keeps the first. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (s : SelectedInputs) (P : Proposal) (h : q.IsAnswer lists v .second s P) :
    let t := q.secondSelection lists s.exactNotes s.use.mode
    ∃ pre counts post, t.takenChoices = pre ++ counts :: post ∧
      (s.counts = fun k => counts k + q.everythingPart.eligibleCounts lists k) ∧
      ∀ other ∈ pre, t.residualOf (t.candidateOf other) < q.valueOf lists s := by
  intro t
  obtain ⟨pre, counts, post, hsplit, hcounts, hless, _⟩ := h.firstGreatestChoice_of_second ha
  exact ⟨pre, counts, post, hsplit, hcounts, hless⟩

end InputSelection.Examples.ClassAnswerCases
