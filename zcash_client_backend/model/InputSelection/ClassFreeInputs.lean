import InputSelection.ClassAnswerFacts
import InputSelection.FreeInputsInView
import InputSelection.FurtherSound

/-!
# The free inputs of a request by class

This module defines the step by which the wallet adds free inputs to the first proposal of a request
by class (`ClassRequest.withFreeInputs`). The procedure is the one of a payment
(`SearchContext.addInputsBy`), for the fixed context with the output of the request. The spend
policy of that context permits the classes with "all" alone, under either mode. So an exact class
gets no free input.

The wallet looks for free inputs in a value pool of a class with "all" with a cap of at least 1 that
is a source value pool of the first proposal, or that has its change output. It looks for free
inputs among the legacy outputs too, when the request takes all of them: the transaction has a
transparent output. The free inputs are dust notes and uneconomic outputs of the lists from storage,
for all lock classes of the policy together. The wallet takes only the uneconomic outputs at the
address of a transparent input of the first proposal (`SearchContext.freeOutputsIn`). The free
inputs are behind the eligible inputs, which the two selections read.

The test of a new candidate is `ClassRequest.testFreeInputs`. The value of a free input goes to the
output of the request. The notes of the exact classes, the change mode and the balance stay those of
the first proposal.

The module also defines the facts of the proposal with free inputs (`ClassRequest.IsFinal`), and
holds the theorem that it has them (`ClassRequest.withFreeInputs_isFinal`). No list of change modes
with splits and no sweep plan is an argument of a function of this module.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace ClassRequest

/-! ## The function -/

/-- The notes of the exact classes of a proposal. The argument `q` is the request, and `P` is the
proposal. The result has the notes of `P` in each value pool with a positive exact amount, and no
note in every other value pool. For a first proposal, they are the notes of the exact classes of its
selected inputs (`ClassRequest.IsAnswer.exactNotesOf_eq`). -/
def exactNotesOf (q : ClassRequest) (P : Proposal) : Pool → List Note := fun x =>
  if 0 < q.exactAmount x then P.notes x else []

/-- The test of a candidate with free inputs. The argument `q` is the request, `P` is the first
proposal, and the last two arguments are the notes and the transparent inputs of the candidate. The
result is the balance of `P` when four conditions hold, and `none` otherwise: the input totals sum
to at most `MAX_MONEY`; the mode fee is that of `P`, and so is available; the spend counts are
within the limits; and the output of the request has at least its least value. The wallet computes
the value of the output again for each candidate, with the excess and the change mode of `P`. -/
def testFreeInputs (q : ClassRequest) (P : Proposal) : CandidateTest := fun notes outputs =>
  let c := Candidate.ofNotes notes outputs
  let t := q.residualContext (q.exactNotesOf P) P.changeMode
  if sumClasses c.totals ≤ MAX_MONEY ∧ t.modeFee c.counts = t.modeFee P.candidate.counts ∧
      t.withinLimits c.counts = true ∧ (q.leastValue : Int) ≤ t.residualOf c then some P.balance
  else none

/-- The proposal with free inputs. The argument `q` is the request, `lists` is the lists from
storage, and `P` is the first proposal. The wallet makes the steps of the procedure
(`SearchContext.addInputsBy`), starting with `P`, and keeps a new candidate when it passes the test
`ClassRequest.testFreeInputs`. The classes and the mode fees do not depend on the value of the
output of the request, so the wallet computes them at the value 0. -/
def withFreeInputs (q : ClassRequest) (lists : SearchLists) (P : Proposal) : Proposal :=
  (q.contextWith 0).addInputsBy lists (q.testFreeInputs P) P.attempt P.notes P.changeMode P.balance

/-! ## The facts of the proposal with free inputs -/

/-- The facts of the proposal with free inputs. The argument `q` is the request, `lists` is the
lists, `v` is the view, `s` is the selected inputs of the first proposal, `P` is the first proposal,
and `Q` is the proposal with free inputs. The inputs of `Q` have the facts of
`SearchContext.FreeInputsInView`, for the parameters of the part with "all": the inputs of `P` come
first, and the free inputs are distinct uneconomic inputs of the view, in classes with "all"
(`ClassRequest.IsFinal.mem_allPart_of_mem_furtherNotes`,
`ClassRequest.IsFinal.mem_allPart_of_mem_furtherOutputs`). The structure claims no greatest value.
-/
structure IsFinal (q : ClassRequest) (lists : SearchLists) (v : WalletView) (s : SelectedInputs)
    (P Q : Proposal) : Prop
    extends (q.contextWith 0).FreeInputsInView lists v q.allPart.params q.locks P.attempt P.notes
      P.changeMode Q where
  /-- The change mode is that of the first proposal. -/
  changeMode_eq : Q.changeMode = P.changeMode
  /-- The balance is that of the first proposal: the same change and the same fee paid. -/
  balance_eq : Q.balance = P.balance
  /-- The mode fee is that of the first proposal. -/
  modeFee_eq : (q.residualContext s.exactNotes s.use.mode).modeFee Q.candidate.counts =
    (q.residualContext s.exactNotes s.use.mode).modeFee P.candidate.counts
  /-- The mode fee is available. -/
  modeFee_le :
    (q.residualContext s.exactNotes s.use.mode).modeFee Q.candidate.counts ≤ MAX_MONEY
  /-- The spend counts are within the limits. -/
  withinLimits : (q.residualContext s.exactNotes s.use.mode).withinLimits Q.candidate.counts = true
  /-- The input totals sum to at most `MAX_MONEY`. -/
  inRange : sumClasses Q.candidate.totals ≤ MAX_MONEY
  /-- The value of the output is that of the first proposal plus the value of the free inputs. -/
  value_eq : (q.residualContext s.exactNotes s.use.mode).residualOf Q.candidate =
    q.valueOf lists s + Q.freeValue P.attempt P.notes
  /-- The notes of each exact class are those of the first proposal. -/
  exactNotes_eq : ∀ x, 0 < q.exactAmount x → Q.notes x = P.notes x

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {stage : ClassStage}
  {s : SelectedInputs} {P Q : Proposal}

/-- Each free note is of a class with "all". -/
theorem IsFinal.mem_allPart_of_mem_furtherNotes (h : q.IsFinal lists v s P Q) {x : Pool}
    {note : Note} (hnote : note ∈ Q.furtherNotes P.notes x) : .notes x ∈ q.allPart.classes :=
  (AllFundsRequest.notes_mem_classes_iff _ x).mpr (h.mem_furtherNotes x note hnote).1

/-- Each free transparent input is of a class with "all". -/
theorem IsFinal.mem_allPart_of_mem_furtherOutputs (h : q.IsFinal lists v s P Q)
    {o : SpendableOutput} (ho : o ∈ Q.furtherOutputs P.attempt) :
    .transparent o.cls ∈ q.allPart.classes :=
  (AllFundsRequest.transparent_mem_classes_iff _ _).mpr (h.mem_furtherOutputs o ho).1

/-- The notes of the exact classes of a first proposal are those of its selected inputs. -/
theorem IsAnswer.exactNotesOf_eq (h : q.IsAnswer lists v stage s P) :
    q.exactNotesOf P = s.exactNotes := funext fun x => by
  unfold exactNotesOf
  rw [(of_proposal?_eq_some h.proposal_eq).1]
  rcases notesOf_cases h.toIsSelection h.notes_eq x with ⟨hx, heq⟩ | ⟨hx, _⟩
  · rw [ite_eq_left hx, heq]
  · rw [hx, eq_nil_of_exactAmount_eq_zero h.notes_eq hx]
    exact ite_eq_right (Nat.lt_irrefl 0)

/-- A value pool in which the wallet looks for free inputs is a class with "all".

Hypotheses: the assumptions hold, `P` is a first proposal, and the wallet looks for free inputs in
`x`, for the attempt and the change mode of `P`.

Conclusion: the request takes all notes of `x`, and `x` is usable. -/
theorem mem_allPart_of_searchesFreeNotes (ha : q.Assumptions lists v)
    (h : q.IsAnswer lists v stage s P) {x : Pool}
    (hx : (q.contextWith 0).searchesFreeNotes P.attempt P.changeMode x = true) :
    .notes x ∈ q.allPart.classes := by
  obtain ⟨_, _, _, hmode, hsources, _, hkind⟩ := of_proposal?_eq_some h.proposal_eq
  have husable : ∀ y, P.attempt.sources y = true → (q.contextWith 0).usable y = true :=
    fun y hy => by
      rw [hsources, Candidate.sources_eq_true_iff] at hy
      exact h.sourcesUsable 0 y hy
  have hrules : ((q.contextWith 0).attemptContext P.attempt).Guarantees := by
    show ((q.contextWith 0).ruleContext P.attempt.kind).Guarantees
    rw [hkind]
    exact guarantees_rules ha 0
  have hv3 : RuleV3 ((q.contextWith 0).attemptContext P.attempt) .empty P.changeMode := by
    show RuleV3 ((q.contextWith 0).ruleContext P.attempt.kind) _ _
    rw [hkind, hmode]
    exact ruleV3 (ExcessUse.mode_mem h.use_eq) _ 0
  obtain ⟨hu, hp, _⟩ := ((q.contextWith 0).queried_eq_true_iff x).mp
    (SearchContext.queried_of_searchesFreeNotes hrules husable hv3 hx)
  exact (AllFundsRequest.notes_mem_classes_iff _ x).mpr (Bool.and_eq_true_iff.mpr ⟨hu, hp⟩)

/-- The proposal with free inputs has its facts.

Hypotheses: the assumptions hold (`ClassRequest.Assumptions`), and `P` has the facts of a first
proposal (`ClassRequest.IsAnswer`).

Conclusion: the facts of `ClassRequest.IsFinal` hold for `q.withFreeInputs lists P`. -/
theorem withFreeInputs_isFinal (ha : q.Assumptions lists v) (h : q.IsAnswer lists v stage s P) :
    q.IsFinal lists v s P (q.withFreeInputs lists P) := by
  have hk : (q.contextWith 0).FreeInputsFold lists (q.testFreeInputs P) P.attempt P.notes
      P.changeMode P.balance ((q.contextWith 0).freeOutputClasses P.attempt P.changeMode)
      (q.withFreeInputs lists P) :=
    (q.contextWith 0).addInputsBy_fold lists _ P.attempt P.notes P.changeMode P.balance
  generalize q.withFreeInputs lists P = Q at hk
  obtain ⟨_, _, hcandidate, hmode, hsources, hlocks, hkind⟩ := of_proposal?_eq_some h.proposal_eq
  have hfee : (q.residualContext s.exactNotes s.use.mode).modeFee Q.candidate.counts =
      (q.residualContext s.exactNotes s.use.mode).modeFee P.candidate.counts := by
    have heq := hk.modeFee_eq
    unfold SearchContext.attemptContext at heq
    rw [hkind, hmode] at heq
    exact heq
  have hvalue : (q.residualContext s.exactNotes s.use.mode).residualOf Q.candidate =
      q.valueOf lists s + Q.freeValue P.attempt P.notes := by
    have htotal := hk.extendsNotes.sumClasses_totals hk.extendsOutputs.outputs_prefix
    change _ = sumClasses P.candidate.totals + _ at htotal
    rw [valueOf, ← hcandidate]
    unfold ResidualContext.residualOf
    rw [hfee, htotal]
    omega
  have htested : Q.balance = P.balance ∧
      (q.residualContext s.exactNotes s.use.mode).withinLimits Q.candidate.counts = true ∧
      sumClasses Q.candidate.totals ≤ MAX_MONEY := by
    rcases hk.unswept_or_tested with heq | ⟨_, _, htest⟩
    · rw [heq]
      refine ⟨rfl, ?_⟩
      show _ ∧ sumClasses P.candidate.totals ≤ MAX_MONEY
      obtain ⟨_, hwithin, hrange⟩ := h.withinLimits_and_inRange
      rw [hmode] at hwithin
      exact ⟨hwithin, hrange⟩
    · unfold testFreeInputs at htest
      dsimp only at htest
      rw [h.exactNotesOf_eq, hmode] at htest
      obtain ⟨⟨hrange, _, hwithin, _⟩, hbalance⟩ := Option.ite_none_right_eq_some.mp htest
      exact ⟨(Option.some.inj hbalance).symm, hwithin, hrange⟩
  exact
    { toFreeInputsInView := hk.freeInputsInView ha.allPart.agrees rfl rfl
        (fun x hx => (AllFundsRequest.notes_mem_classes_iff _ x).mp
          (mem_allPart_of_searchesFreeNotes ha h hx))
        (fun _ ht => (Bool.and_eq_true_iff.mp
          ((SearchContext.mem_freeOutputClasses_iff ..).mp ht)).2)
        hkind hlocks hsources h.selection.distinctPositions
        (fun x note hnote => by
          obtain ⟨c, _, hc⟩ :=
            ((v x).mem_eligibleFor_iff ..).mp (h.selection.mem_notes x note hnote).2
          exact ⟨c, hc⟩)
        h.selection.outpoints_nodup fun o ho => (h.selection.mem_outputs o ho).2
      changeMode_eq := hk.changeMode_eq
      balance_eq := htested.1
      modeFee_eq := hfee
      modeFee_le := by
        rw [hfee, hcandidate]
        exact h.modeFee_le
      withinLimits := htested.2.1
      inRange := htested.2.2
      value_eq := hvalue
      exactNotes_eq := fun x hx => by
        obtain ⟨j, heq⟩ := hk.extendsNotes x
        rw [heq, SearchContext.freeNoteLists_of_not_searches (Bool.eq_false_iff.mpr fun hsearch =>
          Nat.ne_of_gt hx (ClassTake.exactAmount_of_isAll ((notes_mem_over_iff x).mp
            (mem_allPart_of_searchesFreeNotes ha h hsearch)).2)), List.take_nil, List.append_nil] }

end ClassRequest

end InputSelection
