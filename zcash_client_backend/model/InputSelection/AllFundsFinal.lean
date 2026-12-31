import InputSelection.AllFundsEverythingFacts
import InputSelection.AllFundsFreeInputs
import InputSelection.AllFundsMaxSpendable
import InputSelection.AllFundsSplit

/-!
# The final proposal of an all-funds request

After the function for an all-funds request returns the first proposal, the wallet makes two steps:
the choice of a split (`AllFundsRequest.unswept`), and the step that adds free inputs
(`AllFundsRequest.withFreeInputs`). This module defines the proposal after both steps
(`AllFundsRequest.finalProposal`), and the two functions for a whole request:
`AllFundsRequest.maxSpendableFinal` for the inputs that one transaction can spend, and
`AllFundsRequest.everythingFinal` for a request for everything. Each of them is the function for the
first proposal, with the final proposal in its place. A failure and an error are those of the
function for the first proposal (`ProposalOutcome.mapResultOk` and the theorems on it): the two
steps have no error, and the wallet does not make them without a first proposal. The wallet makes
the choice of a split once, and no sweep.

The module holds these theorems:

* the facts of the final proposal of a first proposal that answers the request
  (`AllFundsRequest.finalProposal_isFinal`), and its inputs: those of the first proposal come first
  (`AllFundsRequest.IsUnswept.extends_first`), and the transparent ones have the same addresses
  (`AllFundsRequest.IsUnswept.sameAddresses`). The value of the free inputs is that of the inputs
  after those of the first proposal (`AllFundsRequest.IsUnswept.freeValue_eq`);
* under the assumptions of `AllFundsRequest.Assumptions`, the first proposal of
  `AllFundsRequest.maxSpendableFinal` has the greatest residual, and the final proposal has its
  facts (`AllFundsRequest.maxSpendableFinal_isFinal`). The final proposal is not claimed to have a
  greatest residual;
* under the same assumptions, the final proposal of `AllFundsRequest.everythingFinal` has its facts,
  and spends every eligible input of the view (`AllFundsRequest.everythingFinal_isFinal`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-! ## The functions -/

/-- The final proposal of an all-funds request. The argument `q` is the request, `lists` is the
lists from storage, `modes?` is the list of change modes with splits, or `none` when storage gives
no answer to the wallet, and `P` is the first proposal. The wallet makes the choice of a split
(`AllFundsRequest.unswept`) once. It then adds free inputs to the unswept proposal, for the request
of that proposal (`AllFundsRequest.withFreeInputs`). -/
def finalProposal (q : AllFundsRequest) (lists : SearchLists) (modes? : Option (List ChangeMode))
    (P : Proposal) : Proposal :=
  match q.unswept modes? P with
  | (u, U) => u.withFreeInputs lists U

/-- The function for a whole all-funds request that asks for the inputs that one transaction can
spend. The argument `q` is the request, `lists` is the lists from storage, and `modes?` is the list
of change modes with splits. The result is the outcome of `AllFundsRequest.maxSpendable`, with the
final proposal in the place of the first proposal. A failure and an error stay the same. -/
def maxSpendableFinal (q : AllFundsRequest) (lists : SearchLists)
    (modes? : Option (List ChangeMode)) : Except RequestError (ProposalOutcome AllFundsReason) :=
  ProposalOutcome.mapResultOk (q.finalProposal lists modes?) (q.maxSpendable lists)

/-- The function for a whole all-funds request for everything. The argument `q` is the request,
`reports` is the reports of storage, `lists` is the lists from storage, and `modes?` is the list of
change modes with splits. The result is the outcome of `AllFundsRequest.everything`, with the final
proposal in the place of the first proposal. A failure and an error stay the same. -/
def everythingFinal (q : AllFundsRequest) (reports : EverythingReports) (lists : SearchLists)
    (modes? : Option (List ChangeMode)) : Except RequestError (ProposalOutcome AllFundsReason) :=
  ProposalOutcome.mapResultOk (q.finalProposal lists modes?) (q.everything reports lists)

variable {q u : AllFundsRequest} {lists : SearchLists} {v : WalletView}
  {modes? : Option (List ChangeMode)} {reports : EverythingReports} {P U Q : Proposal} {r r' : Nat}

/-! ## The final proposal of a proposal that answers the request -/

/-- The final proposal has its facts.

Hypotheses: the request meets its preconditions; the lists agree with the view for the lock classes
of the policy together; and the first proposal `P` answers the request at the residual `r`
(`AllFundsRequest.IsAnswer`).

Conclusion: the unswept proposal is some `U` with the request `u`; for some residual `r'`, it has
the facts of `AllFundsRequest.IsUnswept`; and the final proposal has the facts of
`AllFundsRequest.IsFinal` for `u` and `U`. So it delivers the residual `r'`, plus the value of the
free inputs, plus the amount by which the mode fee falls, which is 0
(`AllFundsRequest.IsFinal.modeFee_eq`), and pays exactly its mode fee
(`AllFundsRequest.ProposalDelivers.balance`). -/
theorem finalProposal_isFinal (hpre : q.MeetsPreconditions)
    (hagree : lists.AgreesFor v q.params [q.locks]) (hP : q.IsAnswer lists v P r) :
    ∃ u U r', q.unswept modes? P = (u, U) ∧ q.IsUnswept u P U r r' ∧
      u.IsFinal lists v U (q.finalProposal lists modes? P) r' := by
  obtain ⟨u, U, huU⟩ : ∃ u U, q.unswept modes? P = (u, U) := ⟨_, _, rfl⟩
  obtain ⟨r', hU⟩ := unswept_isUnswept hP.toProposalDelivers huU
  refine ⟨u, U, r', huU, hU, ?_⟩
  have hrequest : u.MeetsPreconditions ∧ u.params = q.params ∧ u.locks = q.locks ∧
      u.namedPool = q.namedPool := by
    rcases hU.request with rfl | ⟨m, hu⟩
    · exact ⟨hpre, rfl, rfl, rfl⟩
    · have heq := (of_splitRequest?_eq_some hu).1
      refine ⟨meetsPreconditions_of_splitRequest? hu hpre, ?_, by rw [heq]; rfl, by rw [heq]; rfl⟩
      unfold params
      rw [contextWith_of_splitRequest? hu, heq]
      rfl
  obtain ⟨hpre', hparams, hlocks, hnamed⟩ := hrequest
  unfold finalProposal
  rw [huU]
  refine withFreeInputs_isFinal hpre' (by rw [hparams, hlocks]; exact hagree)
    hU.toProposalDelivers (by rw [hU.attempt_eq]; exact hP.kind_eq)
    (by rw [hU.attempt_eq, hlocks]; exact hP.locks_eq)
    (by rw [hU.attempt_eq, hU.candidate_eq]; exact hP.sources_eq) ?_
  rw [hU.notes_eq, hU.attempt_eq]
  exact
    { distinctPositions := hP.selection.distinctPositions
      mem_notes := by
        rw [hnamed, hlocks, hparams]
        exact hP.selection.mem_notes
      outpoints_nodup := hP.selection.outpoints_nodup
      mem_outputs := by
        rw [hlocks, hparams]
        exact hP.selection.mem_outputs }

/-- The inputs of the first proposal come first. Let `U` be the unswept proposal of the first
proposal `P`, and let `Q` have the facts of the proposal with free inputs of `U`. Then the notes of
`P` in each value pool are the first notes of `Q`, and the transparent inputs of `P` are the first
ones of `Q`. -/
theorem IsUnswept.extends_first (hU : q.IsUnswept u P U r r') (hQ : u.IsFinal lists v U Q r') :
    (∀ x, P.notes x <+: Q.notes x) ∧ P.attempt.outputs <+: Q.attempt.outputs := by
  refine ⟨fun x => ?_, ?_⟩
  · obtain ⟨j, hx⟩ := hQ.extendsNotes x
    rw [hx, hU.notes_eq]
    exact List.prefix_append _ _
  · rw [← hU.attempt_eq]
    exact hQ.extendsOutputs.outputs_prefix

/-- The final proposal spends from the addresses of the first proposal. Let `U` be the unswept
proposal of the first proposal `P`, and let `Q` have the facts of the proposal with free inputs of
`U`. Then the transparent inputs of `Q` have the same addresses as those of `P`. -/
theorem IsUnswept.sameAddresses (hU : q.IsUnswept u P U r r') (hQ : u.IsFinal lists v U Q r') :
    SpendableOutput.SameAddresses Q.attempt.outputs P.attempt.outputs := by
  rw [← hU.attempt_eq]
  exact SearchContext.sameAddresses_of_extendsOutputs hQ.extendsOutputs

/-- The value of the inputs of a proposal `Q` after those of the unswept proposal is the value of
its inputs after those of the first proposal. -/
theorem IsUnswept.freeValue_eq (hU : q.IsUnswept u P U r r') (Q : Proposal) :
    Q.freeValue U.attempt U.notes = Q.freeValue P.attempt P.notes := by
  rw [hU.attempt_eq, hU.notes_eq]

/-! ## The two functions -/

/-- The final proposal of a request for the inputs that one transaction can spend.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request; and the function returns the proposal `Q`.

Conclusion: the first proposal is some `P`, which has the greatest residual `r`
(`AllFundsRequest.IsGreatest`); the unswept proposal is some `U` with the request `u` and the
residual `r'`; and `Q` has the facts of `AllFundsRequest.IsFinal` for `u` and `U`. The theorem does
not claim that `Q` has a greatest residual. -/
theorem maxSpendableFinal_isFinal (ha : q.Assumptions lists v)
    (h : q.maxSpendableFinal lists modes? = .ok (.result Q)) :
    ∃ P r u U r', q.maxSpendable lists = .ok (.result P) ∧ q.IsGreatest lists v P r ∧
      q.unswept modes? P = (u, U) ∧ q.IsUnswept u P U r r' ∧ u.IsFinal lists v U Q r' := by
  obtain ⟨P, hP, rfl⟩ := (ProposalOutcome.mapResultOk_eq_result_iff Q).mp h
  obtain ⟨r, hgreatest⟩ :=
    greatestProposal_isGreatest ha ((maxSpendable_eq_result_iff P).mp hP).2
  obtain ⟨u, U, r', huU, hU, hQ⟩ :=
    finalProposal_isFinal (modes? := modes?) ha.preconditions ha.agrees hgreatest.toIsAnswer
  exact ⟨P, r, u, U, r', hP, hgreatest, huU, hU, hQ⟩

/-- The final proposal of a request for everything.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request; and the function returns the proposal `Q`.

Conclusion: every input qualifies (`AllFundsRequest.EveryInputQualifies`); the first proposal is
some `P`, which answers the request at some residual `r`; the unswept proposal is some `U` with the
request `u` and the residual `r'`; `Q` has the facts of `AllFundsRequest.IsFinal` for `u` and `U`;
and `Q` spends every eligible note of the view in a named value pool and every eligible output of
the view of a source class. -/
theorem everythingFinal_isFinal (ha : q.Assumptions lists v)
    (h : q.everythingFinal reports lists modes? = .ok (.result Q)) :
    q.EveryInputQualifies reports ∧
      (∃ P r u U r', q.everything reports lists = .ok (.result P) ∧ q.IsAnswer lists v P r ∧
        q.unswept modes? P = (u, U) ∧ q.IsUnswept u P U r r' ∧ u.IsFinal lists v U Q r') ∧
      (∀ x note, q.namedPool x = true → note ∈ (v x).eligibleFor q.locks q.params.floor →
        note ∈ Q.notes x) ∧
      ∀ o, q.params.sourceClasses o.cls = true → o ∈ q.locks.classes.flatMap v.outputs →
        q.params.outputFloor o.cls < o.value → o ∈ Q.attempt.outputs := by
  obtain ⟨P, hP, rfl⟩ := (ProposalOutcome.mapResultOk_eq_result_iff Q).mp h
  obtain ⟨hinputs, ⟨r, hanswer⟩, _, hnotes, houtputs⟩ := everything_isAnswer ha hP
  obtain ⟨u, U, r', huU, hU, hQ⟩ :=
    finalProposal_isFinal (modes? := modes?) ha.preconditions ha.agrees hanswer
  obtain ⟨hprefix, hprefix'⟩ := hU.extends_first hQ
  exact ⟨hinputs, ⟨P, r, u, U, r', hP, hanswer, huU, hU, hQ⟩,
    fun x note hx hnote => (hprefix x).subset (hnotes x note hx hnote),
    fun o hclass hview hvalue => hprefix'.subset (houtputs o hclass hview hvalue)⟩

end AllFundsRequest

end InputSelection
