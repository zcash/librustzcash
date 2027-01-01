import InputSelection.AllFundsSelection
import InputSelection.Proposal

/-!
# The proposal of an all-funds request

This module defines the proposal that the wallet makes from the kept choice of an all-funds request
(`AllFundsRequest.finish`), and the function from the lists of the request to the proposal with the
greatest residual (`AllFundsRequest.greatestProposal`). The proposal spends the first inputs of each
list, as many as the choice has (`AllFundsRequest.firstNotes`, `AllFundsRequest.firstOutputs`,
`AllFundsRequest.proposalOf`). Its candidate is the candidate of the choice
(`AllFundsRequest.candidate_proposalOf`).

The wallet makes a proposal when the residual of the kept choice is at least the least residual of
the request. The balance of the proposal is that of the balance call with the residual output at the
residual. A proposal has no field for the residual. For a payment, it is the residual of the
candidate of the proposal (`AllFundsRequest.residualOf` for `Proposal.candidate`), and the balance
has no change value. For shielded change, it is the sum of the change values too.

No theorem of this module depends on the preconditions of the request. No definition or theorem of
this module names a particular value pool, a particular input class or a kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-! ## The inputs and the proposal of a choice -/

/-- The first eligible notes of the list of each value pool. The argument `q` is the request,
`lists` is the lists, and `counts` is a choice of counts. In the value pool `x`, the result has the
first `counts (.notes x)` eligible notes of the list. -/
def firstNotes (q : AllFundsRequest) (lists : SearchLists) (counts : SpendCounts) :
    Pool → List Note :=
  fun x => (lists.eligibleByValue q.params q.locks x).take (counts (.notes x))

/-- The first eligible outputs of the list of each source class, class after class in the order of
the named input classes. The argument `q` is the request, `lists` is the lists, and `counts` is a
choice of counts. Of the source class `t`, the result has the first `counts (.transparent t)`
eligible outputs of the list. -/
def firstOutputs (q : AllFundsRequest) (lists : SearchLists) (counts : SpendCounts) :
    List SpendableOutput :=
  (q.contextWith 0).orderedSourceClasses.flatMap fun t =>
    ((q.contextWith 0).eligibleOutputsIn lists q.locks t).take (counts (.transparent t))

/-- The proposal of a choice of counts. The argument `q` is the request, `lists` is the lists,
`counts` is the choice, and `b` is the balance. The proposal spends the first inputs of each list,
has the change mode of the request, and has as its attempt the source value pools of the candidate,
all lock classes of the policy together, the kind `general` and the first outputs. An all-funds
request makes no attempts: the attempt of the proposal holds its sources. -/
def proposalOf (q : AllFundsRequest) (lists : SearchLists) (counts : SpendCounts)
    (b : TransactionBalance) : Proposal :=
  { attempt :=
      { sources := (q.candidateOf lists counts).sources
        locks := q.locks
        kind := .general
        outputs := q.firstOutputs lists counts }
    notes := q.firstNotes lists counts
    changeMode := q.mode
    balance := b }

/-- The candidate of the first inputs. Let `counts` have inputs of named input classes alone, and at
most as many of each class as its list. Then the candidate of the first notes and the first outputs
is the candidate of `counts`: the inputs have the spend counts `counts`. -/
theorem ofNotes_first_eq_candidateOf {q : AllFundsRequest} {lists : SearchLists}
    {counts : SpendCounts} (hclasses : ∀ k, 0 < counts k → k ∈ q.classes)
    (hlen : ∀ k, counts k ≤ q.lengths lists k) :
    Candidate.ofNotes (q.firstNotes lists counts) (q.firstOutputs lists counts) =
      q.candidateOf lists counts := by
  have houtputs : ∀ t, (q.firstOutputs lists counts).filter (fun o => decide (o.cls = t)) =
      ((q.contextWith 0).eligibleOutputsIn lists q.locks t).take (counts (.transparent t)) := by
    intro t
    refine (SpendableOutput.filter_flatMap_of_cls
      (l := (q.contextWith 0).orderedSourceClasses) (fun u o ho =>
      (SearchContext.mem_eligibleOutputsIn_iff.mp (List.mem_of_mem_take ho)).2.1) t
      ((q.contextWith 0).orderedClasses_nodup _)).trans ?_
    by_cases ht : t ∈ (q.contextWith 0).orderedSourceClasses
    · exact ite_eq_left ht
    · have hzero : counts (.transparent t) = 0 := Nat.eq_zero_of_not_pos fun hpos =>
        ht (((q.contextWith 0).mem_orderedClasses_iff _ t).mpr
          ((q.transparent_mem_classes_iff t).mp (hclasses _ hpos)))
      rw [ite_eq_right ht, hzero, List.take_zero]
  have hcounts : (Candidate.ofNotes (q.firstNotes lists counts)
      (q.firstOutputs lists counts)).counts = counts := by
    funext k
    refine InputClass.of_notes_of_transparent (P := fun k => (Candidate.ofNotes
      (q.firstNotes lists counts) (q.firstOutputs lists counts)).counts k = counts k)
      (fun x => ?_) (fun t => ?_) k
    · have h : counts (.notes x) ≤ ((lists.eligibleByValue q.params q.locks x).map
          Note.value).length := hlen (.notes x)
      rw [List.length_map] at h
      exact (List.length_take ..).trans (Nat.min_eq_left h)
    · have h : counts (.transparent t) ≤ (((q.contextWith 0).eligibleOutputsIn lists q.locks
          t).map SpendableOutput.value).length := hlen (.transparent t)
      rw [List.length_map] at h
      show ((q.firstOutputs lists counts).filter fun o => decide (o.cls = t)).length = _
      rw [houtputs t]
      exact (List.length_take ..).trans (Nat.min_eq_left h)
  have htotals : (Candidate.ofNotes (q.firstNotes lists counts)
      (q.firstOutputs lists counts)).totals = (q.candidateOf lists counts).totals := by
    funext k
    refine InputClass.of_notes_of_transparent (P := fun k => (Candidate.ofNotes
      (q.firstNotes lists counts) (q.firstOutputs lists counts)).totals k =
        (q.candidateOf lists counts).totals k) (fun x => ?_) (fun t => ?_) k
    · show (((lists.eligibleByValue q.params q.locks x).take (counts (.notes x))).map
        Note.value).sum = _
      rw [List.map_take]
      rfl
    · show (((q.firstOutputs lists counts).filter fun o => decide (o.cls = t)).map
        SpendableOutput.value).sum = _
      rw [houtputs t, List.map_take]
      rfl
  show ({ counts := _, totals := _ } : Candidate) = { counts := counts, totals := _ }
  rw [Candidate.mk.injEq]
  exact ⟨hcounts, htotals⟩

/-- The candidate of the proposal of a choice is the candidate of the choice, for a choice with
inputs of named input classes alone, and with at most as many of each class as its list. -/
theorem candidate_proposalOf {q : AllFundsRequest} {lists : SearchLists} {counts : SpendCounts}
    (hclasses : ∀ k, 0 < counts k → k ∈ q.classes) (hlen : ∀ k, counts k ≤ q.lengths lists k)
    (b : TransactionBalance) :
    (q.proposalOf lists counts b).candidate = q.candidateOf lists counts :=
  ofNotes_first_eq_candidateOf hclasses hlen

/-! ## The function -/

/-- The proposal from the kept choice. The argument `q` is the request, `lists` is the lists, and
`c` is the kept choice. When the residual of `c` is less than the least residual of the request, the
result is `none`. Otherwise the wallet makes the balance call for the candidate of `c`, with the
residual output at the residual. The result is the proposal of `c` with the balance of the call,
`none` when a rule fails, and the error of the call when it ends the search. Under the
preconditions of the request, and for a choice that the wallet keeps in the selection, the call
returns a balance (`AllFundsRequest.exists_finish_eq`). -/
def finish (q : AllFundsRequest) (lists : SearchLists) (c : PricedChoice) :
    Except SearchError (Option Proposal) :=
  if (q.leastResidual : Int) ≤ c.residual then
    match (q.candidateOf lists c.counts).balanceCall q.context.layout q.context.feeRule
      (q.rules c.residual.toNat) q.mode with
    | .ok b => .ok (some (q.proposalOf lists c.counts b))
    | .fails _ => .ok none
    | .ends e => .error e
  else .ok none

/-- The proposal with the greatest residual. The argument `q` is the request, and `lists` is the
lists. The result is the error of the selection, `none` when the wallet takes no choice, and
otherwise the value of `AllFundsRequest.finish` for the kept choice. The test of the range of the
request is no part of the function: the wallet makes it before. -/
def greatestProposal (q : AllFundsRequest) (lists : SearchLists) :
    Except SearchError (Option Proposal) :=
  match q.select lists with
  | .error e => .error e
  | .ok none => .ok none
  | .ok (some c) => q.finish lists c

end AllFundsRequest

end InputSelection
