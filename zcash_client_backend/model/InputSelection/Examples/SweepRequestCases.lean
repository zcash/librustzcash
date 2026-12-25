import InputSelection.RequestProposal
import InputSelection.Examples.Fixtures
import InputSelection.Examples.SweepFixtures

/-!
# Examples for the proposal of a request

The examples of this module use the fixed context `sweepSearch` of the module `SweepFixtures` and
two fixed contexts that change it. `decide` evaluates the proposal of a request on these values,
and `#guard` evaluates it on the lists of a view.

The examples of the module:

* the proposal of a request with a failure and with an error of the request;
* the choice of the change mode for a list that is not a list with splits: the wallet keeps the
  change mode and the balance of the result, and finishes the proposal as it does without lists
  with splits;
* the proposal of a request on the lists of a view, with the theorems of soundness and the bound on
  its change.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SweepRequestCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne saplingOne zat note unlockedLists notesOf requestSearch payIronwood rejectSettings
    paySearch nu8Layout ironwoodAttempt)
open InputSelection.Examples.SweepFixtures
  (sweepSearch sweepSearch_guarantees noSplits noSplits_splitsFor resultNotes resultLists
    resultBalance threeNotes threePlan sweepView viewList viewPlan)

/-! ## The proposal of a request -/

/-- One unlocked Ironwood note of 30,000. -/
def shortLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 30_000 0]) (notesOf [] [] [note 30_000 0])

/-- The fixed context `sweepSearch` with the policy `exclude`: every attempt has the unlocked lock
class alone, and `decide` can evaluate the report of a search without a result. -/
def excludeSweepSearch : SearchContext := { sweepSearch with policy := .exclude }

/-- The fixed context `sweepSearch` with Ironwood not usable. -/
def notUsableSearch : SearchContext :=
  { sweepSearch with usable := PoolSet.ofBools true true false }

/-- The proposal of a request for a failure and for an error of the request. With one note of
30,000, the search has no result, and the function returns the failure of the report. With Ironwood
not usable, the request has a payment in a value pool that is not usable, and the function returns
that error of the request. -/
example :
    excludeSweepSearch.proposeRequest shortLists noSplits (some threePlan) =
        .ok (.failure (some (.insufficientFunds (zat 30_000) (some (zat 42_000))))) ∧
      excludeSweepSearch.runRequestReport shortLists =
        .ok (.failure (some (.insufficientFunds (zat 30_000) (some (zat 42_000))))) ∧
      notUsableSearch.proposeRequest shortLists noSplits (some threePlan) =
        .error .paymentPoolNotUsable := by
  decide

/-- The function that returns, for every list of further notes, the empty list for every kind and
source summary. The empty list is no list with splits for a list of change modes that is not empty.
-/
def emptySplits : List Note → Option (AttemptKind → SourceSummary → List ChangeMode) :=
  fun _ => some fun _ _ => []

/-- A list that is not a list with splits. Over the empty list, the choice for the candidate of the
result returns no change mode, and the wallet finishes the proposal as it does without lists with
splits, from the change mode and the balance of the result
(`SearchContext.finishProposal_of_not_passes`). -/
example :
    sweepSearch.unsweptProposal payIronwood resultNotes ironwoodOne resultBalance
        ((emptySplits []).map fun f => f payIronwood.kind
          payIronwood.sourceSummary) = .noChangeMode ∧
      sweepSearch.finishProposal resultLists emptySplits none payIronwood resultNotes ironwoodOne
          resultBalance =
        sweepSearch.addFurtherNotes resultLists (fun _ => none) none payIronwood resultNotes
          ironwoodOne resultBalance := by
  have h0 : sweepSearch.unsweptProposal payIronwood resultNotes ironwoodOne resultBalance
      ((emptySplits []).map fun f => f payIronwood.kind payIronwood.sourceSummary) =
        .noChangeMode := by
    decide
  refine ⟨h0, SearchContext.finishProposal_of_not_passes fun _ _ h => ?_⟩
  rw [h0] at h
  nomatch h

/-- One unlocked Ironwood note of 50,000, and one unlocked Ironwood dust note of 500 in the
most-valuable list. -/
def dustResultLists : SearchLists :=
  unlockedLists resultNotes (notesOf [] [] [note 50_000 0, note 500 9])

/-- The proposal over a list that is not a list with splits is the proposal without lists with
splits. With `emptySplits`, the function returns the proposal that it returns with `noSplits`: the
note of the result and the dust note of 500 as a free input, with the change 8,500 and the fee
2,000. -/
example :
    sweepSearch.proposeRequest dustResultLists emptySplits none =
        sweepSearch.proposeRequest dustResultLists noSplits none ∧
      sweepSearch.proposeRequest dustResultLists emptySplits none =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 50_000 0, note 500 9],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 8_500], feePaid := zat 2_000 } }) := by
  decide

/-- The lists of `sweepView` for `sweepSearch` agree with the view. -/
theorem sweepView_agreesWith :
    (sweepView.searchLists sweepSearch.params).AgreesWith sweepView sweepSearch.params :=
  WalletView.searchLists_agreesWith _ _

/-! The result on the lists of the view, by `#guard`, because `decide` cannot reduce the sorting of
the lists of a view, and the proposal of the request with `viewPlan`: the three dust notes of the
view are swept. -/
#guard decide ((sweepSearch.runRequest (sweepView.searchLists sweepSearch.params)).map
    SearchRun.outcome = .ok (.result payIronwood resultNotes ironwoodOne resultBalance))

#guard decide (sweepSearch.proposeRequest (sweepView.searchLists sweepSearch.params) noSplits
    (some viewPlan) =
  .ok (.result
    { attempt := payIronwood, notes := notesOf [] [] (note 50_000 0 :: viewList),
      changeMode := ironwoodOne,
      balance := { changeValues := [zat 8_100], feePaid := zat 4_000 } }))

/-- The proposal of the request with `viewPlan` on the lists of `sweepView`, for the change mode `m`
and the balance `b` of the result. -/
def viewProposal (m : ChangeMode) (b : TransactionBalance) : Proposal :=
  sweepSearch.finishProposal (sweepView.searchLists sweepSearch.params) noSplits (some viewPlan)
    payIronwood resultNotes m b

/-- Soundness on the lists of the view, by `SearchContext.runRequest_finishProposal_sound_of_some`
and the theorems of `SearchContext.FurtherNotesSound`. For the result on the lists of `sweepView`,
the proposal of the request with `viewPlan` satisfies rule V3, the facts of the closure states, and
has no bundle in a value pool that is not usable. Without lists with splits, the unswept proposal
has the change mode and the balance of the result. -/
example (r : SearchRun) (m : ChangeMode) (b : TransactionBalance)
    (h : sweepSearch.runRequest (sweepView.searchLists sweepSearch.params) = .ok r)
    (hr : r.outcome = .result payIronwood resultNotes m b) :
    RuleV3 (sweepSearch.attemptContext (viewProposal m b).attempt)
        (Candidate.ofNotes (viewProposal m b).notes) (viewProposal m b).changeMode ∧
      sweepSearch.ClosureRuleFacts (viewProposal m b).attempt
        (Candidate.ofNotes (viewProposal m b).notes) (viewProposal m b).changeMode
        (viewProposal m b).balance ∧
      ∀ x, sweepSearch.usable x = false →
        (sweepSearch.layout.layout (sweepSearch.attemptContext (viewProposal m b).attempt)
          (viewProposal m b).changeMode
          (Candidate.ofNotes (viewProposal m b).notes).counts).shielded x =
          BundleLayout.empty := by
  obtain ⟨heq, hs⟩ :=
    SearchContext.runRequest_finishProposal_sound_of_some (splitsOf := noSplits)
      (sweep? := some viewPlan) (plan := viewPlan) (v' := sweepView) sweepView_agreesWith h hr
      (SearchContext.unsweptProposal_none ..) (by decide) (by decide)
  unfold viewProposal
  rw [heq]
  exact ⟨hs.ruleV3_of_listed sweepSearch_guarantees (noSplits_splitsFor sweepSearch _),
    hs.closureRules sweepSearch_guarantees,
    hs.noBundle_of_notUsable sweepSearch_guarantees (by decide)⟩

/-- The change on the lists of the view, by `SearchContext.sweep_change_le`. For the result on the
lists of `sweepView` with the balance `b`, the values of the change outputs of the proposal of the
request with `viewPlan` sum to at least those of `b`. -/
example (r : SearchRun) (m : ChangeMode) (b : TransactionBalance)
    (h : sweepSearch.runRequest (sweepView.searchLists sweepSearch.params) = .ok r)
    (hr : r.outcome = .result payIronwood resultNotes m b) :
    (b.changeValues.map Zatoshis.val).sum ≤
      ((viewProposal m b).balance.changeValues.map Zatoshis.val).sum := by
  obtain ⟨heq, _⟩ :=
    SearchContext.runRequest_finishProposal_sound_of_some (splitsOf := noSplits)
      (sweep? := some viewPlan) (plan := viewPlan) (v' := sweepView) sweepView_agreesWith h hr
      (SearchContext.unsweptProposal_none ..) (by decide) (by decide)
  obtain ⟨_, _, ha, hs, _⟩ :=
    SearchContext.runRequest_unsweptProposal_sound (modes? := none) sweepView_agreesWith h hr
      (SearchContext.unsweptProposal_none ..)
  unfold viewProposal
  rw [heq]
  exact SearchContext.sweep_change_le (splitsOf := noSplits) (v' := sweepView) hs ha (by decide)
    (by decide)

end InputSelection.Examples.SweepRequestCases
