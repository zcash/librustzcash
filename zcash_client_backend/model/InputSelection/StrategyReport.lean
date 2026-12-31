import InputSelection.NoChangeProposal
import InputSelection.ChangeStrategyFacts

/-!
# The report of a surplus for a request with a change strategy

The report "the surplus has no destination" has whether the change strategy lists a change mode with
a change output for the attempt of the candidate of the report
(`FailureReason.surplusHasNoDestination`). This module holds what that value means for the lists of
a change strategy of the wallet:

* the list has a change mode with a change output exactly when `ChangeStrategy.changeOutputs` is not
  empty (`ChangeStrategy.listsChangeOutput_modes_iff`);
* a list that has the change mode without a change output also has a change mode with a change
  output exactly when the former has a successor
  (`ChangeStrategy.listsChangeOutput_modes_iff_successor`);
* with the policy `shieldChange`, when the change strategy has no shielded change for any attempt of
  the request, the value is `false` (`SearchContext.runRequestReport_not_listed_of_shieldChange`).

No definition or theorem of this module names a particular value pool. -/

namespace InputSelection

namespace ChangeStrategy

/-- When the list of a change strategy has a change mode with a change output. The list for the
change strategy `s`, the change memo, the closure states, the value pools in which the account can
receive change, the kind `k` and the source summary `src` has one exactly when `s.changeOutputs` is
not empty for these arguments. This holds for both values of `startsWithoutChange`. -/
theorem listsChangeOutput_modes_iff (s : ChangeStrategy) (startsWithoutChange hasMemo : Bool)
    (closures : PoolClosures) (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) :
    ListsChangeOutput (s.modes startsWithoutChange hasMemo closures canReceive k src) ↔
      s.changeOutputs hasMemo closures canReceive k src ≠ [] :=
  listsChangeOutput_baseListOf_iff ..

/-- A change output in the list, and the successor of the change mode without a change output. Let
the list of the change strategy `s` have the change mode `.noChangeOutput successor?`. Then the list
has a change mode with a change output exactly when `successor?` is not `none`. -/
theorem listsChangeOutput_modes_iff_successor {s : ChangeStrategy}
    {startsWithoutChange hasMemo : Bool} {closures : PoolClosures} {canReceive : PoolSet}
    {k : AttemptKind} {src : SourceSummary} {successor? : Option Successor}
    (hm : .noChangeOutput successor? ∈
      s.modes startsWithoutChange hasMemo closures canReceive k src) :
    ListsChangeOutput (s.modes startsWithoutChange hasMemo closures canReceive k src) ↔
      successor? ≠ none := by
  rw [s.listsChangeOutput_modes_iff]
  rcases mem_baseListOf_iff.mp hm with ⟨_, heq⟩ | ⟨t, _, heq⟩
  · rw [ChangeMode.noChangeOutput.inj heq]
    exact not_congr List.head?_eq_none_iff.symm
  · have hchange := t.hasChangeOutput_toMode
    rw [heq] at hchange
    exact absurd hchange id

end ChangeStrategy

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}

/-- The policy `shieldChange` without shielded change.

Hypotheses: the policy of the change strategy `s` is `shieldChange`; `s.shieldedChange` is empty for
every attempt of the list; the fixed context `sc.withStrategy s` has the guarantees; the lists agree
with the view; the size estimate satisfies `LayoutContext.ValidEstimate`; and the function for a
request with its report returns a failure with the reason "the surplus has no destination" and the
value `listed`.

Conclusion: `listed` is `false`. The change strategy lists the change mode without a change output
alone for the attempt of the candidate of the report. -/
theorem runRequestReport_not_listed_of_shieldChange {s : ChangeStrategy}
    (hp : s.policy = .shieldChange)
    (hnone : ∀ a ∈ (sc.withStrategy s).attempts lists,
      s.shieldedChange sc.closures sc.canReceiveChange a.kind a.sourceSummary = [])
    (hg : (sc.withStrategy s).Guarantees) (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (hvalid : sc.layout.ValidEstimate) {surplus : Zatoshis} {listed : Bool}
    (h : (sc.withStrategy s).runRequestReport lists =
      .ok (.failure (some (.surplusHasNoDestination surplus listed)))) : listed = false := by
  obtain ⟨_, a, ha, _, _, hlisted, _⟩ :=
    runRequestReport_surplusHasNoDestination_noChangeOutput hg hagree hvalid h
  refine Bool.eq_false_iff.mpr fun ht => ?_
  refine (s.listsChangeOutput_modes_iff ..).mp (hlisted.mp ht) ?_
  rw [ChangeStrategy.changeOutputs_of_shieldChange hp]
  exact hnone a ha

end SearchContext

end InputSelection
